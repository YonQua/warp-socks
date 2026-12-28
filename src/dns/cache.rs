use super::RecordType;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;

// 缓存随网络栈释放，基础 WARP 与地区出口不共享解析结果。
pub(super) const CACHE_MIN_TTL: Duration = Duration::from_secs(5);
const CACHE_MAX_TTL: Duration = Duration::from_secs(300);

struct CacheEntry {
    addrs: Vec<IpAddr>,
    expires_at: Instant,
}

// 完成结果仅发送给已加入本次查询的请求，不把传输错误写入 TTL 缓存。
type Answer<T> = Result<T, (std::io::ErrorKind, String)>;
enum Flight<T, S> {
    Pending(S),
    Ready(Answer<T>),
}

type Pending<T, S> = Weak<AsyncMutex<Flight<T, S>>>;
pub(crate) struct Lookups<K, T, S = ()>(Mutex<HashMap<K, Pending<T, S>>>);

impl<K, T, S> Default for Lookups<K, T, S> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

struct Cleanup<'a, K: Eq + std::hash::Hash, T, S> {
    pending: &'a Lookups<K, T, S>,
    key: &'a K,
}

impl<K: Eq + std::hash::Hash, T, S> Drop for Cleanup<'_, K, T, S> {
    fn drop(&mut self) {
        let mut pending = self.pending.0.lock();
        if pending
            .get(self.key)
            .is_some_and(|entry| entry.strong_count() == 0)
        {
            pending.remove(self.key);
        }
    }
}

impl<K: Clone + Eq + std::hash::Hash, T: Clone, S: Default> Lookups<K, T, S> {
    pub(super) async fn run_with(
        &self,
        key: &K,
        work: impl AsyncFnOnce(&mut S) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        // 先释放本次查询引用，再清理弱引用。最后一位等待者退出时释放在途资源。
        let _cleanup = Cleanup { pending: self, key };
        let flight = {
            let mut pending = self.0.lock();
            pending.get(key).and_then(Weak::upgrade).unwrap_or_else(|| {
                let flight = Arc::new(AsyncMutex::new(Flight::Pending(S::default())));
                pending.insert(key.clone(), Arc::downgrade(&flight));
                flight
            })
        };

        // 每个查询只有一个执行者。取消时释放锁，下一位等待者接管原状态。
        let mut query = flight.lock().await;
        let state = match &mut *query {
            Flight::Pending(state) => state,
            Flight::Ready(answer) => {
                return answer
                    .clone()
                    .map_err(|(kind, msg)| std::io::Error::new(kind, msg).into())
            }
        };
        let result = work(state).await;
        // 先停止接纳新请求，再决定是否需要为等待者复制结果。
        self.0.lock().remove(key);
        if Arc::strong_count(&flight) > 1 {
            *query = Flight::Ready(
                result
                    .as_ref()
                    .cloned()
                    .map_err(|e| (super::lookup_kind(e), format!("{e:#}"))),
            );
        }
        result
    }
}

impl<K: Clone + Eq + std::hash::Hash, T: Clone> Lookups<K, T> {
    pub(crate) async fn run(
        &self,
        key: &K,
        work: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        self.run_with(key, async move |_| work.await).await
    }
}

type CacheKey = (SocketAddr, String, RecordType);

#[derive(Default)]
pub(crate) struct DnsCache {
    entries: Mutex<HashMap<CacheKey, CacheEntry>>,
    pub(super) pending: Lookups<CacheKey, Vec<IpAddr>, Option<super::udp::Exchange>>,
}
impl DnsCache {
    pub(super) fn get(&self, key: &(SocketAddr, String, RecordType)) -> Option<Vec<IpAddr>> {
        let cache = self.entries.lock();
        let entry = cache.get(key)?;
        (entry.expires_at > Instant::now()).then(|| entry.addrs.clone())
    }

    // 命中数上限之后才顺带清理过期项，避免每次写入都遍历整个表；域名种类
    // 有限的场景下（个人/小规模代理）这个上限基本不会被触及。
    pub(super) fn put(
        &self,
        key: (SocketAddr, String, RecordType),
        addrs: Vec<IpAddr>,
        ttl_secs: u32,
    ) {
        let ttl = Duration::from_secs(ttl_secs as u64).clamp(CACHE_MIN_TTL, CACHE_MAX_TTL);
        let mut cache = self.entries.lock();
        if cache.len() >= 512 {
            let now = Instant::now();
            cache.retain(|_, e| e.expires_at > now);
            if cache.len() >= 512 {
                cache.clear();
            }
        }
        cache.insert(
            key,
            CacheEntry {
                addrs,
                expires_at: Instant::now() + ttl,
            },
        );
    }
}
