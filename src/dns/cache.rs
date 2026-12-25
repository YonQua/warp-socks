use super::RecordType;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
// 缓存随网络栈释放，基础 WARP 与地区出口不共享解析结果。
pub(super) const CACHE_MIN_TTL: Duration = Duration::from_secs(5);
const CACHE_MAX_TTL: Duration = Duration::from_secs(300);

struct CacheEntry {
    addrs: Vec<IpAddr>,
    expires_at: Instant,
}

// 完成结果仅发送给已加入本次查询的请求，不把传输错误写入 TTL 缓存。
type Answer<T> = Result<T, (std::io::ErrorKind, String)>;
type Pending<T> = tokio::sync::watch::Sender<Option<Answer<T>>>;
pub(crate) struct Lookups<K, T>(Mutex<HashMap<K, Pending<T>>>);

impl<K, T> Default for Lookups<K, T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

struct Query<'a, K: Eq + std::hash::Hash, T> {
    pending: &'a Lookups<K, T>,
    key: Option<&'a K>,
}

impl<K: Eq + std::hash::Hash, T> Drop for Query<'_, K, T> {
    fn drop(&mut self) {
        if let Some(key) = self.key {
            self.pending.0.lock().remove(key);
        }
    }
}

impl<K: Clone + Eq + std::hash::Hash, T: Clone> Lookups<K, T> {
    pub(crate) async fn run(
        &self,
        key: &K,
        work: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        loop {
            let waiter = {
                let mut pending = self.0.lock();
                if let Some(tx) = pending.get(key) {
                    Some(tx.subscribe())
                } else {
                    pending.insert(key.clone(), tokio::sync::watch::channel(None).0);
                    None
                }
            };
            let Some(mut rx) = waiter else { break };
            // 发送端被取消时重新选举，保留各调用方自己的截止时间。
            if rx.changed().await.is_ok() {
                if let Some(result) = rx.borrow().clone() {
                    return result.map_err(|(kind, msg)| std::io::Error::new(kind, msg).into());
                }
            }
        }
        let mut guard = Query {
            pending: self,
            key: Some(key),
        };
        let result = work.await;
        let tx = self.0.lock().remove(key).expect("在途查询由执行者独占");
        guard.key = None;
        if tx.receiver_count() > 0 {
            tx.send_replace(Some(
                result
                    .as_ref()
                    .cloned()
                    .map_err(|e| (super::lookup_kind(e), format!("{e:#}"))),
            ));
        }
        result
    }
}

type CacheKey = (SocketAddr, String, RecordType);

#[derive(Default)]
pub(crate) struct DnsCache {
    entries: Mutex<HashMap<CacheKey, CacheEntry>>,
    pub(super) pending: Lookups<CacheKey, Vec<IpAddr>>,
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
