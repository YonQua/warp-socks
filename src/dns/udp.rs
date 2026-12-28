use super::{cache::CACHE_MIN_TTL, encode_dns_query, parse_dns_response, RecordType};
use crate::netstack::{Net, UdpSocket};
use anyhow::{Context, Result};
use rand::Rng;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::Instant;

const RETRY_INTERVAL: Duration = Duration::from_millis(1200);

pub(super) struct Exchange {
    sock: UdpSocket,
    query_id: u16,
    query: Vec<u8>,
    retry_at: Instant,
}

// 通过隧道虚拟网卡的 UDP socket 向 dns_server 解析一个域名。
pub async fn resolve(
    net: &Net,
    dns_server: SocketAddr,
    name: &str,
    record_type: RecordType,
    timeout: Duration,
) -> Result<Vec<IpAddr>> {
    tokio::time::timeout(timeout, resolve_inner(net, dns_server, name, record_type))
        .await
        .context("DNS 查询总预算耗尽")?
}

async fn resolve_inner(
    net: &Net,
    dns_server: SocketAddr,
    name: &str,
    record_type: RecordType,
) -> Result<Vec<IpAddr>> {
    let key = &(dns_server, name.to_ascii_lowercase(), record_type);
    if let Some(addrs) = net.dns_cache.get(key) {
        return Ok(addrs);
    }

    net.dns_cache
        .pending
        .run_with(key, async |state| {
            if let Some(addrs) = net.dns_cache.get(key) {
                return Ok(addrs);
            }
            // 执行者退出时，下一位等待者接着收原查询的应答。
            let exchange = match state {
                Some(exchange) => exchange,
                None => state.insert(Exchange::start(net, dns_server, name, record_type).await?),
            };
            let (addrs, ttl) = exchange.receive(dns_server, record_type).await?;
            // NOERROR/NODATA 是完整的否定答案，短暂缓存以免反复查询。
            let ttl = if addrs.is_empty() {
                CACHE_MIN_TTL.as_secs() as u32
            } else {
                ttl
            };
            net.dns_cache.put(key.clone(), addrs.clone(), ttl);
            Ok(addrs)
        })
        .await
}

impl Exchange {
    async fn start(
        net: &Net,
        dns_server: SocketAddr,
        name: &str,
        record_type: RecordType,
    ) -> Result<Self> {
        let query_id = rand::thread_rng().gen();
        let query = encode_dns_query(query_id, name, record_type)?;
        let sock = net
            .udp_bind(SocketAddr::from(([0, 0, 0, 0], 0)))
            .await
            .context("绑定隧道内 UDP socket 失败")?;
        sock.send_to(&query, dns_server)
            .await
            .context("发送 DNS 查询失败")?;
        Ok(Self {
            sock,
            query_id,
            query,
            retry_at: Instant::now() + RETRY_INTERVAL,
        })
    }

    async fn receive(
        &mut self,
        dns_server: SocketAddr,
        record_type: RecordType,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let mut buf = [0u8; 512];
        loop {
            match tokio::time::timeout_at(self.retry_at, self.sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) if from == dns_server => {
                    return parse_dns_response(&buf[..n], self.query_id, record_type)
                        .context("解析隧道内 DNS 响应失败");
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(e).context("隧道内 UDP 接收失败"),
                Err(_) => {
                    self.sock
                        .send_to(&self.query, dns_server)
                        .await
                        .context("重发 DNS 查询失败")?;
                    self.retry_at = Instant::now() + RETRY_INTERVAL;
                }
            }
        }
    }
}
