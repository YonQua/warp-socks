use super::{cache::CACHE_MIN_TTL, encode_dns_query, parse_dns_response, RecordType};
use crate::netstack::Net;
use anyhow::{Context, Result};
use rand::Rng;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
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
    let cache_key = (dns_server, name.to_ascii_lowercase(), record_type);
    if let Some(addrs) = net.dns_cache.get(&cache_key) {
        return Ok(addrs);
    }

    net.dns_cache
        .pending
        .run(&cache_key, async {
            if let Some(addrs) = net.dns_cache.get(&cache_key) {
                return Ok(addrs);
            }
            let query_id: u16 = rand::thread_rng().gen();
            let query = encode_dns_query(query_id, name, record_type)?;

            let sock = net
                .udp_bind(SocketAddr::from(([0, 0, 0, 0], 0)))
                .await
                .context("绑定隧道内 UDP socket 失败")?;
            sock.send_to(&query, dns_server)
                .await
                .context("发送 DNS 查询失败")?;

            // 隧道并发吞吐较高时单个 UDP 包偶发丢失是正常现象，之前只发一次查询就
            // 死等整个 timeout，一丢包就是几秒钟的超时失败。按固定间隔重发同一个
            // query_id（幂等）明显提升单次丢包场景下的成功率，不改变对调用方暴露
            // 的总超时时长。
            const RETRY_INTERVAL: Duration = Duration::from_millis(1200);

            let mut buf = [0u8; 512];
            loop {
                match tokio::time::timeout(RETRY_INTERVAL, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) if from == dns_server => {
                        let (addrs, ttl) = parse_dns_response(&buf[..n], query_id, record_type)
                            .context("解析隧道内 DNS 响应失败")?;
                        // NOERROR/NODATA 是完整的否定答案，不是丢包。短暂缓存可避免
                        // IPv6-only 域名的每条连接都重复查询不存在的 A 记录。
                        let cache_ttl = if addrs.is_empty() {
                            CACHE_MIN_TTL.as_secs() as u32
                        } else {
                            ttl
                        };
                        net.dns_cache
                            .put(cache_key.clone(), addrs.clone(), cache_ttl);
                        return Ok(addrs);
                    }
                    Ok(Ok(_)) => continue, // 非期望来源，丢弃继续等
                    Ok(Err(e)) => return Err(e).context("隧道内 UDP 接收失败"),
                    Err(_) => {
                        sock.send_to(&query, dns_server)
                            .await
                            .context("重发 DNS 查询失败")?;
                    }
                }
            }
        })
        .await
}
