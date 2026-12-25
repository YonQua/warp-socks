//! IP 网络栈的地址配置、隧道内解析和 TCP 拨号，供 WireGuard 与 CONNECT-IP 共用。
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use smoltcp::iface::Config as IfaceConfig;
use smoltcp::wire::{HardwareAddress, IpCidr};

use super::{Connected, Host};
use crate::dns::{resolve, RecordType};
use crate::netstack::{BufferSize, Net, NetConfig};

const DNS_SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

pub(super) fn net_config(addresses: Vec<IpCidr>) -> NetConfig {
    let mut interface = IfaceConfig::new(HardwareAddress::Ip);
    interface.random_seed = rand::random();
    let gateways = addresses.iter().map(IpCidr::address).collect();
    let mut config = NetConfig::new(interface, addresses, gateways);
    // 保留现有 256 KiB TCP 窗口，避免小窗口限制高 RTT 隧道吞吐。
    config.buffer_size = BufferSize {
        tcp_rx_size: 256 * 1024,
        tcp_tx_size: 256 * 1024,
        ..Default::default()
    };
    config
}

fn aggregate_kind(
    mut kinds: impl Iterator<Item = std::io::ErrorKind>,
    default: std::io::ErrorKind,
) -> std::io::ErrorKind {
    let first = kinds.next().unwrap_or(default);
    if kinds.all(|k| k == first) {
        first
    } else {
        std::io::ErrorKind::Other
    }
}

pub(super) async fn connect_tcp(net: &Net, host: Host, port: u16) -> std::io::Result<Connected> {
    // 两个地址族独立推进，单侧 DNS 停滞不阻塞另一侧已可用的地址。
    let budget = match &host {
        Host::Ip(_) => CONNECT_TIMEOUT,
        Host::Domain(_) => DNS_TIMEOUT + CONNECT_TIMEOUT,
    };
    let connected = tokio::time::timeout(budget, async {
        let name = match host {
            Host::Domain(name) => name,
            Host::Ip(ip) => {
                let target = SocketAddr::new(ip, port);
                return net.tcp_connect(target).await.map(|stream| (stream, target));
            }
        };
        let mut families = FuturesUnordered::new();
        for record_type in [RecordType::A, RecordType::Aaaa] {
            let name = &name;
            families.push(async move {
                let addresses = resolve(net, DNS_SERVER, name, record_type, DNS_TIMEOUT)
                    .await
                    .map_err(crate::dns::lookup_error)?;
                if addresses.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "DNS 无地址",
                    ));
                }
                if record_type == RecordType::A {
                    // RFC 8305 给较晚到达的 AAAA 一个短暂的优先窗口。
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                connect_first(
                    addresses
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect(),
                    |addr| net.tcp_connect(addr),
                )
                .await
            });
        }
        let mut errors = Vec::new();
        while let Some(result) = families.next().await {
            match result {
                Ok(connected) => return Ok(connected),
                Err(error) => errors.push(error),
            }
        }
        let dns_only = errors.iter().all(crate::dns::is_lookup);
        let failure = std::io::Error::new(
            aggregate_kind(
                errors
                    .iter()
                    .map(std::io::Error::kind)
                    .filter(|k| *k != std::io::ErrorKind::NotFound),
                std::io::ErrorKind::NotFound,
            ),
            format!("域名 {name} 的所有地址族连接失败: {errors:?}"),
        );
        if dns_only {
            return Err(std::io::Error::new(
                failure.kind(),
                crate::dns::DnsStage(failure.into()),
            ));
        }
        Err(failure)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS/目标连接总预算耗尽"))??;
    Ok(Connected {
        stream: Box::new(connected.0),
        note: Some(format!("target={}", connected.1)),
    })
}

// UDP 解析等待 A/AAAA 完成后按 A 优先、AAAA 兜底返回；TCP 使用独立地址族竞速。
pub(super) async fn resolve_targets(
    net: &Net,
    host: Host,
    port: u16,
) -> std::io::Result<Vec<SocketAddr>> {
    match host {
        Host::Ip(ip) => Ok(vec![SocketAddr::new(ip, port)]),
        Host::Domain(name) => {
            let (a, aaaa) = tokio::join!(
                resolve(net, DNS_SERVER, &name, RecordType::A, DNS_TIMEOUT),
                resolve(net, DNS_SERVER, &name, RecordType::Aaaa, DNS_TIMEOUT),
            );
            let mut targets = Vec::new();
            let mut seen = std::collections::HashSet::new();
            let mut errors = Vec::new();
            for result in [a, aaaa] {
                match result {
                    Ok(resolved) => targets.extend(
                        resolved
                            .into_iter()
                            .filter(|ip| seen.insert(*ip))
                            .map(|ip| SocketAddr::new(ip, port)),
                    ),
                    Err(error) => errors.push(error.to_string()),
                }
            }
            if targets.is_empty() {
                let detail = if errors.is_empty() {
                    "A/AAAA 均无记录".to_string()
                } else {
                    errors.join("; ")
                };
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("隧道内解析域名 {name} 失败: {detail}"),
                ));
            }
            Ok(targets)
        }
    }
}

fn interleave_addresses(targets: Vec<SocketAddr>) -> Vec<SocketAddr> {
    // A 和 AAAA 分开拨号时已经是单一地址族，直接复用原缓冲。
    if let Some(first) = targets.first() {
        if targets.iter().all(|addr| addr.is_ipv4() == first.is_ipv4()) {
            return targets;
        }
    }
    let mut v4 = targets
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv4)
        .collect::<VecDeque<_>>();
    let mut v6 = targets
        .into_iter()
        .filter(SocketAddr::is_ipv6)
        .collect::<VecDeque<_>>();
    let mut ordered = Vec::with_capacity(v4.len() + v6.len());
    while !v4.is_empty() || !v6.is_empty() {
        if let Some(addr) = v4.pop_front() {
            ordered.push(addr);
        }
        if let Some(addr) = v6.pop_front() {
            ordered.push(addr);
        }
    }
    ordered
}

async fn connect_first<T, F, Fut>(
    targets: Vec<SocketAddr>,
    connect: F,
) -> std::io::Result<(T, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut + Clone,
    Fut: Future<Output = std::io::Result<T>>,
{
    let attempts = interleave_addresses(targets)
        .into_iter()
        .enumerate()
        .map(|(index, target)| {
            let connect = connect.clone();
            async move {
                if index > 0 {
                    tokio::time::sleep(HAPPY_EYEBALLS_DELAY).await;
                }
                let result = tokio::time::timeout(CONNECT_TIMEOUT, connect(target))
                    .await
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "目标地址连接超时",
                        ))
                    });
                (target, result)
            }
        });
    // 每个地址族最多两个在途 socket，DNS 多地址不能放大每连接的缓冲占用。
    let mut attempts = futures::stream::iter(attempts).buffer_unordered(2);

    let mut errors = Vec::new();
    while let Some((target, result)) = attempts.next().await {
        match result {
            Ok(stream) => return Ok((stream, target)),
            Err(error) => errors.push((error.kind(), format!("{target}: {error}"))),
        }
    }
    Err(std::io::Error::new(
        aggregate_kind(errors.iter().map(|e| e.0), std::io::ErrorKind::NotConnected),
        if errors.is_empty() {
            "没有可连接的目标地址".to_string()
        } else {
            format!(
                "所有目标地址连接失败: {}",
                errors
                    .into_iter()
                    .map(|e| e.1)
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn happy_eyeballs_interleaves_ipv4_and_ipv6() {
        let v4a = SocketAddr::from(([192, 0, 2, 1], 443));
        let v4b = SocketAddr::from(([192, 0, 2, 2], 443));
        let v6a = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 443));
        let v6b = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2], 443));

        assert_eq!(
            interleave_addresses(vec![v4a, v4b, v6a, v6b]),
            vec![v4a, v6a, v4b, v6b]
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_uses_ipv6_when_ipv4_stalls() {
        let v4 = SocketAddr::from(([192, 0, 2, 1], 443));
        let v6 = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 443));
        let started = tokio::time::Instant::now();

        let (connected, selected) = connect_first(vec![v4, v6], |target| async move {
            if target.is_ipv4() {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "IPv4 stalled",
                ))
            } else {
                Ok(target)
            }
        })
        .await
        .unwrap();

        assert_eq!(selected, v6);
        assert_eq!(connected, v6);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
