// RFC 1928 SOCKS5 服务端：CONNECT（0x01）+ UDP ASSOCIATE（0x03），无认证。
// 出网通过 Outbound trait，不关心底层是 WireGuard 虚拟网卡还是 MASQUE。
//
// 一个 UDP ASSOCIATE 可携带多个目标；每个目标持有独立的隧道数据报通道，
// 回包汇聚到同一个客户端 relay。目标数和空闲时间均有上限，避免单个客户端
// 无限占用虚拟网卡 socket。
//
// UDP 只允许走 Outbound::connect_udp 提供的隧道通道；不支持隧道内 UDP 的
// 后端在 ASSOCIATE 阶段直接拒绝，绝不回退到宿主机出口。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::outbound::{Host, Outbound};
use crate::relay;
use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const REP_GENERAL_FAILURE: u8 = 1;
const REP_SUCCEEDED: u8 = 0x00;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

mod udp;
use udp::handle_udp_associate;
async fn reply(client: &mut TcpStream, rep: u8) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(1), async {
        client.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        if rep != REP_SUCCEEDED {
            client.shutdown().await?;
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .context("SOCKS5 回复超时")??;
    Ok(())
}

async fn reply_failure(client: &mut TcpStream, rep: u8) {
    if let Err(e) = reply(client, rep).await {
        log::debug!("SOCKS5 失败回复未送达: {e:#}");
    }
}

pub(crate) async fn handle_client(
    mut client: TcpStream,
    peer: SocketAddr,
    handle: crate::egress::Handle,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let request = tokio::time::timeout_at(deadline, read_request(&mut client))
        .await
        .context("SOCKS5 握手超时")??;
    let selected = match handle.acquire(Some(&client)).await {
        Ok(out) => out,
        Err(e) => {
            reply_failure(&mut client, REP_GENERAL_FAILURE).await;
            return Err(e.context("rep=0x01"));
        }
    };
    selected
        .run(async {
            match request {
                Request::Connect(target) => {
                    handle_connect(client, peer, target, &*selected.outbound).await
                }
                Request::UdpAssociate => {
                    handle_udp_associate(client, peer, selected.outbound.clone()).await
                }
            }
        })
        .await
}

enum Request {
    Connect(Target),
    UdpAssociate,
}

async fn read_request(client: &mut TcpStream) -> Result<Request> {
    // 方法协商：只接受“无认证”（0x00）。
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        bail!("不支持的 SOCKS 版本: {}", head[0]);
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xFF]).await?;
        bail!("客户端不支持无认证方式");
    }
    client.write_all(&[0x05, 0x00]).await?;

    // 请求：CONNECT 或 UDP ASSOCIATE。
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        bail!("不支持的 SOCKS 版本: {}", req[0]);
    }
    if !matches!(req[1], CMD_CONNECT | CMD_UDP_ASSOCIATE) {
        let _ = reply(client, REP_CMD_NOT_SUPPORTED).await;
        bail!("不支持的命令: {}", req[1]);
    }

    if !matches!(req[3], 0x01 | 0x03 | 0x04) {
        let _ = reply(client, REP_ATYP_NOT_SUPPORTED).await;
        bail!("不支持的地址类型: {}", req[3]);
    }
    if req[1] == CMD_UDP_ASSOCIATE {
        // 建议地址不参与路由，保持原有跳过行为，不附加域名 UTF-8 校验。
        skip_target(client, req[3]).await?;
        return Ok(Request::UdpAssociate);
    }
    match read_target(client, req[3]).await {
        Ok(target) => Ok(Request::Connect(target)),
        Err(error) => {
            let _ = reply(client, REP_GENERAL_FAILURE).await;
            Err(error)
        }
    }
}

/// 已解析的 SOCKS5 连接目标：主机（域名或 IP）+ 端口。
struct Target {
    host: Host,
    port: u16,
    display: String,
}

fn connect_failure(error: &std::io::Error) -> (u8, &'static str) {
    use std::io::ErrorKind::*;
    if crate::dns::is_lookup(error) {
        return match error.kind() {
            NotFound => (REP_HOST_UNREACHABLE, "dns_failed"),
            TimedOut => (REP_GENERAL_FAILURE, "dns_timeout"),
            _ => (REP_GENERAL_FAILURE, "dns_failed"),
        };
    }
    match error.kind() {
        NetworkUnreachable => (REP_NETWORK_UNREACHABLE, "network_unreachable"),
        HostUnreachable => (REP_HOST_UNREACHABLE, "host_unreachable"),
        ConnectionRefused => (REP_CONNECTION_REFUSED, "target_connection_refused"),
        TimedOut => (REP_GENERAL_FAILURE, "connect_timeout"),
        _ => (REP_GENERAL_FAILURE, "connect_failed"),
    }
}

async fn handle_connect(
    mut client: TcpStream,
    peer: SocketAddr,
    target: Target,
    outbound: &dyn Outbound,
) -> Result<()> {
    let conn = match relay::connect(outbound, target.host, target.port).await {
        Ok(s) => s,
        Err(e) => {
            let (rep, stage) = connect_failure(&e);
            reply_failure(&mut client, rep).await;
            return Err(e).with_context(|| {
                format!(
                    "stage={stage} rep={rep:#04x} 隧道内连接 {} 失败",
                    target.display
                )
            });
        }
    };
    reply(&mut client, REP_SUCCEEDED).await?;

    relay::tunnel_tcp(peer, &target.display, outbound.name(), client, conn).await
}

async fn read_target(client: &mut TcpStream, atyp: u8) -> Result<Target> {
    // 域名交给后端：H3 走隧道内 DoH，WireGuard/H2 走虚拟网卡 DNS。
    match atyp {
        0x01 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr).await?;
            let mut port = [0u8; 2];
            client.read_exact(&mut port).await?;
            let ip = IpAddr::V4(Ipv4Addr::from(addr));
            let port = u16::from_be_bytes(port);
            Ok(Target {
                host: Host::Ip(ip),
                port,
                display: format!("{ip}:{port}"),
            })
        }
        0x04 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr).await?;
            let mut port = [0u8; 2];
            client.read_exact(&mut port).await?;
            let ip = IpAddr::V6(Ipv6Addr::from(addr));
            let port = u16::from_be_bytes(port);
            Ok(Target {
                host: Host::Ip(ip),
                port,
                display: format!("{ip}:{port}"),
            })
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf).await?;
            let mut name = vec![0u8; len_buf[0] as usize];
            client.read_exact(&mut name).await?;
            let mut port = [0u8; 2];
            client.read_exact(&mut port).await?;
            let name = String::from_utf8(name).context("域名不是合法 UTF-8")?;
            let port = u16::from_be_bytes(port);
            Ok(Target {
                host: Host::parse(&name),
                port,
                display: format!("{name}:{port}"),
            })
        }
        other => bail!("不支持的地址类型: {other}"),
    }
}

// 只按 ATYP 读掉地址字段的字节数，不解析、不做 DNS 查询——UDP ASSOCIATE
// 请求里的 DST.ADDR/DST.PORT 只是建议值，实际转发目的地以每个 UDP 包
// 自带的头部为准。
async fn skip_target(client: &mut TcpStream, atyp: u8) -> Result<()> {
    match atyp {
        0x01 => {
            client.read_exact(&mut [0u8; 4 + 2]).await?;
        }
        0x04 => {
            client.read_exact(&mut [0u8; 16 + 2]).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf).await?;
            let mut rest = vec![0u8; len_buf[0] as usize + 2];
            client.read_exact(&mut rest).await?;
        }
        other => bail!("不支持的地址类型: {other}"),
    }
    Ok(())
}
