// 隧道内 DNS 解析：对应 Go 版 wireguard/tun/netstack/tun.go 里
// LookupContextHost/exchange 的角色——本项目的 SOCKS5 CONNECT 用
// `curl --socks5-hostname`（lib/core/probe.sh:23），域名解析必须在
// 隧道内完成，不能用宿主机自己的 DNS。
//
// 报文编解码手写而非引入通用 DNS crate：查询侧只需要单问题、无压缩的
// 最简报文；响应侧只需要跳过 name（含压缩指针）取出 A/AAAA 记录，
// Go 版自己也是手写 dnsmessage 而非依赖第三方库，同等复杂度没必要
// 为此引入一整个 DNS 库依赖。
//
// Phase 2 起查询通过项目内 Net 的虚拟 UDP socket 发送——和 SOCKS5
// CONNECT 的 TCP 流走同一个虚拟网卡，不再需要手搓 IP/UDP 头（那是 Phase 1
// 独立验证 boringtun 收发时的临时做法，现在虚拟网卡本身就是应用层 socket）。

pub(crate) mod cache;
mod udp;
mod wire;
pub(crate) use cache::Lookups;
pub use udp::resolve;
pub use wire::RecordType;
pub(crate) use wire::{encode_dns_query, parse_dns_response};
pub(crate) fn lookup_error(error: anyhow::Error) -> std::io::Error {
    std::io::Error::new(lookup_kind(&error), DnsStage(error))
}

#[derive(Debug)]
pub(crate) struct DnsStage(pub(crate) anyhow::Error);
impl std::error::Error for DnsStage {}
impl std::fmt::Display for DnsStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS 查询失败: {:#}", self.0)
    }
}

fn lookup_kind(error: &anyhow::Error) -> std::io::ErrorKind {
    use std::io::{Error, ErrorKind};
    if error.is::<tokio::time::error::Elapsed>() {
        return ErrorKind::TimedOut;
    }
    match error.downcast_ref::<Error>().map(Error::kind) {
        Some(kind @ (ErrorKind::NotFound | ErrorKind::TimedOut)) => kind,
        _ => ErrorKind::Other,
    }
}

pub(crate) fn is_lookup(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
        || e.get_ref().is_some_and(|cause| cause.is::<DnsStage>())
}
