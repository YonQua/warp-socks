// 代理协议层仅依赖 Outbound；WARP、Psiphon 载体与最终 H2 在进程内组合。
// 域名解析归后端：WireGuard/H2 使用 IP 栈内 DNS，H3 使用隧道内 DoH。

mod contract;
pub use contract::{Connected, Datagram, Host, Outbound, Stream};
pub(crate) mod https;
mod ip;
pub mod masque;
pub mod psiphon;
pub mod wireguard;

pub use masque::Masque;
pub use wireguard::WgOutbound;
