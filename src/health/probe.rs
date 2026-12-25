// Supervisor 直接经 Outbound 请求 trace，检查 warp=on|plus；
// SocksTraceProbe 保留为经公共 SOCKS5 入口的独立诊断工具。

use std::net::SocketAddr;
use std::time::Duration;

use crate::outbound::{https, Outbound};

const TRACE_HOST: &str = "cloudflare.com";
const TRACE_PATH: &str = "/cdn-cgi/trace";
const MAX_TRACE_BYTES: usize = 4096;

/// 探测成功时携带的信息（当前出口 IP，若响应里有）。
#[derive(Debug, Default, Clone)]
pub struct ProbeOutcome {
    pub ip: Option<String>,
    pub loc: Option<String>,
}

#[derive(Debug)]
pub enum ProbeError {
    WarpOff,
    Request(String),
    MissingWarpMarker(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WarpOff => write!(f, "warp=off"),
            ProbeError::Request(msg) => write!(f, "请求失败: {msg}"),
            ProbeError::MissingWarpMarker(msg) => write!(f, "响应缺少 warp 标记: {msg}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// SOCKS5 trace 健康探测，对应 lib/core/probe.sh。
pub struct SocksTraceProbe {
    pub socks_addr: SocketAddr,
    pub timeout: Duration,
    pub trace_url: String,
}

impl SocksTraceProbe {
    #[must_use]
    pub fn new(socks_addr: SocketAddr, timeout: Duration) -> Self {
        Self {
            socks_addr,
            timeout,
            trace_url: "https://cloudflare.com/cdn-cgi/trace".to_string(),
        }
    }

    /// # Errors
    /// 探测失败（超时、连接失败、响应缺少 warp 标记）时返回错误。
    pub async fn probe(&self) -> Result<ProbeOutcome, ProbeError> {
        let proxy_url = format!("socks5h://{}", self.socks_addr);
        let proxy =
            reqwest::Proxy::all(&proxy_url).map_err(|e| ProbeError::Request(e.to_string()))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(self.timeout)
            .build()
            .map_err(|e| ProbeError::Request(e.to_string()))?;

        let mut resp = client
            .get(&self.trace_url)
            .send()
            .await
            .map_err(|e| ProbeError::Request(format!("{:#}", anyhow::Error::new(e))))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ProbeError::Request(format!("HTTP {status}")));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            ProbeError::Request(format!("读取 trace 响应失败: {:#}", anyhow::Error::new(e)))
        })? {
            if chunk.len() > MAX_TRACE_BYTES.saturating_sub(bytes.len()) {
                return Err(ProbeError::Request("trace 响应超过大小上限".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(bytes)
            .map_err(|e| ProbeError::Request(format!("trace 响应不是 UTF-8: {e}")))?;
        parse_trace(&body)
    }
}

pub(crate) async fn probe_outbound(
    outbound: &dyn Outbound,
    timeout: Duration,
) -> Result<ProbeOutcome, ProbeError> {
    let bytes = https::get(outbound, TRACE_HOST, TRACE_PATH, MAX_TRACE_BYTES, timeout)
        .await
        .map_err(|error| ProbeError::Request(format!("{error:#}")))?;
    let body = String::from_utf8(bytes).map_err(|error| ProbeError::Request(error.to_string()))?;
    parse_trace(&body)
}

fn parse_trace(body: &str) -> Result<ProbeOutcome, ProbeError> {
    if body.lines().any(|line| line == "warp=off") {
        return Err(ProbeError::WarpOff);
    }
    let has_warp_marker = body
        .lines()
        .any(|line| line == "warp=on" || line == "warp=plus");
    if !has_warp_marker {
        return Err(ProbeError::MissingWarpMarker(summarize(body)));
    }

    Ok(ProbeOutcome {
        ip: extract_trace_field(body, "ip"),
        loc: extract_trace_field(body, "loc"),
    })
}

fn extract_trace_field(body: &str, field: &str) -> Option<String> {
    let prefix = format!("{field}=");
    body.lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .map(str::to_string)
}

fn summarize(body: &str) -> String {
    let flat = body.split_whitespace().collect::<Vec<_>>().join(" ");
    flat.chars().take(180).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_trace_fields() {
        let body = "ip=1.2.3.4\nwarp=on\ncolo=ABC\n";
        assert_eq!(extract_trace_field(body, "ip").as_deref(), Some("1.2.3.4"));
        assert_eq!(extract_trace_field(body, "colo").as_deref(), Some("ABC"));
        assert_eq!(extract_trace_field(body, "missing"), None);
    }
}
