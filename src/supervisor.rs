// 监听常驻；普通模式在凭据齐备时延迟竞速，地区模式串行准备完整链路。
// 只有经过 WARP 身份验证的出口才会发布给代理连接。

mod policy;
mod prepare;
mod race;
mod recovery;

use crate::{appconfig::AppConfig, egress, health::heartbeat, mixed};
use anyhow::{bail, Context, Result};
use log::info;
use prepare::OutboundBuilder;
use tokio::task::JoinHandle;

pub struct Supervisor {
    builder: OutboundBuilder,
}

struct RunningProxy {
    serve_handle: JoinHandle<Result<()>>,
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.serve_handle.abort();
    }
}

impl Supervisor {
    #[must_use]
    pub fn new(config: AppConfig) -> Self {
        Self {
            builder: OutboundBuilder::new(config),
        }
    }

    /// # Errors
    /// 配置、监听或本地健康状态初始化失败时返回错误。
    /// 网络准备与出口故障由单一恢复循环处理，不关闭公共监听。
    pub async fn run(&self) -> Result<()> {
        let config = &self.builder.config;
        let listen_mode = parse_listen_mode(&config.listen_addrs, config.listen_port)?;
        let psiphon_country = self.validate_psiphon_config()?;
        heartbeat::invalidate().context("重置启动健康状态失败")?;
        std::fs::create_dir_all(&config.state_dir)
            .with_context(|| format!("创建 {} 失败", config.state_dir.display()))?;

        info!(
            "启动调优参数: register_retries={}, register_retry_delay={:?}, startup_ready_timeout={:?}, \
             startup_probe_delay={:?}, startup_probe_timeout={:?}, healthcheck_probe_timeout={:?}, \
             healthcheck_interval={:?}, healthcheck_failure_threshold={}",
            config.register_retries,
            config.register_retry_delay,
            config.startup_ready_timeout,
            config.startup_probe_delay,
            config.startup_probe_timeout,
            config.healthcheck_probe_timeout,
            config.healthcheck_interval,
            config.healthcheck_failure_threshold,
        );

        tokio::select! {
            result = self.run_service(listen_mode, psiphon_country.as_deref()) => result,
            signal = shutdown_signal() => {
                signal?;
                info!("收到退出信号，正在停止隧道/SOCKS5。");
                Ok(())
            }
        }
    }

    async fn run_service(
        &self,
        listen_mode: mixed::ListenMode,
        country: Option<&str>,
    ) -> Result<()> {
        let (state, receiver) = egress::channel(self.builder.config.recovery_wait);
        let mut proxy = RunningProxy {
            serve_handle: tokio::spawn(mixed::serve_managed(receiver, listen_mode)),
        };
        // 监听是进程级资源，出口准备、运行和退避共用这一处监督。
        tokio::select! {
            result = &mut proxy.serve_handle => Err(listener_result(result)),
            result = recovery::Recovery::new(&self.builder).run(state, country) => result,
        }
    }

    fn validate_psiphon_config(&self) -> Result<Option<String>> {
        let country = self.builder.config.psiphon_country.trim();
        if country.is_empty() {
            return Ok(None);
        }
        Ok(Some(crate::outbound::psiphon::normalize_country(country)?))
    }
}

fn listener_result(result: Result<Result<()>, tokio::task::JoinError>) -> anyhow::Error {
    match result {
        Ok(Ok(())) => anyhow::anyhow!("SOCKS5 服务提前退出。"),
        Ok(Err(error)) => error.context("SOCKS5 服务提前退出"),
        Err(error) => anyhow::anyhow!("SOCKS5 服务任务异常终止: {error}"),
    }
}

fn parse_listen_mode(raw: &str, port: u16) -> Result<mixed::ListenMode> {
    if raw.trim().eq_ignore_ascii_case("auto") {
        return Ok(mixed::ListenMode::Auto { port });
    }
    let addrs = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse()
                .with_context(|| format!("SOCKS_LISTEN_ADDRS 包含非法地址: {value}"))
        })
        .collect::<Result<Vec<_>>>()?;
    if addrs.is_empty() {
        bail!("SOCKS_LISTEN_ADDRS 至少需要一个监听地址");
    }
    Ok(mixed::ListenMode::Explicit(addrs))
}

async fn shutdown_signal() -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).context("安装 SIGTERM handler 失败")?;
    let mut int = signal(SignalKind::interrupt()).context("安装 SIGINT handler 失败")?;
    let mut hup = signal(SignalKind::hangup()).context("安装 SIGHUP handler 失败")?;
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
        _ = hup.recv() => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_uncommitted_proxy_aborts_listener_task() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let signal = DropSignal(Some(dropped_tx));
        let handle = tokio::spawn(async move {
            let _signal = signal;
            std::future::pending::<()>().await;
            Ok(())
        });
        let proxy = RunningProxy {
            serve_handle: handle,
        };

        drop(proxy);

        tokio::time::timeout(std::time::Duration::from_secs(1), dropped_rx)
            .await
            .expect("监听任务未被及时取消")
            .expect("监听任务未释放守卫");
    }

    #[test]
    fn parses_ipv4_and_ipv6_listeners() {
        let mode = parse_listen_mode("127.0.0.1:1080, [2001:db8::10]:1080", 9999).unwrap();
        let mixed::ListenMode::Explicit(addrs) = mode else {
            panic!("应解析为显式监听模式");
        };
        assert_eq!(addrs.len(), 2);
        assert!(addrs[0].is_ipv4());
        assert!(addrs[1].is_ipv6());
    }

    #[test]
    fn rejects_empty_or_invalid_listener_config() {
        assert!(parse_listen_mode(" , ", 1080).is_err());
        assert!(parse_listen_mode("192.0.2.10", 1080).is_err());
    }

    #[test]
    fn parses_auto_mode() {
        let mode = parse_listen_mode("AUTO", 2080).unwrap();
        assert!(matches!(mode, mixed::ListenMode::Auto { port: 2080 }));
    }
}
