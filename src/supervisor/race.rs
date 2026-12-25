use super::{
    policy::{History, Outcome, Protocol, ProtocolHistory},
    prepare::{LocalSetup, OutboundBuilder, PreparedWarp},
};
use anyhow::Result;
use futures::future::{select_ok, BoxFuture};
use log::warn;
use tokio::time::{Duration, Instant};

pub(super) type Attempt<'a> = BoxFuture<'a, Result<PreparedWarp>>;

impl ProtocolHistory {
    pub(super) fn record_result(&mut self, result: &Result<PreparedWarp>) {
        self.record(match result {
            Ok(_) => Outcome::Success,
            Err(e) if e.is::<LocalSetup>() => Outcome::LocalFailure,
            Err(_) => Outcome::NetworkFailure,
        });
    }
    pub(super) async fn attempt(
        &mut self,
        work: impl std::future::Future<Output = Result<PreparedWarp>>,
    ) -> Result<PreparedWarp> {
        let result = work.await;
        if let Err(e) = &result {
            warn!(target: "warp_rs::supervisor::policy", "协议候选失败: {e:#}")
        }
        self.record_result(&result);
        result
    }
}

pub(super) async fn race(
    mut first: Attempt<'_>,
    second: Attempt<'_>,
    delay: Duration,
) -> Result<PreparedWarp> {
    // 超时只结束独占窗口，保留首选拨号的进度。任一分支成功后即丢弃另一分支。
    if !delay.is_zero() {
        match tokio::time::timeout(delay, &mut first).await {
            Ok(Ok(winner)) => return Ok(winner),
            Ok(Err(_)) => return second.await,
            Err(_) => {}
        }
    }
    select_ok([first, second]).await.map(|(winner, _)| winner)
}

pub(super) async fn prepare_base(
    builder: &OutboundBuilder,
    history: &mut History,
    country: Option<&str>,
) -> Result<PreparedWarp> {
    // 注册不可取消。串行路径保留原来的成功清零语义，不累计失败。
    if !builder.can_race(country) {
        if builder.config.enable_masque {
            match builder.connect_protocol(Protocol::Masque).await {
                Ok(out) => {
                    history.masque.record(Outcome::Success);
                    return Ok(out);
                }
                Err(e) => warn!(target: "warp_rs::supervisor::prepare", "MASQUE 不可用: {e:#}"),
            }
        }
        let out = builder.connect_protocol(Protocol::WireGuard).await?;
        history.wg.record(Outcome::Success);
        return Ok(out);
    }
    let plan = history.race_plan(Instant::now());
    let wireguard = Box::pin(
        history
            .wg
            .attempt(builder.connect_protocol(Protocol::WireGuard)),
    );
    let masque = Box::pin(
        history
            .masque
            .attempt(builder.connect_protocol(Protocol::Masque)),
    );
    match plan.first {
        Protocol::WireGuard => race(wireguard, masque, plan.delay).await,
        Protocol::Masque => race(masque, wireguard, plan.delay).await,
    }
}
