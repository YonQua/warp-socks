use super::{
    policy::{History, Protocol},
    prepare::{CachedCandidates, OutboundBuilder, PreparedWarp},
    race::{prepare_base, race, Attempt},
};
use crate::{
    egress,
    health::{
        heartbeat,
        monitor::{self, Loss, MonitorConfig, StandbyRequest},
    },
    outbound::Outbound,
};
use anyhow::{Context, Result};
use log::{info, warn};
use std::sync::Arc;
use tokio::time::{sleep, Duration, Instant};

const ROUND: Duration = Duration::from_secs(120);

struct PreparedRoute {
    base: PreparedWarp,
    region: Option<Arc<dyn Outbound>>,
}

impl PreparedRoute {
    fn publish(
        self,
        builder: &OutboundBuilder,
        publisher: &mut egress::Publisher,
        cycle: u64,
    ) -> Route {
        publisher.publish(
            cycle,
            self.region
                .as_ref()
                .unwrap_or_else(|| self.base.outbound())
                .clone(),
        );
        let (base, protocol, endpoint) = match self.base {
            PreparedWarp::Masque(out) => (out, Protocol::Masque, None),
            PreparedWarp::WireGuard { outbound, snapshot } => (
                outbound,
                Protocol::WireGuard,
                Some(builder.persist(*snapshot)),
            ),
        };
        Route {
            base,
            region: self.region,
            protocol,
            endpoint,
        }
    }
}

struct Route {
    base: Arc<dyn Outbound>,
    region: Option<Arc<dyn Outbound>>,
    protocol: Protocol,
    endpoint: Option<String>,
}

impl Route {
    fn outbound(&self) -> &dyn Outbound {
        self.region.as_deref().unwrap_or(self.base.as_ref())
    }
}

pub(super) struct Recovery<'a> {
    builder: &'a OutboundBuilder,
    history: History,
    candidates: Option<CachedCandidates>,
}
impl<'a> Recovery<'a> {
    pub(super) fn new(builder: &'a OutboundBuilder) -> Self {
        Self {
            builder,
            history: History::default(),
            candidates: None,
        }
    }
    pub(super) async fn run(
        mut self,
        mut publisher: egress::Publisher,
        country: Option<&str>,
    ) -> Result<()> {
        let mut cycle = 1u64;
        let mut selected = self.recover(country, None, Instant::now(), cycle).await?;
        loop {
            let active = selected.publish(self.builder, &mut publisher, cycle);
            self.history.preferred = active.protocol;
            heartbeat::record_success();
            info!(target: "warp_rs::supervisor", "出口已就绪 cycle={cycle} backend={}", active.outbound().name());
            let (loss, standby) = self.monitor(&active, country).await;
            let endpoint = active.endpoint;
            drop(active.region);
            drop(active.base);
            let start = Instant::now();
            let soft = standby.can_drain(&loss);
            if !soft {
                publisher.withdraw();
                heartbeat::invalidate().context("重置恢复健康状态失败")?;
            }
            if country.is_none() && matches!(loss, Loss::Unavailable | Loss::Terminated(_)) {
                if let Some(ep) = endpoint {
                    self.builder.cool_endpoint(&ep);
                }
            }
            match loss {
                Loss::Terminated(reason) => {
                    warn!(target: "warp_rs::supervisor", "出口终止 cycle={cycle} reason={reason}")
                }
                reason => {
                    warn!(target: "warp_rs::supervisor", "出口切换 cycle={cycle} reason={reason:?} soft={soft}")
                }
            }
            cycle += 1;
            let pending = match standby {
                Standby::Idle => None,
                Standby::Connecting(job) => Some(job),
                Standby::Ready(next) => {
                    info!(target: "warp_rs::supervisor",
                        "备用出口接管 cycle={cycle} outage_ms={}",
                        start.elapsed().as_millis()
                    );
                    selected = PreparedRoute {
                        base: next,
                        region: None,
                    };
                    continue;
                }
            };
            selected = self.recover(country, pending, start, cycle).await?;
        }
    }

    async fn recover(
        &mut self,
        country: Option<&str>,
        mut pending: Option<Attempt<'_>>,
        start: Instant,
        cycle: u64,
    ) -> Result<PreparedRoute> {
        let history = &mut self.history;
        let candidates = &mut self.candidates;
        let mut failures = 0u32;
        loop {
            let prepare = async {
                // 旧出口已撤销时，复用尚未完成的备用拨号。
                let active = match pending.take() {
                    Some(attempt) => {
                        let (backup, primary) = match history.preferred {
                            Protocol::Masque => (&mut history.wg, &mut history.masque),
                            Protocol::WireGuard => (&mut history.masque, &mut history.wg),
                        };
                        race(
                            Box::pin(backup.attempt(attempt)),
                            Box::pin(
                                primary.attempt(self.builder.connect_protocol(history.preferred)),
                            ),
                            Duration::ZERO,
                        )
                        .await?
                    }
                    None => prepare_base(self.builder, history, country).await?,
                };
                let region = match country {
                    Some(region) => Some(
                        self.builder
                            .prepare_region(active.outbound().clone(), region, candidates)
                            .await?,
                    ),
                    None => None,
                };
                Ok::<_, anyhow::Error>(PreparedRoute {
                    base: active,
                    region,
                })
            };
            match tokio::time::timeout(ROUND, prepare).await {
                Ok(Ok(next)) => {
                    info!(target: "warp_rs::supervisor",
                        "出口恢复 cycle={cycle} phase={} outage_ms={} attempts={}",
                        if cycle == 1 {"startup"} else {"recovery"},
                        start.elapsed().as_millis(),
                        failures + 1
                    );
                    return Ok(next);
                }
                Ok(Err(e)) => warn!(target: "warp_rs::supervisor", "出口准备失败: {e:#}"),
                Err(_) => {
                    *candidates = None;
                    warn!(target: "warp_rs::supervisor", "出口准备超过 120s 总预算")
                }
            }
            failures = failures.saturating_add(1);
            let ceiling = 1u64 << failures.min(5);
            let delay = Duration::from_millis(rand::Rng::gen_range(
                &mut rand::thread_rng(),
                1000..=ceiling * 1000,
            ));
            warn!(target: "warp_rs::supervisor", "出口恢复等待 failures={failures} delay={delay:?}");
            sleep(delay).await;
        }
    }
}

enum Standby<'a> {
    Idle,
    Connecting(Attempt<'a>),
    Ready(PreparedWarp),
}

impl Standby<'_> {
    fn can_drain(&self, loss: &Loss) -> bool {
        matches!((loss, self), (Loss::Unavailable, Self::Ready(_)))
    }
}

impl<'a> Recovery<'a> {
    async fn monitor(&mut self, active: &Route, country: Option<&str>) -> (Loss, Standby<'a>) {
        let builder = self.builder;
        let history = &mut self.history;
        let base = active.region.as_ref().map(|_| active.base.as_ref());
        let out = active.outbound();
        let protocol = active.protocol;
        let config = &builder.config;
        let settings = MonitorConfig {
            interval: config.healthcheck_interval,
            probe_timeout: config.healthcheck_probe_timeout,
            failure_threshold: config.healthcheck_failure_threshold,
        };
        let (alerts, mut alert) = tokio::sync::watch::channel(StandbyRequest::Cancel);
        let monitor = monitor::monitor(out, base, &settings, alerts);
        tokio::pin!(monitor);
        let other = match protocol {
            Protocol::WireGuard => Protocol::Masque,
            Protocol::Masque => Protocol::WireGuard,
        };

        let mut standby = Standby::Idle;
        loop {
            // 备用终止优先于主出口失效，主出口事件优先于备用拨号完成。
            let event = async {
                tokio::select! {
                    biased;
                    loss = &mut monitor => Some(loss),
                    _ = alert.changed() => None,
                }
            };
            let loss = match &mut standby {
                Standby::Idle => event.await,
                Standby::Ready(next) => tokio::select! {
                    biased;
                    reason = next.outbound().terminated() => {
                        warn!(target: "warp_rs::supervisor", "备用出口已终止: {reason}");
                        standby = Standby::Idle;
                        continue;
                    }
                    loss = event => loss,
                },
                Standby::Connecting(job) => tokio::select! {
                    biased;
                    loss = event => loss,
                    result = job => {
                        history.for_protocol(other).record_result(&result);
                        standby = match result {
                            Ok(next) => Standby::Ready(next),
                            Err(e) => { warn!(target: "warp_rs::supervisor", "备用出口准备失败: {e:#}"); Standby::Idle }
                        };
                        continue;
                    }
                },
            };
            if let Some(loss) = loss {
                return (loss, standby);
            }
            standby = Standby::Idle;
            if matches!(*alert.borrow_and_update(), StandbyRequest::Prepare)
                && builder.can_race(country)
                && !history.for_protocol(other).cooling()
            {
                standby = Standby::Connecting(Box::pin(builder.connect_protocol(other)));
            }
        }
    }
}
