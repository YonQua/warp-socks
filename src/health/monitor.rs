use super::recovery::{HealthDecision, ThresholdRecovery, IDENTITY_WINDOW};
use super::{heartbeat, probe::probe_outbound, ProbeError};
use crate::outbound::{https, Outbound};
use tokio::time::{sleep, timeout, Duration};

pub(crate) struct MonitorConfig {
    pub interval: Duration,
    pub probe_timeout: Duration,
    pub failure_threshold: u32,
}

const RECHECK: Duration = Duration::from_secs(1);

const QUICK: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub(crate) enum Loss {
    Identity,
    Expired,
    Unavailable,
    Terminated(String),
}

#[derive(Clone, Copy)]
pub(crate) enum StandbyRequest {
    Prepare,
    Cancel,
}

pub(crate) async fn monitor(
    out: &dyn Outbound,
    base: Option<&dyn Outbound>,
    config: &MonitorConfig,
    alerts: tokio::sync::watch::Sender<StandbyRequest>,
) -> Loss {
    let probes = async {
        loop {
            sleep(config.interval).await;
            let started = tokio::time::Instant::now();
            match probe_outbound(out, config.probe_timeout).await {
                Ok(_) => heartbeat::record_success(),
                Err(ProbeError::WarpOff) => return Loss::Identity,
                Err(error) => {
                    let review = review(out, config, error, &alerts);
                    let verdict = timeout(IDENTITY_WINDOW, review).await;
                    log::warn!(
                        "出口异常复核 detection_ms={} result={verdict:?}",
                        started.elapsed().as_millis()
                    );
                    match verdict {
                        Err(_) => return Loss::Expired,
                        Ok(Err(loss)) => return loss,
                        Ok(Ok(())) => {
                            alerts.send_replace(StandbyRequest::Cancel);
                            heartbeat::record_success();
                        }
                    }
                }
            }
        }
    };
    tokio::select! {
        biased;
        reason = out.terminated() => Loss::Terminated(reason),
        reason = async {
            match base {
                Some(b) => b.terminated().await,
                None => std::future::pending().await,
            }
        } => Loss::Terminated(reason),
        loss = probes => loss,
    }
}

async fn review(
    out: &dyn Outbound,
    config: &MonitorConfig,
    error: ProbeError,
    alerts: &tokio::sync::watch::Sender<StandbyRequest>,
) -> Result<(), Loss> {
    let mut failures = ThresholdRecovery::new(config.failure_threshold);
    let mut first = Some(error);
    loop {
        let business = https::get(out, "www.gstatic.com", "/generate_204", 4096, QUICK);
        tokio::pin!(business);
        // 首轮复用已失败的 Trace。后续并行复核，身份结论优先，不等待慢业务探测。
        let (trace, business) = if let Some(error) = first.take() {
            (error, business.await)
        } else {
            let trace = probe_outbound(out, config.probe_timeout.min(QUICK));
            tokio::pin!(trace);
            let (result, completed) = tokio::select! {
                result = &mut trace => (result, None),
                result = &mut business => (trace.await, Some(result)),
            };
            let error = match result {
                Ok(_) => return Ok(()),
                Err(ProbeError::WarpOff) => return Err(Loss::Identity),
                Err(e) => e,
            };
            (
                error,
                match completed {
                    Some(result) => result,
                    None => business.await,
                },
            )
        };
        log::warn!(target: "warp_rs::health::recovery",
            "出口探测失败 trace={trace} business_error={:?}",
            business.as_ref().err()
        );
        match failures.review_business(business.is_ok()) {
            HealthDecision::Healthy => {
                alerts.send_replace(StandbyRequest::Cancel);
            }
            HealthDecision::PrepareStandby => {
                alerts.send_replace(StandbyRequest::Prepare);
            }
            HealthDecision::Observe => {}
            HealthDecision::Recover => return Err(Loss::Unavailable),
        }
        sleep(RECHECK).await;
    }
}
