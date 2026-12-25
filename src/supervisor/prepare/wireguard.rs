use super::{LocalSetup, OutboundBuilder, PreparedWarp};
use crate::endpoint::{candidate_pool, source::plan_from, JsonFileEndpointStore};
use crate::outbound::Outbound;
use crate::{outbound::WgOutbound, registration};
use anyhow::{bail, Context, Result};
use log::{info, warn};
use std::sync::Arc;
use tokio::time::Duration;

pub(in crate::supervisor) struct WgSnapshot {
    config: crate::config::WgConfig,
    endpoint: String,
    failed: Vec<String>,
    store: JsonFileEndpointStore,
}

impl OutboundBuilder {
    pub(in crate::supervisor) fn persist(&self, mut snapshot: WgSnapshot) -> String {
        if let Err(e) = registration::write_wg_conf(&snapshot.config, &self.config.wg_conf) {
            warn!(target: "warp_rs::supervisor::prepare", "写入 WG 快照失败: {e:#}")
        }
        if let Err(e) = snapshot.store.record_round(
            &snapshot.endpoint,
            &snapshot.failed,
            self.config.startup_endpoint_cooldown,
        ) {
            warn!(target: "warp_rs::supervisor::prepare", "写入候选历史失败: {e:#}")
        }
        snapshot.endpoint
    }

    pub(in crate::supervisor) fn cool_endpoint(&self, endpoint: &str) {
        if let Err(e) =
            JsonFileEndpointStore::read(&self.config.endpoint_state_file).and_then(|mut store| {
                store.mark_cooldown(endpoint, self.config.startup_endpoint_cooldown)
            })
        {
            warn!("记录失效 endpoint 冷却失败: {e:#}");
        }
    }

    pub(super) async fn prepare_wireguard(&self) -> Result<PreparedWarp> {
        let account = self.ensure_account().await.context(LocalSetup)?;
        let store =
            JsonFileEndpointStore::read(&self.config.endpoint_state_file).context(LocalSetup)?;
        let build = registration::teams::wg_config_builder(&account).context(LocalSetup)?;
        let candidates = plan_from(
            candidate_pool(&self.config.endpoint_candidates),
            &store,
            self.next_endpoint.lock().as_deref(),
        );
        log_candidate_plan(&candidates, &store);
        let total = candidates.len();
        let mut failed = Vec::new();
        for (index, endpoint) in candidates.iter().enumerate() {
            let permit = self.identity.clone().acquire_owned().await?;
            *self.next_endpoint.lock() = Some(candidates[(index + 1) % total].clone());
            match async {
                let addr = tokio::net::lookup_host(endpoint.as_str())
                    .await
                    .with_context(|| format!("Endpoint 解析失败: {endpoint}"))?
                    .next()
                    .with_context(|| format!("Endpoint 无法解析为地址: {endpoint}"))?;
                self.try_wg_candidate(build(addr), permit).await
            }
            .await
            {
                Ok((outbound, config)) => {
                    *self.next_endpoint.lock() = None;
                    return Ok(PreparedWarp::WireGuard {
                        outbound,
                        snapshot: Box::new(WgSnapshot {
                            config,
                            endpoint: endpoint.clone(),
                            failed,
                            store,
                        }),
                    });
                }
                Err(reason) => {
                    warn!(target: "warp_rs::supervisor::prepare", "候选 {endpoint} 就绪失败: {reason:#}");
                    failed.push(endpoint.clone());
                    if index + 1 < total {
                        warn!(target: "warp_rs::supervisor::prepare",
                            "切换到候选 {}/{}: {}。",
                            index + 2,
                            total,
                            candidates[index + 1]
                        );
                    }
                }
            }
        }
        bail!("本轮出口候选探测均失败 candidates={total}，不追加端点冷却")
    }

    /// 只把通过真实 WARP trace 的候选记录为成功。
    async fn try_wg_candidate(
        &self,
        wg_config: crate::config::WgConfig,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<(Arc<dyn Outbound>, crate::config::WgConfig)> {
        let outbound: Arc<dyn Outbound> = Arc::new(
            WgOutbound::establish_owned(
                &wg_config,
                self.config.trick,
                Duration::from_secs(7),
                Some(permit),
            )
            .await
            .context("建立 WireGuard 隧道失败")?,
        );
        self.wait_for_warp(&*outbound).await?;
        Ok((outbound, wg_config))
    }
}

fn log_candidate_plan(candidates: &[String], store: &JsonFileEndpointStore) {
    info!(target: "warp_rs::supervisor::prepare", "endpoint 候选，共 {} 个。", candidates.len());
    if let Some(last_good) = store.last_good() {
        info!(target: "warp_rs::supervisor::prepare", "最近成功 endpoint: {last_good}");
    }
    let cooling = candidates
        .iter()
        .filter(|ep| store.is_cooling_down(ep))
        .count();
    if cooling > 0 {
        info!(target: "warp_rs::supervisor::prepare", "当前有 {cooling} 个 endpoint 处于冷却，会排到候选列表后部。");
    }
}
