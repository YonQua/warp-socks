use super::{LocalSetup, OutboundBuilder};
use crate::outbound::Outbound;
use crate::outbound::{masque::MasqueH2, psiphon::Psiphon};
use anyhow::{Context, Result};
use log::warn;
use std::sync::Arc;

pub(in crate::supervisor) struct CachedCandidates {
    entries: Vec<crate::outbound::psiphon::server_list::ServerEntry>,
    fetched: std::time::Instant,
    preferred: Option<usize>,
}

impl OutboundBuilder {
    pub(in crate::supervisor) async fn prepare_region(
        &self,
        base: Arc<dyn Outbound>,
        country: &str,
        candidates: &mut Option<CachedCandidates>,
    ) -> Result<Arc<dyn Outbound>> {
        let creds = self.ensure_masque_credentials().await.context(LocalSetup)?;
        if candidates
            .as_ref()
            .is_none_or(|cache| cache.fetched.elapsed() >= std::time::Duration::from_secs(86400))
        {
            *candidates = Some(CachedCandidates {
                entries: Psiphon::candidates(base.as_ref(), country).await?,
                fetched: std::time::Instant::now(),
                preferred: None,
            });
        }
        let cache = candidates.as_mut().context("Psiphon 候选缓存未初始化")?;
        let mut order = (0..cache.entries.len()).collect::<Vec<_>>();
        use rand::seq::SliceRandom;
        order.shuffle(&mut rand::thread_rng());
        if let Some(preferred) = cache.preferred.take() {
            if let Some(index) = order.iter().position(|&index| index == preferred) {
                order.swap(0, index);
            }
        }
        let mut last_error = None;
        for (index, entry_index) in order.into_iter().take(8).enumerate() {
            let entry = cache.entries[entry_index].clone();
            let attempt = async {
                let ssh = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    Psiphon::connect_entry(Arc::clone(&base), entry, country),
                )
                .await
                .context("Psiphon SSH 建立超时")??;
                let outbound: Arc<dyn Outbound> = Arc::new(
                    MasqueH2::new(&creds, Arc::new(ssh))
                        .await
                        .context("经 Psiphon 建立 MASQUE H2 失败")?,
                );
                self.wait_for_warp(outbound.as_ref()).await?;
                Ok::<_, anyhow::Error>(outbound)
            }
            .await;
            match attempt {
                Ok(outbound) => {
                    cache.preferred = Some(entry_index);
                    return Ok(outbound);
                }
                Err(error) => {
                    warn!(target: "warp_rs::supervisor::prepare",
                        "地区路径候选 {} 失败: country={country}, error={error:#}",
                        index + 1
                    );
                    last_error = Some(error);
                }
            }
        }
        *candidates = None;
        Err(last_error
            .unwrap_or_else(|| anyhow::anyhow!("没有执行任何候选"))
            .context(format!("所选地区所有已尝试路径均不可用: {country}")))
    }
}
