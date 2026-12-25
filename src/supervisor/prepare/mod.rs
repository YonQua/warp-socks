mod credentials;
mod region;
mod wireguard;

use super::policy::Protocol;
use crate::{
    appconfig::AppConfig,
    health::probe::probe_outbound,
    outbound::{Masque, Outbound},
};
use anyhow::{bail, Context, Result};
use log::info;

pub(super) use region::CachedCandidates;
use std::sync::Arc;
use tokio::time::sleep;

#[derive(Debug)]
pub(super) struct LocalSetup;

impl std::fmt::Display for LocalSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("准备本地凭据或状态失败")
    }
}

pub(super) struct OutboundBuilder {
    pub(super) config: AppConfig,
    identity: Arc<tokio::sync::Semaphore>,
    next_endpoint: parking_lot::Mutex<Option<String>>,
}

impl OutboundBuilder {
    pub(super) fn new(config: AppConfig) -> Self {
        Self {
            config,
            identity: Arc::new(tokio::sync::Semaphore::new(1)),
            next_endpoint: Default::default(),
        }
    }
}

pub(super) enum PreparedWarp {
    Masque(Arc<dyn Outbound>),
    WireGuard {
        outbound: Arc<dyn Outbound>,
        snapshot: Box<wireguard::WgSnapshot>,
    },
}

impl PreparedWarp {
    pub(super) fn outbound(&self) -> &Arc<dyn Outbound> {
        match self {
            Self::Masque(out) | Self::WireGuard { outbound: out, .. } => out,
        }
    }
}

impl OutboundBuilder {
    pub(super) fn can_race(&self, country: Option<&str>) -> bool {
        country.is_none()
            && self.config.enable_masque
            && self.config.reg_json.is_file()
            && self.config.account_json.is_file()
    }

    pub(super) async fn connect_protocol(&self, protocol: Protocol) -> Result<PreparedWarp> {
        match protocol {
            Protocol::Masque => self.try_masque().await.map(PreparedWarp::Masque),
            Protocol::WireGuard => self.prepare_wireguard().await,
        }
    }

    async fn try_masque(&self) -> Result<Arc<dyn Outbound>> {
        let creds = self.ensure_masque_credentials().await.context(LocalSetup)?;
        let outbound: Arc<dyn Outbound> =
            Arc::new(Masque::new(creds).await.context("MASQUE 建立失败")?);
        self.wait_for_warp(&*outbound).await?;
        Ok(outbound)
    }

    async fn wait_for_warp(&self, outbound: &dyn Outbound) -> Result<()> {
        let mut last_error = None;
        tokio::time::timeout(self.config.startup_ready_timeout, async {
            loop {
                match probe_outbound(outbound, self.config.startup_probe_timeout).await {
                    Err(crate::health::ProbeError::WarpOff) => bail!("warp=off"),
                    Ok(outcome) => {
                        info!(
                            "出口验证成功: backend={}, IP={}, loc={}",
                            outbound.name(),
                            outcome.ip.as_deref().unwrap_or("unknown"),
                            outcome.loc.as_deref().unwrap_or("unknown")
                        );
                        return Ok(());
                    }
                    Err(error) => {
                        last_error = Some(error);
                        sleep(self.config.startup_probe_delay).await;
                    }
                }
            }
        })
        .await
        .map_err(|_| startup_probe_error("WARP 出口启动探测超时", last_error))?
    }
}

fn startup_probe_error(
    context: &str,
    last_error: Option<crate::health::ProbeError>,
) -> anyhow::Error {
    match last_error {
        Some(error) => anyhow::Error::new(error).context(context.to_owned()),
        None => anyhow::anyhow!("{context}，首次探测尚未完成"),
    }
}
