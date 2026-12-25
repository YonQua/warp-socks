use super::OutboundBuilder;
use crate::registration::{self, RegCredentials, TeamsRegistrar, WgAccount};
use anyhow::{bail, Context, Result};
use log::info;

impl OutboundBuilder {
    pub(super) async fn ensure_account(&self) -> Result<WgAccount> {
        if self.config.account_json.is_file() {
            info!(target: "warp_rs::supervisor::prepare", "检测到已有 Teams 账户，跳过重新注册。");
            return WgAccount::load(&self.config.account_json);
        }

        if self.config.teams_token.trim().is_empty() {
            bail!("首次启动或重建状态时必须提供 TEAMS_TOKEN。");
        }
        let registrar = TeamsRegistrar {
            token: self.config.teams_token.clone(),
            account_path: self.config.account_json.clone(),
            retries: self.config.register_retries,
            retry_delay: self.config.register_retry_delay,
        };
        registrar.register().await
    }

    pub(super) async fn ensure_masque_credentials(&self) -> Result<RegCredentials> {
        if self.config.reg_json.is_file() {
            info!(target: "warp_rs::supervisor::prepare",
                "检测到已有 MASQUE 注册（{}），跳过重新注册。",
                self.config.reg_json.display()
            );
        } else {
            info!(target: "warp_rs::supervisor::prepare",
                "MASQUE 已开启且 {} 不存在，开始自动注册...",
                self.config.reg_json.display()
            );
            let creds = registration::register_masque()
                .await
                .context("MASQUE 注册失败")?;
            creds
                .registration
                .save(&self.config.reg_json)
                .context("MASQUE 注册信息保存失败")?;
            info!(target: "warp_rs::supervisor::prepare", "MASQUE 注册完成：{}", self.config.reg_json.display());
        }

        registration::load(&self.config.reg_json)
            .with_context(|| format!("加载 {} 失败", self.config.reg_json.display()))
    }
}
