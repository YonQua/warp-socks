// 发布通道只分配新请求。每代出口的单独信号决定存量请求何时结束。
use crate::outbound::Outbound;
use anyhow::{Context, Result};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{watch, Semaphore},
    time::{sleep_until, timeout, Instant},
};

#[derive(Clone)]
pub(crate) struct Egress {
    generation: u64,
    pub outbound: Arc<dyn Outbound>,
    end: watch::Receiver<Option<Instant>>,
}

pub(crate) struct Publisher {
    current: watch::Sender<Option<Egress>>,
    active: Option<watch::Sender<Option<Instant>>>,
}

#[derive(Clone)]
pub(crate) struct Handle {
    current: watch::Receiver<Option<Egress>>,
    slots: Arc<Semaphore>,
    wait: Duration,
    connection: u64,
}

pub(crate) fn channel(wait: Duration) -> (Publisher, Handle) {
    let (tx, rx) = watch::channel(None);
    (
        Publisher {
            current: tx,
            active: None,
        },
        Handle {
            current: rx,
            slots: Arc::new(Semaphore::new(32)),
            wait,
            connection: 0,
        },
    )
}

impl Publisher {
    pub fn publish(&mut self, generation: u64, outbound: Arc<dyn Outbound>) {
        let (tx, end) = watch::channel(None);
        self.current.send_replace(Some(Egress {
            generation,
            outbound,
            end,
        }));
        if let Some(old) = self.active.replace(tx) {
            // 接收端保留最后一个截止时间，后续换代不会影响它。
            old.send_replace(Some(Instant::now() + Duration::from_secs(30)));
        }
    }
    pub fn withdraw(&mut self) {
        self.current.send_replace(None);
        self.active = None;
    }
}

impl Egress {
    pub async fn revoked(&self) {
        let mut end = self.end.clone();
        // 每代只结束一次。发送端直接关闭表示硬撤销，软切换会留下截止时间。
        let _ = end.changed().await;
        let deadline = *end.borrow_and_update();
        if let Some(deadline) = deadline {
            tokio::select! {
                _ = sleep_until(deadline) => {}
                _ = self.outbound.terminated() => {}
            }
        }
    }
    pub async fn run<T>(&self, work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            biased;
            _ = self.revoked() => anyhow::bail!("出口已撤销 cycle={}",self.generation),
            result = work => result,
        }
    }
}

impl Handle {
    pub fn for_connection(&self, connection: u64) -> Self {
        Self {
            connection,
            ..self.clone()
        }
    }
    pub async fn acquire(&self, client: Option<&TcpStream>) -> Result<Egress> {
        let start = Instant::now();
        let mut current = self.current.clone();
        let ready = current.borrow_and_update().clone();
        let selected = if let Some(active) = ready {
            active
        } else {
            let _slot = self.slots.try_acquire().context("recovery_queue_full")?;
            let pending = async {
                let mut buf = [0];
                if let Some(client) = client {
                    // 半关闭及提前发送的数据均有效，只传播明确的套接字错误。
                    if let Err(error) = client.peek(&mut buf).await {
                        return error;
                    }
                }
                std::future::pending::<std::io::Error>().await
            };
            let wait = async {
                let value = current
                    .wait_for(Option::is_some)
                    .await
                    .context("tunnel_unavailable")?;
                value.clone().context("tunnel_unavailable")
            };
            tokio::select! {
                error = pending => return Err(error.into()),
                result = timeout(self.wait, wait) => result.with_context(|| {
                    format!("recovery_timeout stage=recovery result=timeout wait_ms={}", start.elapsed().as_millis())
                })??,
            }
        };
        log::info!(
            "出口分配 connection={} cycle={} backend={} wait_ms={}",
            self.connection,
            selected.generation,
            selected.outbound.name(),
            start.elapsed().as_millis()
        );
        Ok(selected)
    }
}
