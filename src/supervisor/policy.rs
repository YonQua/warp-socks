use tokio::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct ProtocolHistory {
    failures: u32,
    retry_at: Option<Instant>,
}

pub(super) enum Outcome {
    Success,
    LocalFailure,
    NetworkFailure,
}

impl ProtocolHistory {
    pub(super) fn cooling(&self) -> bool {
        self.retry_at.is_some_and(|t| t > Instant::now())
    }

    pub(super) fn record(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::LocalFailure => (),
            Outcome::Success => *self = Self::default(),
            Outcome::NetworkFailure => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= 2 {
                    self.retry_at = Some(Instant::now() + Duration::from_secs(30))
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct History {
    pub(super) wg: ProtocolHistory,
    pub(super) masque: ProtocolHistory,
    pub(super) preferred: Protocol,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    #[default]
    Masque,
    WireGuard,
}

pub(super) struct RacePlan {
    pub(super) first: Protocol,
    pub(super) delay: Duration,
}

impl History {
    pub(super) fn for_protocol(&mut self, p: Protocol) -> &mut ProtocolHistory {
        match p {
            Protocol::Masque => &mut self.masque,
            Protocol::WireGuard => &mut self.wg,
        }
    }

    pub(super) fn race_plan(&self, now: Instant) -> RacePlan {
        let wg = self.wg.retry_at.filter(|&t| t > now);
        let mq = self.masque.retry_at.filter(|&t| t > now);
        let (first, delay) = match (wg, mq) {
            (Some(until), None) => (Protocol::Masque, until - now),
            (None, Some(until)) => (Protocol::WireGuard, until - now),
            _ => (self.preferred, Duration::from_secs(1)),
        };
        RacePlan { first, delay }
    }
}
