use std::time::{Duration, Instant};

/// Crash restart policy for the isolated host process.
#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    pub max_restarts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_restarts: 5,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(5),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartDecision {
    Restart { delay: Duration, attempt: u32 },
    Stop { attempts: u32 },
}

#[derive(Clone, Debug)]
pub struct RestartSupervisor {
    config: SupervisorConfig,
    attempts: u32,
    next_restart: Option<Instant>,
}

impl RestartSupervisor {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            attempts: 0,
            next_restart: None,
        }
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn is_ready(&self, now: Instant) -> bool {
        self.next_restart.is_none_or(|deadline| now >= deadline)
    }

    /// Records a crash and computes an exponential backoff. Once the restart
    /// budget is exhausted the caller must leave the host stopped.
    pub fn on_crash(&mut self, now: Instant) -> RestartDecision {
        if self.attempts >= self.config.max_restarts {
            return RestartDecision::Stop {
                attempts: self.attempts,
            };
        }
        self.attempts = self.attempts.saturating_add(1);
        let shift = self.attempts.saturating_sub(1).min(31);
        let multiplier = 1_u32 << shift;
        let delay = self
            .config
            .initial_backoff
            .checked_mul(multiplier)
            .unwrap_or(self.config.max_backoff)
            .min(self.config.max_backoff);
        self.next_restart = Some(now + delay);
        RestartDecision::Restart {
            delay,
            attempt: self.attempts,
        }
    }

    /// A clean health check clears crash history so a later failure gets the
    /// short first backoff again.
    pub fn record_healthy(&mut self) {
        self.attempts = 0;
        self.next_restart = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_delay_is_exponential_and_bounded() {
        let config = SupervisorConfig {
            max_restarts: 3,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(25),
        };
        let mut supervisor = RestartSupervisor::new(config);
        let now = Instant::now();
        assert_eq!(
            supervisor.on_crash(now),
            RestartDecision::Restart {
                delay: Duration::from_millis(10),
                attempt: 1,
            }
        );
        assert_eq!(
            supervisor.on_crash(now),
            RestartDecision::Restart {
                delay: Duration::from_millis(20),
                attempt: 2,
            }
        );
        assert_eq!(
            supervisor.on_crash(now),
            RestartDecision::Restart {
                delay: Duration::from_millis(25),
                attempt: 3,
            }
        );
        assert_eq!(
            supervisor.on_crash(now),
            RestartDecision::Stop { attempts: 3 }
        );
    }
}
