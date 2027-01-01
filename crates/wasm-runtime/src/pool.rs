use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{EngineConfig, ExecutionOutput, WasmEngine, WasmError};

/// Trust classes use independent pools and independent Wasmtime engines.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    Standard,
    Elevated,
}

/// Limits for one trust-tier worker pool.
#[derive(Clone, Debug)]
pub struct PoolConfig {
    pub max_workers_per_tier: usize,
    pub idle_timeout: Duration,
    pub elevated_engine: Option<EngineConfig>,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_workers_per_tier: 4,
            idle_timeout: Duration::from_secs(60),
            elevated_engine: None,
        }
    }
}

impl PoolConfig {
    fn validate(&self) -> Result<(), PoolError> {
        if self.max_workers_per_tier == 0 || self.idle_timeout.is_zero() {
            return Err(PoolError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PoolError {
    #[error("invalid worker pool configuration")]
    InvalidConfig,
    #[error("worker pool for {tier:?} is at capacity")]
    AtCapacity { tier: TrustTier },
    #[error("worker pool lock poisoned")]
    LockPoisoned,
    #[error("could not start {tier:?} worker: {message}")]
    EngineStart { tier: TrustTier, message: String },
    #[error(transparent)]
    Wasm(#[from] WasmError),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkerStats {
    pub started_workers: usize,
    pub active_workers: usize,
    pub completed_requests: u64,
}

#[derive(Debug)]
struct TierState {
    engine: Option<WasmEngine>,
    workers: Vec<WorkerRecord>,
    completed_requests: u64,
}

#[derive(Debug)]
struct WorkerRecord {
    last_used: Instant,
}

/// A lazy, trust-tier separated pool. Each invocation still receives a fresh
/// Wasmtime store, which gives every request an independent fuel and memory
/// budget even when a tier has several concurrent workers.
#[derive(Clone, Debug)]
pub struct WorkerPool {
    standard_config: EngineConfig,
    config: PoolConfig,
    state: Arc<Mutex<HashMap<TrustTier, TierState>>>,
}

impl WorkerPool {
    pub fn new(standard_config: EngineConfig, config: PoolConfig) -> Result<Self, PoolError> {
        config.validate()?;
        Ok(Self {
            standard_config,
            config,
            state: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Executes a guest export in the isolated pool for `tier`.
    pub fn execute(
        &self,
        tier: TrustTier,
        module_bytes: &[u8],
        export: &str,
        args: &[i64],
    ) -> Result<ExecutionOutput, PoolError> {
        let engine = self.acquire(tier)?;
        let result = engine.execute_module(module_bytes, export, args);
        self.release(tier, result.is_ok())?;
        result.map_err(PoolError::Wasm)
    }

    /// Removes workers that have been idle longer than the configured grace
    /// period. Engine state is dropped when its tier has no worker records.
    pub fn reap_idle(&self) -> Result<usize, PoolError> {
        let mut state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        let now = Instant::now();
        let mut removed = 0;
        for tier_state in state.values_mut() {
            let before = tier_state.workers.len();
            tier_state
                .workers
                .retain(|worker| now.duration_since(worker.last_used) < self.config.idle_timeout);
            removed += before.saturating_sub(tier_state.workers.len());
            if tier_state.workers.is_empty() {
                tier_state.engine = None;
            }
        }
        state.retain(|_, tier_state| tier_state.engine.is_some() || !tier_state.workers.is_empty());
        Ok(removed)
    }

    pub fn stats(&self, tier: TrustTier) -> Result<WorkerStats, PoolError> {
        let state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        Ok(state
            .get(&tier)
            .map_or_else(WorkerStats::default, |tier_state| WorkerStats {
                started_workers: tier_state.workers.len(),
                active_workers: tier_state.workers.len(),
                completed_requests: tier_state.completed_requests,
            }))
    }

    fn acquire(&self, tier: TrustTier) -> Result<WasmEngine, PoolError> {
        let mut state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        let tier_state = state.entry(tier).or_insert_with(|| TierState {
            engine: None,
            workers: Vec::new(),
            completed_requests: 0,
        });
        if tier_state.workers.len() >= self.config.max_workers_per_tier {
            return Err(PoolError::AtCapacity { tier });
        }
        let engine = match tier_state.engine.clone() {
            Some(engine) => engine,
            None => {
                let engine_config = match tier {
                    TrustTier::Standard => self.standard_config.clone(),
                    TrustTier::Elevated => self
                        .config
                        .elevated_engine
                        .clone()
                        .unwrap_or_else(|| self.standard_config.clone()),
                };
                let engine =
                    WasmEngine::new(engine_config).map_err(|error| PoolError::EngineStart {
                        tier,
                        message: error.to_string(),
                    })?;
                tier_state.engine = Some(engine.clone());
                engine
            }
        };
        tier_state.workers.push(WorkerRecord {
            last_used: Instant::now(),
        });
        Ok(engine)
    }

    fn release(&self, tier: TrustTier, _success: bool) -> Result<(), PoolError> {
        let mut state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        if let Some(tier_state) = state.get_mut(&tier)
            && let Some(worker) = tier_state.workers.pop()
        {
            tier_state.completed_requests = tier_state.completed_requests.saturating_add(1);
            tier_state.workers.push(WorkerRecord {
                last_used: Instant::now().max(worker.last_used),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes() -> Vec<u8> {
        wat::parse_str("(module (func (export \"answer\") (result i32) i32.const 7))").expect("WAT")
    }

    #[test]
    fn tiers_are_created_lazily_and_count_requests() {
        let pool = WorkerPool::new(EngineConfig::default(), PoolConfig::default()).expect("pool");
        assert_eq!(
            pool.stats(TrustTier::Standard).expect("stats"),
            WorkerStats::default()
        );
        let output = pool
            .execute(TrustTier::Standard, &bytes(), "answer", &[])
            .expect("execution");
        assert_eq!(output.values, vec![7]);
        assert_eq!(
            pool.stats(TrustTier::Standard)
                .expect("stats")
                .completed_requests,
            1
        );
        assert_eq!(
            pool.stats(TrustTier::Elevated).expect("stats"),
            WorkerStats::default()
        );
    }
}
