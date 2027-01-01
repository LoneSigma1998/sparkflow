use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{EngineConfig, ExecutionInput, ExecutionOutput, WasmEngine, WasmError};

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
    active_workers: usize,
    started_workers: usize,
    completed_requests: u64,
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
        let lease = self.acquire(tier)?;
        let result = lease.engine.execute_module(module_bytes, export, args);
        drop(lease);
        result.map_err(PoolError::Wasm)
    }

    /// Executes a high-level plugin request while keeping the active worker
    /// accounting under the same RAII lease as low-level exports.
    pub fn execute_request(
        &self,
        tier: TrustTier,
        input: ExecutionInput,
        timeout: Duration,
    ) -> Result<ExecutionOutput, PoolError> {
        let lease = self.acquire(tier)?;
        let result = lease.engine.execute(input, timeout);
        drop(lease);
        result.map_err(PoolError::Wasm)
    }

    /// Executes with an admission-time quota override while retaining the
    /// bounded tier slot and RAII release. The compiled tier engine remains
    /// shared, while the override applies only to this request's Store.
    pub fn execute_request_with_config(
        &self,
        tier: TrustTier,
        config: EngineConfig,
        input: ExecutionInput,
        timeout: Duration,
    ) -> Result<ExecutionOutput, PoolError> {
        let lease = self.acquire(tier)?;
        let result = lease.engine.execute_with_limits(input, &config, timeout);
        drop(lease);
        result.map_err(PoolError::Wasm)
    }

    /// Removes workers that have been idle longer than the configured grace
    /// period. Engine state is dropped when its tier has no worker records.
    pub fn reap_idle(&self) -> Result<usize, PoolError> {
        let mut state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        let now = Instant::now();
        let mut removed = 0;
        for tier_state in state.values_mut() {
            if tier_state.active_workers == 0
                && tier_state.engine.is_some()
                && now.duration_since(tier_state.last_used) >= self.config.idle_timeout
            {
                tier_state.engine = None;
                removed += 1;
            }
        }
        state.retain(|_, tier_state| tier_state.engine.is_some() || tier_state.active_workers > 0);
        Ok(removed)
    }

    pub fn stats(&self, tier: TrustTier) -> Result<WorkerStats, PoolError> {
        let state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        Ok(state
            .get(&tier)
            .map_or_else(WorkerStats::default, |tier_state| WorkerStats {
                started_workers: tier_state.started_workers,
                active_workers: tier_state.active_workers,
                completed_requests: tier_state.completed_requests,
            }))
    }

    fn acquire(&self, tier: TrustTier) -> Result<WorkerLease, PoolError> {
        let mut state = self.state.lock().map_err(|_| PoolError::LockPoisoned)?;
        let tier_state = state.entry(tier).or_insert_with(|| TierState {
            engine: None,
            active_workers: 0,
            started_workers: 0,
            completed_requests: 0,
            last_used: Instant::now(),
        });
        if tier_state.active_workers >= self.config.max_workers_per_tier {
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
                tier_state.started_workers = tier_state.started_workers.saturating_add(1);
                engine
            }
        };
        tier_state.active_workers = tier_state.active_workers.saturating_add(1);
        Ok(WorkerLease {
            pool: self.clone(),
            tier,
            engine,
        })
    }

    fn release(&self, tier: TrustTier) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(tier_state) = state.get_mut(&tier)
            && tier_state.active_workers > 0
        {
            tier_state.active_workers -= 1;
            tier_state.completed_requests = tier_state.completed_requests.saturating_add(1);
            tier_state.last_used = Instant::now();
        }
    }
}

struct WorkerLease {
    pool: WorkerPool,
    tier: TrustTier,
    engine: WasmEngine,
}

impl Drop for WorkerLease {
    fn drop(&mut self) {
        self.pool.release(self.tier);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes() -> Vec<u8> {
        wat::parse_str("(module (func (export \"answer\") (result i32) i32.const 7))").expect("WAT")
    }

    fn request_bytes() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) i32.const 0)
                (func (export "query") (param i32 i32) (result i64)
                    i64.const 274877906946))"#,
        )
        .expect("WAT")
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

    #[test]
    fn serial_requests_can_reuse_a_tier_without_hitting_capacity() {
        let pool = WorkerPool::new(
            EngineConfig::default(),
            PoolConfig {
                max_workers_per_tier: 2,
                ..PoolConfig::default()
            },
        )
        .expect("pool");
        for _ in 0..10 {
            pool.execute(TrustTier::Standard, &bytes(), "answer", &[])
                .expect("serial request");
        }
        let stats = pool.stats(TrustTier::Standard).expect("stats");
        assert_eq!(stats.active_workers, 0);
        assert_eq!(stats.completed_requests, 10);
        assert_eq!(stats.started_workers, 1);
    }

    #[test]
    fn concurrent_requests_are_bounded_and_release_on_completion() {
        let pool = std::sync::Arc::new(
            WorkerPool::new(
                EngineConfig::default(),
                PoolConfig {
                    max_workers_per_tier: 10,
                    ..PoolConfig::default()
                },
            )
            .expect("pool"),
        );
        let mut threads = Vec::new();
        for _ in 0..10 {
            let pool = std::sync::Arc::clone(&pool);
            threads.push(std::thread::spawn(move || {
                pool.execute(TrustTier::Standard, &bytes(), "answer", &[])
            }));
        }
        let mut completed = 0;
        for thread in threads {
            if thread.join().expect("worker join").is_ok() {
                completed += 1;
            }
        }
        assert_eq!(completed, 10);
        assert_eq!(
            pool.stats(TrustTier::Standard)
                .expect("stats")
                .active_workers,
            0
        );
    }

    #[test]
    fn quota_overrides_reuse_the_tier_engine_and_apply_per_store() {
        let pool = WorkerPool::new(EngineConfig::default(), PoolConfig::default()).expect("pool");
        let module = request_bytes();
        let input = ExecutionInput::query(&module, "query", 1);
        let permissive = EngineConfig {
            max_output_bytes: 2,
            ..EngineConfig::default()
        };
        pool.execute_request_with_config(
            TrustTier::Standard,
            permissive,
            input,
            Duration::from_millis(20),
        )
        .expect("permissive quota");

        let restrictive = EngineConfig {
            max_output_bytes: 1,
            ..EngineConfig::default()
        };
        let result = pool.execute_request_with_config(
            TrustTier::Standard,
            restrictive,
            ExecutionInput::query(&module, "query", 1),
            Duration::from_millis(20),
        );
        assert_eq!(
            result,
            Err(PoolError::Wasm(WasmError::OutputLimitExceeded { limit: 1 }))
        );
        let stats = pool.stats(TrustTier::Standard).expect("stats");
        assert_eq!(stats.started_workers, 1);
        assert_eq!(stats.completed_requests, 2);
        assert_eq!(stats.active_workers, 0);
    }
}
