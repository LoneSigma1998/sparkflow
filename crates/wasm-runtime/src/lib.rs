//! A small, fail-closed Wasmtime sandbox used by the isolated plugin host.
//!
//! The crate deliberately exposes no Wasmtime types in its public API.  This keeps
//! the process boundary explicit for callers and lets the host enforce one quota
//! policy for every plugin invocation.

mod engine;
mod pool;
mod sandbox;
mod supervisor;

pub use engine::{
    DEFAULT_MAX_DURATION, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OUTPUT_BYTES, EngineConfig,
    ExecutionInput, ExecutionOutput, WasmEngine, WasmError, WasmExecutor,
};
pub use pool::{PoolConfig, PoolError, TrustTier, WorkerPool, WorkerStats};
pub use sandbox::{JobObjectLimits, SandboxPolicy, SeatbeltProfile};
pub use supervisor::{RestartDecision, RestartSupervisor, SupervisorConfig};
