use std::fmt;
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

use sparkflow_plugin_sdk::{ExecutionEvent, ExecutionRequest, QueryItem, QueryRequest};
use thiserror::Error;
use wasmtime::{
    Config, Engine, Extern, Func, Instance, Module, OptLevel, Store, StoreLimitsBuilder, Val,
    ValType,
};

/// Default hard wall-clock limit for a plugin query.
pub const DEFAULT_MAX_DURATION: Duration = Duration::from_millis(120);
/// Default linear-memory limit. The limit is applied to every memory in a store.
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Default output limit for one invocation.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_FUEL: u64 = 2_000_000;
const DEFAULT_MAX_TABLE_ELEMENTS: usize = 16_384;
const DEFAULT_MAX_INSTANCES: usize = 4;
const DEFAULT_MAX_TABLES: usize = 4;
const DEFAULT_MAX_MEMORIES: usize = 4;
const DEFAULT_EPOCH_TICK: Duration = Duration::from_millis(1);

/// Errors returned by the sandbox. Guest traps are converted to data and never
/// unwind through the process boundary.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WasmError {
    #[error("invalid wasm module: {0}")]
    InvalidModule(String),
    #[error("wasm engine setup failed: {0}")]
    Engine(String),
    #[error("export `{0}` was not found")]
    MissingExport(String),
    #[error("wasm export has an unsupported signature")]
    SignatureMismatch,
    #[error("argument {index} does not fit the wasm parameter type")]
    InvalidArgument { index: usize },
    #[error("wasm fuel exhausted")]
    FuelExhausted,
    #[error("wasm memory limit exceeded")]
    MemoryLimitExceeded,
    #[error("wasm execution timed out")]
    Timeout,
    #[error("wasm output exceeds the configured limit of {limit} bytes")]
    OutputLimitExceeded { limit: usize },
    #[error("wasm trapped: {0}")]
    Trap(String),
}

/// Per-store limits. A new store is created for every invocation, so quotas do
/// not leak between trusted plugins or requests.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub max_memory_bytes: usize,
    pub max_fuel: u64,
    pub max_output_bytes: usize,
    pub max_duration: Duration,
    pub max_table_elements: usize,
    pub max_instances: usize,
    pub max_tables: usize,
    pub max_memories: usize,
    pub epoch_tick: Duration,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_fuel: DEFAULT_MAX_FUEL,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_duration: DEFAULT_MAX_DURATION,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_instances: DEFAULT_MAX_INSTANCES,
            max_tables: DEFAULT_MAX_TABLES,
            max_memories: DEFAULT_MAX_MEMORIES,
            epoch_tick: DEFAULT_EPOCH_TICK,
        }
    }
}

impl EngineConfig {
    fn validate(&self) -> Result<(), WasmError> {
        if self.max_memory_bytes == 0
            || self.max_fuel == 0
            || self.max_output_bytes == 0
            || self.max_duration.is_zero()
            || self.max_table_elements == 0
            || self.max_instances == 0
            || self.max_tables == 0
            || self.max_memories == 0
        {
            return Err(WasmError::Engine(
                "all resource limits must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Results from one guest function invocation.
#[derive(Clone, Debug)]
pub struct ExecutionInput {
    wasm: Vec<u8>,
    operation: ExecutionOperation,
}

#[derive(Clone, Debug)]
enum ExecutionOperation {
    Query {
        sequence: u64,
        text: String,
        limit: u32,
    },
    Invoke {
        request: ExecutionRequest,
    },
}

impl ExecutionInput {
    pub fn query(wasm: &[u8], text: &str, limit: u32) -> Self {
        Self::query_with_sequence(wasm, 0, text, limit)
    }

    pub fn query_with_sequence(wasm: &[u8], sequence: u64, text: &str, limit: u32) -> Self {
        Self {
            wasm: wasm.to_vec(),
            operation: ExecutionOperation::Query {
                sequence,
                text: text.to_owned(),
                limit,
            },
        }
    }

    pub fn invoke(wasm: &[u8], request: &ExecutionRequest) -> Self {
        Self {
            wasm: wasm.to_vec(),
            operation: ExecutionOperation::Invoke {
                request: request.clone(),
            },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExecutionOutput {
    /// Integer representations of the returned wasm values. i32 values are
    /// sign-extended, and i64 values are returned unchanged. Floating-point
    /// values are represented by their IEEE bits.
    pub values: Vec<i64>,
    /// Contents of an exported `memory`, if present and within the output cap.
    pub output: Vec<u8>,
    pub query_items: Vec<QueryItem>,
    pub events: Vec<ExecutionEvent>,
    /// Fuel left in the store after the invocation.
    pub fuel_remaining: u64,
}

struct StoreState {
    limits: wasmtime::StoreLimits,
}

/// A configured Wasmtime engine. The epoch ticker is shared by all stores and
/// provides a wall-clock deadline without requiring async support in Wasmtime.
pub struct WasmEngine {
    engine: Arc<Engine>,
    config: EngineConfig,
}

impl fmt::Debug for WasmEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WasmEngine")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Clone for WasmEngine {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            config: self.config.clone(),
        }
    }
}

/// Backwards-friendly name used by the host process.
pub type WasmExecutor = WasmEngine;

impl WasmEngine {
    /// Builds a sandbox engine and starts one lightweight epoch ticker.
    pub fn new(config: EngineConfig) -> Result<Self, WasmError> {
        config.validate()?;
        let mut wasmtime_config = Config::new();
        wasmtime_config.consume_fuel(true);
        wasmtime_config.epoch_interruption(true);
        wasmtime_config.cranelift_opt_level(OptLevel::Speed);
        let engine = Arc::new(
            Engine::new(&wasmtime_config).map_err(|error| WasmError::Engine(error.to_string()))?,
        );
        start_epoch_ticker(Arc::downgrade(&engine), config.epoch_tick)?;
        Ok(Self { engine, config })
    }

    /// Returns the immutable limits used for new stores.
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Executes a canonical SDK request. Core modules may expose `query`,
    /// `search`, `execute`, `invoke`, or `run`. The first matching export is
    /// called with no guest arguments.
    pub fn execute(
        &self,
        input: ExecutionInput,
        timeout: Duration,
    ) -> Result<ExecutionOutput, WasmError> {
        self.execute_with_limits(input, &self.config, timeout)
    }

    /// Executes a request on this engine with per-store limits. The underlying
    /// compiled engine and its epoch ticker are shared, while fuel, memory,
    /// output, and duration limits are applied to this invocation's Store.
    pub fn execute_with_limits(
        &self,
        input: ExecutionInput,
        limits: &EngineConfig,
        timeout: Duration,
    ) -> Result<ExecutionOutput, WasmError> {
        limits.validate()?;
        let (exports, is_query, request) = match &input.operation {
            ExecutionOperation::Query {
                sequence,
                text,
                limit,
            } => (
                &["query", "search", "answer"][..],
                true,
                serde_json::to_vec(&QueryRequest {
                    sequence: *sequence,
                    text: text.clone(),
                    limit: *limit,
                })
                .map_err(|error| WasmError::Engine(error.to_string()))?,
            ),
            ExecutionOperation::Invoke { request } => (
                &["execute", "invoke", "run", "answer"][..],
                false,
                serde_json::to_vec(request)
                    .map_err(|error| WasmError::Engine(error.to_string()))?,
            ),
        };
        for export in exports {
            match self.execute_request_with_timeout(&input.wasm, export, &request, timeout, limits)
            {
                Ok(mut output) => {
                    if is_query {
                        output.query_items = decode_json_items(&output.output);
                    } else {
                        output.events = decode_json_events(&output.output);
                    }
                    return Ok(output);
                }
                Err(WasmError::MissingExport(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(WasmError::MissingExport(exports[0].to_owned()))
    }

    /// Executes an exported function with integer arguments.
    pub fn execute_module(
        &self,
        module_bytes: &[u8],
        export: &str,
        args: &[i64],
    ) -> Result<ExecutionOutput, WasmError> {
        self.execute_module_with_timeout(module_bytes, export, args, self.config.max_duration)
    }

    /// Executes a bounded JSON request using the plugin ABI. A guest with an
    /// `alloc` export and a `(ptr, len) -> i64` operation receives the request
    /// bytes and returns packed `(output_ptr << 32) | output_len`. No-argument
    /// exports remain supported and emit no implicit linear-memory output.
    pub fn execute_request(
        &self,
        module_bytes: &[u8],
        export: &str,
        request: &[u8],
        timeout: Duration,
    ) -> Result<ExecutionOutput, WasmError> {
        self.execute_request_with_timeout(module_bytes, export, request, timeout, &self.config)
    }

    fn execute_request_with_timeout(
        &self,
        module_bytes: &[u8],
        export: &str,
        request: &[u8],
        timeout: Duration,
        limits: &EngineConfig,
    ) -> Result<ExecutionOutput, WasmError> {
        let module = Module::new(self.engine.as_ref(), module_bytes)
            .map_err(|error| WasmError::InvalidModule(error.to_string()))?;
        let store_limits = StoreLimitsBuilder::new()
            .memory_size(limits.max_memory_bytes)
            .table_elements(limits.max_table_elements)
            .instances(limits.max_instances)
            .tables(limits.max_tables)
            .memories(limits.max_memories)
            .trap_on_grow_failure(true)
            .build();
        let mut store = self.new_store(store_limits, limits, timeout)?;
        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|error| classify_error(error, limits))?;
        let function = instance
            .get_func(&mut store, export)
            .ok_or_else(|| WasmError::MissingExport(export.to_owned()))?;
        let params = function.ty(&mut store).params().collect::<Vec<_>>();
        let request_abi = params.len() == 2;
        let args = if request_abi {
            let memory = instance
                .get_memory(&mut store, "memory")
                .ok_or(WasmError::SignatureMismatch)?;
            let allocator = instance
                .get_func(&mut store, "alloc")
                .ok_or_else(|| WasmError::MissingExport("alloc".to_owned()))?;
            let request_len = i64::try_from(request.len())
                .map_err(|_| WasmError::InvalidArgument { index: 1 })?;
            let pointer = call_function(&mut store, allocator, &[request_len])
                .map_err(|error| classify_error(error, limits))?
                .first()
                .copied()
                .ok_or(WasmError::SignatureMismatch)?;
            let pointer = usize::try_from(pointer).map_err(|_| WasmError::SignatureMismatch)?;
            let end = pointer
                .checked_add(request.len())
                .ok_or(WasmError::MemoryLimitExceeded)?;
            if end > memory.data_size(&store) {
                return Err(WasmError::MemoryLimitExceeded);
            }
            memory.data_mut(&mut store)[pointer..end].copy_from_slice(request);
            vec![pointer as i64, request_len]
        } else if params.is_empty() {
            Vec::new()
        } else {
            return Err(WasmError::SignatureMismatch);
        };
        let values = call_function(&mut store, function, &args)
            .map_err(|error| classify_error(error, limits))?;
        let output = if request_abi {
            decode_packed_output(&instance, &mut store, &values, limits.max_output_bytes)?
        } else {
            Vec::new()
        };
        let fuel_remaining = store
            .get_fuel()
            .map_err(|error| WasmError::Engine(error.to_string()))?;
        Ok(ExecutionOutput {
            values,
            output,
            query_items: Vec::new(),
            events: Vec::new(),
            fuel_remaining,
        })
    }

    fn new_store(
        &self,
        store_limits: wasmtime::StoreLimits,
        limits: &EngineConfig,
        timeout: Duration,
    ) -> Result<Store<StoreState>, WasmError> {
        let mut store = Store::new(
            self.engine.as_ref(),
            StoreState {
                limits: store_limits,
            },
        );
        store
            .set_fuel(limits.max_fuel)
            .map_err(|error| WasmError::Engine(error.to_string()))?;
        let ticks = duration_to_ticks(timeout.min(limits.max_duration), self.config.epoch_tick);
        store.set_epoch_deadline(ticks);
        store.epoch_deadline_trap();
        store.limiter(|state| &mut state.limits);
        Ok(store)
    }

    fn execute_module_with_timeout(
        &self,
        module_bytes: &[u8],
        export: &str,
        args: &[i64],
        timeout: Duration,
    ) -> Result<ExecutionOutput, WasmError> {
        let module = Module::new(self.engine.as_ref(), module_bytes)
            .map_err(|error| WasmError::InvalidModule(error.to_string()))?;
        let store_limits = StoreLimitsBuilder::new()
            .memory_size(self.config.max_memory_bytes)
            .table_elements(self.config.max_table_elements)
            .instances(self.config.max_instances)
            .tables(self.config.max_tables)
            .memories(self.config.max_memories)
            .trap_on_grow_failure(true)
            .build();
        let mut store = self.new_store(store_limits, &self.config, timeout)?;

        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|error| classify_error(error, &self.config))?;
        let function = instance
            .get_func(&mut store, export)
            .ok_or_else(|| WasmError::MissingExport(export.to_owned()))?;
        let output = call_function(&mut store, function, args)
            .map_err(|error| classify_error(error, &self.config))?;
        let fuel_remaining = store
            .get_fuel()
            .map_err(|error| WasmError::Engine(error.to_string()))?;
        let memory_output =
            decode_packed_output(&instance, &mut store, &output, self.config.max_output_bytes)?;
        Ok(ExecutionOutput {
            values: output,
            output: memory_output,
            query_items: Vec::new(),
            events: Vec::new(),
            fuel_remaining,
        })
    }

    /// Alias for callers that use invocation terminology.
    pub fn invoke(
        &self,
        module_bytes: &[u8],
        export: &str,
        args: &[i64],
    ) -> Result<ExecutionOutput, WasmError> {
        self.execute_module(module_bytes, export, args)
    }

    /// Executes a no-argument function and returns its first i32 result.
    pub fn execute_i32(&self, module_bytes: &[u8], export: &str) -> Result<i32, WasmError> {
        let output = self.execute_module(module_bytes, export, &[])?;
        let value = output.values.first().ok_or(WasmError::SignatureMismatch)?;
        i32::try_from(*value).map_err(|_| WasmError::SignatureMismatch)
    }
}

fn decode_json_items(bytes: &[u8]) -> Vec<QueryItem> {
    let trimmed = bytes.split(|byte| *byte == 0).next().unwrap_or(bytes);
    serde_json::from_slice(trimmed).unwrap_or_default()
}

fn decode_json_events(bytes: &[u8]) -> Vec<ExecutionEvent> {
    let trimmed = bytes.split(|byte| *byte == 0).next().unwrap_or(bytes);
    serde_json::from_slice(trimmed).unwrap_or_default()
}

fn start_epoch_ticker(engine: Weak<Engine>, interval: Duration) -> Result<(), WasmError> {
    let interval = interval.max(Duration::from_millis(1));
    thread::Builder::new()
        .name("sparkflow-wasm-epoch".to_owned())
        .spawn(move || {
            loop {
                thread::sleep(interval);
                let Some(engine) = engine.upgrade() else {
                    break;
                };
                engine.increment_epoch();
            }
        })
        .map(|_| ())
        .map_err(|error| WasmError::Engine(format!("epoch ticker: {error}")))
}

fn duration_to_ticks(duration: Duration, tick: Duration) -> u64 {
    let tick_nanos = tick.as_nanos().max(1);
    let duration_nanos = duration.as_nanos();
    let ticks = duration_nanos.saturating_add(tick_nanos - 1) / tick_nanos;
    ticks.try_into().unwrap_or(u64::MAX).max(1)
}

fn call_function(
    store: &mut Store<StoreState>,
    function: Func,
    args: &[i64],
) -> Result<Vec<i64>, wasmtime::Error> {
    let function_type = function.ty(&mut *store);
    let parameter_types = function_type.params().collect::<Vec<_>>();
    if parameter_types.len() != args.len() {
        return Err(wasmtime::Error::msg("unsupported wasm signature"));
    }
    let params = parameter_types
        .iter()
        .zip(args.iter())
        .enumerate()
        .map(|(index, (value_type, value))| value_to_val(value_type.clone(), *value, index))
        .collect::<Result<Vec<_>, WasmError>>()
        .map_err(|error| wasmtime::Error::msg(error.to_string()))?;
    let result_types = function_type.results().collect::<Vec<_>>();
    let mut results = result_types
        .iter()
        .map(|value_type| zero_val(value_type.clone()))
        .collect::<Result<Vec<_>, WasmError>>()
        .map_err(|error| wasmtime::Error::msg(error.to_string()))?;
    function.call(&mut *store, &params, &mut results)?;
    results
        .iter()
        .map(val_to_i64)
        .collect::<Result<Vec<_>, WasmError>>()
        .map_err(|error| wasmtime::Error::msg(error.to_string()))
}

fn value_to_val(value_type: ValType, value: i64, index: usize) -> Result<Val, WasmError> {
    match value_type {
        ValType::I32 => i32::try_from(value)
            .map(Val::I32)
            .map_err(|_| WasmError::InvalidArgument { index }),
        ValType::I64 => Ok(Val::I64(value)),
        ValType::F32 => Ok(Val::F32(value as u32)),
        ValType::F64 => Ok(Val::F64(value as u64)),
        _ => Err(WasmError::SignatureMismatch),
    }
}

fn zero_val(value_type: ValType) -> Result<Val, WasmError> {
    match value_type {
        ValType::I32 => Ok(Val::I32(0)),
        ValType::I64 => Ok(Val::I64(0)),
        ValType::F32 => Ok(Val::F32(0)),
        ValType::F64 => Ok(Val::F64(0)),
        _ => Err(WasmError::SignatureMismatch),
    }
}

fn val_to_i64(value: &Val) -> Result<i64, WasmError> {
    match value {
        Val::I32(value) => Ok(i64::from(*value)),
        Val::I64(value) => Ok(*value),
        Val::F32(value) => Ok(i64::from(*value)),
        Val::F64(value) => i64::try_from(*value).map_err(|_| WasmError::SignatureMismatch),
        _ => Err(WasmError::SignatureMismatch),
    }
}

fn decode_packed_output(
    instance: &Instance,
    store: &mut Store<StoreState>,
    values: &[i64],
    max_output_bytes: usize,
) -> Result<Vec<u8>, WasmError> {
    let Some(Extern::Memory(memory)) = instance.get_export(&mut *store, "memory") else {
        return Ok(Vec::new());
    };
    let Some(packed) = values.first().copied() else {
        return Ok(Vec::new());
    };
    let packed = packed as u64;
    let pointer = u32::try_from((packed >> 32) & u64::from(u32::MAX))
        .map_err(|_| WasmError::SignatureMismatch)? as usize;
    let length = u32::try_from(packed & u64::from(u32::MAX))
        .map_err(|_| WasmError::SignatureMismatch)? as usize;
    if length > max_output_bytes {
        return Err(WasmError::OutputLimitExceeded {
            limit: max_output_bytes,
        });
    }
    let end = pointer
        .checked_add(length)
        .ok_or(WasmError::MemoryLimitExceeded)?;
    let data = memory.data(&*store);
    if end > data.len() {
        return Err(WasmError::MemoryLimitExceeded);
    }
    Ok(data[pointer..end].to_vec())
}

fn classify_error(error: wasmtime::Error, config: &EngineConfig) -> WasmError {
    if let Some(trap) = error.root_cause().downcast_ref::<wasmtime::Trap>() {
        match trap {
            wasmtime::Trap::OutOfFuel => return WasmError::FuelExhausted,
            wasmtime::Trap::Interrupt => return WasmError::Timeout,
            wasmtime::Trap::MemoryOutOfBounds | wasmtime::Trap::AllocationTooLarge => {
                return WasmError::MemoryLimitExceeded;
            }
            _ => {}
        }
    }
    let message = error.to_string();
    let lower = message.to_ascii_lowercase();
    let root_lower = error.root_cause().to_string().to_ascii_lowercase();
    if root_lower.contains("memory")
        || root_lower.contains("growing memory")
        || root_lower.contains("memory.grow")
    {
        return WasmError::MemoryLimitExceeded;
    }
    if lower.contains("all fuel consumed") || lower.contains("fuel exhausted") {
        return WasmError::FuelExhausted;
    }
    if lower.contains("epoch deadline") || lower.contains("interrupt") {
        return WasmError::Timeout;
    }
    if lower.contains("memory")
        && (lower.contains("limit")
            || lower.contains("grow")
            || lower.contains("allocation")
            || lower.contains("maximum"))
    {
        return WasmError::MemoryLimitExceeded;
    }
    if lower.contains("output") && lower.contains("limit") {
        return WasmError::OutputLimitExceeded {
            limit: config.max_output_bytes,
        };
    }
    WasmError::Trap(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(source: &str) -> Vec<u8> {
        wat::parse_str(source).expect("test WAT must be valid")
    }

    #[test]
    fn executes_a_real_wasm_function() {
        let engine = WasmEngine::new(EngineConfig::default()).expect("engine");
        let bytes = module("(module (func (export \"answer\") (result i32) i32.const 42))");
        assert_eq!(engine.execute_i32(&bytes, "answer").expect("answer"), 42);
    }

    #[test]
    fn fuel_exhaustion_is_returned_without_hanging() {
        let engine = WasmEngine::new(EngineConfig {
            max_fuel: 10,
            ..EngineConfig::default()
        })
        .expect("engine");
        let bytes = module("(module (func (export \"spin\") (loop br 0)))");
        assert_eq!(
            engine.execute_module(&bytes, "spin", &[]),
            Err(WasmError::FuelExhausted)
        );
    }

    #[test]
    fn memory_growth_beyond_store_limit_is_rejected() {
        let engine = WasmEngine::new(EngineConfig {
            max_memory_bytes: 65_536,
            ..EngineConfig::default()
        })
        .expect("engine");
        let bytes = module(
            "(module (memory (export \"memory\") 1) (func (export \"grow\") (result i32) i32.const 1 memory.grow))",
        );
        assert_eq!(
            engine.execute_module(&bytes, "grow", &[]),
            Err(WasmError::MemoryLimitExceeded)
        );
    }

    #[test]
    fn large_linear_memory_with_small_packed_output_is_allowed() {
        let engine = WasmEngine::new(EngineConfig {
            max_output_bytes: 2,
            ..EngineConfig::default()
        })
        .expect("engine");
        let bytes = module(
            "(module (memory (export \"memory\") 16) (func (export \"read\") (result i64) i64.const 274877906946))",
        );
        let output = engine.execute_module(&bytes, "read", &[]).expect("output");
        assert_eq!(output.output, vec![0, 0]);
    }

    #[test]
    fn request_abi_passes_json_and_enforces_actual_output_length() {
        let engine = WasmEngine::new(EngineConfig::default()).expect("engine");
        let bytes = module(
            r#"(module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) i32.const 0)
                (func (export "query") (param $ptr i32) (param $len i32) (result i64)
                    i32.const 64 (local.get $ptr) i32.load8_u i32.store8
                    i32.const 65 (i32.load8_u offset=22 (local.get $ptr)) i32.store8
                    i64.const 274877906946))"#,
        );
        let output = engine
            .execute(
                ExecutionInput::query(&bytes, "needle", 3),
                Duration::from_millis(20),
            )
            .expect("request ABI");
        assert_eq!(output.output, vec![b'{', b'n']);
        let tiny = WasmEngine::new(EngineConfig {
            max_output_bytes: 1,
            ..EngineConfig::default()
        })
        .expect("tiny engine");
        assert_eq!(
            tiny.execute(
                ExecutionInput::query(&bytes, "needle", 3),
                Duration::from_millis(20)
            ),
            Err(WasmError::OutputLimitExceeded { limit: 1 })
        );
    }

    #[test]
    fn invoke_abi_passes_execution_parameters_to_the_guest() {
        let engine = WasmEngine::new(EngineConfig::default()).expect("engine");
        // serde_json emits the `value` parameter at byte 66 for this request.
        // The guest copies that byte into its bounded output, proving that the
        // host supplied the structured request instead of dropping it.
        let bytes = module(
            r#"(module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) i32.const 0)
                (func (export "execute") (param $ptr i32) (param $len i32) (result i64)
                    i32.const 64 (i32.load8_u offset=66 (local.get $ptr)) i32.store8
                    i64.const 274877906945))"#,
        );
        let request = ExecutionRequest {
            request_id: "req".to_owned(),
            capability: "demo.run".to_owned(),
            parameters: vec![("key".to_owned(), "value".to_owned())],
            cancel_token: None,
        };
        let output = engine
            .execute(
                ExecutionInput::invoke(&bytes, &request),
                Duration::from_millis(20),
            )
            .expect("invoke ABI");
        assert_eq!(output.output, vec![b'v']);
    }

    #[test]
    fn traps_are_isolated_as_errors() {
        let engine = WasmEngine::new(EngineConfig::default()).expect("engine");
        let bytes = module("(module (func (export \"crash\") unreachable))");
        let error = engine
            .execute_module(&bytes, "crash", &[])
            .expect_err("trap");
        assert!(matches!(error, WasmError::Trap(_)));
    }

    #[test]
    fn epoch_deadline_stops_guest_when_fuel_is_not_the_limit() {
        let engine = WasmEngine::new(EngineConfig {
            max_fuel: u64::MAX / 2,
            ..EngineConfig::default()
        })
        .expect("engine");
        let bytes = module("(module (func (export \"query\") (loop br 0)))");
        let input = ExecutionInput::query(&bytes, "", 1);
        let error = engine
            .execute(input, Duration::from_millis(3))
            .expect_err("deadline");
        assert_eq!(error, WasmError::Timeout);
    }
}
