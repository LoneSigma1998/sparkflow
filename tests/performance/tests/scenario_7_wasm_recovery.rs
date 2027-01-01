use sparkflow_wasm_runtime::{
    EngineConfig, PoolConfig, PoolError, RestartDecision, RestartSupervisor, TrustTier, WasmError,
    WorkerPool,
};
use std::time::{Duration, Instant};

fn trap_module() -> &'static [u8] {
    // (module (func (export "crash") unreachable))
    &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x02, 0x01, 0x00, 0x07, 0x09, 0x01, 0x05, b'c', b'r', b'a', b's', b'h', 0x00, 0x00, 0x0a,
        0x05, 0x01, 0x03, 0x00, 0x00, 0x0b,
    ]
}

fn spin_module() -> &'static [u8] {
    // (module (func (export "spin") (loop br 0)))
    &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b's', b'p', b'i', b'n', 0x00, 0x00, 0x0a, 0x09,
        0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
    ]
}

fn out_of_bounds_module() -> &'static [u8] {
    // (module (memory 1) (func (export "oob") (result i32) i32.const 65536 i32.load))
    &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x07, 0x01, 0x03, b'o', b'o',
        b'b', 0x00, 0x00, 0x0a, 0x0b, 0x01, 0x09, 0x00, 0x41, 0x80, 0x80, 0x04, 0x28, 0x02, 0x00,
        0x0b,
    ]
}

fn valid_module() -> &'static [u8] {
    // (module (func (export "answer") (result i32) i32.const 42))
    &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x07, 0x0a, 0x01, 0x06, b'a', b'n', b's', b'w', b'e', b'r', 0x00,
        0x00, 0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
    ]
}

#[test]
fn wasm_traps_and_fuel_exhaustion_are_isolated_before_recovery() {
    let pool =
        WorkerPool::new(EngineConfig::default(), PoolConfig::default()).expect("worker pool");
    let trap = trap_module();
    assert!(matches!(
        pool.execute(TrustTier::Standard, trap, "crash", &[]),
        Err(PoolError::Wasm(WasmError::Trap(_)))
    ));

    let out_of_bounds = out_of_bounds_module();
    let out_of_bounds_result = pool.execute(TrustTier::Standard, out_of_bounds, "oob", &[]);
    assert!(matches!(
        out_of_bounds_result,
        Err(PoolError::Wasm(
            WasmError::Trap(_) | WasmError::MemoryLimitExceeded
        ))
    ));

    let spin = spin_module();
    let fuel_pool = WorkerPool::new(
        EngineConfig {
            max_fuel: 100,
            ..EngineConfig::default()
        },
        PoolConfig::default(),
    )
    .expect("fuel-limited pool");
    let fuel_result = fuel_pool.execute(TrustTier::Standard, spin, "spin", &[]);
    assert!(matches!(
        fuel_result,
        Err(PoolError::Wasm(
            WasmError::FuelExhausted | WasmError::Timeout
        ))
    ));

    let mut supervisor = RestartSupervisor::new(sparkflow_wasm_runtime::SupervisorConfig {
        max_restarts: 3,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(4),
    });
    assert!(matches!(
        supervisor.on_crash(Instant::now()),
        RestartDecision::Restart { attempt: 1, .. }
    ));
    let valid = valid_module();
    let output = pool
        .execute(TrustTier::Standard, valid, "answer", &[])
        .expect("worker rebuilds and executes valid module");
    assert_eq!(output.values, vec![42]);
    supervisor.record_healthy();
    assert_eq!(supervisor.attempts(), 0);
}
