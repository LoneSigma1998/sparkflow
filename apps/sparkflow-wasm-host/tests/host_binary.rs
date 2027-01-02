#![cfg(unix)]

use sparkflow_core_protocol::SessionToken;
use sparkflow_plugin_sdk::{
    CapabilityClaim, ExecutionEvent, ExecutionRequest, PluginManifest, QueryRequest, ResourceQuota,
};
use sparkflow_wasm_host::{
    APPROVAL_SOURCE_USER_APPROVED, APPROVED_GRANT_TOKEN_VERSION, ApprovedGrantPayload,
    ApprovedGrantToken, CapabilityAuthorization, DEFAULT_POLICY_VERSION, WasmHostClient,
    canonical_dependency_lock_hash, canonical_module_hash, canonical_workflow_hash,
    compute_canonical_params_digest, generate_grant_nonce,
};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::kill(-(self.0.id() as i32), libc::SIGTERM);
        }
        let _ = self.0.wait();
    }
}

fn plugin_wasm() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "alloc") (param i32) (result i32) i32.const 0)
            (func (export "query") (result i32) i32.const 42)
            (func (export "execute") (param i32 i32) (result i64)
                local.get 0
                i64.extend_i32_u
                i64.const 32
                i64.shl
                local.get 1
                i64.extend_i32_u
                i64.or)
        )"#,
    )
    .expect("test WAT must be valid")
}

fn manifest() -> PluginManifest {
    PluginManifest {
        id: "binary-demo".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "binary-test-signer".to_owned(),
        capabilities: vec![CapabilityClaim {
            name: "binary.run".to_owned(),
            parameters: vec![("value".to_owned(), "string".to_owned())],
            sensitive: false,
        }],
        quota: ResourceQuota::standard(),
    }
}

fn wait_for_socket(child: &mut Child, path: &Path) {
    for _ in 0..200 {
        if path.exists() {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("sparkflow-wasm-host exited before binding socket: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("sparkflow-wasm-host did not bind its socket");
}

#[test]
fn real_binary_runs_seatbelt_host_end_to_end() {
    let directory = tempfile::tempdir().expect("tempdir");
    let socket = directory.path().join("wasm-host.sock");
    let (token, _validator) = SessionToken::generate_with_expiry(u64::MAX).expect("token");
    let mut command = Command::new(env!("CARGO_BIN_EXE_sparkflow-wasm-host"));
    command
        .env("SPARKFLOW_WASM_HOST_SOCKET", &socket)
        .env("SPARKFLOW_WASM_HOST_SESSION_TOKEN", &token)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().expect("spawn sparkflow-wasm-host");
    wait_for_socket(&mut child, &socket);
    let _guard = ChildGuard(child);
    let mut client = WasmHostClient::connect(&socket, &token).expect("connect host");
    let wasm = plugin_wasm();
    let plugin_manifest = manifest();
    let module_hash = canonical_module_hash(&wasm);
    let workflow_hash = canonical_workflow_hash(&plugin_manifest, &wasm);
    let lock_hash = canonical_dependency_lock_hash(&plugin_manifest, &wasm);
    client
        .register("binary-demo", wasm.clone(), plugin_manifest.clone())
        .expect("register plugin");
    // Non-pure plugin (`binary-demo` declares `binary.run`) must be rejected on Query (`P1-1`).
    assert!(
        client
            .query(
                "binary-demo",
                QueryRequest {
                    sequence: 0,
                    text: "binary query".to_owned(),
                    limit: 4,
                },
            )
            .is_err(),
        "non-pure capability-bearing plugin must fail closed on Query"
    );
    // Pure zero-capability plugin succeeds on Query.
    let mut pure_manifest = plugin_manifest.clone();
    pure_manifest.id = "binary-pure".to_owned();
    pure_manifest.capabilities.clear();
    client
        .register("binary-pure", wasm, pure_manifest)
        .expect("register pure plugin");
    let items = client
        .query(
            "binary-pure",
            QueryRequest {
                sequence: 0,
                text: "binary query".to_owned(),
                limit: 4,
            },
        )
        .expect("query pure plugin");
    assert_eq!(items.first().map(|item| item.score), Some(42.0));
    let exec_req = ExecutionRequest {
        request_id: "binary-request".to_owned(),
        capability: "binary.run".to_owned(),
        parameters: vec![("value".to_owned(), "hello binary".to_owned())],
        cancel_token: None,
    };
    assert!(
        client.invoke("binary-demo", exec_req.clone()).is_err(),
        "ungranted non-pure invoke must fail closed"
    );
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_millis() as u64;
    let params_digest = compute_canonical_params_digest(
        "binary.run",
        "plugin://binary-demo/binary.run",
        &plugin_manifest.capabilities[0].parameters,
        &exec_req.parameters,
    );
    let grant = ApprovedGrantToken::sign(
        &token,
        ApprovedGrantPayload {
            token_version: APPROVED_GRANT_TOKEN_VERSION,
            grant_id: "binary-grant-1".to_owned(),
            nonce: generate_grant_nonce().expect("nonce"),
            workflow_id: plugin_manifest.id,
            module_hash,
            workflow_hash,
            dependency_lock_hash: lock_hash,
            policy_version: DEFAULT_POLICY_VERSION.to_owned(),
            signer: plugin_manifest.signer,
            capability: "binary.run".to_owned(),
            canonical_params_digest: params_digest,
            resource_scope: "plugin://binary-demo/binary.run".to_owned(),
            effect: "reversible".to_owned(),
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            approval_source: APPROVAL_SOURCE_USER_APPROVED.to_owned(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 30_000,
        },
    );
    let events = client
        .invoke_with_authorization(
            "binary-demo",
            exec_req,
            CapabilityAuthorization {
                grant_id: Some("binary-grant-1".to_owned()),
                approved_grants: vec![grant],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("invoke plugin with valid signed grant");
    assert!(events.iter().any(|event| match event {
        ExecutionEvent::Output(value) => value.contains("hello binary"),
        _ => false,
    }));
}
