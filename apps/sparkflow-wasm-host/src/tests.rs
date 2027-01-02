use super::*;
use crate::dispatch::{
    build_trust_binding, effective_query_timeout, quota_engine_config,
    validate_dependency_lock_hash, validate_manifest_metadata, validate_policy_version,
    validate_workflow_hash,
};
use sparkflow_core_audit::AuditQuery;
use sparkflow_core_capability::ResourceScope;
use sparkflow_plugin_sdk::{CapabilityClaim, ExecutionRequest, PluginManifest, ResourceQuota};
use std::io::Cursor;
use std::time::{Duration, Instant};

fn tiny_plugin() -> Vec<u8> {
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

fn spinning_plugin() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (func (export "query") (result i32)
                (loop $spin
                    br $spin)
                i32.const 0)
        )"#,
    )
    .expect("spinning WAT must be valid")
}

fn test_manifest() -> PluginManifest {
    PluginManifest {
        id: "demo".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: vec![CapabilityClaim {
            name: "demo.run".to_owned(),
            parameters: vec![("value".to_owned(), "string".to_owned())],
            sensitive: false,
        }],
        quota: ResourceQuota::standard(),
    }
}

fn sign_test_grant(
    session_token: &str,
    grant_id: &str,
    wasm: &[u8],
    manifest: &PluginManifest,
    workflow_hash: &str,
    request: &ExecutionRequest,
    resource: &str,
) -> ApprovedGrantToken {
    let declared = manifest
        .capabilities
        .iter()
        .find(|claim| claim.name == request.capability)
        .map(|claim| claim.parameters.as_slice())
        .unwrap_or(&[]);
    let now = unix_now_ms();
    let payload = ApprovedGrantPayload {
        token_version: APPROVED_GRANT_TOKEN_VERSION,
        grant_id: grant_id.to_owned(),
        nonce: generate_grant_nonce().expect("nonce"),
        workflow_id: manifest.id.clone(),
        module_hash: canonical_module_hash(wasm),
        workflow_hash: workflow_hash.to_owned(),
        dependency_lock_hash: canonical_dependency_lock_hash(manifest, wasm),
        policy_version: DEFAULT_POLICY_VERSION.to_owned(),
        signer: manifest.signer.clone(),
        capability: request.capability.clone(),
        canonical_params_digest: compute_canonical_params_digest(
            &request.capability,
            resource,
            declared,
            &request.parameters,
        ),
        resource_scope: resource.to_owned(),
        effect: "reversible".to_owned(),
        sensitive: false,
        batch: false,
        cross_boundary_write: false,
        approval_source: APPROVAL_SOURCE_USER_APPROVED.to_owned(),
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
    };
    ApprovedGrantToken::sign(session_token, payload)
}

fn reg_req(plugin_id: &str, wasm: Vec<u8>, manifest: PluginManifest) -> HostRequest {
    HostRequest::Register {
        plugin_id: plugin_id.to_owned(),
        wasm,
        manifest,
        expected_workflow_hash: None,
        dependency_lock_hash: None,
        policy_version: None,
        declared_effect: None,
    }
}

fn test_state() -> Arc<Mutex<HostState>> {
    let audit = AuditLog::open_in_memory().expect("in-memory audit");
    let engine_config = EngineConfig::default();
    let pool = WorkerPool::new(engine_config.clone(), PoolConfig::default()).expect("pool");
    Arc::new(Mutex::new(HostState {
        pool,
        engine_config,
        plugins: HashMap::new(),
        latest_query: HashMap::new(),
        brokers: HashMap::new(),
        audit,
        session: None,
        session_token: None,
        grant_replay_cache: GrantReplayCache::default(),
        audit_entries: 0,
    }))
}

#[test]
fn frame_roundtrip_works_with_cursor_and_rejects_large_payload() {
    let mut cursor = Cursor::new(Vec::new());
    write_frame(&mut cursor, &[1, 2, 3], 3).expect("write");
    cursor.set_position(0);
    assert_eq!(read_frame(&mut cursor, 3).expect("read"), vec![1, 2, 3]);

    let mut rejected = Cursor::new(Vec::new());
    let result = write_frame(&mut rejected, &[1, 2, 3], 2);
    assert!(matches!(result, Err(HostError::FrameTooLarge { .. })));
}

#[cfg(unix)]
#[test]
fn private_socket_parent_and_file_permissions_are_hardened() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("private").join("host.sock");
    prepare_socket_parent(&path).expect("parent");
    assert_eq!(
        std::fs::metadata(path.parent().expect("parent"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    transport::bind_private_socket(&path).expect("socket");
    assert_eq!(
        std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn token_decoder_is_strict() {
    assert!(decode_token("bad").is_err());
    assert!(decode_token(&"ab".repeat(32)).is_ok());
}

#[test]
fn session_credentials_expire_and_reject_forged_tokens() {
    let (token, credential) = helpers::generate_session(0).expect("entropy");
    assert!(credential.matches(&token, 1));
    assert!(!credential.matches(&token, helpers::SESSION_TTL_MS));
    assert!(!credential.matches(&[0_u8; 32], 1));
}

#[test]
fn query_timeout_is_contract_value() {
    assert_eq!(MAX_QUERY_DURATION_MS, 120);
    assert_eq!(QUERY_TIMEOUT, Duration::from_millis(120));
}

#[test]
fn canonical_hashes_depend_on_wasm_and_manifest_and_ignore_order() {
    let wasm = tiny_plugin();
    let mut manifest_a = test_manifest();
    manifest_a.capabilities = vec![
        CapabilityClaim {
            name: "demo.b".to_owned(),
            parameters: vec![
                ("z".to_owned(), "number".to_owned()),
                ("a".to_owned(), "string".to_owned()),
            ],
            sensitive: false,
        },
        CapabilityClaim {
            name: "demo.a".to_owned(),
            parameters: vec![("path".to_owned(), "private".to_owned())],
            sensitive: true,
        },
    ];
    let mut manifest_b = manifest_a.clone();
    manifest_b.capabilities.reverse();
    manifest_b.capabilities[1].parameters.reverse();

    let wf_a = canonical_workflow_hash(&manifest_a, &wasm);
    let wf_b = canonical_workflow_hash(&manifest_b, &wasm);
    let lock_a = canonical_dependency_lock_hash(&manifest_a, &wasm);
    let lock_b = canonical_dependency_lock_hash(&manifest_b, &wasm);

    assert_eq!(wf_a, wf_b);
    assert_eq!(lock_a, lock_b);
    assert!(wf_a.starts_with("sha256:"));
    assert_eq!(wf_a.len(), "sha256:".len() + 64);
    assert!(lock_a.starts_with("sha256:"));
    assert_eq!(lock_a.len(), "sha256:".len() + 64);
    assert_ne!(wf_a, manifest_a.id);
    assert_ne!(lock_a, "local");
    assert_ne!(wf_a, lock_a);

    let mut mutated_wasm = wasm.clone();
    mutated_wasm.push(0x00);
    assert_ne!(wf_a, canonical_workflow_hash(&manifest_a, &mutated_wasm));
    assert_ne!(
        lock_a,
        canonical_dependency_lock_hash(&manifest_a, &mutated_wasm)
    );

    let mut mutated_manifest = manifest_a.clone();
    mutated_manifest.signer = "other-signer".to_owned();
    assert_ne!(wf_a, canonical_workflow_hash(&mutated_manifest, &wasm));
    assert_ne!(
        lock_a,
        canonical_dependency_lock_hash(&mutated_manifest, &wasm)
    );
}

#[test]
fn trust_binding_propagates_canonical_tuple_and_rejects_tampered_lock_hash() {
    let state = test_state();
    let wasm = tiny_plugin();
    let manifest = test_manifest();
    let expected_wf = canonical_workflow_hash(&manifest, &wasm);
    let explicit_lock = format!("sha256:{}", "AB".repeat(32));
    let normalized_lock = format!("sha256:{}", "ab".repeat(32));
    let custom_policy = "sparkflow.policy.v2".to_owned();

    let reg = dispatch_request(
        HostRequest::Register {
            plugin_id: "demo".to_owned(),
            wasm: wasm.clone(),
            manifest: manifest.clone(),
            expected_workflow_hash: None,
            dependency_lock_hash: Some(explicit_lock),
            policy_version: Some(custom_policy.clone()),
            declared_effect: None,
        },
        &state,
    );
    assert!(matches!(reg, HostReply::Registered));

    let binding = {
        let guard = state.lock().expect("lock");
        let plugin = guard.plugins.get("demo").expect("registered plugin");
        build_trust_binding(plugin, "demo.run", Some("https://api.example.test/v1"))
            .expect("trust binding")
    };
    assert_eq!(binding.workflow_hash, expected_wf);
    assert_eq!(binding.dependency_lock_hash, normalized_lock);
    assert_eq!(binding.signer, "test-signer");
    assert_eq!(binding.policy_version, custom_policy);
    assert_eq!(
        binding.capability.parameters,
        serde_json::json!({"value": "string"})
    );
    assert_eq!(
        binding.scope,
        ResourceScope::exact(["https://api.example.test/v1"]).expect("scope")
    );

    let mk_req = |request_id: &str| ExecutionRequest {
        request_id: request_id.to_owned(),
        capability: "demo.run".to_owned(),
        parameters: vec![("value".to_owned(), "hello".to_owned())],
        cancel_token: None,
    };
    let invoke_irreversible = |request_id: &str,
                               grant_id: Option<&str>,
                               resource: &str,
                               lock: Option<String>,
                               policy: Option<String>| {
        dispatch_request(
            HostRequest::Invoke {
                plugin_id: "demo".to_owned(),
                request: mk_req(request_id),
                grant_id: grant_id.map(str::to_owned),
                effect: CoreEffectClass::Irreversible,
                sensitive: false,
                batch: false,
                cross_boundary_write: false,
                resource: Some(resource.to_owned()),
                expected_workflow_hash: None,
                dependency_lock_hash: lock,
                policy_version: policy,
                approved_grants: Vec::new(),
            },
            &state,
        )
    };

    // Without a grant, irreversible invoke requires confirmation.
    let denied_without_grant = invoke_irreversible(
        "req-no-grant",
        None,
        "https://api.example.test/v1",
        Some(normalized_lock.clone()),
        Some(custom_policy.clone()),
    );
    assert!(matches!(
        denied_without_grant,
        HostReply::Error { ref message } if message.contains("RequiresConfirmation")
    ));

    // Install a real ScopedTrust grant bound to the canonical trust tuple.
    {
        let mut guard = state.lock().expect("lock");
        guard
            .brokers
            .get_mut("demo")
            .expect("broker")
            .grant_scoped_trust("trust-valid", binding.clone())
            .expect("grant valid trust binding");

        // Also install a stale grant bound to a different dependency_lock_hash.
        let mut stale_binding = binding.clone();
        stale_binding.dependency_lock_hash = format!("sha256:{}", "cd".repeat(32));
        guard
            .brokers
            .get_mut("demo")
            .expect("broker")
            .grant_scoped_trust("trust-stale-lock", stale_binding)
            .expect("grant stale lock binding");
    }

    // Matching trust tuple succeeds.
    let allowed = invoke_irreversible(
        "req-ok",
        Some("trust-valid"),
        "https://api.example.test/v1",
        Some(normalized_lock.clone()),
        Some(custom_policy.clone()),
    );
    assert!(matches!(allowed, HostReply::Invoke { .. }));

    // Tampered request dependency_lock_hash is rejected immediately.
    let tampered_lock = invoke_irreversible(
        "req-tampered-lock",
        Some("trust-valid"),
        "https://api.example.test/v1",
        Some(format!("sha256:{}", "ff".repeat(32))),
        Some(custom_policy.clone()),
    );
    assert!(matches!(
        tampered_lock,
        HostReply::Error { ref message } if message.contains("dependency_lock_hash mismatch")
    ));

    // Stale ScopedTrust grant (lock hash differs from registered plugin) fails BindingMismatch.
    let stale_grant = invoke_irreversible(
        "req-stale-grant",
        Some("trust-stale-lock"),
        "https://api.example.test/v1",
        None,
        None,
    );
    assert!(matches!(
        stale_grant,
        HostReply::Error { ref message } if message.contains("BindingMismatch")
    ));

    // Mismatched resource scope fails BindingMismatch.
    let wrong_resource = invoke_irreversible(
        "req-wrong-scope",
        Some("trust-valid"),
        "https://api.example.test/v2",
        None,
        None,
    );
    assert!(matches!(
        wrong_resource,
        HostReply::Error { ref message } if message.contains("BindingMismatch")
    ));

    // Invalid traversal/wildcard resource scope is rejected.
    for bad_resource in ["", "*", "/tmp/../secret", "https://api.example.test/*"] {
        let reply = invoke_irreversible(
            "req-bad-scope",
            Some("trust-valid"),
            bad_resource,
            None,
            None,
        );
        assert!(
            matches!(reply, HostReply::Error { .. }),
            "accepted invalid resource {bad_resource:?}"
        );
    }

    // Mismatched or "local" policy version is rejected.
    for bad_policy in ["local", "sparkflow.policy.v999"] {
        let reply = invoke_irreversible(
            "req-bad-policy",
            Some("trust-valid"),
            "https://api.example.test/v1",
            None,
            Some(bad_policy.to_owned()),
        );
        assert!(
            matches!(reply, HostReply::Error { .. }),
            "accepted bad policy {bad_policy:?}"
        );
    }
}

#[test]
fn register_rejects_empty_signer_and_malformed_trust_metadata() {
    let state = test_state();
    let wasm = tiny_plugin();

    for bad_signer in ["", "   ", " test-signer", "test-signer\n"] {
        let mut manifest = test_manifest();
        manifest.signer = bad_signer.to_owned();
        assert!(validate_manifest_metadata(&manifest).is_err());
        let reply = dispatch_request(reg_req("demo", wasm.clone(), manifest), &state);
        assert!(
            matches!(reply, HostReply::Error { .. }),
            "accepted bad signer {bad_signer:?}"
        );
    }

    for bad_spec in ["", "  ", "string\0", " string "] {
        let mut manifest = test_manifest();
        manifest.capabilities[0].parameters = vec![("value".to_owned(), bad_spec.to_owned())];
        assert!(validate_manifest_metadata(&manifest).is_err());
    }

    let reg_meta = |lock: Option<String>, policy: Option<String>| {
        dispatch_request(
            HostRequest::Register {
                plugin_id: "demo".to_owned(),
                wasm: wasm.clone(),
                manifest: test_manifest(),
                expected_workflow_hash: None,
                dependency_lock_hash: lock,
                policy_version: policy,
                declared_effect: None,
            },
            &state,
        )
    };
    for bad_lock in [
        "",
        "   ",
        "local",
        "LOCAL",
        "not-a-hash",
        "sha256:short",
        &format!("sha256:{}", "gg".repeat(32)),
        &format!(" sha256:{}", "ab".repeat(32)),
    ] {
        assert!(
            validate_dependency_lock_hash(bad_lock).is_err(),
            "accepted invalid lock hash {bad_lock:?}"
        );
        assert!(
            matches!(
                reg_meta(Some(bad_lock.to_owned()), None),
                HostReply::Error { .. }
            ),
            "register accepted invalid lock hash {bad_lock:?}"
        );
    }

    for bad_policy in ["", " ", "local", "LOCAL", "policy v1", "policy/v1"] {
        assert!(
            validate_policy_version(bad_policy).is_err(),
            "accepted invalid policy version {bad_policy:?}"
        );
        assert!(
            matches!(
                reg_meta(None, Some(bad_policy.to_owned())),
                HostReply::Error { .. }
            ),
            "register accepted invalid policy version {bad_policy:?}"
        );
    }
}

#[test]
fn strict_120ms_timeout_clamping_is_enforced_everywhere() {
    assert_eq!(
        clamp_query_timeout(Duration::from_secs(30)),
        Duration::from_millis(120)
    );
    assert_eq!(
        clamp_query_timeout(Duration::from_millis(45)),
        Duration::from_millis(45)
    );

    let inflated_base = EngineConfig {
        max_duration: Duration::from_secs(30),
        ..EngineConfig::default()
    };
    let mut inflated_manifest = test_manifest();
    inflated_manifest.quota.max_duration_ms = 5_000;
    let clamped = quota_engine_config(&inflated_base, &inflated_manifest).expect("clamped config");
    assert_eq!(clamped.max_duration, Duration::from_millis(120));

    let mut short_manifest = test_manifest();
    short_manifest.quota.max_duration_ms = 35;
    let short_cfg = quota_engine_config(&inflated_base, &short_manifest).expect("short config");
    assert_eq!(short_cfg.max_duration, Duration::from_millis(35));

    let mut zero_manifest = test_manifest();
    zero_manifest.quota.max_duration_ms = 0;
    assert!(quota_engine_config(&inflated_base, &zero_manifest).is_err());

    assert_eq!(
        effective_query_timeout(&clamped, Some(10_000)).expect("clamped request"),
        Duration::from_millis(120)
    );
    assert_eq!(
        effective_query_timeout(&short_cfg, Some(100)).expect("capped by manifest"),
        Duration::from_millis(35)
    );
    assert_eq!(
        effective_query_timeout(&clamped, Some(20)).expect("shorter request"),
        Duration::from_millis(20)
    );
    assert!(effective_query_timeout(&clamped, Some(0)).is_err());

    // Execute a pure zero-capability spinning guest with a 10s requested timeout
    // and verify it is bounded well below 10s by the hard 120ms/fuel cap.
    let state = test_state();
    let mut spin_manifest = test_manifest();
    spin_manifest.id = "spinner".to_owned();
    spin_manifest.capabilities.clear();
    let reg = dispatch_request(reg_req("spinner", spinning_plugin(), spin_manifest), &state);
    assert!(matches!(reg, HostReply::Registered));
    let started = Instant::now();
    let reply = dispatch_request(
        HostRequest::Query {
            plugin_id: "spinner".to_owned(),
            request: QueryRequest {
                sequence: 1,
                text: "spin".to_owned(),
                limit: 1,
            },
            timeout_ms: Some(10_000),
        },
        &state,
    );
    let elapsed = started.elapsed();
    assert!(matches!(reply, HostReply::Error { .. }));
    assert!(
        elapsed < Duration::from_secs(2),
        "spinning plugin ran too long: {elapsed:?}"
    );
}

#[test]
fn windows_pipe_name_validation_enforces_local_pipe_namespace() {
    for valid in [
        r"\\.\pipe\sparkflow-wasm-host",
        r"\\.\pipe\sparkflow-wasm-host-1234",
        r"\\.\pipe\sparkflow.wasm_host-v1",
    ] {
        assert_eq!(
            validate_windows_pipe_name(Path::new(valid)).expect("valid pipe"),
            valid
        );
    }

    let overlong = format!(r"\\.\pipe\{}", "a".repeat(250));
    for invalid in [
        "",
        "sparkflow-wasm-host",
        "/tmp/host.sock",
        r"C:\temp\host.sock",
        r"\\.\pipe\",
        r"\\remote-server\pipe\sparkflow",
        r"\\?\pipe\sparkflow",
        r"\\.\pipe\sub\name",
        r"\\.\pipe\..\escape",
        r"\\.\pipe\foo..bar",
        r"\\.\pipe\.hidden",
        r"\\.\pipe\trailing.",
        r"\\.\pipe\wild*",
        r"\\.\pipe\wild?",
        r"\\.\pipe\has space",
        r"\\.\pipe\slash/bad",
        r"\\.\pipe\colon:bad",
        overlong.as_str(),
    ] {
        assert!(
            matches!(
                validate_windows_pipe_name(Path::new(invalid)),
                Err(HostError::UnsafeSocketPath)
            ),
            "accepted unsafe pipe name: {invalid:?}"
        );
    }
}

#[cfg(any(unix, windows))]
fn assert_authenticated_roundtrip_and_trust(path: &Path) {
    let (token, validator) = SessionToken::generate_with_expiry(u64::MAX).expect("token");
    let inflated_engine = WasmEngine::new(EngineConfig {
        max_duration: Duration::from_secs(10),
        ..EngineConfig::default()
    })
    .expect("engine");
    let server = WasmHostServer::with_engine(path, validator, inflated_engine).expect("server");
    let handle = server.start().expect("start");

    let mut client = WasmHostClient::connect(path, &token).expect("connect");
    client.ping().expect("ping");
    let wasm = tiny_plugin();
    let manifest = test_manifest();
    let expected_wf = canonical_workflow_hash(&manifest, &wasm);
    let wrong_wf = format!("sha256:{}", "11".repeat(32));
    assert!(
        client
            .register_with_trust("demo", wasm.clone(), manifest.clone(), wrong_wf.clone())
            .is_err(),
        "mismatched expected_workflow_hash register was accepted"
    );
    client
        .register_with_trust("demo", wasm.clone(), manifest.clone(), expected_wf.clone())
        .expect("register with expected_workflow_hash");

    // Non-pure plugin (`demo` declares `demo.run`) MUST fail closed on Query (`P1-1`).
    let query_req = || QueryRequest {
        sequence: 0,
        text: "answer".to_owned(),
        limit: 4,
    };
    assert!(
        client.query("demo", query_req()).is_err(),
        "non-pure capability-bearing plugin must be denied on Query"
    );
    // Pure zero-capability plugin succeeds on Query.
    let mut pure_manifest = manifest.clone();
    pure_manifest.id = "demo-pure".to_owned();
    pure_manifest.capabilities.clear();
    client
        .register("demo-pure", wasm.clone(), pure_manifest)
        .expect("register pure query plugin");
    let mut items = None;
    let mut last_err = None;
    for _ in 0..3 {
        match client.query_with_timeout("demo-pure", query_req(), Duration::from_secs(5)) {
            Ok(found) => {
                items = Some(found);
                break;
            }
            Err(HostError::Io(ref e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                last_err = Some(format!("{e}"));
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("pure query: {err:?}"),
        }
    }
    let items = items.unwrap_or_else(|| panic!("pure query timed out: {last_err:?}"));
    assert_eq!((items.len(), items[0].score), (1, 42.0));

    let demo_exec = ExecutionRequest {
        request_id: "r1".to_owned(),
        capability: "demo.run".to_owned(),
        parameters: vec![("value".to_owned(), "hello guest".to_owned())],
        cancel_token: None,
    };
    assert!(
        client.invoke("demo", demo_exec.clone()).is_err(),
        "ungranted non-pure invoke must fail closed"
    );
    let invoke_grant = sign_test_grant(
        &token,
        "live-invoke-grant",
        &wasm,
        &manifest,
        &expected_wf,
        &demo_exec,
        "plugin://demo/demo.run",
    );
    let events = client
        .invoke_with_authorization(
            "demo",
            demo_exec,
            CapabilityAuthorization {
                grant_id: Some("live-invoke-grant".to_owned()),
                approved_grants: vec![invoke_grant],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("invoke with valid signed grant");
    assert!(matches!(
        events.last(),
        Some(ExecutionEvent::Completed(true))
    ));
    assert!(events.iter().any(|event| match event {
        ExecutionEvent::Output(value) => value.contains("hello guest"),
        _ => false,
    }));

    // Verify canonical TrustBinding propagation and ScopedTrust enforcement over live IPC.
    let binding = server
        .plugin_trust_binding("demo", "demo.run", Some("plugin://demo/demo.run"))
        .expect("binding");
    assert_eq!(
        binding.workflow_hash,
        canonical_workflow_hash(&manifest, &wasm)
    );
    assert_eq!(
        binding.dependency_lock_hash,
        canonical_dependency_lock_hash(&manifest, &wasm)
    );
    assert_eq!(binding.policy_version, DEFAULT_POLICY_VERSION);
    server
        .grant_scoped_trust("demo", "live-trust", binding)
        .expect("grant scoped trust");

    let irreversible_ok = client.invoke_with_authorization(
        "demo",
        ExecutionRequest {
            request_id: "r-trust-ok".to_owned(),
            capability: "demo.run".to_owned(),
            parameters: vec![("value".to_owned(), "trusted".to_owned())],
            cancel_token: None,
        },
        CapabilityAuthorization {
            grant_id: Some("live-trust".to_owned()),
            effect: CoreEffectClass::Irreversible,
            resource: Some("plugin://demo/demo.run".to_owned()),
            expected_workflow_hash: Some(expected_wf),
            dependency_lock_hash: Some(canonical_dependency_lock_hash(&manifest, &wasm)),
            policy_version: Some(DEFAULT_POLICY_VERSION.to_owned()),
            ..CapabilityAuthorization::default()
        },
    );
    assert!(irreversible_ok.is_ok(), "scoped trust invoke failed");

    let tampered_wf = client.invoke_with_authorization(
        "demo",
        ExecutionRequest {
            request_id: "r-trust-bad-wf".to_owned(),
            capability: "demo.run".to_owned(),
            parameters: vec![("value".to_owned(), "tampered-wf".to_owned())],
            cancel_token: None,
        },
        CapabilityAuthorization {
            grant_id: Some("live-trust".to_owned()),
            effect: CoreEffectClass::Irreversible,
            resource: Some("plugin://demo/demo.run".to_owned()),
            expected_workflow_hash: Some(wrong_wf),
            dependency_lock_hash: Some(canonical_dependency_lock_hash(&manifest, &wasm)),
            policy_version: Some(DEFAULT_POLICY_VERSION.to_owned()),
            ..CapabilityAuthorization::default()
        },
    );
    assert!(
        tampered_wf.is_err(),
        "tampered expected_workflow_hash was accepted"
    );

    let tampered_lock = client.invoke_with_authorization(
        "demo",
        ExecutionRequest {
            request_id: "r-trust-bad".to_owned(),
            capability: "demo.run".to_owned(),
            parameters: vec![("value".to_owned(), "tampered".to_owned())],
            cancel_token: None,
        },
        CapabilityAuthorization {
            grant_id: Some("live-trust".to_owned()),
            effect: CoreEffectClass::Irreversible,
            resource: Some("plugin://demo/demo.run".to_owned()),
            dependency_lock_hash: Some(format!("sha256:{}", "99".repeat(32))),
            policy_version: Some(DEFAULT_POLICY_VERSION.to_owned()),
            ..CapabilityAuthorization::default()
        },
    );
    assert!(
        tampered_lock.is_err(),
        "tampered dependency_lock_hash was accepted"
    );

    let missing_parameter = client.invoke(
        "demo",
        ExecutionRequest {
            request_id: "r-missing".to_owned(),
            capability: "demo.run".to_owned(),
            parameters: Vec::new(),
            cancel_token: None,
        },
    );
    assert!(
        missing_parameter.is_err(),
        "missing claim parameter was accepted"
    );

    let old_session = client.session_id.clone();
    client.stream = None;
    client.ping().expect("session reconnect");

    let mut replay_stream = connect_stream(path).expect("replay connect");
    replay_stream
        .set_timeouts(Some(HANDSHAKE_TIMEOUT), Some(HANDSHAKE_TIMEOUT))
        .expect("timeout");
    write_json_frame(
        &mut replay_stream,
        &Handshake::Hello {
            token: Vec::new(),
            session_id: old_session,
        },
        DEFAULT_MAX_FRAME_BYTES,
    )
    .expect("write replay");
    let reply: HandshakeReply =
        read_json_frame(&mut replay_stream, DEFAULT_MAX_FRAME_BYTES).expect("read replay");
    assert!(matches!(reply, HandshakeReply::Rejected { .. }));
    drop(replay_stream);
    drop(client);
    handle.stop();
}

#[cfg(unix)]
#[test]
fn authenticated_uds_executes_real_wasm_and_reconnects() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("host.sock");
    assert_authenticated_roundtrip_and_trust(&path);
}

#[test]
fn pure_zero_capability_invoke_executes_and_capability_bearing_pure_spoof_fails_closed() {
    let state = test_state();
    let wasm = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/plugins/wasm-unit-converter/plugin.wasm"),
    )
    .expect("starter wasm");
    let lock_hash =
        "sha256:e07ba5f257339dbf5b14532eee9540b139184b87cdead7b9a674110bea90d01e".to_owned();
    let mut pure_manifest = test_manifest();
    pure_manifest.id = "starter.wasm-unit-converter".to_owned();
    pure_manifest.capabilities.clear();
    let reg = dispatch_request(
        HostRequest::Register {
            plugin_id: pure_manifest.id.clone(),
            wasm: wasm.clone(),
            manifest: pure_manifest.clone(),
            expected_workflow_hash: None,
            dependency_lock_hash: Some(lock_hash.clone()),
            policy_version: Some("sparkflow.wasm-host.policy.v1".to_owned()),
            declared_effect: None,
        },
        &state,
    );
    assert!(matches!(reg, HostReply::Registered));

    let invoke_ok = dispatch_request(
        HostRequest::Invoke {
            plugin_id: pure_manifest.id.clone(),
            request: ExecutionRequest {
                request_id: "pure-1".to_owned(),
                capability: "pure.compute".to_owned(),
                parameters: vec![("query".to_owned(), "100 km".to_owned())],
                cancel_token: None,
            },
            grant_id: None,
            effect: CoreEffectClass::Pure,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            resource: Some("plugin://starter.wasm-unit-converter/pure.compute".to_owned()),
            expected_workflow_hash: None,
            dependency_lock_hash: Some(lock_hash.clone()),
            policy_version: Some("sparkflow.wasm-host.policy.v1".to_owned()),
            approved_grants: Vec::new(),
        },
        &state,
    );
    match invoke_ok {
        HostReply::Invoke { events } => {
            assert!(
                events.iter().any(|e| matches!(e, ExecutionEvent::Output(msg) if msg.contains("Pure WASM unit converter executed inside sandbox"))),
                "expected sandbox execute output event, got {events:?}"
            );
        }
        other => panic!("expected HostReply::Invoke, got {other:?}"),
    }

    // Mismatched dependency_lock_hash must still fail closed even for pure.compute.
    let bad_lock = dispatch_request(
        HostRequest::Invoke {
            plugin_id: pure_manifest.id.clone(),
            request: ExecutionRequest {
                request_id: "pure-2".to_owned(),
                capability: "pure.compute".to_owned(),
                parameters: Vec::new(),
                cancel_token: None,
            },
            grant_id: None,
            effect: CoreEffectClass::Pure,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            resource: None,
            expected_workflow_hash: None,
            dependency_lock_hash: Some(format!("sha256:{}", "00".repeat(32))),
            policy_version: Some("sparkflow.wasm-host.policy.v1".to_owned()),
            approved_grants: Vec::new(),
        },
        &state,
    );
    assert!(matches!(bad_lock, HostReply::Error { message } if message.contains("mismatch")));

    // Capability-bearing plugin MUST NOT spoof CoreEffectClass::Pure!
    let mut cap_manifest = test_manifest();
    cap_manifest.id = "cap.plugin".to_owned();
    let reg2 = dispatch_request(
        reg_req(&cap_manifest.id, wasm, cap_manifest.clone()),
        &state,
    );
    assert!(matches!(reg2, HostReply::Registered));
    let spoof = dispatch_request(
        HostRequest::Invoke {
            plugin_id: cap_manifest.id,
            request: ExecutionRequest {
                request_id: "spoof-1".to_owned(),
                capability: "pure.compute".to_owned(),
                parameters: Vec::new(),
                cancel_token: None,
            },
            grant_id: None,
            effect: CoreEffectClass::Pure,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            resource: None,
            expected_workflow_hash: None,
            dependency_lock_hash: None,
            policy_version: None,
            approved_grants: Vec::new(),
        },
        &state,
    );
    assert!(matches!(spoof, HostReply::Error { message } if message.contains("pure effect")));
}

#[cfg(unix)]
#[test]
fn invalid_token_is_rejected_without_stopping_server() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("host.sock");
    let (_token, validator) = SessionToken::generate_with_expiry(u64::MAX).expect("token");
    let server = WasmHostServer::new(&path, validator).expect("server");
    let handle = server.start().expect("start");
    let bad = "00".repeat(32);
    assert!(WasmHostClient::connect(&path, &bad).is_err());
    handle.stop();
}

#[cfg(windows)]
fn unique_test_pipe_path(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!(
        r"\\.\pipe\sparkflow-wasm-host-test-{label}-{}-{seq}",
        std::process::id()
    ))
}

#[cfg(windows)]
#[test]
fn authenticated_named_pipe_executes_real_wasm_and_reconnects() {
    let pipe_path = unique_test_pipe_path("roundtrip");
    assert_authenticated_roundtrip_and_trust(&pipe_path);
}

#[cfg(windows)]
#[test]
fn invalid_token_over_named_pipe_is_rejected_without_stopping_server() {
    let pipe_path = unique_test_pipe_path("invalid-token");
    let (token, validator) = SessionToken::generate_with_expiry(u64::MAX).expect("token");
    let server = WasmHostServer::new(&pipe_path, validator).expect("server");
    let handle = server.start().expect("start");
    let bad = "00".repeat(32);
    assert!(WasmHostClient::connect(&pipe_path, &bad).is_err());
    // Server must still accept a valid client after rejecting a probe.
    let mut client = WasmHostClient::connect(&pipe_path, &token).expect("valid connect");
    client.ping().expect("ping after rejected probe");
    drop(client);
    handle.stop();
}

#[test]
fn validate_workflow_hash_normalizes_and_rejects_malformed_values() {
    let upper_hex = "AB".repeat(32);
    let lower_prefixed = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        validate_workflow_hash(&format!("sha256:{upper_hex}")).expect("prefixed upper"),
        lower_prefixed
    );
    assert_eq!(
        validate_workflow_hash(&upper_hex).expect("raw upper"),
        lower_prefixed
    );

    let prefixed_ws = format!(" sha256:{}", "ab".repeat(32));
    let non_hex = format!("sha256:{}", "gg".repeat(32));
    let upper_prefix = format!("SHA256:{}", "ab".repeat(32));
    for bad in [
        "",
        "   ",
        "local",
        "LOCAL",
        "none",
        "unknown",
        "sha256:short",
        &non_hex,
        &prefixed_ws,
        &upper_prefix,
    ] {
        assert!(
            validate_workflow_hash(bad).is_err(),
            "accepted malformed expected_workflow_hash {bad:?}"
        );
    }
}

#[test]
fn register_and_invoke_enforce_expected_workflow_hash_and_audit_denials() {
    let state = test_state();
    let wasm = tiny_plugin();
    let manifest = test_manifest();
    let actual_wf = canonical_workflow_hash(&manifest, &wasm);
    let wrong_wf = format!("sha256:{}", "de".repeat(32));

    // 1. Register with mismatched expected_workflow_hash fails closed, does NOT register, and audits.
    let reg_mismatch = dispatch_request(
        HostRequest::Register {
            plugin_id: "demo".to_owned(),
            wasm: wasm.clone(),
            manifest: manifest.clone(),
            expected_workflow_hash: Some(wrong_wf.clone()),
            dependency_lock_hash: None,
            policy_version: None,
            declared_effect: None,
        },
        &state,
    );
    assert!(matches!(
        reg_mismatch,
        HostReply::Error { ref message } if message == "workflow_hash mismatch"
    ));
    {
        let guard = state.lock().expect("lock");
        assert!(
            !guard.plugins.contains_key("demo"),
            "mismatched plugin must not be inserted into state.plugins"
        );
        assert!(
            !guard.brokers.contains_key("demo"),
            "mismatched plugin must not be inserted into state.brokers"
        );
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.register.denied"))
            .expect("query register denied audit");
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].payload["plugin_id"], "demo");
        assert_eq!(denied[0].payload["expected_workflow_hash"], wrong_wf);
        assert_eq!(denied[0].payload["actual_workflow_hash"], actual_wf);
        guard.audit.verify_chain().expect("audit chain intact");
    }

    // 2. Register with matching expected_workflow_hash (raw uppercase 64-hex normalized) succeeds.
    let raw_upper_wf = actual_wf
        .strip_prefix("sha256:")
        .expect("prefixed")
        .to_ascii_uppercase();
    let reg_ok = dispatch_request(
        HostRequest::Register {
            plugin_id: "demo".to_owned(),
            wasm: wasm.clone(),
            manifest: manifest.clone(),
            expected_workflow_hash: Some(raw_upper_wf.clone()),
            dependency_lock_hash: None,
            policy_version: None,
            declared_effect: None,
        },
        &state,
    );
    assert!(matches!(reg_ok, HostReply::Registered));
    assert!(state.lock().expect("lock").plugins.contains_key("demo"));

    let session_secret = "ab".repeat(32);
    state.lock().expect("lock").session_token =
        Some(RedactedSessionSecret::new(session_secret.clone()));
    let mk_invoke =
        |id: &str, value: &str, wf: String, grants: Vec<ApprovedGrantToken>| HostRequest::Invoke {
            plugin_id: "demo".to_owned(),
            request: ExecutionRequest {
                request_id: id.to_owned(),
                capability: "demo.run".to_owned(),
                parameters: vec![("value".to_owned(), value.to_owned())],
                cancel_token: None,
            },
            grant_id: None,
            effect: CoreEffectClass::Reversible,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            resource: None,
            expected_workflow_hash: Some(wf),
            dependency_lock_hash: None,
            policy_version: None,
            approved_grants: grants,
        };

    // 3a. Ungranted Reversible invoke fails closed even when expected_workflow_hash matches.
    let invoke_no_grant = dispatch_request(
        mk_invoke("wf-no-grant", "matched", actual_wf.clone(), Vec::new()),
        &state,
    );
    assert!(matches!(
        invoke_no_grant,
        HostReply::Error { ref message } if message.contains("PolicyDenied")
    ));

    // 3b. Invoke with matching expected_workflow_hash and signed ApprovedGrantToken succeeds.
    let ok_req = ExecutionRequest {
        request_id: "wf-ok".to_owned(),
        capability: "demo.run".to_owned(),
        parameters: vec![("value".to_owned(), "matched".to_owned())],
        cancel_token: None,
    };
    let ok_grant = sign_test_grant(
        &session_secret,
        "wf-ok-grant",
        &wasm,
        &manifest,
        &actual_wf,
        &ok_req,
        "plugin://demo/demo.run",
    );
    let invoke_ok = dispatch_request(
        mk_invoke("wf-ok", "matched", actual_wf.clone(), vec![ok_grant]),
        &state,
    );
    assert!(matches!(invoke_ok, HostReply::Invoke { .. }));

    // 4. Invoke with mismatched expected_workflow_hash fails closed and writes wasm.invoke.denied.
    let invoke_mismatch = dispatch_request(
        mk_invoke("wf-bad", "tampered", wrong_wf.clone(), Vec::new()),
        &state,
    );
    assert!(matches!(
        invoke_mismatch,
        HostReply::Error { ref message } if message == "workflow_hash mismatch"
    ));
    {
        let guard = state.lock().expect("lock");
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke.denied"))
            .expect("query invoke denied audit");
        assert_eq!(denied.len(), 2);
        assert_eq!(denied[1].payload["plugin_id"], "demo");
        assert_eq!(denied[1].payload["expected_workflow_hash"], wrong_wf);
        assert_eq!(denied[1].payload["actual_workflow_hash"], actual_wf);
        guard.audit.verify_chain().expect("audit chain intact");
    }

    // 5. Wire JSON without expected_workflow_hash remains backwards compatible.
    let legacy_json = serde_json::json!({
        "Register": {
            "plugin_id": "demo",
            "wasm": [0, 97, 115, 109],
            "manifest": manifest,
        }
    });
    let parsed: HostRequest = serde_json::from_value(legacy_json).expect("legacy register json");
    assert!(matches!(
        parsed,
        HostRequest::Register {
            expected_workflow_hash: None,
            ..
        }
    ));
}
