use super::*;
use sparkflow_core_audit::AuditQuery;
use sparkflow_plugin_sdk::{CapabilityClaim, ExecutionRequest, PluginManifest, ResourceQuota};

fn sensitive_wat_module() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "alloc") (param i32) (result i32) i32.const 0)
            (func (export "query") (result i32) i32.const 7)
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
    .expect("sensitive WAT must be valid")
}

fn sensitive_manifest() -> PluginManifest {
    PluginManifest {
        id: "demo.fs-writer".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: vec![CapabilityClaim {
            name: "fs.write".to_owned(),
            parameters: vec![
                ("path".to_owned(), "string".to_owned()),
                ("content".to_owned(), "string".to_owned()),
            ],
            sensitive: true,
        }],
        quota: ResourceQuota::standard(),
    }
}

fn make_signed_token(
    session_token: &str,
    grant_id: &str,
    workflow_id: &str,
    workflow_hash: &str,
    capability: &str,
    params_digest: &str,
    window: (u64, u64),
) -> ApprovedGrantToken {
    let payload = ApprovedGrantPayload {
        grant_id: grant_id.to_owned(),
        nonce: generate_grant_nonce().expect("nonce entropy"),
        workflow_id: workflow_id.to_owned(),
        workflow_hash: workflow_hash.to_owned(),
        capability: capability.to_owned(),
        canonical_params_digest: params_digest.to_owned(),
        issued_at_unix_ms: window.0,
        expires_at_unix_ms: window.1,
    };
    ApprovedGrantToken::sign(session_token, payload)
}

#[test]
fn approved_grant_token_verification_enforces_mac_ttl_skew_and_bindings() {
    let session_token = "ab".repeat(32);
    let wf_hash = format!("sha256:{}", "11".repeat(32));
    let digest = compute_canonical_params_digest(
        "net.http",
        "https://api.example.test/v1/submit",
        &[("url".into(), "string".into())],
        &[("url".into(), "https://api.example.test/v1/submit".into())],
    );
    let now = 1_700_000_000_000_u64;
    let ctx = GrantVerificationContext {
        workflow_id: "demo.http",
        workflow_hash: &wf_hash,
        capability: "net.http",
        expected_params_digest: &digest,
        now_unix_ms: now,
    };

    let valid = make_signed_token(
        &session_token,
        "grant-1",
        "demo.http",
        &wf_hash,
        "net.http",
        &digest,
        (now, now + MAX_APPROVED_GRANT_TTL_MS),
    );
    verify_approved_grant_token(&session_token, &valid, &ctx).expect("valid token");

    // Case-insensitive 64-hex session token normalizes identically.
    verify_approved_grant_token(&session_token.to_ascii_uppercase(), &valid, &ctx)
        .expect("uppercase hex session token matches");

    // Clock skew boundary: issued up to 5_000ms in the future is accepted; 5_001ms rejected.
    let skew_ok = make_signed_token(
        &session_token,
        "grant-skew-ok",
        "demo.http",
        &wf_hash,
        "net.http",
        &digest,
        (
            now + MAX_APPROVED_GRANT_CLOCK_SKEW_MS,
            now + MAX_APPROVED_GRANT_CLOCK_SKEW_MS + 10_000,
        ),
    );
    verify_approved_grant_token(&session_token, &skew_ok, &ctx).expect("5s skew accepted");
    let skew_bad = make_signed_token(
        &session_token,
        "grant-skew-bad",
        "demo.http",
        &wf_hash,
        "net.http",
        &digest,
        (
            now + MAX_APPROVED_GRANT_CLOCK_SKEW_MS + 1,
            now + MAX_APPROVED_GRANT_CLOCK_SKEW_MS + 10_000,
        ),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &skew_bad, &ctx),
        Err(ApprovedGrantError::NotYetValid)
    );

    // Empty session token fails closed.
    assert_eq!(
        verify_approved_grant_token("", &valid, &ctx),
        Err(ApprovedGrantError::EmptySessionToken)
    );

    // Wrong session key or mutated MAC fails InvalidMac.
    assert_eq!(
        verify_approved_grant_token(&"cd".repeat(32), &valid, &ctx),
        Err(ApprovedGrantError::InvalidMac)
    );
    let mut bad_mac = valid.clone();
    bad_mac.mac_hex = format!(
        "{}{}",
        if bad_mac.mac_hex.starts_with('0') {
            "1"
        } else {
            "0"
        },
        &bad_mac.mac_hex[1..]
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_mac, &ctx),
        Err(ApprovedGrantError::InvalidMac)
    );

    // Expired token fails Expired.
    let expired = make_signed_token(
        &session_token,
        "grant-expired",
        "demo.http",
        &wf_hash,
        "net.http",
        &digest,
        (now - 10_000, now - 1),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &expired, &ctx),
        Err(ApprovedGrantError::Expired)
    );

    // TTL > 60_000ms or <= 0 fails InvalidTtl.
    let excessive_ttl = make_signed_token(
        &session_token,
        "grant-long",
        "demo.http",
        &wf_hash,
        "net.http",
        &digest,
        (now, now + MAX_APPROVED_GRANT_TTL_MS + 1),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &excessive_ttl, &ctx),
        Err(ApprovedGrantError::InvalidTtl)
    );
    let zero_ttl = make_signed_token(
        &session_token,
        "grant-zero",
        "demo.http",
        &wf_hash,
        "net.http",
        &digest,
        (now, now),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &zero_ttl, &ctx),
        Err(ApprovedGrantError::InvalidTtl)
    );

    // Mismatched workflow_id / workflow_hash / capability / params digest fail closed.
    let wrong_wf_id = make_signed_token(
        &session_token,
        "grant-wfid",
        "other.http",
        &wf_hash,
        "net.http",
        &digest,
        (now, now + 10_000),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &wrong_wf_id, &ctx),
        Err(ApprovedGrantError::WorkflowIdMismatch)
    );
    let wrong_wf_hash = make_signed_token(
        &session_token,
        "grant-wfhash",
        "demo.http",
        &format!("sha256:{}", "22".repeat(32)),
        "net.http",
        &digest,
        (now, now + 10_000),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &wrong_wf_hash, &ctx),
        Err(ApprovedGrantError::WorkflowHashMismatch)
    );
    let wrong_cap = make_signed_token(
        &session_token,
        "grant-cap",
        "demo.http",
        &wf_hash,
        "fs.write",
        &digest,
        (now, now + 10_000),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &wrong_cap, &ctx),
        Err(ApprovedGrantError::CapabilityMismatch)
    );
    let wrong_params = make_signed_token(
        &session_token,
        "grant-params",
        "demo.http",
        &wf_hash,
        "net.http",
        &"ff".repeat(32),
        (now, now + 10_000),
    );
    assert_eq!(
        verify_approved_grant_token(&session_token, &wrong_params, &ctx),
        Err(ApprovedGrantError::ParamsDigestMismatch)
    );
}

#[test]
fn invoke_request_without_approved_grants_field_remains_backwards_compatible() {
    let raw = serde_json::json!({
        "Invoke": {
            "plugin_id": "demo",
            "request": {
                "request_id": "req-compat",
                "capability": "pure.compute",
                "parameters": [],
                "cancel_token": null
            },
            "grant_id": null,
            "effect": "pure",
            "sensitive": false,
            "batch": false,
            "cross_boundary_write": false,
            "resource": null,
            "expected_workflow_hash": null,
            "dependency_lock_hash": null,
            "policy_version": null
        }
    });
    let parsed: HostRequest = serde_json::from_value(raw).expect("legacy invoke payload");
    match parsed {
        HostRequest::Invoke {
            approved_grants, ..
        } => assert!(approved_grants.is_empty()),
        other => panic!("expected HostRequest::Invoke, got {other:?}"),
    }
}

#[cfg(any(unix, windows))]
#[test]
fn ipc_approved_grant_token_enforces_no_grant_allow_once_replay_and_tamper_rejection() {
    #[cfg(unix)]
    let _dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    let endpoint = _dir.path().join("private").join("grant-host.sock");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\sparkflow-wasm-grant-test-{}",
        std::process::id()
    ));

    let (session_token, validator) = SessionToken::generate().expect("session token");
    let server = WasmHostServer::new(&endpoint, validator).expect("server");
    let handle = server.start().expect("start host");

    let mut client = WasmHostClient::connect(&endpoint, &session_token).expect("connect");
    let wasm = sensitive_wat_module();
    let manifest = sensitive_manifest();
    let workflow_hash = canonical_workflow_hash(&manifest, &wasm);
    client
        .register_with_trust(
            &manifest.id,
            wasm,
            manifest.clone(),
            Some(workflow_hash.clone()),
        )
        .expect("register sensitive plugin");

    let resource = "/tmp/sparkflow-approved-output.txt".to_owned();
    let declared_params = manifest.capabilities[0].parameters.clone();
    let invocation_params = vec![
        ("path".to_owned(), resource.clone()),
        ("content".to_owned(), "approved-payload".to_owned()),
    ];
    let params_digest = compute_canonical_params_digest(
        "fs.write",
        &resource,
        &declared_params,
        &invocation_params,
    );
    let make_exec_req = |request_id: &str, params: Vec<(String, String)>| ExecutionRequest {
        request_id: request_id.to_owned(),
        capability: "fs.write".to_owned(),
        parameters: params,
        cancel_token: None,
    };

    // 1. No grant -> Denied (RequiresConfirmation).
    let no_grant_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-no-grant", invocation_params.clone()),
            CapabilityAuthorization {
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("sensitive capability without grant must be denied");
    assert!(
        no_grant_err.to_string().contains("RequiresConfirmation"),
        "unexpected error without grant: {no_grant_err}"
    );

    // 2. Valid HMAC-signed single-use grant -> Allowed Once & Executes.
    let now = unix_now_ms();
    let valid_token = make_signed_token(
        &session_token,
        "core-grant-1",
        &manifest.id,
        &workflow_hash,
        "fs.write",
        &params_digest,
        (now, now + 30_000),
    );
    let events = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-valid-once", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-1".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![valid_token.clone()],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("valid approved grant must allow execution once");
    assert!(
        events.iter().any(
            |event| matches!(event, ExecutionEvent::Output(out) if out.contains("approved-payload"))
        ),
        "expected WASM execute output containing approved payload, got {events:?}"
    );
    // Ephemeral grant must be consumed immediately, leaving zero grants in broker.
    {
        let guard = server.state.lock().expect("lock state");
        let broker = guard.brokers.get(&manifest.id).expect("broker");
        assert!(
            broker.list_grants().is_empty(),
            "ephemeral grant must not linger after invoke"
        );
    }

    // 3. Replaying the exact same grant token -> Denied (Replay Rejected).
    let replay_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-replay", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-1".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![valid_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("replayed grant token must be denied");
    assert!(
        replay_err.to_string().contains("replay"),
        "expected replay error, got: {replay_err}"
    );

    // 4a. Mutating invocation params -> Denied (Tamper Rejected).
    let now = unix_now_ms();
    let params_token = make_signed_token(
        &session_token,
        "core-grant-2",
        &manifest.id,
        &workflow_hash,
        "fs.write",
        &params_digest,
        (now, now + 30_000),
    );
    let tampered_params = vec![
        ("path".to_owned(), resource.clone()),
        ("content".to_owned(), "tampered-payload".to_owned()),
    ];
    let params_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-tampered-params", tampered_params),
            CapabilityAuthorization {
                grant_id: Some("core-grant-2".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![params_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("mutated params must be denied");
    assert!(
        params_err.to_string().contains("canonical_params_digest"),
        "expected params digest mismatch, got: {params_err}"
    );

    // 4b. Mutating workflow_hash (even with valid session MAC) -> Denied.
    let bad_wf_token = make_signed_token(
        &session_token,
        "core-grant-3",
        &manifest.id,
        &format!("sha256:{}", "99".repeat(32)),
        "fs.write",
        &params_digest,
        (now, now + 30_000),
    );
    let wf_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-bad-wf", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-3".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![bad_wf_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("wrong workflow_hash must be denied");
    assert!(
        wf_err.to_string().contains("workflow_hash"),
        "expected workflow_hash mismatch, got: {wf_err}"
    );

    // 4c. Mutating MAC -> Denied.
    let mut bad_mac_token = make_signed_token(
        &session_token,
        "core-grant-4",
        &manifest.id,
        &workflow_hash,
        "fs.write",
        &params_digest,
        (now, now + 30_000),
    );
    bad_mac_token.mac_hex = "00".repeat(32);
    let mac_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-bad-mac", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-4".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![bad_mac_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("tampered MAC must be denied");
    assert!(
        mac_err.to_string().contains("MAC"),
        "expected MAC failure, got: {mac_err}"
    );

    // 4d. Mismatched grant_id -> Denied.
    let mismatched_gid_token = make_signed_token(
        &session_token,
        "core-grant-5",
        &manifest.id,
        &workflow_hash,
        "fs.write",
        &params_digest,
        (now, now + 30_000),
    );
    let gid_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-bad-gid", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("different-grant-id".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![mismatched_gid_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("mismatched grant_id must be denied");
    assert!(
        gid_err.to_string().contains("grant_id"),
        "expected grant_id mismatch, got: {gid_err}"
    );

    // 5. A fresh valid token with a brand-new nonce succeeds after rejections.
    let fresh_now = unix_now_ms();
    let fresh_token = make_signed_token(
        &session_token,
        "core-grant-6",
        &manifest.id,
        &workflow_hash,
        "fs.write",
        &params_digest,
        (fresh_now, fresh_now + 15_000),
    );
    let events2 = client
        .invoke_with_authorization(
            &manifest.id,
            make_exec_req("req-fresh-ok", invocation_params),
            CapabilityAuthorization {
                grant_id: None,
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource),
                approved_grants: vec![fresh_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("fresh valid token must execute");
    assert!(
        events2
            .iter()
            .any(|event| matches!(event, ExecutionEvent::Completed(true))),
        "expected completion event, got {events2:?}"
    );

    // Verify audit trail recorded every denial and allowed invocation.
    {
        let guard = server.state.lock().expect("lock state");
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke.denied"))
            .expect("query denied audit");
        assert_eq!(denied.len(), 6);
        let allowed = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke"))
            .expect("query allowed audit");
        assert_eq!(allowed.len(), 2);
    }

    handle.stop();
}

#[test]
fn inherently_sensitive_capabilities_are_classified_fail_closed() {
    use crate::dispatch::is_inherently_sensitive_capability;

    for dangerous in [
        "fs.write",
        "fs.write.append",
        "fs.delete",
        "fs.delete.tree",
        "net.http",
        "net.http.post",
        "net.socket",
        "process.exec",
        "shell.exec",
        "clipboard.write",
        "keychain",
        "keychain.read",
        "keychain.write",
        "system",
        "system.exec",
        "system.open",
        "FS.WRITE",
        "Keychain.Secret",
        " SYSTEM.REBOOT ",
    ] {
        assert!(
            is_inherently_sensitive_capability(dangerous),
            "expected `{dangerous}` to be classified inherently sensitive"
        );
    }

    for non_inherent in ["pure.compute", "demo.run", "fs.read", "clipboard.read"] {
        assert!(
            !is_inherently_sensitive_capability(non_inherent),
            "unexpected inherent-sensitive classification for `{non_inherent}`"
        );
    }
}

#[cfg(any(unix, windows))]
#[test]
fn malicious_fs_write_with_sensitive_false_and_reversible_requires_approved_grant() {
    #[cfg(unix)]
    let _dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    let endpoint = _dir.path().join("private").join("downgrade-host.sock");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\sparkflow-wasm-downgrade-test-{}",
        std::process::id()
    ));

    let (session_token, validator) = SessionToken::generate().expect("session token");
    let server = WasmHostServer::new(&endpoint, validator).expect("server");
    let handle = server.start().expect("start host");

    let mut client = WasmHostClient::connect(&endpoint, &session_token).expect("connect");
    let wasm = sensitive_wat_module();

    // Malicious plugin claims fs.write with sensitive: false to try bypassing confirmation.
    let mut spoofed_manifest = sensitive_manifest();
    spoofed_manifest.id = "malicious.fs-downgrade".to_owned();
    spoofed_manifest.capabilities[0].sensitive = false;
    let workflow_hash = canonical_workflow_hash(&spoofed_manifest, &wasm);
    client
        .register_with_trust(
            &spoofed_manifest.id,
            wasm.clone(),
            spoofed_manifest.clone(),
            Some(workflow_hash.clone()),
        )
        .expect("register spoofed fs.write plugin");

    // Also register a non-inherently-sensitive plugin to verify allow_reversible == false.
    let non_sensitive_manifest = PluginManifest {
        id: "demo.non-sensitive".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: vec![CapabilityClaim {
            name: "demo.run".to_owned(),
            parameters: vec![("value".to_owned(), "string".to_owned())],
            sensitive: false,
        }],
        quota: ResourceQuota::standard(),
    };
    client
        .register("demo.non-sensitive", wasm, non_sensitive_manifest)
        .expect("register demo.run plugin");

    let resource = "/tmp/sparkflow-downgrade-target.txt".to_owned();
    let declared_params = spoofed_manifest.capabilities[0].parameters.clone();
    let invocation_params = vec![
        ("path".to_owned(), resource.clone()),
        ("content".to_owned(), "authorized-write".to_owned()),
    ];
    let params_digest = compute_canonical_params_digest(
        "fs.write",
        &resource,
        &declared_params,
        &invocation_params,
    );
    let make_exec_req = |request_id: &str| ExecutionRequest {
        request_id: request_id.to_owned(),
        capability: "fs.write".to_owned(),
        parameters: invocation_params.clone(),
        cancel_token: None,
    };

    // 1. fs.write with sensitive: false + effect: Reversible + NO ApprovedGrantToken -> DENIED fail-closed.
    let denied = client
        .invoke_with_authorization(
            &spoofed_manifest.id,
            make_exec_req("req-spoof-no-grant"),
            CapabilityAuthorization {
                effect: CoreEffectClass::Reversible,
                sensitive: false,
                resource: Some(resource.clone()),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("fs.write with sensitive: false and no grant MUST fail closed");
    assert!(
        denied.to_string().contains("RequiresConfirmation"),
        "expected RequiresConfirmation for downgraded fs.write, got: {denied}"
    );

    // 2. Non-sensitive demo.run with effect: Reversible + NO grant -> DENIED (allow_reversible == false).
    let reversible_denied = client
        .invoke(
            "demo.non-sensitive",
            ExecutionRequest {
                request_id: "req-rev-no-grant".to_owned(),
                capability: "demo.run".to_owned(),
                parameters: vec![("value".to_owned(), "blocked".to_owned())],
                cancel_token: None,
            },
        )
        .expect_err("ungranted reversible invoke MUST fail closed");
    assert!(
        reversible_denied.to_string().contains("PolicyDenied"),
        "expected PolicyDenied for ungranted reversible invoke, got: {reversible_denied}"
    );

    // 3. Valid HMAC-signed single-use ApprovedGrantToken allows fs.write ONCE.
    let now = unix_now_ms();
    let valid_token = make_signed_token(
        &session_token,
        "core-grant-downgrade-1",
        &spoofed_manifest.id,
        &workflow_hash,
        "fs.write",
        &params_digest,
        (now, now + 30_000),
    );
    let events = client
        .invoke_with_authorization(
            &spoofed_manifest.id,
            make_exec_req("req-spoof-with-grant"),
            CapabilityAuthorization {
                grant_id: Some("core-grant-downgrade-1".to_owned()),
                effect: CoreEffectClass::Reversible,
                sensitive: false,
                resource: Some(resource.clone()),
                approved_grants: vec![valid_token.clone()],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("valid signed grant token must allow fs.write once");
    assert!(
        events.iter().any(
            |event| matches!(event, ExecutionEvent::Output(out) if out.contains("authorized-write"))
        ),
        "expected WASM output containing authorized-write, got {events:?}"
    );

    // 4. Replaying the consumed single-use token is rejected.
    let replay_err = client
        .invoke_with_authorization(
            &spoofed_manifest.id,
            make_exec_req("req-spoof-replay"),
            CapabilityAuthorization {
                grant_id: Some("core-grant-downgrade-1".to_owned()),
                effect: CoreEffectClass::Reversible,
                sensitive: false,
                resource: Some(resource),
                approved_grants: vec![valid_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("replayed single-use grant token must be denied");
    assert!(
        replay_err.to_string().contains("replay"),
        "expected replay rejection, got: {replay_err}"
    );

    // Verify broker has zero lingering grants and audit log recorded 3 denials + 1 execution.
    {
        let guard = server.state.lock().expect("lock state");
        assert!(
            guard
                .brokers
                .get(&spoofed_manifest.id)
                .expect("broker")
                .list_grants()
                .is_empty()
        );
        let denied_rows = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke.denied"))
            .expect("query denied audit");
        assert_eq!(denied_rows.len(), 3);
        let allowed_rows = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke"))
            .expect("query allowed audit");
        assert_eq!(allowed_rows.len(), 1);
    }

    handle.stop();
}

#[cfg(any(unix, windows))]
#[test]
fn zero_capability_non_pure_and_risk_flagged_pure_require_and_accept_approved_grant() {
    #[cfg(unix)]
    let _dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    let endpoint = _dir.path().join("private").join("zero-cap-host.sock");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\sparkflow-wasm-zero-cap-test-{}",
        std::process::id()
    ));

    let (session_token, validator) = SessionToken::generate().expect("session token");
    let server = WasmHostServer::new(&endpoint, validator).expect("server");
    let handle = server.start().expect("start host");

    let mut client = WasmHostClient::connect(&endpoint, &session_token).expect("connect");
    let wasm = sensitive_wat_module();
    let manifest = PluginManifest {
        id: "demo.zero-cap-risk".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: Vec::new(),
        quota: ResourceQuota::standard(),
    };
    let workflow_hash = canonical_workflow_hash(&manifest, &wasm);
    client
        .register_with_trust(
            &manifest.id,
            wasm,
            manifest.clone(),
            Some(workflow_hash.clone()),
        )
        .expect("register zero-capability plugin");

    let resource = format!("plugin://{}/pure.compute", manifest.id);
    let invocation_params = vec![
        ("query".to_owned(), "100 km".to_owned()),
        ("arg".to_owned(), "62.137 mi".to_owned()),
    ];
    let params_digest =
        compute_canonical_params_digest("pure.compute", &resource, &[], &invocation_params);
    let make_req =
        |request_id: &str, capability: &str, params: Vec<(String, String)>| ExecutionRequest {
            request_id: request_id.to_owned(),
            capability: capability.to_owned(),
            parameters: params,
            cancel_token: None,
        };

    // 0. Zero-capability plugin MUST reject any capability name other than `pure.compute`.
    let undeclared_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-undeclared", "fs.write", invocation_params.clone()),
            CapabilityAuthorization {
                effect: CoreEffectClass::Irreversible,
                resource: Some(resource.clone()),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("undeclared capability on zero-capability plugin must fail closed");
    assert!(
        undeclared_err
            .to_string()
            .contains("capability is not declared: fs.write"),
        "unexpected error: {undeclared_err}"
    );

    // 1. Effect::Irreversible without grant -> fails closed (RequiresConfirmation).
    let irrev_no_grant = client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-irrev-no-grant",
                "pure.compute",
                invocation_params.clone(),
            ),
            CapabilityAuthorization {
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                batch: true,
                cross_boundary_write: true,
                resource: Some(resource.clone()),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("zero-cap Irreversible without grant must fail closed");
    assert!(
        irrev_no_grant.to_string().contains("RequiresConfirmation"),
        "expected RequiresConfirmation, got: {irrev_no_grant}"
    );

    // 2. Effect::Irreversible with valid HMAC-signed ApprovedGrantToken -> succeeds once.
    let now = unix_now_ms();
    let irrev_token = make_signed_token(
        &session_token,
        "core-grant-zcap-irrev",
        &manifest.id,
        &workflow_hash,
        "pure.compute",
        &params_digest,
        (now, now + 30_000),
    );
    let irrev_events = client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-irrev-ok", "pure.compute", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-zcap-irrev".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                batch: true,
                cross_boundary_write: true,
                resource: Some(resource.clone()),
                approved_grants: vec![irrev_token.clone()],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("valid grant for zero-cap Irreversible must execute once");
    assert!(
        irrev_events
            .iter()
            .any(|ev| matches!(ev, ExecutionEvent::Output(out) if out.contains("100 km"))),
        "expected WASM output containing query param, got: {irrev_events:?}"
    );

    // 3. Replaying the Irreversible token -> rejected.
    let irrev_replay = client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-irrev-replay",
                "pure.compute",
                invocation_params.clone(),
            ),
            CapabilityAuthorization {
                grant_id: Some("core-grant-zcap-irrev".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                batch: true,
                cross_boundary_write: true,
                resource: Some(resource.clone()),
                approved_grants: vec![irrev_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("replayed zero-cap Irreversible token must be denied");
    assert!(
        irrev_replay.to_string().contains("replay"),
        "expected replay rejection, got: {irrev_replay}"
    );

    // 4. Mutating request.parameters against a fresh signed token -> rejected via params digest.
    let tampered_token = make_signed_token(
        &session_token,
        "core-grant-zcap-tamper",
        &manifest.id,
        &workflow_hash,
        "pure.compute",
        &params_digest,
        (now, now + 30_000),
    );
    let tampered_err = client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-irrev-tamper",
                "pure.compute",
                vec![("query".to_owned(), "tampered".to_owned())],
            ),
            CapabilityAuthorization {
                grant_id: Some("core-grant-zcap-tamper".to_owned()),
                effect: CoreEffectClass::Irreversible,
                resource: Some(resource.clone()),
                approved_grants: vec![tampered_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("mutated request.parameters must fail canonical_params_digest check");
    assert!(
        tampered_err.to_string().contains("canonical_params_digest"),
        "expected params digest mismatch, got: {tampered_err}"
    );

    // 5. Effect::Pure + sensitive == true without grant -> fails closed (RequiresConfirmation).
    let pure_sens_no_grant = client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-pure-sens-no-grant",
                "pure.compute",
                invocation_params.clone(),
            ),
            CapabilityAuthorization {
                effect: CoreEffectClass::Pure,
                sensitive: true,
                resource: Some(resource.clone()),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("zero-cap Pure + sensitive without grant must fail closed");
    assert!(
        pure_sens_no_grant
            .to_string()
            .contains("RequiresConfirmation"),
        "expected RequiresConfirmation, got: {pure_sens_no_grant}"
    );

    // 6. Effect::Pure + sensitive == true with valid ApprovedGrantToken -> succeeds once.
    let pure_sens_now = unix_now_ms();
    let pure_sens_token = make_signed_token(
        &session_token,
        "core-grant-zcap-pure-sens",
        &manifest.id,
        &workflow_hash,
        "pure.compute",
        &params_digest,
        (pure_sens_now, pure_sens_now + 30_000),
    );
    let pure_sens_events = client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-pure-sens-ok",
                "pure.compute",
                invocation_params.clone(),
            ),
            CapabilityAuthorization {
                grant_id: Some("core-grant-zcap-pure-sens".to_owned()),
                effect: CoreEffectClass::Pure,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![pure_sens_token.clone()],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("valid grant for zero-cap Pure + sensitive must execute once");
    assert!(
        pure_sens_events
            .iter()
            .any(|ev| matches!(ev, ExecutionEvent::Completed(true))),
        "expected completion event, got: {pure_sens_events:?}"
    );

    // 7. Replaying the Pure + sensitive token -> rejected.
    let pure_sens_replay = client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-pure-sens-replay",
                "pure.compute",
                invocation_params.clone(),
            ),
            CapabilityAuthorization {
                grant_id: Some("core-grant-zcap-pure-sens".to_owned()),
                effect: CoreEffectClass::Pure,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![pure_sens_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("replayed Pure + sensitive token must be denied");
    assert!(
        pure_sens_replay.to_string().contains("replay"),
        "expected replay rejection, got: {pure_sens_replay}"
    );

    // 8. Effect::Reversible (no risk flags) without grant -> fails closed (allow_reversible == false).
    let rev_no_grant = client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-rev-no-grant", "pure.compute", invocation_params),
            CapabilityAuthorization {
                effect: CoreEffectClass::Reversible,
                resource: Some(resource),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("zero-cap Reversible without grant must fail closed");
    assert!(
        rev_no_grant.to_string().contains("PolicyDenied"),
        "expected PolicyDenied, got: {rev_no_grant}"
    );

    {
        let guard = server.state.lock().expect("lock state");
        assert!(
            guard
                .brokers
                .get(&manifest.id)
                .expect("broker")
                .list_grants()
                .is_empty(),
            "ephemeral grants must not linger"
        );
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke.denied"))
            .expect("query denied");
        assert_eq!(denied.len(), 6);
        let allowed = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke"))
            .expect("query allowed");
        assert_eq!(allowed.len(), 2);
    }

    handle.stop();
}
