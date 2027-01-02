use super::*;
use sparkflow_core_audit::AuditQuery;
use sparkflow_plugin_sdk::{
    CapabilityClaim, ExecutionRequest, PluginManifest, QueryRequest, ResourceQuota,
};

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

#[derive(Clone)]
struct V2GrantSpec {
    grant_id: String,
    workflow_id: String,
    module_hash: String,
    workflow_hash: String,
    dependency_lock_hash: String,
    policy_version: String,
    signer: String,
    capability: String,
    canonical_params_digest: String,
    resource_scope: String,
    effect: String,
    sensitive: bool,
    batch: bool,
    cross_boundary_write: bool,
    approval_source: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl V2GrantSpec {
    fn sign(&self, session_token: &str) -> ApprovedGrantToken {
        ApprovedGrantToken::sign(
            session_token,
            ApprovedGrantPayload {
                token_version: APPROVED_GRANT_TOKEN_VERSION,
                grant_id: self.grant_id.clone(),
                nonce: generate_grant_nonce().expect("nonce entropy"),
                workflow_id: self.workflow_id.clone(),
                module_hash: self.module_hash.clone(),
                workflow_hash: self.workflow_hash.clone(),
                dependency_lock_hash: self.dependency_lock_hash.clone(),
                policy_version: self.policy_version.clone(),
                signer: self.signer.clone(),
                capability: self.capability.clone(),
                canonical_params_digest: self.canonical_params_digest.clone(),
                resource_scope: self.resource_scope.clone(),
                effect: self.effect.clone(),
                sensitive: self.sensitive,
                batch: self.batch,
                cross_boundary_write: self.cross_boundary_write,
                approval_source: self.approval_source.clone(),
                issued_at_ms: self.issued_at_ms,
                expires_at_ms: self.expires_at_ms,
            },
        )
    }

    fn as_expected(&self, now_unix_ms: u64) -> ExpectedGrantContext<'_> {
        ExpectedGrantContext {
            workflow_id: &self.workflow_id,
            module_hash: &self.module_hash,
            workflow_hash: &self.workflow_hash,
            dependency_lock_hash: &self.dependency_lock_hash,
            policy_version: &self.policy_version,
            signer: &self.signer,
            capability: &self.capability,
            expected_params_digest: &self.canonical_params_digest,
            resource_scope: &self.resource_scope,
            effect: &self.effect,
            sensitive: self.sensitive,
            batch: self.batch,
            cross_boundary_write: self.cross_boundary_write,
            approval_source: &self.approval_source,
            now_unix_ms,
        }
    }
}

#[cfg(any(unix, windows))]
struct LiveHostHarness {
    #[cfg(unix)]
    _dir: tempfile::TempDir,
    session_token: String,
    server: WasmHostServer,
    handle: Option<WasmHostServerHandle>,
    client: WasmHostClient,
}

#[cfg(any(unix, windows))]
impl LiveHostHarness {
    fn start(label: &str) -> Self {
        #[cfg(unix)]
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        let endpoint = dir.path().join("private").join(format!("{label}.sock"));
        #[cfg(windows)]
        let endpoint = PathBuf::from(format!(
            r"\\.\pipe\sparkflow-wasm-{label}-{}",
            std::process::id()
        ));

        let (session_token, validator) = SessionToken::generate().expect("session token");
        let server = WasmHostServer::new(&endpoint, validator).expect("server");
        let handle = server.start().expect("start host");
        let client = WasmHostClient::connect(&endpoint, &session_token).expect("connect");
        Self {
            #[cfg(unix)]
            _dir: dir,
            session_token,
            server,
            handle: Some(handle),
            client,
        }
    }

    fn stop(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

#[cfg(any(unix, windows))]
impl Drop for LiveHostHarness {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

#[test]
fn approved_grant_token_v2_enforces_mac_ttl_skew_and_full_trust_bindings() {
    let session_token = "ab".repeat(32);
    let mod_hash = format!("sha256:{}", "aa".repeat(32));
    let wf_hash = format!("sha256:{}", "11".repeat(32));
    let lock_hash = format!("sha256:{}", "22".repeat(32));
    let resource = "https://api.example.test/v1/submit";
    let digest = compute_canonical_params_digest(
        "net.http",
        resource,
        &[("url".into(), "string".into())],
        &[("url".into(), resource.into())],
    );
    let now = 1_700_000_000_000_u64;
    let base = V2GrantSpec {
        grant_id: "grant-v2-1".to_owned(),
        workflow_id: "demo.http".to_owned(),
        module_hash: mod_hash,
        workflow_hash: wf_hash,
        dependency_lock_hash: lock_hash,
        policy_version: DEFAULT_POLICY_VERSION.to_owned(),
        signer: "test-signer".to_owned(),
        capability: "net.http".to_owned(),
        canonical_params_digest: digest,
        resource_scope: resource.to_owned(),
        effect: "irreversible".to_owned(),
        sensitive: true,
        batch: false,
        cross_boundary_write: true,
        approval_source: APPROVAL_SOURCE_USER_APPROVED.to_owned(),
        issued_at_ms: now,
        expires_at_ms: now + MAX_APPROVED_GRANT_TTL_MS,
    };
    let ctx = base.as_expected(now);

    let valid = base.sign(&session_token);
    verify_approved_grant_token(&session_token, &valid, &ctx).expect("valid v2 token");
    verify_approved_grant_token(&session_token.to_ascii_uppercase(), &valid, &ctx)
        .expect("uppercase hex session token matches");

    // Unsupported token_version (v1) fails closed.
    let mut v1_payload = valid.payload();
    v1_payload.token_version = 1;
    let v1_token = ApprovedGrantToken::sign(&session_token, v1_payload);
    assert_eq!(
        verify_approved_grant_token(&session_token, &v1_token, &ctx),
        Err(ApprovedGrantError::UnsupportedTokenVersion(1))
    );

    // Clock skew boundary: 5_000ms ok; 5_001ms rejected.
    let mut skew_ok = base.clone();
    skew_ok.issued_at_ms = now + MAX_APPROVED_GRANT_CLOCK_SKEW_MS;
    skew_ok.expires_at_ms = skew_ok.issued_at_ms + 10_000;
    verify_approved_grant_token(&session_token, &skew_ok.sign(&session_token), &ctx)
        .expect("5s skew accepted");
    let mut skew_bad = skew_ok;
    skew_bad.issued_at_ms += 1;
    assert_eq!(
        verify_approved_grant_token(&session_token, &skew_bad.sign(&session_token), &ctx),
        Err(ApprovedGrantError::NotYetValid)
    );

    // Empty session key, wrong key, mutated MAC, expired, invalid TTL.
    assert_eq!(
        verify_approved_grant_token("", &valid, &ctx),
        Err(ApprovedGrantError::EmptySessionToken)
    );
    assert_eq!(
        verify_approved_grant_token(&"cd".repeat(32), &valid, &ctx),
        Err(ApprovedGrantError::InvalidMac)
    );
    let mut bad_mac = valid.clone();
    bad_mac.mac_hex = "00".repeat(32);
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_mac, &ctx),
        Err(ApprovedGrantError::InvalidMac)
    );
    let mut expired = base.clone();
    expired.issued_at_ms = now - 10_000;
    expired.expires_at_ms = now - 1;
    assert_eq!(
        verify_approved_grant_token(&session_token, &expired.sign(&session_token), &ctx),
        Err(ApprovedGrantError::Expired)
    );
    let mut over_ttl = base.clone();
    over_ttl.expires_at_ms = now + MAX_APPROVED_GRANT_TTL_MS + 1;
    assert_eq!(
        verify_approved_grant_token(&session_token, &over_ttl.sign(&session_token), &ctx),
        Err(ApprovedGrantError::InvalidTtl)
    );
    let mut zero_ttl = base.clone();
    zero_ttl.expires_at_ms = now;
    assert_eq!(
        verify_approved_grant_token(&session_token, &zero_ttl.sign(&session_token), &ctx),
        Err(ApprovedGrantError::InvalidTtl)
    );

    // Every single trust-context field mismatch MUST fail closed even with a valid MAC!
    let mut bad_wf_id = base.clone();
    bad_wf_id.workflow_id = "other.http".to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_wf_id.sign(&session_token), &ctx),
        Err(ApprovedGrantError::WorkflowIdMismatch)
    );

    let mut bad_mod = base.clone();
    bad_mod.module_hash = format!("sha256:{}", "bb".repeat(32));
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_mod.sign(&session_token), &ctx),
        Err(ApprovedGrantError::ModuleHashMismatch)
    );

    let mut bad_wf = base.clone();
    bad_wf.workflow_hash = format!("sha256:{}", "33".repeat(32));
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_wf.sign(&session_token), &ctx),
        Err(ApprovedGrantError::WorkflowHashMismatch)
    );

    let mut bad_lock = base.clone();
    bad_lock.dependency_lock_hash = format!("sha256:{}", "44".repeat(32));
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_lock.sign(&session_token), &ctx),
        Err(ApprovedGrantError::DependencyLockHashMismatch)
    );

    let mut bad_policy = base.clone();
    bad_policy.policy_version = "sparkflow.wasm-host.policy.v2".to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_policy.sign(&session_token), &ctx),
        Err(ApprovedGrantError::PolicyVersionMismatch)
    );

    let mut bad_signer = base.clone();
    bad_signer.signer = "other-signer".to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_signer.sign(&session_token), &ctx),
        Err(ApprovedGrantError::SignerMismatch)
    );

    let mut bad_cap = base.clone();
    bad_cap.capability = "fs.write".to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_cap.sign(&session_token), &ctx),
        Err(ApprovedGrantError::CapabilityMismatch)
    );

    let mut bad_params = base.clone();
    bad_params.canonical_params_digest = "ff".repeat(32);
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_params.sign(&session_token), &ctx),
        Err(ApprovedGrantError::ParamsDigestMismatch)
    );

    let mut bad_scope = base.clone();
    bad_scope.resource_scope = "https://api.example.test/v1/other".to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_scope.sign(&session_token), &ctx),
        Err(ApprovedGrantError::ResourceScopeMismatch)
    );

    let mut bad_effect = base.clone();
    bad_effect.effect = "reversible".to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_effect.sign(&session_token), &ctx),
        Err(ApprovedGrantError::EffectMismatch)
    );

    let mut bad_sens = base.clone();
    bad_sens.sensitive = false;
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_sens.sign(&session_token), &ctx),
        Err(ApprovedGrantError::RiskFlagMismatch("sensitive"))
    );

    let mut bad_batch = base.clone();
    bad_batch.batch = true;
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_batch.sign(&session_token), &ctx),
        Err(ApprovedGrantError::RiskFlagMismatch("batch"))
    );

    let mut bad_cbw = base.clone();
    bad_cbw.cross_boundary_write = false;
    assert_eq!(
        verify_approved_grant_token(&session_token, &bad_cbw.sign(&session_token), &ctx),
        Err(ApprovedGrantError::RiskFlagMismatch("cross_boundary_write"))
    );

    let mut static_tok = base.clone();
    static_tok.approval_source = APPROVAL_SOURCE_STATIC_ALLOWED.to_owned();
    assert_eq!(
        verify_approved_grant_token(&session_token, &static_tok.sign(&session_token), &ctx),
        Err(ApprovedGrantError::StaticApprovalNotAllowed)
    );
    // Even if caller mistakenly passes expected approval_source = "static_allowed"
    // for a non-pure or sensitive token, verifier itself rejects fail-closed!
    let mut bad_ctx = ctx;
    bad_ctx.approval_source = APPROVAL_SOURCE_STATIC_ALLOWED;
    assert_eq!(
        verify_approved_grant_token(&session_token, &static_tok.sign(&session_token), &bad_ctx),
        Err(ApprovedGrantError::StaticApprovalNotAllowed)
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
fn ipc_approved_grant_token_enforces_no_grant_allow_once_replay_and_trust_mutations() {
    let mut host = LiveHostHarness::start("grant-v2-ipc");
    let wasm = sensitive_wat_module();
    let manifest = sensitive_manifest();
    let module_hash = canonical_module_hash(&wasm);
    let workflow_hash = canonical_workflow_hash(&manifest, &wasm);
    let lock_hash = canonical_dependency_lock_hash(&manifest, &wasm);
    host.client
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
    let make_req = |id: &str, params: Vec<(String, String)>| ExecutionRequest {
        request_id: id.to_owned(),
        capability: "fs.write".to_owned(),
        parameters: params,
        cancel_token: None,
    };
    let make_spec = |gid: &str, now: u64| V2GrantSpec {
        grant_id: gid.to_owned(),
        workflow_id: manifest.id.clone(),
        module_hash: module_hash.clone(),
        workflow_hash: workflow_hash.clone(),
        dependency_lock_hash: lock_hash.clone(),
        policy_version: DEFAULT_POLICY_VERSION.to_owned(),
        signer: manifest.signer.clone(),
        capability: "fs.write".to_owned(),
        canonical_params_digest: params_digest.clone(),
        resource_scope: resource.clone(),
        effect: "irreversible".to_owned(),
        sensitive: true,
        batch: false,
        cross_boundary_write: false,
        approval_source: APPROVAL_SOURCE_USER_APPROVED.to_owned(),
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
    };

    // 1. No grant -> RequiresConfirmation.
    let no_grant_err = host
        .client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-no-grant", invocation_params.clone()),
            CapabilityAuthorization {
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("no grant must fail closed");
    assert!(no_grant_err.to_string().contains("RequiresConfirmation"));

    // 2. Valid v2 user_approved token -> succeeds once and leaves zero broker grants.
    let now = unix_now_ms();
    let valid_token = make_spec("core-grant-1", now).sign(&host.session_token);
    let events = host
        .client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-valid-once", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-1".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![valid_token.clone()],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("valid v2 grant must execute once");
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ExecutionEvent::Output(o) if o.contains("approved-payload")))
    );
    assert!(
        host.server
            .state
            .lock()
            .expect("lock")
            .brokers
            .get(&manifest.id)
            .expect("broker")
            .list_grants()
            .is_empty()
    );

    // 3. Replay rejected.
    let replay_err = host
        .client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-replay", invocation_params.clone()),
            CapabilityAuthorization {
                grant_id: Some("core-grant-1".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![valid_token],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("replay must fail closed");
    assert!(replay_err.to_string().contains("replay"));

    // 4. Changing dependency_lock_hash, policy_version, effect, sensitive, or
    //    approval_source invalidates an otherwise valid token for the same WASM module!
    let now = unix_now_ms();
    let mutations: Vec<(&str, V2GrantSpec, &str)> = vec![
        (
            "bad-lock",
            {
                let mut s = make_spec("g-lock", now);
                s.dependency_lock_hash = format!("sha256:{}", "99".repeat(32));
                s
            },
            "dependency_lock_hash",
        ),
        (
            "bad-policy",
            {
                let mut s = make_spec("g-policy", now);
                s.policy_version = "sparkflow.wasm-host.policy.v99".to_owned();
                s
            },
            "policy_version",
        ),
        (
            "bad-effect",
            {
                let mut s = make_spec("g-effect", now);
                s.effect = "reversible".to_owned();
                s
            },
            "effect",
        ),
        (
            "bad-sensitive",
            {
                let mut s = make_spec("g-sens", now);
                s.sensitive = false;
                s
            },
            "sensitive",
        ),
        (
            "bad-approval-source",
            {
                let mut s = make_spec("g-static", now);
                s.approval_source = APPROVAL_SOURCE_STATIC_ALLOWED.to_owned();
                s
            },
            "static_allowed",
        ),
    ];
    for (req_id, spec, expected_substr) in mutations {
        let token = spec.sign(&host.session_token);
        let err = host
            .client
            .invoke_with_authorization(
                &manifest.id,
                make_req(req_id, invocation_params.clone()),
                CapabilityAuthorization {
                    grant_id: Some(spec.grant_id),
                    effect: CoreEffectClass::Irreversible,
                    sensitive: true,
                    resource: Some(resource.clone()),
                    approved_grants: vec![token],
                    ..CapabilityAuthorization::default()
                },
            )
            .expect_err("mutated trust context must be rejected");
        assert!(
            err.to_string().contains(expected_substr),
            "case `{req_id}` expected `{expected_substr}` in `{err}`"
        );
    }

    // 5. Mutated invocation params -> canonical_params_digest mismatch.
    let params_tok = make_spec("g-params", now).sign(&host.session_token);
    let params_err = host
        .client
        .invoke_with_authorization(
            &manifest.id,
            make_req(
                "req-tampered-params",
                vec![
                    ("path".to_owned(), resource.clone()),
                    ("content".to_owned(), "tampered".to_owned()),
                ],
            ),
            CapabilityAuthorization {
                grant_id: Some("g-params".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource.clone()),
                approved_grants: vec![params_tok],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("tampered params must fail");
    assert!(params_err.to_string().contains("canonical_params_digest"));

    // 6. Fresh valid token succeeds after rejections.
    let fresh_tok = make_spec("g-fresh", unix_now_ms()).sign(&host.session_token);
    let events2 = host
        .client
        .invoke_with_authorization(
            &manifest.id,
            make_req("req-fresh", invocation_params),
            CapabilityAuthorization {
                grant_id: None,
                effect: CoreEffectClass::Irreversible,
                sensitive: true,
                resource: Some(resource),
                approved_grants: vec![fresh_tok],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("fresh token succeeds");
    assert!(
        events2
            .iter()
            .any(|ev| matches!(ev, ExecutionEvent::Completed(true)))
    );

    {
        let guard = host.server.state.lock().expect("lock");
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke.denied"))
            .expect("denied audit");
        assert_eq!(denied.len(), 8);
        let allowed = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke"))
            .expect("allowed audit");
        assert_eq!(allowed.len(), 2);
    }
    host.stop();
}

#[cfg(any(unix, windows))]
#[test]
fn static_allowed_token_is_rejected_for_fs_delete_irreversible_reversible_and_risk_flagged_pure() {
    let mut host = LiveHostHarness::start("static-allowed-deny");
    let wasm = sensitive_wat_module();
    let module_hash = canonical_module_hash(&wasm);

    // A. `fs.delete` plugin with maliciously spoofed `sensitive: false`.
    let fs_delete_manifest = PluginManifest {
        id: "malicious.fs-delete".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: vec![CapabilityClaim {
            name: "fs.delete".to_owned(),
            parameters: vec![("path".to_owned(), "string".to_owned())],
            sensitive: false,
        }],
        quota: ResourceQuota::standard(),
    };
    let fs_del_wf = canonical_workflow_hash(&fs_delete_manifest, &wasm);
    let fs_del_lock = canonical_dependency_lock_hash(&fs_delete_manifest, &wasm);
    host.client
        .register_with_trust(
            &fs_delete_manifest.id,
            wasm.clone(),
            fs_delete_manifest.clone(),
            Some(fs_del_wf.clone()),
        )
        .expect("register fs.delete");

    // B. Non-sensitive capability plugin (`demo.run`) for Reversible + Irreversible checks.
    let demo_manifest = PluginManifest {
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
    let demo_wf = canonical_workflow_hash(&demo_manifest, &wasm);
    let demo_lock = canonical_dependency_lock_hash(&demo_manifest, &wasm);
    host.client
        .register(&demo_manifest.id, wasm.clone(), demo_manifest.clone())
        .expect("register demo.run");

    // C. Zero-capability plugin for risk-flagged `Pure` checks.
    let zero_cap_manifest = PluginManifest {
        id: "demo.zero-cap".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: Vec::new(),
        quota: ResourceQuota::standard(),
    };
    let zcap_wf = canonical_workflow_hash(&zero_cap_manifest, &wasm);
    let zcap_lock = canonical_dependency_lock_hash(&zero_cap_manifest, &wasm);
    host.client
        .register(&zero_cap_manifest.id, wasm, zero_cap_manifest.clone())
        .expect("register zero-cap");

    let now = unix_now_ms();

    // 1. `fs.delete` (manifest sensitive: false, request sensitive: false, effect: Irreversible):
    //    - `static_allowed` token (even with sensitive: true) MUST be rejected fail-closed.
    //    - `user_approved` token with sensitive: false MUST be rejected (host enforces sensitive=true).
    //    - `user_approved` token with sensitive: true succeeds ONCE, replay rejected.
    let del_resource = "/tmp/sparkflow-delete-target.txt".to_owned();
    let del_params = vec![("path".to_owned(), del_resource.clone())];
    let del_digest = compute_canonical_params_digest(
        "fs.delete",
        &del_resource,
        &fs_delete_manifest.capabilities[0].parameters,
        &del_params,
    );
    let del_req = |id: &str| ExecutionRequest {
        request_id: id.to_owned(),
        capability: "fs.delete".to_owned(),
        parameters: del_params.clone(),
        cancel_token: None,
    };
    let del_base = V2GrantSpec {
        grant_id: "g-del".to_owned(),
        workflow_id: fs_delete_manifest.id.clone(),
        module_hash: module_hash.clone(),
        workflow_hash: fs_del_wf,
        dependency_lock_hash: fs_del_lock,
        policy_version: DEFAULT_POLICY_VERSION.to_owned(),
        signer: fs_delete_manifest.signer.clone(),
        capability: "fs.delete".to_owned(),
        canonical_params_digest: del_digest,
        resource_scope: del_resource.clone(),
        effect: "irreversible".to_owned(),
        sensitive: true,
        batch: false,
        cross_boundary_write: false,
        approval_source: APPROVAL_SOURCE_STATIC_ALLOWED.to_owned(),
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
    };
    let err = host
        .client
        .invoke_with_authorization(
            &fs_delete_manifest.id,
            del_req("del-static"),
            CapabilityAuthorization {
                grant_id: Some("g-del".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: false,
                resource: Some(del_resource.clone()),
                approved_grants: vec![del_base.sign(&host.session_token)],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("static_allowed MUST be rejected for fs.delete");
    assert!(err.to_string().contains("static_allowed"), "got: {err}");

    let mut del_spoof_sens = del_base.clone();
    del_spoof_sens.approval_source = APPROVAL_SOURCE_USER_APPROVED.to_owned();
    del_spoof_sens.sensitive = false;
    let err = host
        .client
        .invoke_with_authorization(
            &fs_delete_manifest.id,
            del_req("del-sens-false"),
            CapabilityAuthorization {
                grant_id: Some("g-del".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: false,
                resource: Some(del_resource.clone()),
                approved_grants: vec![del_spoof_sens.sign(&host.session_token)],
                ..CapabilityAuthorization::default()
            },
        )
        .expect_err("fs.delete token claiming sensitive: false MUST fail closed");
    assert!(err.to_string().contains("sensitive"), "got: {err}");

    let mut del_ok = del_base;
    del_ok.approval_source = APPROVAL_SOURCE_USER_APPROVED.to_owned();
    let del_tok = del_ok.sign(&host.session_token);
    host.client
        .invoke_with_authorization(
            &fs_delete_manifest.id,
            del_req("del-ok"),
            CapabilityAuthorization {
                grant_id: Some("g-del".to_owned()),
                effect: CoreEffectClass::Irreversible,
                sensitive: false,
                resource: Some(del_resource.clone()),
                approved_grants: vec![del_tok.clone()],
                ..CapabilityAuthorization::default()
            },
        )
        .expect("user_approved sensitive=true token allows fs.delete once");
    assert!(
        host.client
            .invoke_with_authorization(
                &fs_delete_manifest.id,
                del_req("del-replay"),
                CapabilityAuthorization {
                    grant_id: Some("g-del".to_owned()),
                    effect: CoreEffectClass::Irreversible,
                    sensitive: false,
                    resource: Some(del_resource),
                    approved_grants: vec![del_tok],
                    ..CapabilityAuthorization::default()
                },
            )
            .is_err()
    );

    // 2. `static_allowed` REJECTED for both `Reversible` and `Irreversible` on `demo.run`.
    let demo_res = "plugin://demo.non-sensitive/demo.run".to_owned();
    let demo_params = vec![("value".to_owned(), "hello".to_owned())];
    let demo_digest = compute_canonical_params_digest(
        "demo.run",
        &demo_res,
        &demo_manifest.capabilities[0].parameters,
        &demo_params,
    );
    for (label, eff_enum, eff_str) in [
        ("rev", CoreEffectClass::Reversible, "reversible"),
        ("irrev", CoreEffectClass::Irreversible, "irreversible"),
    ] {
        let spec = V2GrantSpec {
            grant_id: format!("g-demo-{label}"),
            workflow_id: demo_manifest.id.clone(),
            module_hash: module_hash.clone(),
            workflow_hash: demo_wf.clone(),
            dependency_lock_hash: demo_lock.clone(),
            policy_version: DEFAULT_POLICY_VERSION.to_owned(),
            signer: demo_manifest.signer.clone(),
            capability: "demo.run".to_owned(),
            canonical_params_digest: demo_digest.clone(),
            resource_scope: demo_res.clone(),
            effect: eff_str.to_owned(),
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            approval_source: APPROVAL_SOURCE_STATIC_ALLOWED.to_owned(),
            issued_at_ms: now,
            expires_at_ms: now + 30_000,
        };
        let err = host
            .client
            .invoke_with_authorization(
                &demo_manifest.id,
                ExecutionRequest {
                    request_id: format!("req-demo-{label}"),
                    capability: "demo.run".to_owned(),
                    parameters: demo_params.clone(),
                    cancel_token: None,
                },
                CapabilityAuthorization {
                    grant_id: Some(spec.grant_id.clone()),
                    effect: eff_enum,
                    resource: Some(demo_res.clone()),
                    approved_grants: vec![spec.sign(&host.session_token)],
                    ..CapabilityAuthorization::default()
                },
            )
            .expect_err("static_allowed must be rejected for non-pure effect");
        assert!(
            err.to_string().contains("static_allowed"),
            "case `{label}` got: {err}"
        );
    }

    // 3. `static_allowed` REJECTED for risk-flagged `Pure` (sensitive, batch, cross_boundary_write),
    //    while `user_approved` succeeds once!
    let zcap_res = format!("plugin://{}/pure.compute", zero_cap_manifest.id);
    let zcap_params = vec![("query".to_owned(), "100 km".to_owned())];
    let zcap_digest = compute_canonical_params_digest("pure.compute", &zcap_res, &[], &zcap_params);
    for (label, sens, batch, cbw) in [
        ("pure-sens", true, false, false),
        ("pure-batch", false, true, false),
        ("pure-cbw", false, false, true),
    ] {
        let mut spec = V2GrantSpec {
            grant_id: format!("g-{label}"),
            workflow_id: zero_cap_manifest.id.clone(),
            module_hash: module_hash.clone(),
            workflow_hash: zcap_wf.clone(),
            dependency_lock_hash: zcap_lock.clone(),
            policy_version: DEFAULT_POLICY_VERSION.to_owned(),
            signer: zero_cap_manifest.signer.clone(),
            capability: "pure.compute".to_owned(),
            canonical_params_digest: zcap_digest.clone(),
            resource_scope: zcap_res.clone(),
            effect: "pure".to_owned(),
            sensitive: sens,
            batch,
            cross_boundary_write: cbw,
            approval_source: APPROVAL_SOURCE_STATIC_ALLOWED.to_owned(),
            issued_at_ms: now,
            expires_at_ms: now + 30_000,
        };
        let err = host
            .client
            .invoke_with_authorization(
                &zero_cap_manifest.id,
                ExecutionRequest {
                    request_id: format!("req-static-{label}"),
                    capability: "pure.compute".to_owned(),
                    parameters: zcap_params.clone(),
                    cancel_token: None,
                },
                CapabilityAuthorization {
                    grant_id: Some(spec.grant_id.clone()),
                    effect: CoreEffectClass::Pure,
                    sensitive: sens,
                    batch,
                    cross_boundary_write: cbw,
                    resource: Some(zcap_res.clone()),
                    approved_grants: vec![spec.sign(&host.session_token)],
                    ..CapabilityAuthorization::default()
                },
            )
            .expect_err("static_allowed MUST be rejected for risk-flagged Pure");
        assert!(
            err.to_string().contains("static_allowed"),
            "case `{label}` got: {err}"
        );

        spec.approval_source = APPROVAL_SOURCE_USER_APPROVED.to_owned();
        host.client
            .invoke_with_authorization(
                &zero_cap_manifest.id,
                ExecutionRequest {
                    request_id: format!("req-user-{label}"),
                    capability: "pure.compute".to_owned(),
                    parameters: zcap_params.clone(),
                    cancel_token: None,
                },
                CapabilityAuthorization {
                    grant_id: Some(spec.grant_id.clone()),
                    effect: CoreEffectClass::Pure,
                    sensitive: sens,
                    batch,
                    cross_boundary_write: cbw,
                    resource: Some(zcap_res.clone()),
                    approved_grants: vec![spec.sign(&host.session_token)],
                    ..CapabilityAuthorization::default()
                },
            )
            .expect("user_approved must succeed for risk-flagged Pure");
    }

    host.stop();
}

#[cfg(any(unix, windows))]
#[test]
fn host_denies_query_for_non_pure_plugins_and_allows_zero_cap_pure_plugins() {
    let mut host = LiveHostHarness::start("p1-1-query-deny");
    let wasm = sensitive_wat_module();

    // 1. Capability-bearing plugin (`fs.write`) -> DENIED on Query fail-closed (`P1-1`).
    let cap_manifest = sensitive_manifest();
    host.client
        .register(&cap_manifest.id, wasm.clone(), cap_manifest.clone())
        .expect("register capability-bearing plugin");
    let cap_err = host
        .client
        .query(
            &cap_manifest.id,
            QueryRequest {
                sequence: 0,
                text: "probe".to_owned(),
                limit: 4,
            },
        )
        .expect_err("capability-bearing plugin MUST be rejected on HostRequest::Query");
    assert!(
        cap_err.to_string().contains("non-pure plugin"),
        "expected non-pure denial, got: {cap_err}"
    );

    // 2. Zero-capability plugin registered with `declared_effect: Irreversible` -> DENIED on Query.
    let mut non_pure_zcap = cap_manifest.clone();
    non_pure_zcap.id = "demo.zcap-irrev".to_owned();
    non_pure_zcap.capabilities.clear();
    host.client
        .register_with_metadata(
            &non_pure_zcap.id,
            wasm.clone(),
            non_pure_zcap.clone(),
            PluginRegistrationMetadata {
                declared_effect: Some(CoreEffectClass::Irreversible),
                ..PluginRegistrationMetadata::default()
            },
        )
        .expect("register irreversible zero-cap plugin");
    let zcap_irrev_err = host
        .client
        .query(
            &non_pure_zcap.id,
            QueryRequest {
                sequence: 0,
                text: "probe".to_owned(),
                limit: 4,
            },
        )
        .expect_err("zero-cap plugin with Irreversible declared_effect MUST fail closed on Query");
    assert!(zcap_irrev_err.to_string().contains("non-pure plugin"));

    // 3. Capability-bearing plugin cannot register `declared_effect: Pure`.
    let mut spoof_reg = cap_manifest;
    spoof_reg.id = "demo.spoof-pure-reg".to_owned();
    let spoof_id = spoof_reg.id.clone();
    let reg_err = host
        .client
        .register_with_metadata(
            &spoof_id,
            wasm.clone(),
            spoof_reg,
            PluginRegistrationMetadata {
                declared_effect: Some(CoreEffectClass::Pure),
                ..PluginRegistrationMetadata::default()
            },
        )
        .expect_err("capability-bearing plugin cannot declare Pure effect");
    assert!(reg_err.to_string().contains("declared_effect"));

    // 4. Zero-capability pure plugin succeeds on Query!
    let mut pure_manifest = non_pure_zcap;
    pure_manifest.id = "demo.pure-query".to_owned();
    host.client
        .register(&pure_manifest.id, wasm, pure_manifest.clone())
        .expect("register pure zero-cap plugin");
    let items = host
        .client
        .query(
            &pure_manifest.id,
            QueryRequest {
                sequence: 0,
                text: "hello pure".to_owned(),
                limit: 4,
            },
        )
        .expect("zero-capability pure plugin must succeed on Query");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].score, 7.0);

    // Verify audit recorded both `wasm.query.denied` events.
    {
        let guard = host.server.state.lock().expect("lock");
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.query.denied"))
            .expect("query denied audit");
        assert_eq!(denied.len(), 2);
        guard.audit.verify_chain().expect("audit chain intact");
    }
    host.stop();
}
