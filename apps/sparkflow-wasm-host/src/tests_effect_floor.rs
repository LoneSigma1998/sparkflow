//! Unit tests for `P1-5` capability floor effect enforcement during
//! `HostRequest::Register` and `HostRequest::Invoke`.

use super::*;
use crate::grant_token::{
    APPROVAL_SOURCE_USER_APPROVED, APPROVED_GRANT_TOKEN_VERSION, ApprovedGrantPayload,
    ApprovedGrantToken, compute_canonical_params_digest, generate_grant_nonce,
};
use crate::helpers::unix_now_ms;
use sparkflow_core_audit::AuditQuery;
use sparkflow_core_capability::EffectClass as CoreEffectClass;
use sparkflow_core_protocol::SessionToken;
use sparkflow_plugin_sdk::{CapabilityClaim, ExecutionEvent, ResourceQuota};
#[cfg(windows)]
use std::path::PathBuf;

fn minimal_wat_module() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (func (export "run") (result i32)
                i32.const 7)
        )"#,
    )
    .expect("valid wat")
}

struct FloorTestHost {
    #[cfg(unix)]
    _dir: tempfile::TempDir,
    server: WasmHostServer,
    handle: Option<WasmHostServerHandle>,
    client: WasmHostClient,
    session_token: String,
}

impl FloorTestHost {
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
        let server = WasmHostServer::new(&endpoint, validator).expect("create wasm host server");
        let handle = server.start().expect("start wasm host server");
        let client = WasmHostClient::connect(&endpoint, &session_token).expect("connect client");
        Self {
            #[cfg(unix)]
            _dir: dir,
            server,
            handle: Some(handle),
            client,
            session_token,
        }
    }

    fn stop(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

impl Drop for FloorTestHost {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

struct GrantRequest<'a> {
    manifest: &'a PluginManifest,
    wasm: &'a [u8],
    capability: &'a str,
    resource: &'a str,
    params: &'a [(String, String)],
    effect: &'a str,
    grant_id: &'a str,
}

fn sign_user_approved_v2_grant(session_token: &str, req: &GrantRequest<'_>) -> ApprovedGrantToken {
    let now = unix_now_ms();
    let declared_params = req
        .manifest
        .capabilities
        .iter()
        .find(|claim| claim.name == req.capability)
        .map(|claim| claim.parameters.as_slice())
        .unwrap_or(&[]);
    let digest =
        compute_canonical_params_digest(req.capability, req.resource, declared_params, req.params);
    ApprovedGrantToken::sign(
        session_token,
        ApprovedGrantPayload {
            token_version: APPROVED_GRANT_TOKEN_VERSION,
            grant_id: req.grant_id.to_owned(),
            workflow_id: req.manifest.id.clone(),
            module_hash: canonical_module_hash(req.wasm),
            workflow_hash: canonical_workflow_hash(req.manifest, req.wasm),
            dependency_lock_hash: canonical_dependency_lock_hash(req.manifest, req.wasm),
            policy_version: DEFAULT_POLICY_VERSION.to_owned(),
            signer: req.manifest.signer.clone(),
            capability: req.capability.to_owned(),
            canonical_params_digest: digest,
            resource_scope: req.resource.to_owned(),
            effect: req.effect.to_owned(),
            sensitive: true,
            batch: false,
            cross_boundary_write: false,
            approval_source: APPROVAL_SOURCE_USER_APPROVED.to_owned(),
            nonce: generate_grant_nonce().expect("nonce"),
            issued_at_ms: now,
            expires_at_ms: now + 30_000,
        },
    )
}

#[test]
fn irreversible_capabilities_reject_downgraded_register_and_invoke_but_allow_valid_irreversible_grant()
 {
    let mut host = FloorTestHost::start("p1-5-effect-floor");
    let wasm = minimal_wat_module();

    let cases = [
        (
            "demo.floor-fs-delete",
            "fs.delete",
            "path",
            "/tmp/sparkflow-floor-delete.txt",
        ),
        (
            "demo.floor-net-http",
            "net.http",
            "url",
            "https://api.example.test/v1/submit",
        ),
        (
            "demo.floor-net-socket",
            "net.socket",
            "endpoint",
            "tcp://10.0.0.2:443",
        ),
    ];

    for (plugin_id, capability, param_name, resource_value) in cases {
        let manifest = PluginManifest {
            id: plugin_id.to_owned(),
            version: "1.0.0".to_owned(),
            signer: "test-signer".to_owned(),
            capabilities: vec![CapabilityClaim {
                name: capability.to_owned(),
                parameters: vec![(param_name.to_owned(), "string".to_owned())],
                sensitive: false,
            }],
            quota: ResourceQuota::standard(),
        };

        // 1. Registering with explicitly downgraded `declared_effect: Reversible` or
        //    `Compensable` MUST fail closed.
        for downgraded in [CoreEffectClass::Reversible, CoreEffectClass::Compensable] {
            let err = host
                .client
                .register_with_metadata(
                    plugin_id,
                    wasm.clone(),
                    manifest.clone(),
                    PluginRegistrationMetadata {
                        declared_effect: Some(downgraded),
                        ..PluginRegistrationMetadata::default()
                    },
                )
                .expect_err("downgraded declared_effect must be rejected on Register");
            assert!(
                err.to_string().contains("capability floor"),
                "expected capability floor rejection for {capability} ({downgraded:?}), got: {err}"
            );
        }

        // 2. Registering with omitted `declared_effect` succeeds and automatically
        //    floors `registered_declared_effect` to `Irreversible`.
        host.client
            .register(plugin_id, wasm.clone(), manifest.clone())
            .expect("omitted declared_effect registers with floored effect");

        {
            let guard = host.server.state.lock().expect("lock");
            let registered = guard.plugins.get(plugin_id).expect("registered plugin");
            assert_eq!(
                registered.declared_effect,
                CoreEffectClass::Irreversible,
                "omitted declared_effect must be floored to Irreversible for {capability}"
            );
        }

        let params = vec![(param_name.to_owned(), resource_value.to_owned())];
        let make_req = |id: &str| ExecutionRequest {
            request_id: id.to_owned(),
            capability: capability.to_owned(),
            parameters: params.clone(),
            cancel_token: None,
        };

        // 3. Invoking with `EffectClass::Reversible` (even with a signed token claiming
        //    reversible) MUST be rejected fail-closed by the capability floor check.
        let downgraded_tok = sign_user_approved_v2_grant(
            &host.session_token,
            &GrantRequest {
                manifest: &manifest,
                wasm: &wasm,
                capability,
                resource: resource_value,
                params: &params,
                effect: "reversible",
                grant_id: "g-downgraded",
            },
        );
        let invoke_err = host
            .client
            .invoke_with_authorization(
                plugin_id,
                make_req("req-rev-downgrade"),
                CapabilityAuthorization {
                    grant_id: Some("g-downgraded".to_owned()),
                    effect: CoreEffectClass::Reversible,
                    sensitive: true,
                    resource: Some(resource_value.to_owned()),
                    approved_grants: vec![downgraded_tok],
                    ..CapabilityAuthorization::default()
                },
            )
            .expect_err("invoking irreversible capability as Reversible MUST fail closed");
        assert!(
            invoke_err.to_string().contains("capability floor"),
            "expected capability floor rejection on Invoke for {capability}, got: {invoke_err}"
        );

        // 4. Invoking with `EffectClass::Irreversible` + valid `UserApproved` v2 HMAC
        //    grant succeeds cleanly.
        let valid_tok = sign_user_approved_v2_grant(
            &host.session_token,
            &GrantRequest {
                manifest: &manifest,
                wasm: &wasm,
                capability,
                resource: resource_value,
                params: &params,
                effect: "irreversible",
                grant_id: "g-valid-irrev",
            },
        );
        let events = host
            .client
            .invoke_with_authorization(
                plugin_id,
                make_req("req-irrev-ok"),
                CapabilityAuthorization {
                    grant_id: Some("g-valid-irrev".to_owned()),
                    effect: CoreEffectClass::Irreversible,
                    sensitive: true,
                    resource: Some(resource_value.to_owned()),
                    approved_grants: vec![valid_tok],
                    ..CapabilityAuthorization::default()
                },
            )
            .expect("Irreversible + valid UserApproved v2 grant must succeed");
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ExecutionEvent::Completed(true))),
            "expected Completed(true) event for {capability}"
        );
    }

    // Verify all 3 downgraded invokes were audited and chain remains intact.
    {
        let guard = host.server.state.lock().expect("lock");
        let denied = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke.denied"))
            .expect("denied audit");
        assert_eq!(denied.len(), 3);
        let allowed = guard
            .audit
            .query(&AuditQuery::with_event_type("wasm.invoke"))
            .expect("allowed audit");
        assert_eq!(allowed.len(), 3);
        guard.audit.verify_chain().expect("audit chain intact");
    }

    host.stop();
}
