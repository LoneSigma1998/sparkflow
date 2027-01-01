//! M4 control-plane contract tests.
//!
//! These exercise the protobuf service entry point rather than calling the
//! backing stores directly. The service fixture owns signed store/update data
//! and an in-memory sync engine, so failures prove the RPC wiring is broken.

use serde_json::{Value, json};
use sparkflow_core_control_plane::ControlPlaneService;
use sparkflow_core_protocol::{ControlPlaneRpcEnvelope, ProtocolVersion, RpcReply};

fn call(service: &ControlPlaneService, method: &str, payload: Value) -> RpcReply {
    service
        .call(&ControlPlaneRpcEnvelope {
            request_id: format!("m4-{method}"),
            version: Some(ProtocolVersion {
                major: 1,
                minor: 0,
                revision: String::new(),
            }),
            session_id: vec![0x41; 32],
            session_token: vec![0x42; 32],
            method: method.to_owned(),
            payload: serde_json::to_vec(&payload).expect("encode payload"),
            limit: None,
        })
        .expect("service call")
}

fn body(reply: &RpcReply) -> Value {
    serde_json::from_slice(&reply.payload).expect("JSON response body")
}

#[test]
fn m4_read_rpcs_return_strict_contract_shapes() {
    let service = ControlPlaneService::default();

    let sources = call(&service, "store.list_sources", json!({}));
    assert_eq!(sources.status_code, 200);
    assert!(body(&sources)["sources"].is_array());

    let search = call(&service, "store.search", json!({}));
    assert_eq!(search.status_code, 200);
    assert!(body(&search)["packages"].is_array());

    let sync = call(&service, "sync.status", json!({}));
    assert_eq!(sync.status_code, 200);
    for key in [
        "enabled",
        "backend",
        "endpoint",
        "clipboard_sync_enabled",
        "pending_queue_count",
        "conflict_count",
        "recovery_key_configured",
    ] {
        assert!(
            body(&sync).get(key).is_some(),
            "missing sync.status field {key}"
        );
    }

    let conflicts = call(&service, "sync.list_conflicts", json!({}));
    assert_eq!(conflicts.status_code, 200);
    assert!(body(&conflicts)["conflicts"].is_array());

    let update = call(&service, "updater.check", json!({}));
    assert_eq!(update.status_code, 200);
    for key in ["current_version", "channel", "update_available"] {
        assert!(
            body(&update).get(key).is_some(),
            "missing updater.check field {key}"
        );
    }
}

#[test]
fn store_escalation_is_denied_until_explicit_reapproval_then_rolls_back() {
    let service = ControlPlaneService::default();
    let preview = call(
        &service,
        "store.preview_upgrade",
        json!({"package_id":"clipboard-notes","target_version":"2.0.0"}),
    );
    assert_eq!(preview.status_code, 200);
    assert_eq!(body(&preview)["requires_reapproval"], true);

    let denied = call(
        &service,
        "store.install",
        json!({"package_id":"clipboard-notes","version":"2.0.0"}),
    );
    assert_eq!(denied.status_code, 403);
    assert_eq!(
        denied.error_code,
        "privilege_escalation_requires_reapproval"
    );

    let installed = call(
        &service,
        "store.install",
        json!({
            "package_id":"clipboard-notes",
            "version":"2.0.0",
            "reapproved_by_user":true
        }),
    );
    assert_eq!(installed.status_code, 200);
    assert_eq!(body(&installed)["installed"], true);
    assert!(
        !body(&installed)["audit_hash"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );

    let rollback = call(
        &service,
        "store.rollback",
        json!({"package_id":"clipboard-notes"}),
    );
    assert_eq!(rollback.status_code, 200);
    assert_eq!(body(&rollback)["rolled_back_from"], "2.0.0");
}

#[test]
fn sync_rejects_invalid_choice_and_non_json_manual_merge() {
    let service = ControlPlaneService::default();
    let conflicts = call(&service, "sync.list_conflicts", json!({}));
    let conflict_id = body(&conflicts)["conflicts"][0]["id"]
        .as_str()
        .expect("conflict id")
        .to_owned();
    let invalid_choice = call(
        &service,
        "sync.resolve_conflict",
        json!({"conflict_id":conflict_id,"choice":"discard"}),
    );
    assert_eq!(invalid_choice.status_code, 400);

    let invalid_json = call(
        &service,
        "sync.resolve_conflict",
        json!({
            "conflict_id":conflict_id,
            "choice":"manual_merge",
            "merged_json":"{not-json"
        }),
    );
    assert_eq!(invalid_json.status_code, 400);

    let local = call(
        &service,
        "sync.resolve_conflict",
        json!({"conflict_id":conflict_id,"choice":"keep_local"}),
    );
    assert_eq!(local.status_code, 200);
    assert_eq!(body(&local)["resolved"], true);
}

#[test]
fn every_m4_mutation_preserves_audit_chain() {
    let service = ControlPlaneService::default();
    let _ = call(&service, "store.list_sources", json!({}));
    let _ = call(&service, "sync.trigger_sync", json!({}));
    let _ = call(&service, "updater.check", json!({"channel":"stable"}));
    let verified = call(&service, "audit.verify_chain", json!({}));
    assert_eq!(verified.status_code, 200);
    assert_eq!(body(&verified)["valid"], true);
    assert!(body(&verified)["count"].as_u64().unwrap_or_default() >= 1);
}

#[test]
fn m4_payloads_fail_closed_on_unknown_fields() {
    let service = ControlPlaneService::default();
    for (method, payload) in [
        ("store.list_sources", json!({"unexpected":true})),
        ("sync.status", json!({"unexpected":true})),
        ("sync.trigger_sync", json!({"unexpected":true})),
        ("updater.rollback", json!({"unexpected":true})),
    ] {
        let reply = call(&service, method, payload);
        assert_eq!(
            reply.status_code, 400,
            "{method} must reject unknown fields"
        );
    }
}

#[test]
fn sync_supports_keep_remote_and_manual_merge_choices() {
    for (choice, merged_json) in [
        ("keep_remote", None),
        ("manual_merge", Some("{\"name\":\"Merged\"}")),
    ] {
        let service = ControlPlaneService::default();
        let conflicts = call(&service, "sync.list_conflicts", json!({}));
        let conflict_id = body(&conflicts)["conflicts"][0]["id"]
            .as_str()
            .expect("conflict id")
            .to_owned();
        let mut payload = json!({"conflict_id": conflict_id, "choice": choice});
        if let Some(merged_json) = merged_json {
            payload["merged_json"] = json!(merged_json);
        }
        let resolved = call(&service, "sync.resolve_conflict", payload);
        assert_eq!(resolved.status_code, 200);
        assert_eq!(body(&resolved)["resolved"], true);
        assert_eq!(
            call(&service, "sync.trigger_sync", json!({})).status_code,
            200
        );
    }
}

#[test]
fn updater_applies_verified_candidate_and_rolls_back() {
    let service = ControlPlaneService::default();
    let check = call(&service, "updater.check", json!({"channel":"stable"}));
    assert_eq!(check.status_code, 200);
    assert_eq!(body(&check)["update_available"], true);
    assert_eq!(body(&check)["candidate"]["version"], "1.1.0");

    let applied = call(
        &service,
        "updater.stage_and_apply",
        json!({"version":"1.1.0"}),
    );
    assert_eq!(applied.status_code, 200);
    assert_eq!(body(&applied)["applied"], true);
    assert_eq!(body(&applied)["active_version"], "1.1.0");

    let rolled_back = call(&service, "updater.rollback", json!({}));
    assert_eq!(rolled_back.status_code, 200);
    assert_eq!(body(&rolled_back)["active_version"], "1.0.0");
    assert_eq!(body(&rolled_back)["rolled_back_from"], "1.1.0");
}

fn audit_count(service: &ControlPlaneService) -> usize {
    let reply = call(service, "audit.query", json!({"limit":1000}));
    assert_eq!(reply.status_code, 200);
    body(&reply)["entries"]
        .as_array()
        .expect("audit entries")
        .len()
}

#[test]
fn store_preview_supports_uninstalled_candidates_and_binds_hashes() {
    let service = ControlPlaneService::default();
    let preview = call(
        &service,
        "store.preview_upgrade",
        json!({"package_id":"window-tools","target_version":"1.0.0"}),
    );
    assert_eq!(preview.status_code, 200);
    let preview_body = body(&preview);
    assert!(preview_body["from_version"].is_null());
    assert_eq!(preview_body["to_workflow_hash"], "sha256:window-tools-v1");
    assert_eq!(
        preview_body["to_dependency_lock_hash"],
        "sha256:window-tools-deps-v1"
    );

    let mismatch = call(
        &service,
        "store.install",
        json!({
            "package_id":"window-tools",
            "version":"1.0.0",
            "reapproved_by_user":true,
            "expected_workflow_hash":"tampered",
            "expected_dependency_lock_hash":preview_body["to_dependency_lock_hash"]
        }),
    );
    assert_eq!(mismatch.status_code, 409);
    assert_eq!(mismatch.error_code, "reapproval_hash_mismatch");

    let installed = call(
        &service,
        "store.install",
        json!({
            "package_id":"window-tools",
            "version":"1.0.0",
            "reapproved_by_user":true,
            "expected_workflow_hash":preview_body["to_workflow_hash"],
            "expected_dependency_lock_hash":preview_body["to_dependency_lock_hash"]
        }),
    );
    assert_eq!(installed.status_code, 200);
}

#[test]
fn store_search_reports_no_rollback_after_returning_to_first_version() {
    let service = ControlPlaneService::default();
    let preview = body(&call(
        &service,
        "store.preview_upgrade",
        json!({"package_id":"clipboard-notes","target_version":"2.0.0"}),
    ));
    let installed = call(
        &service,
        "store.install",
        json!({
            "package_id":"clipboard-notes",
            "version":"2.0.0",
            "reapproved_by_user":true,
            "expected_workflow_hash":preview["to_workflow_hash"],
            "expected_dependency_lock_hash":preview["to_dependency_lock_hash"]
        }),
    );
    assert_eq!(installed.status_code, 200);
    assert_eq!(
        call(
            &service,
            "store.rollback",
            json!({"package_id":"clipboard-notes"})
        )
        .status_code,
        200
    );
    let search = body(&call(
        &service,
        "store.search",
        json!({"query":"clipboard-notes"}),
    ));
    for package in search["packages"].as_array().expect("packages") {
        assert!(package["rollback_version"].is_null());
    }
}

#[test]
fn updater_check_respects_stable_and_beta_channels() {
    let service = ControlPlaneService::default();
    let stable = body(&call(
        &service,
        "updater.check",
        json!({"channel":"stable"}),
    ));
    assert_eq!(stable["channel"], "stable");
    assert_eq!(stable["candidate"]["version"], "1.1.0");
    let beta = body(&call(&service, "updater.check", json!({"channel":"beta"})));
    assert_eq!(beta["channel"], "beta");
    assert_eq!(beta["candidate"]["version"], "1.2.0-beta.1");
    assert_eq!(beta["update_available"], true);
}

#[test]
fn updater_rollback_without_previous_is_fail_closed_and_preserves_current() {
    let service = ControlPlaneService::default();
    let rollback = call(&service, "updater.rollback", json!({}));
    assert_eq!(rollback.status_code, 400);
    assert!(rollback.error_message.contains("no previous version"));
    let check = body(&call(
        &service,
        "updater.check",
        json!({"channel":"stable"}),
    ));
    assert_eq!(check["current_version"], "1.0.0");
}

#[test]
fn each_m4_write_advances_shared_audit_chain() {
    let service = ControlPlaneService::default();
    let mut previous = audit_count(&service);

    let preview = body(&call(
        &service,
        "store.preview_upgrade",
        json!({"package_id":"clipboard-notes","target_version":"2.0.0"}),
    ));
    let installed = call(
        &service,
        "store.install",
        json!({
            "package_id":"clipboard-notes",
            "version":"2.0.0",
            "reapproved_by_user":true,
            "expected_workflow_hash":preview["to_workflow_hash"],
            "expected_dependency_lock_hash":preview["to_dependency_lock_hash"]
        }),
    );
    assert_eq!(installed.status_code, 200);
    let current = audit_count(&service);
    assert!(current > previous);
    previous = current;

    assert_eq!(
        call(
            &service,
            "store.rollback",
            json!({"package_id":"clipboard-notes"})
        )
        .status_code,
        200
    );
    let current = audit_count(&service);
    assert!(current > previous);
    previous = current;

    let conflict_id = body(&call(&service, "sync.list_conflicts", json!({})))["conflicts"][0]["id"]
        .as_str()
        .expect("conflict id")
        .to_owned();
    assert_eq!(
        call(
            &service,
            "sync.resolve_conflict",
            json!({"conflict_id":conflict_id,"choice":"keep_local"})
        )
        .status_code,
        200
    );
    let current = audit_count(&service);
    assert!(current > previous);
    previous = current;

    assert_eq!(
        call(&service, "sync.trigger_sync", json!({})).status_code,
        200
    );
    let current = audit_count(&service);
    assert!(current > previous);
    previous = current;

    assert_eq!(
        call(
            &service,
            "updater.stage_and_apply",
            json!({"version":"1.1.0"})
        )
        .status_code,
        200
    );
    let current = audit_count(&service);
    assert!(current > previous);
    previous = current;

    assert_eq!(
        call(&service, "updater.rollback", json!({})).status_code,
        200
    );
    let current = audit_count(&service);
    assert!(current > previous);
    let verified = call(&service, "audit.verify_chain", json!({}));
    assert_eq!(verified.status_code, 200);
    assert_eq!(body(&verified)["valid"], true);
}
