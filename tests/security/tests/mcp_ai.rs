use serde_json::json;
use sparkflow_core_ai_authoring::{
    AuthoringError, AuthoringSession, PromptContextSanitizer, ProviderConfig, ProviderError,
    ProviderKind,
};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{CapabilityBroker, Policy, Signature};
use sparkflow_mcp_runtime::policy::is_sensitive_capability;
use sparkflow_mcp_runtime::{ClientPolicy, McpServer, PolicyError, PublishedWorkflowRegistry};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const WORKFLOW: &str = r#"
schema_version = 1
id = "wf.security"
name = "Security fixture"

[[nodes]]
id = "start"
kind = "start"

[[nodes]]
id = "end"
kind = "end"

[[edges]]
from = "start"
to = "end"
"#;
const LAYOUT: &str = r#"{"schema_version":1,"workflow_id":"wf.security","nodes":[{"id":"start","x":0,"y":0},{"id":"end","x":200,"y":0}]}"#;

fn server() -> McpServer {
    let broker = CapabilityBroker::new(
        Signature {
            signer: "test".into(),
            algorithm: "local".into(),
            value: "local".into(),
        },
        Policy {
            version: "1".into(),
            allow_pure: true,
            allow_reversible: true,
            sensitive_capabilities: Vec::new(),
        },
    );
    McpServer::new(
        PublishedWorkflowRegistry::new(),
        Arc::new(Mutex::new(broker)),
        Arc::new(AuditLog::open_in_memory().expect("audit")),
    )
    .expect("server")
}

#[test]
fn mcp_ssrf_and_imds_targets_are_rejected_before_resolution() {
    let policy = ClientPolicy {
        allowed_domains: vec!["mcp.example.test".into()],
        allowed_schemes: vec!["https".into(), "http".into()],
        allow_loopback: false,
        ..ClientPolicy::default()
    };
    for endpoint in [
        "https://169.254.169.254/",
        "https://100.64.0.1/",
        "https://0.0.0.0/",
        "https://[::ffff:127.0.0.1]/",
        "https://localhost./",
        "https://mcp.example.test/",
    ] {
        let result = policy.validate_endpoint(endpoint);
        if endpoint.ends_with("mcp.example.test/") {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(PolicyError::PrivateAddress(_))));
        }
    }
    assert!(
        policy
            .validate_resolved_ips_for_endpoint(
                &sparkflow_mcp_runtime::Endpoint::parse("https://mcp.example.test/")
                    .expect("endpoint"),
                &["169.254.169.254".parse().expect("ip")]
            )
            .is_err()
    );
}

#[test]
fn mcp_sensitive_paths_and_json_rpc_limits_fail_closed() {
    for path in [
        "~/.ssh/id_rsa",
        "/Users/test/Library/Keychains/login.keychain-db",
        "/home/test/.aws/credentials",
        "C:\\Users\\test\\.ssh\\id_rsa",
    ] {
        assert!(
            is_sensitive_capability("private_key.read", path),
            "sensitive path {path}"
        );
    }
    assert!(!is_sensitive_capability("fs.read", "/tmp/ordinary.txt"));
    let mut mcp = server();
    let unknown = br#"{"jsonrpc":"2.0","id":1,"method":"evil.method","params":{}}"#;
    let response = mcp
        .handle_message(unknown)
        .expect("error response")
        .expect("response");
    let value: serde_json::Value = serde_json::from_slice(&response).expect("json-rpc response");
    assert!(value.get("error").is_some());
    let unknown_field = br#"{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}"#;
    assert!(mcp.handle_message(unknown_field).is_err());
    let oversized = vec![b'x'; 257];
    let mut bounded = server();
    bounded = bounded.with_limits(128, 128).expect("limits");
    assert!(bounded.handle_message(&oversized).is_err());
}

#[test]
fn ai_authoring_rejects_stage_skips_and_invalidates_old_approval_hash() {
    let mut session = AuthoringSession::from_files(WORKFLOW, LAYOUT);
    assert!(matches!(
        session.install(true),
        Err(AuthoringError::InvalidTransition { .. })
    ));
    session.type_check().expect("typecheck");
    session.permission_review().expect("permission review");
    session.approve_permissions().expect("approval");
    session.simulate().expect("simulation");
    let old_hash = session.canonical_hash().expect("hash").to_owned();
    session.set_workflow_toml(WORKFLOW.replace("Security fixture", "Mutated fixture"));
    assert_eq!(
        session.state().kind(),
        sparkflow_core_ai_authoring::AuthoringStateKind::Draft
    );
    assert_ne!(session.canonical_hash(), Some(old_hash.as_str()));
    assert!(matches!(
        session.install(true),
        Err(AuthoringError::InvalidTransition { .. })
    ));
}

#[test]
fn structured_secret_redaction_keeps_token_count_telemetry() {
    let sanitizer = PromptContextSanitizer::default();
    let context = r#"token_count=42 sk-proj-abcdefghijklmnop github_pat_abcdefghijklmnopqrst AKIA1234567890ABCD eyJhbGciOiJIUzI1NiJ9.abcdefghijkl.zyxwvuts"#;
    let clean = sanitizer.sanitize(context).expect("sanitizer");
    assert_eq!(clean.text.matches("token_count=42").count(), 1);
    for secret in [
        "sk-proj-",
        "github_pat_",
        "AKIA1234567890ABCD",
        "eyJhbGciOiJIUzI1NiJ9",
    ] {
        assert!(
            !clean.text.contains(secret),
            "secret prefix leaked: {secret}"
        );
    }
    assert!(clean.redactions >= 4);
}

#[test]
fn byok_provider_rejects_non_https_private_and_mapped_loopback_targets() {
    for endpoint in [
        "http://api.example.test",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://[::ffff:127.0.0.1]",
        "https://localhost.",
    ] {
        let config = ProviderConfig::new(ProviderKind::OpenAiCompatible, endpoint, "model");
        assert!(
            matches!(
                config.validate(),
                Err(ProviderError::InsecureEndpoint
                    | ProviderError::PrivateEndpoint
                    | ProviderError::InvalidEndpoint)
            ),
            "endpoint {endpoint}"
        );
    }
    let local = ProviderConfig::new(ProviderKind::OllamaLocal, "http://localhost:11434", "model");
    assert!(local.validate().is_ok());
    let too_large = ProviderConfig::new(
        ProviderKind::OpenAiCompatible,
        "https://api.example.test",
        "model",
    )
    .with_limits(1, Duration::from_secs(1));
    assert!(matches!(
        too_large.validate_response(b"12"),
        Err(ProviderError::ResponseTooLarge)
    ));
}

#[test]
fn mcp_policy_json_is_deny_unknown_fields() {
    let result = serde_json::from_value::<ClientPolicy>(
        json!({"tool_allowlist":[],"allowed_domains":[],"allowed_schemes":["https"],"unexpected":true}),
    );
    assert!(result.is_err());
}
