use super::*;

const WORKFLOW: &str = r#"
schema_version = 1
id = "wf.authoring"
name = "Authoring"

[[nodes]]
id = "start"
kind = "start"

[[nodes]]
id = "transform"
kind = "transform"

[[nodes]]
id = "end"
kind = "end"

[[edges]]
from = "start"
to = "transform"

[[edges]]
from = "transform"
to = "end"
"#;
const LAYOUT: &str = r#"{"schema_version":1,"workflow_id":"wf.authoring","nodes":[{"id":"start","x":0,"y":0},{"id":"transform","x":200,"y":0},{"id":"end","x":400,"y":0}]}"#;

#[test]
fn completes_five_stage_install_with_bound_hash() {
    let mut session = AuthoringSession::from_files(WORKFLOW, LAYOUT);
    assert!(matches!(session.state(), AuthoringState::Draft));
    let checked = session.type_check().expect("type check");
    assert_eq!(checked.canonical_hash.len(), 64);
    let diff = session.permission_review().expect("permission review");
    assert_eq!(diff.highest_risk, sparkflow_core_ir::EffectLevel::Pure);
    session.approve_permissions().expect("approval");
    let simulation = session.simulate().expect("simulation");
    assert!(!simulation.side_effects_executed);
    let bundle = session.install(true).expect("install");
    assert_eq!(bundle.canonical_hash, checked.canonical_hash);
    assert!(matches!(
        session.state(),
        AuthoringState::LocalInstall { .. }
    ));
}

#[test]
fn every_skipped_stage_is_rejected() {
    let mut session = AuthoringSession::from_files(WORKFLOW, LAYOUT);
    assert!(matches!(
        session.permission_review(),
        Err(AuthoringError::InvalidTransition { .. })
    ));
    assert!(matches!(
        session.simulate(),
        Err(AuthoringError::InvalidTransition { .. })
    ));
    assert!(matches!(
        session.install(true),
        Err(AuthoringError::InvalidTransition { .. })
    ));
    session.type_check().expect("type check");
    assert!(matches!(
        session.simulate(),
        Err(AuthoringError::InvalidTransition { .. })
    ));
}

#[test]
fn editing_workflow_invalidates_previous_credentials() {
    let mut session = AuthoringSession::from_files(WORKFLOW, LAYOUT);
    session.type_check().expect("type check");
    session.permission_review().expect("review");
    session.approve_permissions().expect("approval");
    session.simulate().expect("simulate");
    let old_hash = session.canonical_hash().expect("hash").to_owned();
    session.set_workflow_toml(WORKFLOW.replace("Authoring", "Changed"));
    assert!(matches!(session.state(), AuthoringState::Draft));
    assert_ne!(session.canonical_hash(), Some(old_hash.as_str()));
    assert!(matches!(
        session.install(true),
        Err(AuthoringError::InvalidTransition { .. })
    ));
}

#[test]
fn invalid_toml_and_cycle_fail_closed() {
    let mut bad = AuthoringSession::from_files("not = [toml", LAYOUT);
    assert!(matches!(
        bad.type_check(),
        Err(AuthoringError::TypeCheck(_))
    ));
    let cycle = WORKFLOW.replace(
        "from = \"transform\"\nto = \"end\"",
        "from = \"transform\"\nto = \"start\"",
    );
    let mut cyclic = AuthoringSession::from_files(cycle, LAYOUT);
    assert!(cyclic.type_check().is_err());
}

#[test]
fn undeclared_side_effect_is_rejected() {
    let workflow = WORKFLOW.replace("kind = \"transform\"", "kind = \"action\"");
    let mut session = AuthoringSession::from_files(workflow, LAYOUT);
    assert!(matches!(
        session.type_check(),
        Err(AuthoringError::UndeclaredSideEffect { .. })
    ));
}

#[test]
fn install_requires_explicit_approval() {
    let mut session = AuthoringSession::from_files(WORKFLOW, LAYOUT);
    session.type_check().expect("type check");
    session.permission_review().expect("review");
    session.simulate().expect("simulate");
    assert!(matches!(
        session.install(false),
        Err(AuthoringError::ApprovalRequired)
    ));
}

#[test]
fn ui_unknown_component_and_html_are_rejected() {
    let unknown = r#"{"protocol_version":1,"sequence":0,"keyboard":{},"capabilities":{},"root":{"id":"x","accessibility_label":"x","component":{"type":"html"}}}"#;
    let mut session = AuthoringSession::new(WORKFLOW, LAYOUT, Some(unknown.into()));
    assert!(matches!(
        session.type_check(),
        Err(AuthoringError::UiValidation(_))
    ));
}

#[test]
fn sanitizer_redacts_common_credentials_and_bounds_context() {
    let sanitizer = PromptContextSanitizer::default();
    let result = sanitizer.sanitize("sk-live123 ghp_abc Bearer token AKIAEXAMPLE API_KEY=secret\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----").expect("sanitize");
    assert!(!result.text.contains("sk-live123"));
    assert!(!result.text.contains("ghp_abc"));
    assert!(!result.text.contains("secret"));
    let env = sanitizer
        .sanitize("OPENAI_API_KEY=hidden GITHUB_TOKEN=hidden")
        .expect("sanitize env");
    assert!(!env.text.contains("hidden"));
    let too_large = PromptContextSanitizer { max_input_bytes: 2 }.sanitize("123");
    assert!(matches!(
        too_large,
        Err(ProviderError::ContextTooLarge { .. })
    ));
}

#[test]
fn sanitizer_handles_structured_modern_tokens_without_redacting_telemetry() {
    let sanitizer = PromptContextSanitizer::default();
    let input = r#"api_key = "sk-proj-12345" {"token": "sk-ant-12345"} --api-key=sk_live_12345 github_pat_1234567890 AIza12345 ASIA1234567890123456 AKIA1234567890123456 xoxb-1234567890 eyJabc.def.ghi https://user:pass@example.test token_count=42 max_tokens=1024"#;
    let result = sanitizer
        .sanitize(input)
        .expect("sanitize structured secrets");
    for secret in [
        "sk-proj-12345",
        "sk-ant-12345",
        "sk_live_12345",
        "github_pat_1234567890",
        "AIza12345",
        "ASIA1234567890123456",
        "AKIA1234567890123456",
        "xoxb-1234567890",
        "eyJabc.def.ghi",
        "user:pass",
    ] {
        assert!(!result.text.contains(secret), "secret leaked: {secret}");
    }
    assert!(result.text.contains("token_count=42"));
    assert!(result.text.contains("max_tokens=1024"));
}

#[test]
fn deterministic_provider_sanitizes_description_and_context_before_serializing() {
    let provider = DeterministicTemplateProvider::default();
    let generated = provider
        .generate(
            "open sk-proj-12345",
            "OPENAI_API_KEY=hidden github_pat_1234567890 token_count=42",
        )
        .expect("deterministic generation");
    assert!(!generated.workflow_toml.contains("sk-proj-12345"));
    assert!(!generated.workflow_toml.contains("hidden"));
    assert!(!generated.workflow_toml.contains("github_pat_1234567890"));
    assert!(generated.workflow_toml.contains("token_count=42"));
    sparkflow_core_ir::parse_files(&generated.workflow_toml, &generated.layout_json)
        .expect("sanitized output parses");
}

#[test]
fn byok_ssrf_and_non_https_are_rejected() {
    let config = ProviderConfig::new(
        ProviderKind::OpenAiCompatible,
        "http://api.example.com",
        "model",
    );
    assert!(matches!(
        config.validate(),
        Err(ProviderError::InsecureEndpoint)
    ));
    let config = ProviderConfig::new(
        ProviderKind::OpenAiCompatible,
        "https://169.254.169.254",
        "model",
    );
    assert!(matches!(
        config.validate(),
        Err(ProviderError::PrivateEndpoint)
    ));
    let config = ProviderConfig::new(ProviderKind::OllamaLocal, "http://10.0.0.2:11434", "model");
    assert!(matches!(
        config.validate(),
        Err(ProviderError::OllamaEndpoint)
    ));
    for host in [
        "https://0.1.2.3",
        "https://100.64.0.1",
        "https://service.internal",
        "https://foo.localhost",
        "https://2130706433",
        "https://0177.0.0.1",
        "https://0x7f.0.0.1",
    ] {
        let config = ProviderConfig::new(ProviderKind::OpenAiCompatible, host, "model");
        assert!(
            matches!(config.validate(), Err(ProviderError::PrivateEndpoint)),
            "accepted {host}"
        );
    }
}

#[test]
fn deterministic_provider_is_offline_and_valid() {
    let generated = DeterministicTemplateProvider::default()
        .generate_workflow("summarize files")
        .expect("generated");
    let document = sparkflow_core_ir::parse_files(&generated.workflow_toml, &generated.layout_json)
        .expect("generated parses");
    assert!(document.workflow.id.starts_with("ai.generated."));
}

#[test]
fn platform_rewrite_revalidates_and_reports_change() {
    let workflow = WORKFLOW.replace(
        "kind = \"transform\"",
        "kind = \"command\"\nconfig = { command = \"open\" }",
    );
    let result = CrossPlatformRewriter::new()
        .rewrite(
            &workflow,
            LAYOUT,
            TargetPlatform::MacOs,
            TargetPlatform::Windows,
        )
        .expect("rewrite");
    assert!(result.workflow_toml.contains("start"));
    assert!(!result.changes.is_empty());
}

#[test]
fn platform_rewrite_only_changes_structured_commands_and_keeps_text_comments() {
    let workflow = format!(
        "# keep this comment\n{}",
        WORKFLOW
            .replace(
                "name = \"Authoring\"",
                "name = \"Open workflow\" # preserve inline\ndescription = \"open /Users/alice\"",
            )
            .replace(
                "kind = \"transform\"",
                "kind = \"command\"\nconfig = { command = \"open -a Safari\", arguments = [\"open\", \"-a\", \"Safari\"] }",
            )
    );
    let result = CrossPlatformRewriter::new()
        .rewrite(
            &workflow,
            LAYOUT,
            TargetPlatform::MacOs,
            TargetPlatform::Windows,
        )
        .expect("AST rewrite");
    assert!(result.workflow_toml.contains("# keep this comment"));
    assert!(result.workflow_toml.contains("# preserve inline"));
    assert!(result.workflow_toml.contains("name = \"Open workflow\""));
    assert!(
        result
            .workflow_toml
            .contains("description = \"open /Users/alice\"")
    );
    assert!(result.workflow_toml.contains("start -a Safari"));
    assert!(result.workflow_toml.contains("arguments = ["));
    assert!(result.workflow_toml.contains("    \"start\","));
    assert!(result.workflow_toml.contains("    \"Safari\","));
    sparkflow_core_ir::parse_files(&result.workflow_toml, LAYOUT).expect("rewritten parses");
}

#[test]
fn invalid_resource_scope_is_rejected_during_type_check() {
    let workflow = WORKFLOW.replace(
        "kind = \"transform\"",
        "kind = \"write_file\"\nresources = [{ kind = \"filesystem\", resource = \"/tmp/*\" }]",
    );
    let mut session = AuthoringSession::from_files(workflow, LAYOUT);
    assert!(matches!(
        session.type_check(),
        Err(AuthoringError::InvalidResourceScope { .. })
    ));
}

#[test]
fn windows_to_macos_does_not_rewrite_ir_node_kind() {
    let workflow = WORKFLOW.replace(
        "kind = \"transform\"",
        "kind = \"command\"\nconfig = { command = \"start\" }",
    );
    let result = CrossPlatformRewriter::new()
        .rewrite(
            &workflow,
            LAYOUT,
            TargetPlatform::Windows,
            TargetPlatform::MacOs,
        )
        .expect("rewrite");
    assert!(result.workflow_toml.contains("kind = \"start\""));
    assert!(result.workflow_toml.contains("command = \"open\""));
}

#[test]
fn deterministic_ui_is_valid_when_requested() {
    let generated = DeterministicTemplateProvider::default()
        .with_ui(true)
        .generate_workflow("hello")
        .expect("generated");
    let mut session = AuthoringSession::new(
        generated.workflow_toml,
        generated.layout_json,
        generated.ui_json,
    );
    assert!(session.type_check().is_ok());
}
