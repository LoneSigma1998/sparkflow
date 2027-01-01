use crate::sanitizer::PromptContextSanitizer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparkflow_core_ir::{Edge, Layout, LayoutNode, Node, NodeKind, Workflow};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, KeyboardState, Notice, NoticeTone, PrimitiveCommon, SemanticNode,
    UI_PROTOCOL_VERSION, UiCapabilities, UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;
use thiserror::Error;

/// Supported API wire families. Network I/O is deliberately outside this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAiCompatible,
    AnthropicCompatible,
    GeminiCompatible,
    OllamaLocal,
}

/// Configuration shared by BYOK and local providers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub endpoint: String,
    pub model: String,
    #[serde(default, skip_serializing)]
    pub api_key: Option<String>,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_max_response_bytes() -> usize {
    256 * 1024
}
const fn default_timeout_ms() -> u64 {
    60_000
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("max_response_bytes", &self.max_response_bytes)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl ProviderConfig {
    #[must_use]
    pub fn new(kind: ProviderKind, endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            kind,
            endpoint: endpoint.into(),
            model: model.into(),
            api_key: None,
            max_response_bytes: default_max_response_bytes(),
            timeout_ms: default_timeout_ms(),
        }
    }
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }
    #[must_use]
    pub fn with_limits(mut self, max_response_bytes: usize, timeout: Duration) -> Self {
        self.max_response_bytes = max_response_bytes;
        self.timeout_ms = timeout.as_millis().min(u128::from(u64::MAX)) as u64;
        self
    }
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_provider_config(self)
    }
    pub fn validate_response(&self, response: &[u8]) -> Result<(), ProviderError> {
        self.validate()?;
        if response.len() > self.max_response_bytes {
            return Err(ProviderError::ResponseTooLarge);
        }
        Ok(())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProviderError {
    #[error("model must not be empty")]
    EmptyModel,
    #[error("endpoint must not be empty")]
    EmptyEndpoint,
    #[error("max response bytes must be between 1 and 262144")]
    ResponseLimit,
    #[error("timeout must be between 1 ms and 60 seconds")]
    TimeoutLimit,
    #[error("endpoint must use https for remote BYOK providers")]
    InsecureEndpoint,
    #[error("endpoint host is private, link-local, or cloud metadata")]
    PrivateEndpoint,
    #[error("OllamaLocal only permits localhost or 127.0.0.1")]
    OllamaEndpoint,
    #[error("endpoint contains user info or an invalid host")]
    InvalidEndpoint,
    #[error("context exceeds the configured byte limit of {limit}")]
    ContextTooLarge { limit: usize },
    #[error("provider network access is disabled in this offline core")]
    NetworkDisabled,
    #[error("response exceeds the configured byte limit")]
    ResponseTooLarge,
    #[error("deterministic prompt must not be empty")]
    EmptyPrompt,
    #[error("deterministic workflow generation failed: {0}")]
    Generation(String),
}

/// Validates endpoint, response and timeout boundaries without opening a socket.
pub fn validate_provider_config(config: &ProviderConfig) -> Result<(), ProviderError> {
    if config.model.trim().is_empty() {
        return Err(ProviderError::EmptyModel);
    }
    if config.endpoint.trim().is_empty() {
        return Err(ProviderError::EmptyEndpoint);
    }
    if config.max_response_bytes == 0 || config.max_response_bytes > 256 * 1024 {
        return Err(ProviderError::ResponseLimit);
    }
    if config.timeout_ms == 0 || config.timeout_ms > 60_000 {
        return Err(ProviderError::TimeoutLimit);
    }
    let (scheme, host) = endpoint_parts(&config.endpoint)?;
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    match config.kind {
        ProviderKind::OllamaLocal => {
            if !loopback || (scheme != "http" && scheme != "https") {
                return Err(ProviderError::OllamaEndpoint);
            }
        }
        ProviderKind::OpenAiCompatible
        | ProviderKind::AnthropicCompatible
        | ProviderKind::GeminiCompatible => {
            if scheme != "https" {
                return Err(ProviderError::InsecureEndpoint);
            }
            if loopback || is_private_host(host) {
                return Err(ProviderError::PrivateEndpoint);
            }
        }
    }
    Ok(())
}

fn endpoint_parts(endpoint: &str) -> Result<(&str, &str), ProviderError> {
    let (scheme_raw, rest) = endpoint
        .split_once("://")
        .ok_or(ProviderError::InvalidEndpoint)?;
    if rest.is_empty() || rest.contains('@') || scheme_raw.is_empty() {
        return Err(ProviderError::InvalidEndpoint);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('[') || authority.contains(']') {
        return Err(ProviderError::InvalidEndpoint);
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(ProviderError::InvalidEndpoint);
    }
    Ok((
        if scheme_raw.eq_ignore_ascii_case("https") {
            "https"
        } else if scheme_raw.eq_ignore_ascii_case("http") {
            "http"
        } else {
            scheme_raw
        },
        host,
    ))
}

fn is_private_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase().trim_end_matches('.').to_owned();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
        || lower == "::1"
    {
        return true;
    }
    if let Some(octets) = parse_ipv4_literal(&lower) {
        return octets[0] == 0
            || octets[0] == 10
            || (octets[0] == 100 && (64..=127).contains(&octets[1]))
            || octets[0] == 127
            || (octets[0] == 169 && octets[1] == 254)
            || (octets[0] == 172 && (16..=31).contains(&octets[1]))
            || (octets[0] == 192 && octets[1] == 168);
    }
    looks_like_numeric_host(&lower)
}

fn parse_ipv4_literal(host: &str) -> Option<[u8; 4]> {
    let labels = host.split('.').collect::<Vec<_>>();
    if labels.len() == 1 {
        let value = parse_numeric_label(labels[0])?;
        return Some([
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        ]);
    }
    if labels.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (index, label) in labels.into_iter().enumerate() {
        let value = parse_numeric_label(label)?;
        if value > u32::from(u8::MAX) {
            return None;
        }
        octets[index] = value as u8;
    }
    Some(octets)
}

fn parse_numeric_label(label: &str) -> Option<u32> {
    if label.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(value) = label.strip_prefix("0x") {
        (value, 16)
    } else if label.starts_with('0') && label.len() > 1 {
        (label, 8)
    } else {
        (label, 10)
    };
    u32::from_str_radix(digits, radix).ok()
}

fn looks_like_numeric_host(host: &str) -> bool {
    let has_dot = host.contains('.');
    let numericish = host.bytes().all(|byte| {
        byte.is_ascii_digit() || byte == b'.' || byte == b'x' || (b'a'..=b'f').contains(&byte)
    });
    (has_dot || host.bytes().all(|byte| byte.is_ascii_digit())) && numericish
}

/// A provider request with secrets already removed from context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiGeneration {
    pub workflow_toml: String,
    pub layout_json: String,
    pub ui_json: Option<String>,
}

/// Common provider interface. Implementations must not log the prompt or credentials.
pub trait AiProvider {
    fn kind(&self) -> ProviderKind;
    fn config(&self) -> &ProviderConfig;
    fn generate(&self, description: &str, context: &str) -> Result<AiGeneration, ProviderError>;
}

/// An already validated configuration for a transport owned by another layer.
#[derive(Clone, Debug)]
pub struct ValidatedProvider {
    config: ProviderConfig,
}

impl ValidatedProvider {
    pub fn new(config: ProviderConfig) -> Result<Self, ProviderError> {
        config.validate()?;
        Ok(Self { config })
    }
}
impl AiProvider for ValidatedProvider {
    fn kind(&self) -> ProviderKind {
        self.config.kind
    }
    fn config(&self) -> &ProviderConfig {
        &self.config
    }
    fn generate(&self, _description: &str, _context: &str) -> Result<AiGeneration, ProviderError> {
        Err(ProviderError::NetworkDisabled)
    }
}

/// Explicit local provider marker. It validates Ollama's loopback-only policy.
#[derive(Clone, Debug)]
pub struct OllamaProvider {
    inner: ValidatedProvider,
}
impl OllamaProvider {
    pub fn new(config: ProviderConfig) -> Result<Self, ProviderError> {
        if config.kind != ProviderKind::OllamaLocal {
            return Err(ProviderError::OllamaEndpoint);
        }
        Ok(Self {
            inner: ValidatedProvider::new(config)?,
        })
    }
}
impl AiProvider for OllamaProvider {
    fn kind(&self) -> ProviderKind {
        self.inner.kind()
    }
    fn config(&self) -> &ProviderConfig {
        self.inner.config()
    }
    fn generate(&self, description: &str, context: &str) -> Result<AiGeneration, ProviderError> {
        self.inner.generate(description, context)
    }
}

/// Offline deterministic generator used by Studio smoke tests and demos.
#[derive(Debug, Clone)]
pub struct DeterministicTemplateProvider {
    config: ProviderConfig,
    pub include_ui: bool,
    sanitizer: PromptContextSanitizer,
}

impl Default for DeterministicTemplateProvider {
    fn default() -> Self {
        Self {
            config: ProviderConfig::new(
                ProviderKind::OllamaLocal,
                "http://127.0.0.1:11434",
                "deterministic-template",
            ),
            include_ui: false,
            sanitizer: PromptContextSanitizer::default(),
        }
    }
}

impl DeterministicTemplateProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_ui(mut self, include_ui: bool) -> Self {
        self.include_ui = include_ui;
        self
    }

    pub fn generate_workflow(&self, description: &str) -> Result<GeneratedWorkflow, ProviderError> {
        let generated = self.generate(description, "")?;
        Ok(GeneratedWorkflow {
            workflow_toml: generated.workflow_toml,
            layout_json: generated.layout_json,
            ui_json: generated.ui_json,
        })
    }

    pub fn generate(
        &self,
        description: &str,
        context: &str,
    ) -> Result<AiGeneration, ProviderError> {
        <Self as AiProvider>::generate(self, description, context)
    }
}

impl AiProvider for DeterministicTemplateProvider {
    fn kind(&self) -> ProviderKind {
        self.config.kind
    }
    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn generate(&self, description: &str, context: &str) -> Result<AiGeneration, ProviderError> {
        let description = self.sanitizer.sanitize(description)?.text;
        let context = self.sanitizer.sanitize(context)?.text;
        if description.trim().is_empty() {
            return Err(ProviderError::EmptyPrompt);
        }
        let digest = Sha256::digest(format!("{description}\n{context}").as_bytes());
        let short = digest[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let workflow_id = format!("ai.generated.{short}");
        let mut parameters = BTreeMap::new();
        parameters.insert(
            "description".to_owned(),
            toml::Value::String(description.clone()),
        );
        if !context.trim().is_empty() {
            parameters.insert("context".to_owned(), toml::Value::String(context));
        }
        let workflow = Workflow {
            schema_version: 1,
            id: workflow_id.clone(),
            name: description.trim().to_owned(),
            signer: None,
            dependencies_lock_hash: None,
            description: Some(description.clone()),
            triggers: Vec::new(),
            nodes: vec![
                template_node("start", NodeKind::Start, BTreeMap::new()),
                template_node("describe", NodeKind::Transform, parameters),
                template_node("end", NodeKind::End, BTreeMap::new()),
            ],
            edges: vec![
                Edge {
                    from: "start".into(),
                    to: "describe".into(),
                    label: None,
                    condition: None,
                },
                Edge {
                    from: "describe".into(),
                    to: "end".into(),
                    label: None,
                    condition: None,
                },
            ],
            capabilities: Vec::new(),
            entrypoints: Vec::new(),
            policy_version: None,
            metadata: None,
        };
        let layout = Layout {
            schema_version: 1,
            workflow_id: workflow_id.clone(),
            nodes: vec![
                LayoutNode {
                    id: "start".into(),
                    x: 0.0,
                    y: 0.0,
                    width: 160.0,
                    height: 160.0,
                    collapsed: false,
                },
                LayoutNode {
                    id: "describe".into(),
                    x: 220.0,
                    y: 0.0,
                    width: 160.0,
                    height: 160.0,
                    collapsed: false,
                },
                LayoutNode {
                    id: "end".into(),
                    x: 440.0,
                    y: 0.0,
                    width: 160.0,
                    height: 160.0,
                    collapsed: false,
                },
            ],
            groups: Vec::new(),
        };
        let workflow_toml = toml::to_string_pretty(&workflow)
            .map_err(|error| ProviderError::Generation(error.to_string()))?;
        let layout_json = serde_json::to_string_pretty(&layout)
            .map_err(|error| ProviderError::Generation(error.to_string()))?;
        sparkflow_core_ir::parse_files(&workflow_toml, &layout_json)
            .map_err(|error| ProviderError::Generation(error.to_string()))?;
        let ui_json = self
            .include_ui
            .then(|| build_ui_json(&workflow_id, &description))
            .transpose()?;
        Ok(AiGeneration {
            workflow_toml,
            layout_json,
            ui_json,
        })
    }
}

fn template_node(id: &str, kind: NodeKind, parameters: BTreeMap<String, toml::Value>) -> Node {
    Node {
        id: id.to_owned(),
        kind,
        label: None,
        effect: None,
        capabilities: Vec::new(),
        resources: Vec::new(),
        compensation: None,
        parameters,
        effect_scope: None,
    }
}

fn build_ui_json(workflow_id: &str, description: &str) -> Result<String, ProviderError> {
    let root = SemanticNode::new(
        "root",
        "Generated workflow",
        Component::Notice(Notice {
            common: PrimitiveCommon::new("root", "Generated workflow"),
            title: "Generated workflow".into(),
            body: format!("{workflow_id}: {description}"),
            tone: NoticeTone::Info,
        }),
    );
    let snapshot = UiStateSnapshot {
        protocol_version: UI_PROTOCOL_VERSION,
        sequence: 0,
        keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
        capabilities: UiCapabilities::default(),
        root,
        execution: None,
    };
    validate_snapshot(&snapshot, &UiLimits::default())
        .map_err(|error| ProviderError::Generation(error.to_string()))?;
    serde_json::to_string_pretty(&snapshot)
        .map_err(|error| ProviderError::Generation(error.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedWorkflow {
    pub workflow_toml: String,
    pub layout_json: String,
    pub ui_json: Option<String>,
}
