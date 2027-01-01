use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    let lower = host.to_ascii_lowercase();
    if lower == "169.254.169.254"
        || lower.ends_with(".local")
        || lower == "0.0.0.0"
        || lower == "::1"
    {
        return true;
    }
    let octets: Option<Vec<u8>> = lower.split('.').map(|part| part.parse().ok()).collect();
    matches!(
        octets.as_deref(),
        Some([10, ..])
            | Some([127, ..])
            | Some([192, 168, ..])
            | Some([172, 16..=31, ..])
            | Some([169, 254, ..])
    )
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

/// Bounded redaction before any model transport is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptContextSanitizer {
    pub max_input_bytes: usize,
}
impl Default for PromptContextSanitizer {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPrompt {
    pub text: String,
    pub redactions: usize,
}
impl PromptContextSanitizer {
    #[must_use]
    pub const fn new(max_input_bytes: usize) -> Self {
        Self { max_input_bytes }
    }

    pub fn sanitize(&self, input: &str) -> Result<SanitizedPrompt, ProviderError> {
        if input.len() > self.max_input_bytes {
            return Err(ProviderError::ContextTooLarge {
                limit: self.max_input_bytes,
            });
        }
        let mut output = String::with_capacity(input.len());
        let mut redactions = 0usize;
        let mut pem = false;
        for line in input.lines() {
            if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
                pem = true;
                output.push_str("[REDACTED_PEM_PRIVATE_KEY]\n");
                redactions = redactions.saturating_add(1);
                continue;
            }
            if pem {
                if line.contains("-----END") && line.contains("PRIVATE KEY") {
                    pem = false;
                }
                continue;
            }
            let (clean, count) = redact_line(line);
            output.push_str(&clean);
            output.push('\n');
            redactions = redactions.saturating_add(count);
        }
        if !input.ends_with(['\n', '\r']) {
            output.pop();
        }
        Ok(SanitizedPrompt {
            text: output,
            redactions,
        })
    }
}

fn redact_line(line: &str) -> (String, usize) {
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut bearer = false;
    for (index, token) in line.split_inclusive(char::is_whitespace).enumerate() {
        let trimmed = token.trim_end_matches(char::is_whitespace);
        let whitespace = &token[trimmed.len()..];
        let lower = trimmed.to_ascii_lowercase();
        let env_secret = lower.split_once('=').is_some_and(|(key, _)| {
            [
                "api_key",
                "apikey",
                "secret",
                "token",
                "password",
                "private_key",
                "clipboard",
            ]
            .iter()
            .any(|needle| key.contains(needle))
        });
        let sensitive = bearer
            || env_secret
            || trimmed.starts_with("sk-")
            || trimmed.starts_with("ghp_")
            || trimmed.starts_with("gho_")
            || trimmed.starts_with("AKIA")
            || trimmed.starts_with("xoxb-")
            || trimmed.starts_with("xoxp-");
        if index > 0 && bearer {
            bearer = false;
        }
        if lower == "bearer" {
            out.push_str(trimmed);
            out.push_str(whitespace);
            bearer = true;
        } else if sensitive {
            if let Some((key, _)) = trimmed.split_once('=') {
                out.push_str(key);
                out.push_str("=[REDACTED]");
            } else {
                out.push_str("[REDACTED]");
            }
            out.push_str(whitespace);
            count = count.saturating_add(1);
        } else {
            out.push_str(trimmed);
            out.push_str(whitespace);
        }
    }
    if !line.is_empty() && !line.ends_with(char::is_whitespace) {
        let last = line.split_whitespace().last().unwrap_or_default();
        let already = out.split_whitespace().last().unwrap_or_default();
        if already == last
            && (last.starts_with("sk-") || last.starts_with("ghp_") || last.starts_with("AKIA"))
        {
            out.truncate(out.len().saturating_sub(last.len()));
            out.push_str("[REDACTED]");
            count = count.saturating_add(1);
        }
    }
    (out, count)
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
        if description.trim().is_empty() {
            return Err(ProviderError::EmptyPrompt);
        }
        let _ = self.sanitizer.sanitize(context)?;
        let digest = Sha256::digest(description.trim().as_bytes());
        let short = digest[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let workflow_id = format!("ai.generated.{short}");
        let name = toml_string(&description.trim().replace(['\n', '\r'], " "));
        let workflow_toml = format!(
            "schema_version = 1\nid = \"{workflow_id}\"\nname = {name}\n\n[[nodes]]\nid = \"start\"\nkind = \"start\"\n\n[[nodes]]\nid = \"describe\"\nkind = \"transform\"\nconfig = {{ description = {name} }}\n\n[[nodes]]\nid = \"end\"\nkind = \"end\"\n\n[[edges]]\nfrom = \"start\"\nto = \"describe\"\n\n[[edges]]\nfrom = \"describe\"\nto = \"end\"\n"
        );
        let layout_json = format!(
            "{{\"schema_version\":1,\"workflow_id\":\"{workflow_id}\",\"nodes\":[{{\"id\":\"start\",\"x\":0,\"y\":0}},{{\"id\":\"describe\",\"x\":220,\"y\":0}},{{\"id\":\"end\",\"x\":440,\"y\":0}}]}}"
        );
        Ok(AiGeneration {
            workflow_toml,
            layout_json,
            ui_json: self.include_ui.then(|| minimal_ui_json(&workflow_id)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedWorkflow {
    pub workflow_toml: String,
    pub layout_json: String,
    pub ui_json: Option<String>,
}
fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn minimal_ui_json(workflow_id: &str) -> String {
    format!(
        r##"{{"schema_version":1,"theme":{{"colors":{{"surface":"#FFFFFF","text":"#111111","accent":"#0066CC","danger":"#CC0000"}},"typography":{{"family":"system-ui","size":14,"weight":400}},"radii":{{"window":8,"card":6,"control":4}},"spacing":{{"xs":4,"sm":8,"md":12,"lg":16}},"density":"compact"}},"limits":{{"max_nodes":100,"max_text_bytes":10000,"max_depth":8,"max_image_pixels":1000000,"max_stream_events":4096}},"root":{{"id":"root","type":"notice","accessibility_label":"Generated workflow","props":{{"message":"{}"}}}}}}"##,
        workflow_id
    )
}
