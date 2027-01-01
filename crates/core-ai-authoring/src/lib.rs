//! Safe AI authoring state machine, provider security, and cross-platform rewriting.
#![forbid(unsafe_code)]

mod provider;
mod rewrite;
mod sanitizer;
mod state;

pub use provider::{
    AiGeneration, AiProvider, DeterministicTemplateProvider, GeneratedWorkflow, OllamaProvider,
    ProviderConfig, ProviderError, ProviderKind, ValidatedProvider, validate_provider_config,
};
pub use rewrite::{CrossPlatformRewriter, RewriteResult, TargetPlatform};
pub use sanitizer::{PromptContextSanitizer, SanitizedPrompt};
pub use state::{
    AuthoringError, AuthoringSession, AuthoringStage, AuthoringState, AuthoringStateKind,
    InstalledWorkflowBundle, PermissionDiff, PermissionReview, SimulationReport, TypeCheckReport,
};

pub const CRATE_NAME: &str = "sparkflow-core-ai-authoring";

#[cfg(test)]
mod tests;
