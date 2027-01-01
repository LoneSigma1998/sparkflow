use thiserror::Error;

/// Errors returned while parsing or validating a workflow IR document.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IrError {
    #[error("workflow TOML parse error: {0}")]
    WorkflowParse(String),
    #[error("layout JSON parse error: {0}")]
    LayoutParse(String),
    #[error("unknown or unsupported schema version {0}")]
    UnsupportedSchema(u32),
    #[error("invalid workflow: {0}")]
    InvalidWorkflow(String),
    #[error("invalid layout: {0}")]
    InvalidLayout(String),
    #[error("workflow and layout do not refer to the same node set")]
    LayoutNodeMismatch,
    #[error("canonical serialization failed: {0}")]
    CanonicalSerialization(String),
}
