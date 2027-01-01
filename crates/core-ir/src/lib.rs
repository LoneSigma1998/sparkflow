//! Sparkflow's strict workflow intermediate representation.
//!
//! The logic file (`workflow.toml`) and canvas file (`layout.json`) are parsed
//! independently, then joined into [`WorkflowDocument`].  Every wire-facing
//! struct rejects unknown fields so a typo cannot silently change an execution.

mod error;
mod model;
mod parser;
mod validation;

pub use error::IrError;
pub use model::{
    CapabilityRequirement, CompensationAction, CompensationGuarantee, CompensationPlan, Edge,
    EffectBoundary, EffectLevel, EffectScope, EffectScopeDeclaration, Layout, LayoutGroup,
    LayoutNode, Node, NodeKind, ResourceScope, Trigger, Workflow, WorkflowDocument,
    WorkflowMetadata,
};
/// Compatibility aliases for callers that use the side-effect terminology.
pub type SideEffect = EffectLevel;
pub type SideEffectClass = EffectLevel;
pub use parser::{parse_files, parse_layout, parse_workflow};
pub use validation::{canonical_hash, canonical_json, canonical_serialization, validate_dag};
