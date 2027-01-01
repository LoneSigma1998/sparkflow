use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The four ordered side-effect classes used by the capability broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EffectLevel {
    #[default]
    Pure,
    Reversible,
    Compensable,
    Irreversible,
}

impl EffectLevel {
    pub const fn requires_confirmation(self) -> bool {
        matches!(self, Self::Compensable | Self::Irreversible)
    }

    pub const fn is_irreversible(self) -> bool {
        matches!(self, Self::Irreversible)
    }
}

/// A resource range attached to an effect scope. Ranges are exact by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceScope {
    pub kind: String,
    pub resource: String,
    #[serde(default)]
    pub operation: Option<String>,
}

/// An explicit compensation action for a `compensable` node or scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationAction {
    pub node: String,
    #[serde(default)]
    pub parameters: BTreeMap<String, String>,
}

/// Ordered compensation plan. The actions are run in reverse effect order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationPlan {
    #[serde(default)]
    pub workflow_node: Option<String>,
    #[serde(default)]
    pub guarantee: Option<CompensationGuarantee>,
    #[serde(default)]
    pub actions: Vec<CompensationAction>,
    #[serde(default = "default_compensation_timeout")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompensationGuarantee {
    BestEffort,
    Verified,
}

const fn default_compensation_timeout() -> u64 {
    30_000
}

/// Runtime cancellation and compensation boundary for a workflow execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectScope {
    pub id: String,
    pub level: EffectLevel,
    #[serde(default)]
    pub resources: Vec<ResourceScope>,
    #[serde(default)]
    pub compensation: Option<CompensationPlan>,
}

impl EffectScope {
    pub fn requires_confirmation(&self) -> bool {
        self.level.requires_confirmation()
    }
}

/// Declared capability needed by a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRequirement {
    pub name: String,
    #[serde(default)]
    pub parameters: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for CapabilityRequirement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DetailedCapability {
            name: String,
            #[serde(default)]
            parameters: BTreeMap<String, String>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum CapabilityInput {
            Name(String),
            Detailed(DetailedCapability),
        }

        match CapabilityInput::deserialize(deserializer)? {
            CapabilityInput::Name(name) => Ok(Self {
                name,
                parameters: BTreeMap::new(),
            }),
            CapabilityInput::Detailed(DetailedCapability { name, parameters }) => {
                Ok(Self { name, parameters })
            }
        }
    }
}

/// A workflow trigger. Trigger semantics are interpreted by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    pub kind: String,
    #[serde(default)]
    pub value: Option<String>,
}

/// Closed set of node types understood by the M0 compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Input,
    Start,
    End,
    Transform,
    Action,
    Output,
    Approval,
    Compensation,
    Command,
    Script,
    Wasm,
    Http,
    WriteFile,
    #[serde(alias = "file_delete")]
    Delete,
    Publish,
    Payment,
    Condition,
    Merge,
    #[serde(alias = "network")]
    ExternalNetwork,
    Exfiltrate,
}

impl NodeKind {
    pub const fn implied_effect(self) -> EffectLevel {
        match self {
            Self::Input
            | Self::Start
            | Self::End
            | Self::Transform
            | Self::Output
            | Self::Condition
            | Self::Merge => EffectLevel::Pure,
            Self::Action | Self::Command | Self::Script | Self::Wasm | Self::Approval => {
                EffectLevel::Reversible
            }
            Self::Compensation => EffectLevel::Compensable,
            Self::WriteFile => EffectLevel::Reversible,
            Self::Delete
            | Self::Http
            | Self::Publish
            | Self::Payment
            | Self::ExternalNetwork
            | Self::Exfiltrate => EffectLevel::Irreversible,
        }
    }
}

/// A typed workflow node. Unknown fields are rejected at deserialization time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: String,
    #[serde(rename = "kind", alias = "type")]
    pub kind: NodeKind,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub effect: Option<EffectLevel>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityRequirement>,
    #[serde(default)]
    pub resources: Vec<ResourceScope>,
    #[serde(default)]
    pub compensation: Option<CompensationPlan>,
    #[serde(default)]
    #[serde(rename = "config", alias = "parameters")]
    pub parameters: BTreeMap<String, toml::Value>,
    #[serde(default)]
    pub effect_scope: Option<EffectScopeDeclaration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectScopeDeclaration {
    pub resources: Vec<String>,
    pub boundary: EffectBoundary,
    #[serde(default)]
    pub sensitive_data: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectBoundary {
    Local,
    Filesystem,
    Network,
    ExternalProcess,
    Publication,
    Payment,
}

impl EffectScopeDeclaration {
    pub const fn boundary_name(&self) -> &'static str {
        match self.boundary {
            EffectBoundary::Local => "local",
            EffectBoundary::Filesystem => "filesystem",
            EffectBoundary::Network => "network",
            EffectBoundary::ExternalProcess => "external_process",
            EffectBoundary::Publication => "publication",
            EffectBoundary::Payment => "payment",
        }
    }

    pub const fn implied_effect(&self) -> EffectLevel {
        match self.boundary {
            EffectBoundary::Network | EffectBoundary::Publication | EffectBoundary::Payment => {
                EffectLevel::Irreversible
            }
            EffectBoundary::ExternalProcess => EffectLevel::Compensable,
            EffectBoundary::Local | EffectBoundary::Filesystem => EffectLevel::Reversible,
        }
    }
}

impl Node {
    /// Returns the declared or inferred effect. Irreversible node kinds always win.
    pub fn effective_effect(&self) -> EffectLevel {
        let implied = self.kind.implied_effect();
        let implied = self
            .effect_scope
            .as_ref()
            .map_or(implied, |scope| implied.max(scope.implied_effect()));
        let implied = self.compensation.as_ref().map_or(implied, |plan| {
            if matches!(plan.guarantee, Some(CompensationGuarantee::BestEffort)) {
                EffectLevel::Irreversible
            } else {
                implied
            }
        });
        match self.effect {
            Some(_) if implied == EffectLevel::Irreversible => EffectLevel::Irreversible,
            Some(explicit) => explicit.max(implied),
            None => implied,
        }
    }

    pub fn effect_scope(&self) -> EffectScope {
        let mut resources = self.resources.clone();
        if let Some(declaration) = &self.effect_scope {
            resources.extend(declaration.resources.iter().map(|resource| ResourceScope {
                kind: declaration.boundary_name().to_owned(),
                resource: resource.clone(),
                operation: None,
            }));
        }
        EffectScope {
            id: self.id.clone(),
            level: self.effective_effect(),
            resources,
            compensation: self.compensation.clone(),
        }
    }
}

/// Directed edge in the workflow DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    #[serde(rename = "from", alias = "source")]
    pub from: String,
    #[serde(rename = "to", alias = "target")]
    pub to: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub condition: Option<String>,
}

/// Canonical workflow logic file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    #[serde(alias = "version")]
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub dependencies_lock_hash: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub triggers: Vec<Trigger>,
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityRequirement>,
    #[serde(default)]
    pub entrypoints: Vec<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub metadata: Option<WorkflowMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowMetadata {
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
}

/// A node's canvas placement. It has no execution semantics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutNode {
    pub id: String,
    pub x: f64,
    pub y: f64,
    #[serde(default = "default_layout_size")]
    pub width: f64,
    #[serde(default = "default_layout_size")]
    pub height: f64,
    #[serde(default)]
    pub collapsed: bool,
}

const fn default_layout_size() -> f64 {
    160.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutGroup {
    pub id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub collapsed: bool,
}

/// Canvas layout file kept separate from workflow semantics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    #[serde(alias = "version")]
    pub schema_version: u32,
    pub workflow_id: String,
    pub nodes: Vec<LayoutNode>,
    #[serde(default)]
    pub groups: Vec<LayoutGroup>,
}

/// Parsed, validated pair of workflow and layout files.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WorkflowDocument {
    pub workflow: Workflow,
    pub layout: Layout,
}

impl WorkflowDocument {
    pub fn validate(&self) -> Result<(), crate::IrError> {
        crate::validation::validate_workflow(&self.workflow)?;
        crate::validation::validate_layout(&self.layout)?;
        crate::validation::validate_dag(&self.workflow)?;
        if self.workflow.id != self.layout.workflow_id {
            return Err(crate::IrError::LayoutNodeMismatch);
        }
        Ok(())
    }

    pub fn effect_scopes(&self) -> Vec<EffectScope> {
        self.workflow.nodes.iter().map(Node::effect_scope).collect()
    }

    pub fn canonical_serialization(&self) -> Result<String, crate::IrError> {
        crate::canonical_serialization(self)
    }

    pub fn content_hash(&self) -> Result<String, crate::IrError> {
        crate::canonical_hash(self)
    }
}

impl Workflow {
    pub fn validate(&self) -> Result<(), crate::IrError> {
        crate::validation::validate_workflow(self)?;
        crate::validation::validate_dag(self)
    }
}

impl Layout {
    pub fn validate(&self) -> Result<(), crate::IrError> {
        crate::validation::validate_layout(self)
    }
}
