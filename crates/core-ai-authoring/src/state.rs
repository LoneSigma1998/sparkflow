use serde::{Deserialize, Serialize};
use serde_json::Value;
use sparkflow_core_capability::ResourceScope as CapabilityResourceScope;
use sparkflow_core_ir::{EffectLevel, ResourceScope, WorkflowDocument};
use sparkflow_ui_protocol::{
    Component, SemanticNode, UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub type SimulationReport = sparkflow_core_workflow::SimulationReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthoringStage {
    Draft,
    TypeCheck,
    PermissionReview,
    Simulated,
    LocalInstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthoringStateKind {
    Draft,
    TypeCheck,
    PermissionReview,
    Simulated,
    LocalInstall,
    Rejected,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub enum AuthoringState {
    #[default]
    Draft,
    TypeCheck {
        canonical_hash: String,
    },
    PermissionReview {
        canonical_hash: String,
        approved_by_user: bool,
    },
    Simulated {
        canonical_hash: String,
        approved_by_user: bool,
    },
    LocalInstall {
        canonical_hash: String,
    },
    Rejected {
        reason: String,
    },
    Failed {
        stage: AuthoringStage,
        reason: String,
    },
}
impl AuthoringState {
    #[must_use]
    pub const fn kind(&self) -> AuthoringStateKind {
        match self {
            Self::Draft => AuthoringStateKind::Draft,
            Self::TypeCheck { .. } => AuthoringStateKind::TypeCheck,
            Self::PermissionReview { .. } => AuthoringStateKind::PermissionReview,
            Self::Simulated { .. } => AuthoringStateKind::Simulated,
            Self::LocalInstall { .. } => AuthoringStateKind::LocalInstall,
            Self::Rejected { .. } => AuthoringStateKind::Rejected,
            Self::Failed { .. } => AuthoringStateKind::Failed,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthoringError {
    #[error("invalid authoring transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: AuthoringStateKind,
        to: AuthoringStateKind,
    },
    #[error("workflow type check failed: {0}")]
    TypeCheck(String),
    #[error("permission review failed: {0}")]
    PermissionReview(String),
    #[error("simulation failed: {0}")]
    Simulation(String),
    #[error("ui.json validation failed: {0}")]
    UiValidation(String),
    #[error("explicit user approval is required before local install")]
    ApprovalRequired,
    #[error("canonical hash mismatch, expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("node '{node_id}' has an undeclared side effect")]
    UndeclaredSideEffect { node_id: String },
    #[error("node '{node_id}' has an invalid resource scope: {reason}")]
    InvalidResourceScope { node_id: String, reason: String },
    #[error("installed workflow is not available")]
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeCheckReport {
    pub workflow_id: String,
    pub canonical_hash: String,
    pub node_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDiff {
    pub canonical_hash: String,
    pub capabilities: Vec<String>,
    pub capabilities_added: Vec<String>,
    pub added_capabilities: Vec<String>,
    pub resources: Vec<ResourceScope>,
    pub sensitive_resources: Vec<String>,
    pub sensitive_resource_warnings: Vec<String>,
    pub highest_risk: EffectLevel,
    pub requires_runtime_confirmation: bool,
    pub approved_by_user: bool,
}
impl PermissionDiff {
    #[must_use]
    pub fn is_approved(&self) -> bool {
        self.approved_by_user
    }
    #[must_use]
    pub fn new_capabilities(&self) -> &[String] {
        &self.capabilities_added
    }
    #[must_use]
    pub const fn requires_confirmation(&self) -> bool {
        self.requires_runtime_confirmation
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionReview {
    pub diff: PermissionDiff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledWorkflowBundle {
    pub workflow_id: String,
    pub canonical_hash: String,
    pub workflow_toml: String,
    pub layout_json: String,
    pub ui_json: Option<String>,
    pub installed_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
pub struct AuthoringSession {
    workflow_toml: String,
    layout_json: String,
    ui_json: Option<String>,
    state: AuthoringState,
    document: Option<WorkflowDocument>,
    type_check: Option<TypeCheckReport>,
    permission_review: Option<PermissionReview>,
    simulation: Option<SimulationReport>,
    installed: Option<InstalledWorkflowBundle>,
}

impl AuthoringSession {
    #[must_use]
    pub fn new(
        workflow_toml: impl Into<String>,
        layout_json: impl Into<String>,
        ui_json: Option<String>,
    ) -> Self {
        Self {
            workflow_toml: workflow_toml.into(),
            layout_json: layout_json.into(),
            ui_json,
            state: AuthoringState::Draft,
            document: None,
            type_check: None,
            permission_review: None,
            simulation: None,
            installed: None,
        }
    }
    #[must_use]
    pub fn from_files(workflow_toml: impl Into<String>, layout_json: impl Into<String>) -> Self {
        Self::new(workflow_toml, layout_json, None)
    }
    #[must_use]
    pub fn state(&self) -> &AuthoringState {
        &self.state
    }
    #[must_use]
    pub fn workflow_toml(&self) -> &str {
        &self.workflow_toml
    }
    #[must_use]
    pub fn layout_json(&self) -> &str {
        &self.layout_json
    }
    #[must_use]
    pub fn ui_json(&self) -> Option<&str> {
        self.ui_json.as_deref()
    }
    #[must_use]
    pub fn canonical_hash(&self) -> Option<&str> {
        match &self.state {
            AuthoringState::TypeCheck { canonical_hash }
            | AuthoringState::PermissionReview { canonical_hash, .. }
            | AuthoringState::Simulated { canonical_hash, .. }
            | AuthoringState::LocalInstall { canonical_hash } => Some(canonical_hash),
            _ => None,
        }
    }
    #[must_use]
    pub fn permission_diff(&self) -> Option<&PermissionDiff> {
        self.permission_review.as_ref().map(|review| &review.diff)
    }
    #[must_use]
    pub fn simulation_report(&self) -> Option<&SimulationReport> {
        self.simulation.as_ref()
    }
    #[must_use]
    pub fn installed_bundle(&self) -> Option<&InstalledWorkflowBundle> {
        self.installed.as_ref()
    }

    pub fn update_draft(
        &mut self,
        workflow_toml: impl Into<String>,
        layout_json: impl Into<String>,
        ui_json: Option<String>,
    ) {
        let workflow_toml = workflow_toml.into();
        let layout_json = layout_json.into();
        if self.workflow_toml != workflow_toml
            || self.layout_json != layout_json
            || self.ui_json != ui_json
        {
            self.workflow_toml = workflow_toml;
            self.layout_json = layout_json;
            self.ui_json = ui_json;
            self.reset_to_draft();
        }
    }
    pub fn edit_draft(&mut self, workflow_toml: impl Into<String>, layout_json: impl Into<String>) {
        self.update_draft(workflow_toml, layout_json, self.ui_json.clone());
    }
    pub fn set_workflow_toml(&mut self, workflow_toml: impl Into<String>) {
        self.update_draft(
            workflow_toml,
            self.layout_json.clone(),
            self.ui_json.clone(),
        );
    }
    fn reset_to_draft(&mut self) {
        self.state = AuthoringState::Draft;
        self.document = None;
        self.type_check = None;
        self.permission_review = None;
        self.simulation = None;
        self.installed = None;
    }

    pub fn type_check(&mut self) -> Result<TypeCheckReport, AuthoringError> {
        self.require_state(AuthoringStateKind::Draft, AuthoringStateKind::TypeCheck)?;
        let document = match sparkflow_core_ir::parse_files(&self.workflow_toml, &self.layout_json)
        {
            Ok(document) => document,
            Err(error) => {
                return Err(self.fail(
                    AuthoringStage::TypeCheck,
                    AuthoringError::TypeCheck(error.to_string()),
                ));
            }
        };
        if let Err(error) = reject_undeclared_side_effects(&document) {
            return Err(self.fail(AuthoringStage::TypeCheck, error));
        }
        if let Err(error) = validate_resource_scopes(&document) {
            return Err(self.fail(AuthoringStage::TypeCheck, error));
        }
        if let Err(error) = validate_optional_ui(self.ui_json.as_deref()) {
            return Err(self.fail(AuthoringStage::TypeCheck, error));
        }
        let hash = match document.content_hash() {
            Ok(hash) => hash,
            Err(error) => {
                return Err(self.fail(
                    AuthoringStage::TypeCheck,
                    AuthoringError::TypeCheck(error.to_string()),
                ));
            }
        };
        let report = TypeCheckReport {
            workflow_id: document.workflow.id.clone(),
            canonical_hash: hash.clone(),
            node_count: document.workflow.nodes.len(),
        };
        self.document = Some(document);
        self.type_check = Some(report.clone());
        self.state = AuthoringState::TypeCheck {
            canonical_hash: hash,
        };
        Ok(report)
    }

    pub fn permission_review(&mut self) -> Result<PermissionDiff, AuthoringError> {
        self.require_state(
            AuthoringStateKind::TypeCheck,
            AuthoringStateKind::PermissionReview,
        )?;
        if self.document.is_none() {
            return Err(self.fail(
                AuthoringStage::PermissionReview,
                AuthoringError::PermissionReview("missing type-checked document".into()),
            ));
        }
        let Some(hash) = self
            .type_check
            .as_ref()
            .map(|report| report.canonical_hash.clone())
        else {
            return Err(self.fail(
                AuthoringStage::PermissionReview,
                AuthoringError::PermissionReview("missing canonical hash".into()),
            ));
        };
        let document = self.document.as_ref().expect("checked above");
        if let Err(error) = validate_resource_scopes(document) {
            return Err(self.fail(AuthoringStage::PermissionReview, error));
        }
        let diff = permission_diff(document, hash.clone());
        self.permission_review = Some(PermissionReview { diff: diff.clone() });
        self.state = AuthoringState::PermissionReview {
            canonical_hash: hash,
            approved_by_user: false,
        };
        Ok(diff)
    }

    /// Reviews and records explicit user approval in one call.
    pub fn review_permissions(
        &mut self,
        approved_by_user: bool,
    ) -> Result<PermissionDiff, AuthoringError> {
        let mut diff = self.permission_review()?;
        self.set_approval(approved_by_user)?;
        diff.approved_by_user = approved_by_user;
        Ok(diff)
    }
    pub fn permission_review_with_approval(
        &mut self,
        approved_by_user: bool,
    ) -> Result<PermissionDiff, AuthoringError> {
        self.review_permissions(approved_by_user)
    }
    pub fn approve_permissions(&mut self) -> Result<(), AuthoringError> {
        self.set_approval(true)
    }
    fn set_approval(&mut self, approved: bool) -> Result<(), AuthoringError> {
        let AuthoringState::PermissionReview { canonical_hash, .. } = &self.state else {
            return Err(AuthoringError::InvalidTransition {
                from: self.state.kind(),
                to: AuthoringStateKind::PermissionReview,
            });
        };
        let hash = canonical_hash.clone();
        if let Some(review) = &mut self.permission_review {
            review.diff.approved_by_user = approved;
        }
        self.state = AuthoringState::PermissionReview {
            canonical_hash: hash,
            approved_by_user: approved,
        };
        Ok(())
    }

    pub fn simulate(&mut self) -> Result<SimulationReport, AuthoringError> {
        self.require_state(
            AuthoringStateKind::PermissionReview,
            AuthoringStateKind::Simulated,
        )?;
        let (hash, approved) = match &self.state {
            AuthoringState::PermissionReview {
                canonical_hash,
                approved_by_user,
            } => (canonical_hash.clone(), *approved_by_user),
            _ => unreachable!(),
        };
        let Some(document) = self.document.clone() else {
            return Err(self.fail(
                AuthoringStage::Simulated,
                AuthoringError::Simulation("missing type-checked document".into()),
            ));
        };
        let actual = match document.content_hash() {
            Ok(hash) => hash,
            Err(error) => {
                return Err(self.fail(
                    AuthoringStage::Simulated,
                    AuthoringError::Simulation(error.to_string()),
                ));
            }
        };
        if actual != hash {
            return Err(self.fail(
                AuthoringStage::Simulated,
                AuthoringError::HashMismatch {
                    expected: hash,
                    actual,
                },
            ));
        }
        let report = sparkflow_core_workflow::WorkflowSimulator::default()
            .simulate(&document.workflow, std::collections::BTreeMap::new())
            .map_err(|error| {
                self.fail(
                    AuthoringStage::Simulated,
                    AuthoringError::Simulation(error.to_string()),
                )
            })?;
        if report.workflow_hash != hash {
            return Err(self.fail(
                AuthoringStage::Simulated,
                AuthoringError::HashMismatch {
                    expected: hash,
                    actual: report.workflow_hash,
                },
            ));
        }
        self.simulation = Some(report.clone());
        self.state = AuthoringState::Simulated {
            canonical_hash: hash,
            approved_by_user: approved,
        };
        Ok(report)
    }

    pub fn install(
        &mut self,
        approved_by_user: bool,
    ) -> Result<InstalledWorkflowBundle, AuthoringError> {
        self.require_state(
            AuthoringStateKind::Simulated,
            AuthoringStateKind::LocalInstall,
        )?;
        let (hash, stored_approval) = match &self.state {
            AuthoringState::Simulated {
                canonical_hash,
                approved_by_user,
            } => (canonical_hash.clone(), *approved_by_user),
            _ => unreachable!(),
        };
        if !approved_by_user || !stored_approval {
            return Err(AuthoringError::ApprovalRequired);
        }
        let document = self.document.as_ref().ok_or(AuthoringError::NotInstalled)?;
        let actual = document
            .content_hash()
            .map_err(|error| AuthoringError::TypeCheck(error.to_string()))?;
        if actual != hash {
            return Err(AuthoringError::HashMismatch {
                expected: hash,
                actual,
            });
        }
        let simulation = self
            .simulation
            .as_ref()
            .ok_or(AuthoringError::NotInstalled)?;
        if simulation.workflow_hash != hash || simulation.side_effects_executed {
            return Err(AuthoringError::HashMismatch {
                expected: hash,
                actual: simulation.workflow_hash.clone(),
            });
        }
        let bundle = InstalledWorkflowBundle {
            workflow_id: document.workflow.id.clone(),
            canonical_hash: hash.clone(),
            workflow_toml: self.workflow_toml.clone(),
            layout_json: self.layout_json.clone(),
            ui_json: self.ui_json.clone(),
            installed_at_unix_ms: unix_ms(),
        };
        self.installed = Some(bundle.clone());
        self.state = AuthoringState::LocalInstall {
            canonical_hash: hash,
        };
        Ok(bundle)
    }
    pub fn local_install(
        &mut self,
        approved_by_user: bool,
    ) -> Result<InstalledWorkflowBundle, AuthoringError> {
        self.install(approved_by_user)
    }

    pub fn reject(&mut self, reason: impl Into<String>) {
        self.state = AuthoringState::Rejected {
            reason: reason.into(),
        };
    }
    fn require_state(
        &self,
        expected: AuthoringStateKind,
        to: AuthoringStateKind,
    ) -> Result<(), AuthoringError> {
        if self.state.kind() == expected {
            Ok(())
        } else {
            Err(AuthoringError::InvalidTransition {
                from: self.state.kind(),
                to,
            })
        }
    }
    fn fail(&mut self, stage: AuthoringStage, error: AuthoringError) -> AuthoringError {
        self.state = AuthoringState::Failed {
            stage,
            reason: error.to_string(),
        };
        error
    }
}

fn reject_undeclared_side_effects(document: &WorkflowDocument) -> Result<(), AuthoringError> {
    for node in &document.workflow.nodes {
        if node.effective_effect() != EffectLevel::Pure
            && node.capabilities.is_empty()
            && document.workflow.capabilities.is_empty()
            && node.resources.is_empty()
            && node.effect_scope.is_none()
        {
            return Err(AuthoringError::UndeclaredSideEffect {
                node_id: node.id.clone(),
            });
        }
    }
    Ok(())
}

fn validate_resource_scopes(document: &WorkflowDocument) -> Result<(), AuthoringError> {
    for node in &document.workflow.nodes {
        let mut resources = node
            .resources
            .iter()
            .map(|resource| resource.resource.clone())
            .collect::<Vec<_>>();
        if let Some(scope) = &node.effect_scope {
            resources.extend(scope.resources.iter().cloned());
        }
        if resources.is_empty() {
            continue;
        }
        CapabilityResourceScope::exact(resources).map_err(|error| {
            AuthoringError::InvalidResourceScope {
                node_id: node.id.clone(),
                reason: format!("{error:?}"),
            }
        })?;
    }
    Ok(())
}

pub(crate) fn permission_diff(document: &WorkflowDocument, hash: String) -> PermissionDiff {
    let mut capabilities = BTreeSet::new();
    capabilities.extend(
        document
            .workflow
            .capabilities
            .iter()
            .map(|capability| capability.name.clone()),
    );
    let mut resources = Vec::new();
    let mut highest_risk = EffectLevel::Pure;
    for node in &document.workflow.nodes {
        highest_risk = highest_risk.max(node.effective_effect());
        let declarations = if node.capabilities.is_empty() {
            &document.workflow.capabilities
        } else {
            &node.capabilities
        };
        capabilities.extend(
            declarations
                .iter()
                .map(|capability| capability.name.clone()),
        );
        resources.extend(node.resources.iter().cloned());
        if let Some(scope) = &node.effect_scope {
            resources.extend(scope.resources.iter().map(|resource| ResourceScope {
                kind: scope.boundary_name().to_owned(),
                resource: resource.clone(),
                operation: None,
            }));
        }
    }
    resources.sort_by(|left, right| {
        (&left.kind, &left.resource, &left.operation).cmp(&(
            &right.kind,
            &right.resource,
            &right.operation,
        ))
    });
    resources.dedup();
    let capability_list: Vec<String> = capabilities.into_iter().collect();
    let sensitive_resources: Vec<String> = resources
        .iter()
        .filter(|resource| is_sensitive(&resource.kind, &resource.resource))
        .map(|resource| resource.resource.clone())
        .collect();
    let mut warnings = sensitive_resources
        .iter()
        .map(|resource| format!("sensitive resource requires review: {resource}"))
        .collect::<Vec<_>>();
    warnings.sort();
    let requires_runtime_confirmation =
        highest_risk.requires_confirmation() || !sensitive_resources.is_empty();
    PermissionDiff {
        canonical_hash: hash,
        capabilities: capability_list.clone(),
        capabilities_added: capability_list.clone(),
        added_capabilities: capability_list,
        resources,
        sensitive_resources: sensitive_resources.clone(),
        sensitive_resource_warnings: warnings,
        highest_risk,
        requires_runtime_confirmation,
        approved_by_user: false,
    }
}

fn is_sensitive(kind: &str, resource: &str) -> bool {
    let value = format!("{} {}", kind, resource).to_ascii_lowercase();
    [
        "secret",
        "credential",
        "token",
        "keychain",
        "clipboard",
        "password",
        "private",
        "cookie",
        "env",
        "network",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

fn validate_optional_ui(ui_json: Option<&str>) -> Result<(), AuthoringError> {
    let Some(raw) = ui_json else { return Ok(()) };
    if raw.len() > 256 * 1024 {
        return Err(AuthoringError::UiValidation(
            "ui.json exceeds 256 KiB".into(),
        ));
    }
    let value: Value = serde_json::from_str(raw)
        .map_err(|error| AuthoringError::UiValidation(error.to_string()))?;
    reject_untrusted_ui_values(&value)?;
    let snapshot: UiStateSnapshot = serde_json::from_value(value)
        .map_err(|error| AuthoringError::UiValidation(error.to_string()))?;
    if snapshot.protocol_version != sparkflow_ui_protocol::UI_PROTOCOL_VERSION {
        return Err(AuthoringError::UiValidation(
            "unsupported UI protocol version".into(),
        ));
    }
    if snapshot
        .capabilities
        .supported_components
        .iter()
        .any(|kind| !Component::known_kinds().contains(&kind.as_str()))
    {
        return Err(AuthoringError::UiValidation(
            "unknown supported UI component".into(),
        ));
    }
    validate_snapshot(&snapshot, &UiLimits::default())
        .map_err(|error| AuthoringError::UiValidation(error.to_string()))?;
    reject_unknown_component(&snapshot.root)
}

fn reject_untrusted_ui_values(value: &Value) -> Result<(), AuthoringError> {
    let Some(object) = value.as_object() else {
        if let Some(values) = value.as_array() {
            for value in values {
                reject_untrusted_ui_values(value)?;
            }
        }
        return Ok(());
    };
    for (key, child) in object {
        let lower = key.to_ascii_lowercase();
        if ["html", "css", "style", "custom_component", "container"]
            .iter()
            .any(|blocked| lower == *blocked)
        {
            return Err(AuthoringError::UiValidation(format!(
                "forbidden UI field '{key}'"
            )));
        }
        if key == "type" {
            let Some(kind) = child.as_str() else {
                return Err(AuthoringError::UiValidation(
                    "component type must be a string".into(),
                ));
            };
            if !Component::known_kinds().contains(&kind) {
                return Err(AuthoringError::UiValidation(format!(
                    "unknown component '{kind}'"
                )));
            }
        }
        reject_untrusted_ui_values(child)?;
    }
    Ok(())
}

fn reject_unknown_component(node: &SemanticNode) -> Result<(), AuthoringError> {
    if matches!(node.component, Component::Unknown(_)) {
        return Err(AuthoringError::UiValidation("unknown component".into()));
    }
    for child in &node.children {
        reject_unknown_component(child)?;
    }
    Ok(())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u128::from(u64::MAX)) as u64
        })
}
