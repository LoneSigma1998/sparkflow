use serde_json::{Value, json};
use sparkflow_core_audit::{AuditLog, AuditQuery};
use sparkflow_core_capability::{CapabilityBroker, Policy, Signature};
use sparkflow_core_ir::{Workflow, parse_files};
use sparkflow_core_protocol::{ControlPlaneRpcEnvelope, RpcLimits, RpcReply};
use sparkflow_core_workflow::{
    CancellationToken, DefaultNodeRunner, EffectScope, ExecutionOutcome, WorkflowExecutor,
    WorkflowSimulator, workflow_hash,
};
use sparkflow_ui_protocol::{ThemeTokens, validate_theme};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("invalid UTF-8 payload")]
    InvalidUtf8,
    #[error("invalid JSON payload: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    #[error("workflow validation failed: {0}")]
    Workflow(String),
    #[error("workflow not found: {0}")]
    NotFound(String),
    #[error("audit operation failed: {0}")]
    Audit(String),
    #[error("runtime operation failed: {0}")]
    Runtime(String),
}

pub trait AiAuthoringService: Send + Sync {
    fn draft(&self, input: &Value) -> Result<Value, ServiceError>;
    fn typecheck(&self, input: &Value) -> Result<Value, ServiceError>;
    fn permission_diff(&self, input: &Value) -> Result<Value, ServiceError>;
    fn simulate(&self, input: &Value) -> Result<Value, ServiceError>;
    fn install(&self, input: &Value) -> Result<Value, ServiceError>;
    fn rewrite_platform(&self, input: &Value) -> Result<Value, ServiceError>;
}

#[derive(Debug, Default)]
pub struct OfflineAiAuthoringService;

impl OfflineAiAuthoringService {
    fn stage(input: &Value) -> Option<&str> {
        input.get("stage").and_then(Value::as_str)
    }

    fn require_stage(input: &Value, expected: &str) -> Result<(), ServiceError> {
        if Self::stage(input) != Some(expected) {
            return Err(ServiceError::InvalidPayload(format!(
                "authoring state must be {expected} before this transition"
            )));
        }
        Ok(())
    }

    fn workflow(input: &Value) -> Result<(String, String, Workflow), ServiceError> {
        let workflow_toml = required_string(input, "workflow_toml")?;
        let layout_json = required_string(input, "layout_json")?;
        let document = parse_files(&workflow_toml, &layout_json)
            .map_err(|error| ServiceError::Workflow(error.to_string()))?;
        let workflow = document.workflow;
        Ok((workflow_toml, layout_json, workflow))
    }

    fn transition(
        input: &Value,
        from: &str,
        to: &str,
        extra: Value,
    ) -> Result<Value, ServiceError> {
        Self::require_stage(input, from)?;
        let mut result = match extra {
            Value::Object(value) => value,
            _ => serde_json::Map::new(),
        };
        for key in ["workflow_toml", "layout_json"] {
            if !result.contains_key(key)
                && let Some(value) = input.get(key)
            {
                result.insert(key.into(), value.clone());
            }
        }
        result.insert("stage".into(), Value::String(to.into()));
        Ok(Value::Object(result))
    }
}

impl AiAuthoringService for OfflineAiAuthoringService {
    fn draft(&self, input: &Value) -> Result<Value, ServiceError> {
        if Self::stage(input).is_some() {
            return Err(ServiceError::InvalidPayload(
                "draft must start the authoring state machine".into(),
            ));
        }
        Ok(
            json!({"stage":"Draft","workflow_toml":input.get("workflow_toml"),"layout_json":input.get("layout_json"),"offline":true}),
        )
    }

    fn typecheck(&self, input: &Value) -> Result<Value, ServiceError> {
        let (workflow_toml, layout_json, workflow) = Self::workflow(input)?;
        Self::transition(
            input,
            "Draft",
            "TypeCheck",
            json!({
                "workflow_id": workflow.id,
                "workflow_toml": workflow_toml,
                "layout_json": layout_json,
                "valid": true,
            }),
        )
    }

    fn permission_diff(&self, input: &Value) -> Result<Value, ServiceError> {
        let (workflow_toml, layout_json, workflow) = Self::workflow(input)?;
        let permissions = workflow
            .capabilities
            .iter()
            .map(|item| item.name.clone())
            .collect::<Vec<_>>();
        Self::transition(
            input,
            "TypeCheck",
            "PermissionReview",
            json!({"workflow_id":workflow.id,"workflow_toml":workflow_toml,"layout_json":layout_json,"required":permissions,"added":permissions,"removed":[]}),
        )
    }

    fn simulate(&self, input: &Value) -> Result<Value, ServiceError> {
        let (_, _, workflow) = Self::workflow(input)?;
        let report = WorkflowSimulator::default()
            .simulate(&workflow, inputs(input))
            .map_err(|error| ServiceError::Workflow(error.to_string()))?;
        Self::transition(
            input,
            "PermissionReview",
            "Simulated",
            serde_json::to_value(report)?,
        )
    }

    fn install(&self, input: &Value) -> Result<Value, ServiceError> {
        let (workflow_toml, layout_json, workflow) = Self::workflow(input)?;
        Self::require_stage(input, "Simulated")?;
        Ok(
            json!({"stage":"LocalInstall","workflow_id":workflow.id,"workflow_toml":workflow_toml,"layout_json":layout_json,"installed":true}),
        )
    }

    fn rewrite_platform(&self, input: &Value) -> Result<Value, ServiceError> {
        let platform = required_string(input, "platform")?;
        if !matches!(platform.as_str(), "macos" | "windows" | "linux") {
            return Err(ServiceError::InvalidPayload(
                "platform must be macos, windows, or linux".into(),
            ));
        }
        Ok(
            json!({"stage":"Draft","platform":platform,"workflow_toml":input.get("workflow_toml"),"layout_json":input.get("layout_json"),"rewritten":true}),
        )
    }
}

#[derive(Clone)]
struct StoredWorkflow {
    workflow_toml: String,
    layout_json: String,
    workflow: Workflow,
}

pub struct ControlPlaneService {
    workflows: Mutex<BTreeMap<String, StoredWorkflow>>,
    audit: Arc<AuditLog>,
    broker: Mutex<CapabilityBroker>,
    ai: Arc<dyn AiAuthoringService>,
    theme: Mutex<ThemeTokens>,
    hotkeys: Mutex<Vec<Value>>,
    executions: Arc<Mutex<BTreeMap<String, CancellationToken>>>,
}

impl std::fmt::Debug for ControlPlaneService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ControlPlaneService")
            .finish_non_exhaustive()
    }
}

impl Default for ControlPlaneService {
    fn default() -> Self {
        let _ = sparkflow_core_ai_authoring::CRATE_NAME;
        Self::new(Arc::new(OfflineAiAuthoringService))
            .expect("in-memory audit log and default capability policy are valid")
    }
}

impl ControlPlaneService {
    pub fn new(ai: Arc<dyn AiAuthoringService>) -> Result<Self, ServiceError> {
        let audit = Arc::new(
            AuditLog::open_in_memory().map_err(|error| ServiceError::Audit(error.to_string()))?,
        );
        let broker = CapabilityBroker::new(
            Signature {
                signer: "sparkflow-core".into(),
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
        Ok(Self {
            workflows: Mutex::new(BTreeMap::new()),
            audit,
            broker: Mutex::new(broker),
            ai,
            theme: Mutex::new(ThemeTokens::default()),
            hotkeys: Mutex::new(Vec::new()),
            executions: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub fn audit(&self) -> Arc<AuditLog> {
        Arc::clone(&self.audit)
    }

    pub fn call(&self, envelope: &ControlPlaneRpcEnvelope) -> Result<RpcReply, ServiceError> {
        self.call_with_limits(envelope, &RpcLimits::default())
    }

    pub fn call_with_limits(
        &self,
        envelope: &ControlPlaneRpcEnvelope,
        limits: &RpcLimits,
    ) -> Result<RpcReply, ServiceError> {
        envelope
            .validate(limits)
            .map_err(|error| ServiceError::InvalidPayload(error.to_string()))?;
        let payload =
            std::str::from_utf8(&envelope.payload).map_err(|_| ServiceError::InvalidUtf8)?;
        let value: Value = serde_json::from_str(payload)?;
        let result = self.dispatch(&envelope.method, &value);
        Ok(match result {
            Ok((status, body)) => RpcReply {
                request_id: envelope.request_id.clone(),
                status_code: status,
                error_code: String::new(),
                error_message: String::new(),
                payload: serde_json::to_vec(&body)?,
            },
            Err(error) => RpcReply {
                request_id: envelope.request_id.clone(),
                status_code: status_for(&error),
                error_code: error_code(&error),
                error_message: error.to_string(),
                payload: Vec::new(),
            },
        })
    }

    fn dispatch(&self, method: &str, input: &Value) -> Result<(u32, Value), ServiceError> {
        validate_payload_keys(method, input)?;
        match method {
            "workflow.list" => self.workflow_list(),
            "workflow.get" => self.workflow_get(input),
            "workflow.save" => self.workflow_save(input),
            "workflow.validate" => self.workflow_validate(input),
            "workflow.simulate" => self.workflow_simulate(input),
            "workflow.execute" => self.workflow_execute(input),
            "workflow.cancel" => self.workflow_cancel(input),
            "ai.draft" => Ok((200, self.ai.draft(input)?)),
            "ai.typecheck" => Ok((200, self.ai.typecheck(input)?)),
            "ai.permission_diff" => Ok((200, self.ai.permission_diff(input)?)),
            "ai.simulate" => Ok((200, self.ai.simulate(input)?)),
            "ai.install" => self.ai_install(input),
            "ai.rewrite_platform" => Ok((200, self.ai.rewrite_platform(input)?)),
            "capability.list_grants" => self.capability_list(),
            "capability.revoke" => self.capability_revoke(input),
            "capability.kill_switch" => self.capability_kill_switch(input),
            "audit.query" => self.audit_query(input),
            "audit.verify_chain" => self.audit_verify(),
            "audit.export_jsonl" => self.audit_export(input),
            "theme.get_tokens" => self.theme_get(),
            "theme.set_tokens" => self.theme_set(input),
            "hotkey.list_leases" => self.hotkey_list(),
            "hotkey.check_conflicts" => self.hotkey_conflicts(input),
            other => Err(ServiceError::NotFound(other.into())),
        }
    }

    fn workflow_list(&self) -> Result<(u32, Value), ServiceError> {
        let workflows = self
            .workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?;
        Ok((
            200,
            json!({"workflows": workflows.values().map(|item| json!({"id":item.workflow.id,"name":item.workflow.name})).collect::<Vec<_>>()}),
        ))
    }

    fn workflow_get(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_string(input, "id")?;
        let workflows = self
            .workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?;
        let item = workflows
            .get(&id)
            .ok_or_else(|| ServiceError::NotFound(id.clone()))?;
        Ok((
            200,
            json!({"id":id,"workflow_toml":item.workflow_toml,"layout_json":item.layout_json,"content_hash":workflow_hash(&item.workflow).map_err(|error| ServiceError::Workflow(error.to_string()))?}),
        ))
    }

    fn workflow_save(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let stored = parse_stored(input)?;
        let requested_id = required_string(input, "id")?;
        if requested_id != stored.workflow.id {
            return Err(ServiceError::InvalidPayload(
                "id does not match workflow_toml id".into(),
            ));
        }
        let id = stored.workflow.id.clone();
        self.workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?
            .insert(id.clone(), stored);
        self.audit_mutation("workflow.save", json!({"id":id}))?;
        Ok((200, json!({"saved":true,"id":id})))
    }

    fn workflow_validate(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let stored = parse_stored(input)?;
        Ok((
            200,
            json!({"valid":true,"id":stored.workflow.id,"content_hash":workflow_hash(&stored.workflow).map_err(|error| ServiceError::Workflow(error.to_string()))?}),
        ))
    }

    fn workflow_simulate(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let stored = parse_stored(input)?;
        let report = WorkflowSimulator::default()
            .simulate(&stored.workflow, inputs(input))
            .map_err(|error| ServiceError::Workflow(error.to_string()))?;
        Ok((200, serde_json::to_value(report)?))
    }

    fn workflow_execute(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let stored = workflow_from_input(input, &self.workflows)?;
        let dry_run = input
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let id = stored.workflow.id.clone();
        if dry_run {
            let report = WorkflowSimulator::default()
                .simulate(&stored.workflow, inputs(input))
                .map_err(|error| ServiceError::Workflow(error.to_string()))?;
            self.audit_mutation("workflow.execute", json!({"id":id,"dry_run":true}))?;
            return Ok((200, serde_json::to_value(report)?));
        }
        let execution_id = format!("{}:cp-{}", id, unique_id());
        let cancellation = CancellationToken::new();
        self.executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .insert(execution_id.clone(), cancellation.clone());
        let audit = Arc::clone(&self.audit);
        let broker = self
            .broker
            .lock()
            .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?
            .clone();
        let vars = inputs(input);
        let workflow = stored.workflow;
        let thread_execution_id = execution_id.clone();
        let map = Arc::clone(&self.executions);
        thread::spawn(move || {
            let scope =
                EffectScope::with_token_and_id(cancellation.clone(), thread_execution_id.clone());
            let outcome = WorkflowExecutor::new(workflow, DefaultNodeRunner, broker, audit.clone())
                .and_then(|executor| executor.execute_with_scope(vars, scope));
            let summary = match outcome {
                Ok(ExecutionOutcome::Completed { .. }) => "completed",
                Ok(ExecutionOutcome::Cancelled { .. }) => "cancelled",
                Ok(ExecutionOutcome::PendingConfirmation { .. }) => "pending_confirmation",
                Ok(ExecutionOutcome::PermissionDenied { .. }) => "permission_denied",
                Ok(ExecutionOutcome::Failed { .. }) => "failed",
                Err(_) => "failed",
            };
            let _ = audit.append_value("workflow.execution.completed", json!({"status":summary}));
            if let Ok(mut guard) = map.lock() {
                guard.remove(&thread_execution_id);
            }
        });
        self.audit_mutation(
            "workflow.execute",
            json!({"id":id,"dry_run":false,"execution_id":execution_id}),
        )?;
        Ok((202, json!({"started":true,"execution_id":execution_id})))
    }

    fn workflow_cancel(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let execution_id = required_string(input, "execution_id")?;
        let token = self
            .executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .get(&execution_id)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(execution_id.clone()))?;
        token.cancel();
        Ok((200, json!({"cancelled":true,"execution_id":execution_id})))
    }

    fn ai_install(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let installed = self.ai.install(input)?;
        let stored = parse_stored(input)?;
        let id = stored.workflow.id.clone();
        self.workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?
            .insert(id.clone(), stored);
        self.audit_mutation("ai.install", json!({"id":id}))?;
        Ok((200, installed))
    }

    fn capability_list(&self) -> Result<(u32, Value), ServiceError> {
        let active = self
            .broker
            .lock()
            .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?
            .kill_switch_active();
        Ok((200, json!({"grants":[],"kill_switch_active":active})))
    }

    fn capability_revoke(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let grant_id = required_string(input, "grant_id")?;
        self.broker
            .lock()
            .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?
            .revoke_grant(&grant_id)
            .map_err(|error| ServiceError::Runtime(error.to_string()))?;
        self.audit_mutation("capability.revoke", json!({"grant_id":grant_id}))?;
        Ok((200, json!({"revoked":true,"grant_id":grant_id})))
    }

    fn capability_kill_switch(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let reason = required_string(input, "reason")?;
        self.broker
            .lock()
            .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?
            .set_kill_switch(true);
        let running = self
            .executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for token in running {
            token.cancel();
        }
        self.audit_mutation("capability.kill_switch", json!({"reason":reason}))?;
        Ok((200, json!({"active":true})))
    }

    fn audit_query(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let query = AuditQuery {
            event_type: input
                .get("action_filter")
                .and_then(Value::as_str)
                .map(str::to_owned),
            limit: input
                .get("limit")
                .and_then(Value::as_u64)
                .map(|value| value.min(10_000) as usize),
            ..AuditQuery::default()
        };
        Ok((
            200,
            json!({"records":self.audit.query(&query).map_err(|error| ServiceError::Audit(error.to_string()))?}),
        ))
    }

    fn audit_verify(&self) -> Result<(u32, Value), ServiceError> {
        self.audit
            .verify_chain()
            .map_err(|error| ServiceError::Audit(error.to_string()))?;
        Ok((200, json!({"valid":true})))
    }

    fn audit_export(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let query = AuditQuery {
            limit: input
                .get("limit")
                .and_then(Value::as_u64)
                .map(|value| value.min(10_000) as usize),
            ..AuditQuery::default()
        };
        Ok((
            200,
            json!({"jsonl":self.audit.export_json_lines(&query).map_err(|error| ServiceError::Audit(error.to_string()))?}),
        ))
    }

    fn theme_get(&self) -> Result<(u32, Value), ServiceError> {
        Ok((
            200,
            json!({"tokens":self.theme.lock().map_err(|_| ServiceError::Runtime("theme lock poisoned".into()))?.clone()}),
        ))
    }

    fn theme_set(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let tokens = input
            .get("tokens")
            .cloned()
            .unwrap_or_else(|| input.clone());
        let theme: ThemeTokens = serde_json::from_value(tokens)?;
        validate_theme(&theme).map_err(|error| ServiceError::InvalidPayload(error.to_string()))?;
        if theme.typography.family.len() > 128 || contains_markup(&theme.typography.family) {
            return Err(ServiceError::InvalidPayload(
                "theme typography contains unsafe markup".into(),
            ));
        }
        *self
            .theme
            .lock()
            .map_err(|_| ServiceError::Runtime("theme lock poisoned".into()))? = theme.clone();
        self.audit_mutation("theme.set_tokens", serde_json::to_value(&theme)?)?;
        Ok((200, json!({"updated":true,"tokens":theme})))
    }

    fn hotkey_list(&self) -> Result<(u32, Value), ServiceError> {
        Ok((
            200,
            json!({"leases":self.hotkeys.lock().map_err(|_| ServiceError::Runtime("hotkey lock poisoned".into()))?.clone()}),
        ))
    }

    fn hotkey_conflicts(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let scope = required_string(input, "scope")?;
        let hotkey = required_string(input, "hotkey")?;
        let leases = self
            .hotkeys
            .lock()
            .map_err(|_| ServiceError::Runtime("hotkey lock poisoned".into()))?;
        let conflicts = leases
            .iter()
            .filter(|lease| {
                lease.get("scope").and_then(Value::as_str) == Some(scope.as_str())
                    && lease.get("hotkey").and_then(Value::as_str) == Some(hotkey.as_str())
            })
            .cloned()
            .collect::<Vec<_>>();
        Ok((
            200,
            json!({"conflicts":conflicts,"has_conflicts":!conflicts.is_empty()}),
        ))
    }

    fn audit_mutation(&self, event: &str, payload: Value) -> Result<(), ServiceError> {
        self.audit
            .append_value(event, payload)
            .map(|_| ())
            .map_err(|error| ServiceError::Audit(error.to_string()))
    }
}

fn parse_stored(input: &Value) -> Result<StoredWorkflow, ServiceError> {
    let workflow_toml = required_string(input, "workflow_toml")?;
    let layout_json = required_string(input, "layout_json")?;
    let document = parse_files(&workflow_toml, &layout_json)
        .map_err(|error| ServiceError::Workflow(error.to_string()))?;
    Ok(StoredWorkflow {
        workflow_toml,
        layout_json,
        workflow: document.workflow,
    })
}

fn workflow_from_input(
    input: &Value,
    workflows: &Mutex<BTreeMap<String, StoredWorkflow>>,
) -> Result<StoredWorkflow, ServiceError> {
    if input.get("workflow_toml").is_some() || input.get("layout_json").is_some() {
        return parse_stored(input);
    }
    let id = required_string(input, "id")?;
    workflows
        .lock()
        .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?
        .get(&id)
        .cloned()
        .ok_or(ServiceError::NotFound(id))
}

fn validate_payload_keys(method: &str, input: &Value) -> Result<(), ServiceError> {
    let Some(object) = input.as_object() else {
        return Err(ServiceError::InvalidPayload(
            "payload must be a JSON object".into(),
        ));
    };
    let allowed: &[&str] = match method {
        "workflow.list" | "audit.verify_chain" | "theme.get_tokens" | "hotkey.list_leases" => &[],
        "workflow.get" => &["id"],
        "workflow.save" => &["id", "workflow_toml", "layout_json"],
        "workflow.validate" | "workflow.simulate" => &["workflow_toml", "layout_json", "inputs"],
        "workflow.execute" => &["id", "workflow_toml", "layout_json", "inputs", "dry_run"],
        "workflow.cancel" => &["execution_id", "reason"],
        "ai.draft" => &["workflow_toml", "layout_json", "inputs"],
        "ai.typecheck" => &["stage", "workflow_toml", "layout_json", "inputs"],
        "ai.permission_diff" | "ai.simulate" => {
            &["stage", "workflow_toml", "layout_json", "inputs"]
        }
        "ai.install" => &["stage", "workflow_toml", "layout_json", "inputs"],
        "ai.rewrite_platform" => &["platform", "workflow_toml", "layout_json"],
        "capability.list_grants" => &[],
        "capability.revoke" => &["grant_id"],
        "capability.kill_switch" => &["reason"],
        "audit.query" => &["limit", "action_filter"],
        "audit.export_jsonl" => &["limit"],
        "theme.set_tokens" => &["tokens"],
        "hotkey.check_conflicts" => &["scope", "hotkey"],
        _ => &[],
    };
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ServiceError::InvalidPayload(format!(
            "unknown payload field: {key}"
        )));
    }
    Ok(())
}

fn required_string(input: &Value, key: &str) -> Result<String, ServiceError> {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ServiceError::InvalidPayload(format!("{key} is required")))
}

fn inputs(input: &Value) -> BTreeMap<String, Value> {
    input
        .get("inputs")
        .and_then(Value::as_object)
        .map(|items| {
            items
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn unique_id() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_nanos())
}

fn contains_markup(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["<", ">", "{", "}", ";", "url(", "javascript:"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn status_for(error: &ServiceError) -> u32 {
    match error {
        ServiceError::NotFound(_) => 404,
        ServiceError::InvalidPayload(_)
        | ServiceError::InvalidUtf8
        | ServiceError::Json(_)
        | ServiceError::Workflow(_) => 400,
        ServiceError::Audit(_) | ServiceError::Runtime(_) => 500,
    }
}

fn error_code(error: &ServiceError) -> String {
    match error {
        ServiceError::NotFound(_) => "not_found",
        ServiceError::InvalidPayload(_) | ServiceError::InvalidUtf8 | ServiceError::Json(_) => {
            "invalid_payload"
        }
        ServiceError::Workflow(_) => "workflow_invalid",
        ServiceError::Audit(_) => "audit_error",
        ServiceError::Runtime(_) => "runtime_error",
    }
    .into()
}
