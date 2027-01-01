use serde_json::{Value, json};
use sparkflow_core_ai_authoring::{
    AiGeneration, AuthoringSession, AuthoringStateKind, CrossPlatformRewriter,
    DeterministicTemplateProvider, PromptContextSanitizer, RewriteResult, TargetPlatform,
};
use sparkflow_core_audit::{AuditLog, AuditQuery};
use sparkflow_core_capability::{CapabilityBroker, GrantKind, Policy, Signature};
use sparkflow_core_ir::{Workflow, parse_files};
use sparkflow_core_protocol::{ControlPlaneRpcEnvelope, RpcLimits, RpcReply};
use sparkflow_core_workflow::{
    CancellationToken, DefaultNodeRunner, EffectScope, ExecutionOutcome, WorkflowExecutor,
    WorkflowSimulator, workflow_hash,
};
use sparkflow_ui_protocol::{ThemeTokens, validate_theme};
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::thread;
use thiserror::Error;

#[path = "m4_rpc.rs"]
mod m4_rpc;
use m4_rpc::M4State;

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
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("audit operation failed: {0}")]
    Audit(String),
    #[error("runtime operation failed: {0}")]
    Runtime(String),
    #[error("privilege escalation requires reapproval: {0:?}")]
    PrivilegeEscalationRequiresReapproval(Box<sparkflow_core_store::PermissionEscalationDiff>),
    #[error("too many concurrent executions")]
    RateLimited,
}

pub const MAX_DRAFTS: usize = 64;
pub const MAX_CONCURRENT_EXECUTIONS: usize = 16;

pub trait AiAuthoringService: Send + Sync {
    fn sanitize_context(&self, context: &str) -> Result<String, String>;
    fn generate(
        &self,
        prompt: &str,
        context: &str,
        include_ui: bool,
    ) -> Result<AiGeneration, String>;
    fn rewrite(
        &self,
        workflow_toml: &str,
        layout_json: &str,
        from: TargetPlatform,
        to: TargetPlatform,
    ) -> Result<RewriteResult, String>;
}

#[derive(Debug, Clone, Default)]
pub struct CoreAiAuthoringService {
    sanitizer: PromptContextSanitizer,
    rewriter: CrossPlatformRewriter,
}

impl CoreAiAuthoringService {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl AiAuthoringService for CoreAiAuthoringService {
    fn sanitize_context(&self, context: &str) -> Result<String, String> {
        self.sanitizer
            .sanitize(context)
            .map(|value| value.text)
            .map_err(|error| error.to_string())
    }
    fn generate(
        &self,
        prompt: &str,
        context: &str,
        include_ui: bool,
    ) -> Result<AiGeneration, String> {
        self.sanitizer
            .sanitize(context)
            .map_err(|error| error.to_string())?;
        DeterministicTemplateProvider::new()
            .with_ui(include_ui)
            .generate(prompt, context)
            .map_err(|error| error.to_string())
    }
    fn rewrite(
        &self,
        workflow_toml: &str,
        layout_json: &str,
        from: TargetPlatform,
        to: TargetPlatform,
    ) -> Result<RewriteResult, String> {
        self.rewriter
            .rewrite(workflow_toml, layout_json, from, to)
            .map_err(|error| error.to_string())
    }
}

#[derive(Clone)]
struct StoredWorkflow {
    workflow_toml: String,
    layout_json: String,
    workflow: Workflow,
    updated_at_ms: u64,
}

struct DraftRecord {
    session: AuthoringSession,
    created_at_ms: u64,
    target_platform: Option<TargetPlatform>,
}

#[derive(Clone)]
struct ExecutionRecord {
    token: CancellationToken,
}

pub struct ControlPlaneService {
    workflows: Mutex<BTreeMap<String, StoredWorkflow>>,
    drafts: Mutex<BTreeMap<String, DraftRecord>>,
    ai: CoreAiAuthoringService,
    audit: Arc<AuditLog>,
    broker: Mutex<CapabilityBroker>,
    theme: Mutex<ThemeTokens>,
    theme_mode: Mutex<String>,
    hotkeys: Mutex<Vec<Value>>,
    executions: Arc<Mutex<BTreeMap<String, ExecutionRecord>>>,
    active_executions: AtomicUsize,
    next_id: AtomicU64,
    closed: AtomicBool,
    m4: M4State,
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
        Self::new().expect("in-memory control-plane service is valid")
    }
}

impl ControlPlaneService {
    pub fn new() -> Result<Self, ServiceError> {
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
        let m4 = M4State::new(Arc::clone(&audit))?;
        Ok(Self {
            workflows: Mutex::new(BTreeMap::new()),
            drafts: Mutex::new(BTreeMap::new()),
            ai: CoreAiAuthoringService::new(),
            audit,
            broker: Mutex::new(broker),
            theme: Mutex::new(ThemeTokens::default()),
            theme_mode: Mutex::new("light".into()),
            hotkeys: Mutex::new(Vec::new()),
            executions: Arc::new(Mutex::new(BTreeMap::new())),
            active_executions: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            m4,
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
            "workflow.list" => self.workflow_list(input),
            "workflow.get" => self.workflow_get(input),
            "workflow.save" => self.workflow_save(input),
            "workflow.validate" => self.workflow_validate(input),
            "workflow.simulate" => self.workflow_simulate(input),
            "workflow.execute" => self.workflow_execute(input),
            "workflow.cancel" => self.workflow_cancel(input),
            "ai.draft" => self.ai_draft(input),
            "ai.typecheck" => self.ai_typecheck(input),
            "ai.permission_diff" => self.ai_permission_diff(input),
            "ai.simulate" => self.ai_simulate(input),
            "ai.install" => self.ai_install(input),
            "ai.rewrite_platform" => self.ai_rewrite_platform(input),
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
            "store.list_sources" => self.m4_store_list_sources(),
            "store.search" => self.m4_store_search(input),
            "store.preview_upgrade" => self.m4_store_preview_upgrade(input),
            "store.install" => self.m4_store_install(input),
            "store.rollback" => self.m4_store_rollback(input),
            "sync.status" => self.m4_sync_status(),
            "sync.list_conflicts" => self.m4_sync_list_conflicts(),
            "sync.resolve_conflict" => self.m4_sync_resolve_conflict(input),
            "sync.trigger_sync" => self.m4_sync_trigger(),
            "updater.check" => self.m4_updater_check(input),
            "updater.stage_and_apply" => self.m4_updater_stage_and_apply(input),
            "updater.rollback" => self.m4_updater_rollback(),
            "studio.close" => self.studio_close(),
            other => Err(ServiceError::NotFound(other.into())),
        }
    }

    fn workflow_list(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let workflows = self
            .workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?;
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let records = workflows.values().filter(|item| query.is_empty() || item.workflow.id.to_ascii_lowercase().contains(&query) || item.workflow.name.to_ascii_lowercase().contains(&query)).map(|item| json!({"id":item.workflow.id,"name":item.workflow.name,"description":item.workflow.description,"content_hash":workflow_hash(&item.workflow).unwrap_or_default(),"updated_at_ms":item.updated_at_ms})).collect::<Vec<_>>();
        Ok((200, json!({"workflows":records})))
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
        let content_hash = workflow_hash(&stored.workflow)
            .map_err(|error| ServiceError::Workflow(error.to_string()))?;
        let updated_at_ms = now_ms();
        self.workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?
            .insert(
                id.clone(),
                StoredWorkflow {
                    updated_at_ms,
                    ..stored
                },
            );
        self.audit_mutation("workflow.save", json!({"id":id}))?;
        Ok((
            200,
            json!({"id":id,"content_hash":content_hash,"valid":true}),
        ))
    }

    fn workflow_validate(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        match parse_stored(input) {
            Ok(stored) => Ok((
                200,
                json!({"valid":true,"content_hash":workflow_hash(&stored.workflow).map_err(|error| ServiceError::Workflow(error.to_string()))?,"errors":[]}),
            )),
            Err(error) => Ok((200, json!({"valid":false,"errors":[error.to_string()]}))),
        }
    }

    fn workflow_simulate(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let stored = workflow_from_input(input, &self.workflows)?;
        let report = WorkflowSimulator::default()
            .simulate(&stored.workflow, inputs(input))
            .map_err(|error| ServiceError::Workflow(error.to_string()))?;
        Ok((200, simulation_response(&stored.workflow, report)))
    }

    fn workflow_execute(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let stored = workflow_from_input(input, &self.workflows)?;
        let dry_run = input
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let id = stored.workflow.id.clone();
        let hash = workflow_hash(&stored.workflow)
            .map_err(|error| ServiceError::Workflow(error.to_string()))?;
        if let Some(expected) = input.get("canonical_workflow_hash").and_then(Value::as_str)
            && expected != hash
        {
            return Err(ServiceError::Conflict("hash_mismatch".into()));
        }
        let execution_id = format!("{id}:exec-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        if dry_run {
            let report = WorkflowSimulator::default()
                .simulate(&stored.workflow, inputs(input))
                .map_err(|error| ServiceError::Workflow(error.to_string()))?;
            let audit_hash = self.audit_mutation(
                "workflow.execute",
                json!({"id":id,"execution_id":execution_id,"dry_run":true}),
            )?;
            let events = report.nodes.iter().enumerate().map(|(index, node)| json!({
                "sequence": index as u64 + 1, "node_id": node.node_id, "status": "simulated", "message": "dry-run"
            })).collect::<Vec<_>>();
            return Ok((
                200,
                json!({"execution_id":execution_id,"outcome":"simulated","events":events,"audit_hash":audit_hash}),
            ));
        }
        if self
            .active_executions
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_CONCURRENT_EXECUTIONS).then_some(count + 1)
            })
            .is_err()
        {
            return Err(ServiceError::RateLimited);
        }
        let cancellation = CancellationToken::new();
        self.executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .insert(
                execution_id.clone(),
                ExecutionRecord {
                    token: cancellation.clone(),
                },
            );
        let (sender, receiver) = mpsc::sync_channel(1);
        let broker = self
            .broker
            .lock()
            .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?
            .clone();
        let vars = inputs(input);
        let workflow = stored.workflow;
        let audit = Arc::clone(&self.audit);
        let thread_execution_id = execution_id.clone();
        thread::spawn(move || {
            let scope =
                EffectScope::with_token_and_id(cancellation.clone(), thread_execution_id.clone());
            let result = WorkflowExecutor::new(workflow, DefaultNodeRunner, broker, audit)
                .and_then(|executor| executor.execute_with_scope(vars, scope));
            let _ = sender.send(result);
        });
        let outcome = receiver
            .recv()
            .map_err(|_| ServiceError::Runtime("execution worker stopped".into()))?
            .map_err(|error| ServiceError::Runtime(error.to_string()))?;
        self.executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .remove(&execution_id);
        self.active_executions.fetch_sub(1, Ordering::AcqRel);
        let (outcome_name, events) = outcome_events(&outcome);
        let audit_hash = self.audit_mutation(
            "workflow.execute",
            json!({"id":id,"execution_id":execution_id,"outcome":outcome_name}),
        )?;
        Ok((
            200,
            json!({"execution_id":execution_id,"outcome":outcome_name,"events":events.iter().map(execution_json).collect::<Vec<_>>(),"audit_hash":audit_hash}),
        ))
    }

    fn workflow_cancel(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let execution_id = required_string(input, "execution_id")?;
        let token = self
            .executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .get(&execution_id)
            .map(|record| record.token.clone())
            .ok_or_else(|| ServiceError::NotFound(execution_id.clone()))?;
        token.cancel();
        Ok((200, json!({"cancelled":true,"execution_id":execution_id})))
    }

    fn ai_install(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_string(input, "draft_id")?;
        if input.get("approved_by_user") != Some(&Value::Bool(true)) {
            return Err(ServiceError::InvalidPayload(
                "approved_by_user must be true".into(),
            ));
        }
        let mut drafts = self
            .drafts
            .lock()
            .map_err(|_| ServiceError::Runtime("draft lock poisoned".into()))?;
        let draft = drafts
            .get_mut(&id)
            .ok_or_else(|| ServiceError::InvalidPayload("draft_id does not exist".into()))?;
        if draft.session.state().kind() != AuthoringStateKind::Simulated {
            return Err(ServiceError::InvalidPayload(
                "draft must be simulated before install".into(),
            ));
        }
        let bundle = draft
            .session
            .install(true)
            .map_err(|error| ServiceError::InvalidPayload(error.to_string()))?;
        let workflow = parse_files(&bundle.workflow_toml, &bundle.layout_json)
            .map_err(|error| ServiceError::Workflow(error.to_string()))?
            .workflow;
        self.workflows
            .lock()
            .map_err(|_| ServiceError::Runtime("workflow lock poisoned".into()))?
            .insert(
                bundle.workflow_id.clone(),
                StoredWorkflow {
                    workflow_toml: bundle.workflow_toml.clone(),
                    layout_json: bundle.layout_json.clone(),
                    workflow,
                    updated_at_ms: bundle.installed_at_unix_ms,
                },
            );
        self.audit_mutation("ai.install", json!({"draft_id":id,"workflow_id":bundle.workflow_id,"canonical_hash":bundle.canonical_hash}))?;
        Ok((
            200,
            json!({"draft_id":id,"stage":"LocalInstall","workflow_id":bundle.workflow_id,"canonical_hash":bundle.canonical_hash,"installed_at_unix_ms":bundle.installed_at_unix_ms}),
        ))
    }

    fn ai_draft(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let prompt = required_string(input, "prompt")?;
        let context = input
            .get("context")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let context = self
            .ai
            .sanitize_context(context)
            .map_err(ServiceError::InvalidPayload)?;
        let generated = self
            .ai
            .generate(
                &prompt,
                &context,
                input.get("provider").and_then(Value::as_str) == Some("deterministic-ui"),
            )
            .map_err(ServiceError::InvalidPayload)?;
        let draft_id = format!("draft-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let target_platform = input
            .get("target_platform")
            .and_then(Value::as_str)
            .map(parse_platform)
            .transpose()?;
        let record = DraftRecord {
            session: AuthoringSession::new(
                generated.workflow_toml,
                generated.layout_json,
                generated.ui_json,
            ),
            created_at_ms: now_ms(),
            target_platform,
        };
        let mut drafts = self
            .drafts
            .lock()
            .map_err(|_| ServiceError::Runtime("draft lock poisoned".into()))?;
        if drafts.len() >= MAX_DRAFTS
            && let Some(oldest) = drafts
                .iter()
                .min_by_key(|(_, value)| value.created_at_ms)
                .map(|(key, _)| key.clone())
        {
            drafts.remove(&oldest);
        }
        let workflow_toml = record.session.workflow_toml().to_owned();
        let layout_json = record.session.layout_json().to_owned();
        let ui_json = record.session.ui_json().map(str::to_owned);
        drafts.insert(draft_id.clone(), record);
        self.audit_mutation("ai.draft", json!({"draft_id":draft_id}))?;
        let mut response = json!({
            "draft_id":draft_id,"stage":"Draft","workflow_toml":workflow_toml,
            "layout_json":layout_json,"summary":prompt
        });
        if let Some(ui_json) = ui_json {
            response["ui_json"] = Value::String(ui_json);
        }
        Ok((200, response))
    }

    fn ai_typecheck(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_string(input, "draft_id")?;
        let mut drafts = self
            .drafts
            .lock()
            .map_err(|_| ServiceError::Runtime("draft lock poisoned".into()))?;
        let draft = drafts
            .get_mut(&id)
            .ok_or_else(|| ServiceError::NotFound(id.clone()))?;
        let report = draft
            .session
            .type_check()
            .map_err(|e| ServiceError::InvalidPayload(e.to_string()))?;
        Ok((
            200,
            json!({"draft_id":id,"stage":"TypeCheck","valid":true,"canonical_hash":report.canonical_hash,"workflow_id":report.workflow_id}),
        ))
    }

    fn ai_permission_diff(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_string(input, "draft_id")?;
        let mut drafts = self
            .drafts
            .lock()
            .map_err(|_| ServiceError::Runtime("draft lock poisoned".into()))?;
        let draft = drafts
            .get_mut(&id)
            .ok_or_else(|| ServiceError::NotFound(id.clone()))?;
        let diff = draft
            .session
            .permission_review()
            .map_err(|e| ServiceError::InvalidPayload(e.to_string()))?;
        draft
            .session
            .approve_permissions()
            .map_err(|e| ServiceError::InvalidPayload(e.to_string()))?;
        let effect = serde_json::to_value(diff.highest_risk)?;
        let resources = diff
            .resources
            .iter()
            .map(|item| item.resource.clone())
            .collect::<Vec<_>>();
        let capabilities = diff.capabilities.iter().map(|capability| json!({"capability":capability,"resources":resources,"effect":effect,"requires_confirmation":diff.requires_runtime_confirmation})).collect::<Vec<_>>();
        Ok((
            200,
            json!({"draft_id":id,"stage":"PermissionReview","canonical_hash":diff.canonical_hash,"capabilities":capabilities,"highest_effect":effect,"requires_confirmation":diff.requires_runtime_confirmation}),
        ))
    }

    fn ai_simulate(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_string(input, "draft_id")?;
        let mut drafts = self
            .drafts
            .lock()
            .map_err(|_| ServiceError::Runtime("draft lock poisoned".into()))?;
        let draft = drafts
            .get_mut(&id)
            .ok_or_else(|| ServiceError::NotFound(id.clone()))?;
        let report = draft
            .session
            .simulate()
            .map_err(|e| ServiceError::InvalidPayload(e.to_string()))?;
        let steps = report.nodes.iter().map(|node| json!({"node_id":node.node_id,"status":if node.blocked_by.is_empty(){"simulated"}else{"blocked"},"effect":node.effect,"required_capabilities":node.required_permissions})).collect::<Vec<_>>();
        Ok((
            200,
            json!({"draft_id":id,"stage":"Simulated","canonical_hash":report.workflow_hash,"steps":steps,"warnings":report.blocking_items}),
        ))
    }

    fn ai_rewrite_platform(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let target = parse_platform(required_string(input, "target_platform")?.as_str())?;
        if let Some(id) = input.get("draft_id").and_then(Value::as_str) {
            let mut drafts = self
                .drafts
                .lock()
                .map_err(|_| ServiceError::Runtime("draft lock poisoned".into()))?;
            let draft = drafts
                .get_mut(id)
                .ok_or_else(|| ServiceError::NotFound(id.into()))?;
            let source = draft
                .target_platform
                .unwrap_or(if target == TargetPlatform::Windows {
                    TargetPlatform::MacOs
                } else {
                    TargetPlatform::Windows
                });
            let result = self
                .ai
                .rewrite(
                    draft.session.workflow_toml(),
                    draft.session.layout_json(),
                    source,
                    target,
                )
                .map_err(ServiceError::InvalidPayload)?;
            draft.session.update_draft(
                result.workflow_toml.clone(),
                draft.session.layout_json().to_owned(),
                draft.session.ui_json().map(str::to_owned),
            );
            return Ok((
                200,
                json!({"workflow_toml":result.workflow_toml,"layout_json":draft.session.layout_json(),"changes":result.changes,"permission_diff":result.permission_diff,"warnings":result.warnings}),
            ));
        }
        let workflow_toml = required_string(input, "workflow_toml")?;
        let layout_json = required_string(input, "layout_json")?;
        let source = if target == TargetPlatform::Windows {
            TargetPlatform::MacOs
        } else {
            TargetPlatform::Windows
        };
        let result = self
            .ai
            .rewrite(&workflow_toml, &layout_json, source, target)
            .map_err(ServiceError::InvalidPayload)?;
        Ok((
            200,
            json!({"workflow_toml":result.workflow_toml,"layout_json":layout_json,"changes":result.changes,"permission_diff":result.permission_diff,"warnings":result.warnings}),
        ))
    }

    fn capability_list(&self) -> Result<(u32, Value), ServiceError> {
        let broker = self
            .broker
            .lock()
            .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?;
        let grants = broker.list_grants().into_iter().map(|(grant, binding)| {
            let (kind, expires_at) = match grant.kind {
                GrantKind::AllowOnce => ("allow_once", Value::Null),
                GrantKind::SessionTtl { expires_at } => ("session_ttl", json!(expires_at)),
                GrantKind::ScopedTrust { .. } => ("scoped_trust", Value::Null),
            };
            json!({"id":grant.id,"capability":binding.capability.name,"resources":binding.scope.resources,
                "kind":kind,"workflow_hash":binding.workflow_hash,"signer":binding.signer,
                "policy_version":binding.policy_version,"expires_at":expires_at})
        }).collect::<Vec<_>>();
        Ok((
            200,
            json!({"grants":grants,"kill_switch_active":broker.kill_switch_active()}),
        ))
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
        let revoked_count = {
            let mut broker = self
                .broker
                .lock()
                .map_err(|_| ServiceError::Runtime("capability lock poisoned".into()))?;
            let count = broker.list_grants().len();
            broker.set_kill_switch(true);
            count
        };
        let running = self
            .executions
            .lock()
            .map_err(|_| ServiceError::Runtime("execution lock poisoned".into()))?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for record in running {
            record.token.cancel();
        }
        let audit_hash = self.audit_mutation("capability.kill_switch", json!({"reason":reason}))?;
        Ok((
            200,
            json!({"kill_switch_active":true,"revoked_count":revoked_count,"audit_hash":audit_hash}),
        ))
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
        let records = self
            .audit
            .query(&query)
            .map_err(|error| ServiceError::Audit(error.to_string()))?;
        let entries = records.iter().map(|record| json!({
            "id": record.id, "timestamp_ms": record.timestamp_ms, "actor": record.payload.get("actor").and_then(Value::as_str).unwrap_or("sparkflow-core"),
            "action": record.event_type, "resource": record.payload.get("resource").cloned().unwrap_or(Value::Null),
            "outcome": record.payload.get("outcome").cloned().unwrap_or_else(|| json!("success")), "hash": record.entry_hash
        })).collect::<Vec<_>>();
        self.audit
            .verify_chain()
            .map_err(|error| ServiceError::Audit(error.to_string()))?;
        Ok((200, json!({"entries":entries,"chain_valid":true})))
    }

    fn audit_verify(&self) -> Result<(u32, Value), ServiceError> {
        self.audit
            .verify_chain()
            .map_err(|error| ServiceError::Audit(error.to_string()))?;
        let count = self
            .audit
            .query(&AuditQuery::default())
            .map_err(|error| ServiceError::Audit(error.to_string()))?
            .len();
        Ok((200, json!({"valid":true,"count":count})))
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
            json!({"mode":self.theme_mode.lock().map_err(|_| ServiceError::Runtime("theme mode lock poisoned".into()))?.clone(),"tokens":self.theme.lock().map_err(|_| ServiceError::Runtime("theme lock poisoned".into()))?.clone()}),
        ))
    }

    fn theme_set(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let mode = input.get("mode").and_then(Value::as_str).unwrap_or("light");
        if !matches!(mode, "light" | "dark" | "system") {
            return Err(ServiceError::InvalidPayload(
                "mode must be light, dark, or system".into(),
            ));
        }
        let tokens = input
            .get("tokens")
            .cloned()
            .ok_or_else(|| ServiceError::InvalidPayload("tokens is required".into()))?;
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
        *self
            .theme_mode
            .lock()
            .map_err(|_| ServiceError::Runtime("theme mode lock poisoned".into()))? =
            mode.to_owned();
        self.audit_mutation("theme.set_tokens", json!({"mode":mode,"tokens":theme}))?;
        Ok((200, json!({"saved":true,"mode":mode,"tokens":theme})))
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

    fn studio_close(&self) -> Result<(u32, Value), ServiceError> {
        self.closed.store(true, Ordering::Release);
        self.audit_mutation("studio.close", json!({"closed":true}))?;
        Ok((200, json!({"closed":true})))
    }

    fn audit_mutation(&self, event: &str, payload: Value) -> Result<String, ServiceError> {
        self.audit
            .append_value(event, payload)
            .map(|record| record.entry_hash)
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
        updated_at_ms: now_ms(),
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
        "workflow.list" => &["query"],
        "audit.verify_chain"
        | "theme.get_tokens"
        | "hotkey.list_leases"
        | "studio.close"
        | "capability.list_grants" => &[],
        "workflow.get" => &["id"],
        "workflow.save" => &["id", "workflow_toml", "layout_json"],
        "workflow.validate" => &["workflow_toml", "layout_json"],
        "workflow.simulate" => &["id", "workflow_toml", "layout_json", "inputs"],
        "workflow.execute" => &[
            "id",
            "workflow_toml",
            "layout_json",
            "inputs",
            "dry_run",
            "canonical_workflow_hash",
        ],
        "workflow.cancel" => &["execution_id", "reason"],
        "ai.draft" => &["prompt", "provider", "model", "target_platform", "context"],
        "ai.typecheck" | "ai.permission_diff" => &["draft_id"],
        "ai.simulate" => &["draft_id", "inputs"],
        "ai.install" => &["draft_id", "approved_by_user"],
        "ai.rewrite_platform" => &[
            "draft_id",
            "workflow_toml",
            "layout_json",
            "target_platform",
        ],
        "capability.revoke" => &["grant_id"],
        "capability.kill_switch" => &["reason"],
        "audit.query" => &["limit", "action_filter"],
        "audit.export_jsonl" => &["limit"],
        "theme.set_tokens" => &["mode", "tokens"],
        "hotkey.check_conflicts" => &["scope", "hotkey"],
        "store.list_sources"
        | "sync.status"
        | "sync.list_conflicts"
        | "sync.trigger_sync"
        | "updater.rollback" => &[],
        "store.rollback" => &["package_id"],
        "store.search" => &["query", "source_id"],
        "store.preview_upgrade" => &["package_id", "target_version"],
        "store.install" => &[
            "package_id",
            "version",
            "reapproved_by_user",
            "expected_workflow_hash",
            "expected_dependency_lock_hash",
        ],
        "sync.resolve_conflict" => &["conflict_id", "choice", "merged_json"],
        "updater.check" => &["channel"],
        "updater.stage_and_apply" => &["version"],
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

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| {
            value.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

fn parse_platform(value: &str) -> Result<TargetPlatform, ServiceError> {
    match value {
        "macos" | "mac_os" => Ok(TargetPlatform::MacOs),
        "windows" => Ok(TargetPlatform::Windows),
        _ => Err(ServiceError::InvalidPayload(
            "target_platform must be macos or windows".into(),
        )),
    }
}

fn simulation_response(
    workflow: &Workflow,
    report: sparkflow_core_workflow::SimulationReport,
) -> Value {
    let steps = report.nodes.iter().map(|node| {
        let kind = workflow.nodes.iter().find(|item| item.id == node.node_id).map(|item| serde_json::to_value(item.kind).unwrap_or(Value::Null)).unwrap_or(Value::Null);
        json!({"node_id":node.node_id,"kind":kind,"effect":node.effect,"required_capabilities":node.required_permissions,
            "status":if node.blocked_by.is_empty(){"simulated"}else{"blocked"}})
    }).collect::<Vec<_>>();
    let required_permissions = report
        .nodes
        .iter()
        .flat_map(|node| node.required_permissions.iter().cloned())
        .collect::<Vec<_>>();
    json!({"content_hash":report.workflow_hash,"steps":steps,"required_permissions":required_permissions,"warnings":report.blocking_items})
}

fn outcome_events(
    outcome: &ExecutionOutcome,
) -> (&'static str, Vec<sparkflow_core_workflow::ExecutionEvent>) {
    match outcome {
        ExecutionOutcome::Completed { events, .. } => ("completed", events.clone()),
        ExecutionOutcome::PendingConfirmation { events, .. } => {
            ("pending_confirmation", events.clone())
        }
        ExecutionOutcome::Failed { events, .. } => ("failed", events.clone()),
        ExecutionOutcome::Cancelled { events, .. } => ("cancelled", events.clone()),
        ExecutionOutcome::PermissionDenied { events, .. } => ("permission_denied", events.clone()),
    }
}

fn execution_json(event: &sparkflow_core_workflow::ExecutionEvent) -> Value {
    let status = serde_json::to_value(event.kind).unwrap_or_else(|_| json!("unknown"));
    json!({"sequence":event.sequence,"node_id":event.node_id,"status":status,"message":event.message})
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
        ServiceError::PrivilegeEscalationRequiresReapproval(_) => 403,
        ServiceError::Conflict(_) => 409,
        ServiceError::RateLimited => 429,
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
        ServiceError::PrivilegeEscalationRequiresReapproval(_) => {
            "privilege_escalation_requires_reapproval"
        }
        ServiceError::InvalidPayload(_) | ServiceError::InvalidUtf8 | ServiceError::Json(_) => {
            "invalid_payload"
        }
        ServiceError::Workflow(_) => "workflow_invalid",
        ServiceError::Conflict(reason) if reason == "hash_mismatch" => "hash_mismatch",
        ServiceError::Conflict(reason) if reason == "reapproval_hash_mismatch" => {
            "reapproval_hash_mismatch"
        }
        ServiceError::Conflict(_) => "conflict",
        ServiceError::RateLimited => "rate_limited",
        ServiceError::Audit(_) => "audit_error",
        ServiceError::Runtime(_) => "runtime_error",
    }
    .into()
}
