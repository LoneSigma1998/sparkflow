//! DAG execution, capability gates, idempotency, cancellation and tracing.

use crate::compensation::{CompensationEngine, CompensationError, CompensationResult};
use crate::plan::{PlanError, WorkflowPlan, evaluate_condition, interpolate_value, workflow_hash};
use crate::scope::{EffectScope, ScopeError};
use crate::simulator::resources;
use crate::trace::{ExecutionEvent, ExecutionEventKind, Trace, TraceError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, EffectClass,
};
use sparkflow_core_ir::{EffectLevel, Node, NodeKind, Workflow};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread;
use thiserror::Error;

#[derive(Debug, Error, Clone)]
pub enum NodeError {
    #[error("node cancelled")]
    Cancelled,
    #[error("node failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct NodeContext {
    pub execution_id: String,
    pub node_id: String,
    pub variables: BTreeMap<String, Value>,
    pub parameters: BTreeMap<String, Value>,
    pub scope: EffectScope,
}

pub trait NodeRunner: Send + Sync {
    fn run(&self, node: &Node, context: &NodeContext) -> Result<Value, NodeError>;
}

impl<F> NodeRunner for F
where
    F: Fn(&Node, &NodeContext) -> Result<Value, NodeError> + Send + Sync,
{
    fn run(&self, node: &Node, context: &NodeContext) -> Result<Value, NodeError> {
        self(node, context)
    }
}

/// A deterministic runner that supports every IR node kind without performing
/// external effects. Hosts can replace it with script, WASM, MCP or LLM adapters.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultNodeRunner;

impl NodeRunner for DefaultNodeRunner {
    fn run(&self, node: &Node, context: &NodeContext) -> Result<Value, NodeError> {
        if context.scope.is_cancelled() {
            return Err(NodeError::Cancelled);
        }
        let parameters = context
            .parameters
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<Map<String, Value>>();
        match node.kind {
            NodeKind::Input | NodeKind::Start | NodeKind::End | NodeKind::Merge => Ok(
                Value::Object(context.variables.clone().into_iter().collect()),
            ),
            NodeKind::Condition => Ok(json!({"condition": true, "parameters": parameters})),
            _ => Ok(Value::Object(parameters)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecutorConfig {
    pub max_output_bytes: usize,
    pub max_idempotency_entries: usize,
    pub max_trace_events: usize,
    pub max_concurrency: usize,
    pub grant_id_prefix: String,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            max_output_bytes: 1_048_576,
            max_idempotency_entries: 1_024,
            max_trace_events: 16_384,
            max_concurrency: 16,
            grant_id_prefix: "workflow".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingConfirmation {
    pub node_id: String,
    pub capability: String,
    pub resource: String,
    pub effect: EffectLevel,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ExecutionOutcome {
    Completed {
        outputs: BTreeMap<String, Value>,
        events: Vec<ExecutionEvent>,
        compensation: Vec<CompensationResult>,
    },
    PendingConfirmation {
        request: PendingConfirmation,
        events: Vec<ExecutionEvent>,
    },
    Failed {
        node_id: String,
        error: String,
        compensation: Vec<CompensationResult>,
        events: Vec<ExecutionEvent>,
    },
    Cancelled {
        compensation: Vec<CompensationResult>,
        events: Vec<ExecutionEvent>,
    },
    PermissionDenied {
        request: PendingConfirmation,
        events: Vec<ExecutionEvent>,
    },
}

#[derive(Debug, Error)]
pub enum ExecutorError {
    #[error("workflow plan failed: {0}")]
    Plan(#[from] PlanError),
    #[error("scope failed: {0}")]
    Scope(#[from] ScopeError),
    #[error("trace failed: {0}")]
    Trace(#[from] TraceError),
    #[error("compensation failed: {0}")]
    Compensation(#[from] CompensationError),
    #[error("invalid executor configuration")]
    InvalidConfig,
    #[error("executor mutex poisoned")]
    LockPoisoned,
    #[error("node {node_id} output exceeds {limit} bytes")]
    OutputTooLarge { node_id: String, limit: usize },
    #[error("node {node_id} failed: {error}")]
    NodeFailed { node_id: String, error: String },
    #[error("node thread panicked: {0}")]
    ThreadPanic(String),
    #[error("invalid execution id")]
    InvalidExecutionId,
}

#[derive(Debug, Default)]
struct IdempotencyCache {
    values: BTreeMap<String, Value>,
    order: VecDeque<String>,
}

type LayerResult = (String, Value, usize, Option<String>);

impl IdempotencyCache {
    fn get(&mut self, key: &str) -> Option<Value> {
        self.values.get(key).cloned()
    }

    fn insert(&mut self, key: String, value: Value, capacity: usize) {
        if capacity == 0 {
            return;
        }
        if self.values.contains_key(&key) {
            self.order.retain(|item| item != &key);
        }
        self.values.insert(key.clone(), value);
        self.order.push_back(key);
        while self.order.len() > capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.values.remove(&oldest);
            }
        }
    }
}

pub struct WorkflowExecutor<R = DefaultNodeRunner> {
    pub plan: WorkflowPlan,
    pub runner: Arc<R>,
    broker: Arc<Mutex<CapabilityBroker>>,
    audit: Arc<AuditLog>,
    config: ExecutorConfig,
    workflow_hash: String,
    idempotency: Mutex<IdempotencyCache>,
}

impl<R> std::fmt::Debug for WorkflowExecutor<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkflowExecutor")
            .field("workflow_id", &self.plan.workflow.id)
            .field("workflow_hash", &self.workflow_hash)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<R> WorkflowExecutor<R>
where
    R: NodeRunner + 'static,
{
    pub fn new(
        workflow: Workflow,
        runner: R,
        broker: CapabilityBroker,
        audit: Arc<AuditLog>,
    ) -> Result<Self, ExecutorError> {
        Self::with_config(workflow, runner, broker, audit, ExecutorConfig::default())
    }

    pub fn with_config(
        workflow: Workflow,
        runner: R,
        broker: CapabilityBroker,
        audit: Arc<AuditLog>,
        config: ExecutorConfig,
    ) -> Result<Self, ExecutorError> {
        validate_config(&config)?;
        let plan = WorkflowPlan::compile(&workflow)?;
        let workflow_hash = workflow_hash(&workflow)?;
        Ok(Self {
            plan,
            runner: Arc::new(runner),
            broker: Arc::new(Mutex::new(broker)),
            audit,
            config,
            workflow_hash,
            idempotency: Mutex::new(IdempotencyCache::default()),
        })
    }

    pub fn from_plan(
        plan: WorkflowPlan,
        runner: R,
        broker: CapabilityBroker,
        audit: Arc<AuditLog>,
        config: ExecutorConfig,
    ) -> Result<Self, ExecutorError> {
        validate_config(&config)?;
        let workflow_hash = workflow_hash(&plan.workflow)?;
        Ok(Self {
            plan,
            runner: Arc::new(runner),
            broker: Arc::new(Mutex::new(broker)),
            audit,
            config,
            workflow_hash,
            idempotency: Mutex::new(IdempotencyCache::default()),
        })
    }

    pub fn workflow_hash(&self) -> &str {
        &self.workflow_hash
    }

    pub fn broker(&self) -> Arc<Mutex<CapabilityBroker>> {
        Arc::clone(&self.broker)
    }

    pub fn execute(
        &self,
        initial_variables: BTreeMap<String, Value>,
    ) -> Result<ExecutionOutcome, ExecutorError> {
        let scope = EffectScope::new();
        self.execute_with_scope(initial_variables, scope)
    }

    pub fn execute_with_scope(
        &self,
        initial_variables: BTreeMap<String, Value>,
        scope: EffectScope,
    ) -> Result<ExecutionOutcome, ExecutorError> {
        let execution_id = format!("{}:{}", self.plan.workflow.id, scope.id());
        if execution_id.trim().is_empty() {
            return Err(ExecutorError::InvalidExecutionId);
        }
        let trace = Trace::new(
            execution_id,
            Arc::clone(&self.audit),
            self.config.max_trace_events,
        )?;
        let mut variables = initial_variables;
        let mut outputs = BTreeMap::new();
        let mut compensation = CompensationEngine::new();
        let mut completed_compensations = Vec::new();
        let mut executed_nodes = BTreeSet::new();
        let _ = trace.emit(ExecutionEvent::new(
            "",
            ExecutionEventKind::Started,
            None,
            "workflow execution started",
        ))?;

        for (layer_index, layer) in self.plan.layers.iter().enumerate() {
            if scope.is_cancelled() {
                completed_compensations =
                    self.compensate(&mut compensation, &variables, &scope, &trace)?;
                let _ = trace.emit(ExecutionEvent::new(
                    "",
                    ExecutionEventKind::Cancelled,
                    None,
                    "workflow cancelled before downstream layer",
                ))?;
                scope.finish()?;
                return Ok(ExecutionOutcome::Cancelled {
                    compensation: completed_compensations,
                    events: trace.events()?,
                });
            }
            let mut runnable = Vec::new();
            for node_id in layer {
                let Some(node) = self.plan.node(node_id) else {
                    continue;
                };
                let incoming = self.plan.incoming(node_id);
                let active = incoming.is_empty()
                    || incoming.iter().any(|edge| {
                        executed_nodes.contains(&edge.from)
                            && evaluate_condition(edge.condition.as_deref(), &variables)
                    });
                if !active {
                    let mut event = ExecutionEvent::new(
                        "",
                        ExecutionEventKind::Skipped,
                        Some(node.id.clone()),
                        "all incoming conditions evaluated false",
                    );
                    event.effect = Some(node.effective_effect());
                    let _ = trace.emit(event)?;
                    continue;
                }
                runnable.push(node.clone());
            }

            let mut authorized = Vec::new();
            for node in runnable {
                match self.authorize_node(&node)? {
                    GateDecision::Allowed => authorized.push(node),
                    GateDecision::Pending(request) => {
                        let mut event = ExecutionEvent::new(
                            "",
                            ExecutionEventKind::Rejected,
                            Some(request.node_id.clone()),
                            "runtime confirmation required",
                        );
                        event.effect = Some(request.effect);
                        event.capability = Some(request.capability.clone());
                        event.resource = Some(request.resource.clone());
                        let _ = trace.emit(event)?;
                        if layer_index > 0 && !compensation.is_empty() {
                            let _ =
                                self.compensate(&mut compensation, &variables, &scope, &trace)?;
                        }
                        scope.finish()?;
                        return Ok(ExecutionOutcome::PendingConfirmation {
                            request,
                            events: trace.events()?,
                        });
                    }
                    GateDecision::Denied(request) => {
                        let mut event = ExecutionEvent::new(
                            "",
                            ExecutionEventKind::Rejected,
                            Some(request.node_id.clone()),
                            "capability authorization denied",
                        );
                        event.effect = Some(request.effect);
                        event.capability = Some(request.capability.clone());
                        event.resource = Some(request.resource.clone());
                        let _ = trace.emit(event)?;
                        if layer_index > 0 && !compensation.is_empty() {
                            let _ =
                                self.compensate(&mut compensation, &variables, &scope, &trace)?;
                        }
                        scope.finish()?;
                        return Ok(ExecutionOutcome::PermissionDenied {
                            request,
                            events: trace.events()?,
                        });
                    }
                }
            }

            let mut layer_results =
                match self.run_layer(&authorized, &variables, &scope, &trace, &mut compensation) {
                    Ok(results) => results,
                    Err(error) => {
                        let error_text = error.to_string();
                        completed_compensations =
                            self.compensate(&mut compensation, &variables, &scope, &trace)?;
                        let failed_node = match &error {
                            ExecutorError::NodeFailed { node_id, .. }
                            | ExecutorError::OutputTooLarge { node_id, .. } => node_id.clone(),
                            _ => String::new(),
                        };
                        scope.finish()?;
                        return Ok(ExecutionOutcome::Failed {
                            node_id: failed_node,
                            error: error_text,
                            compensation: completed_compensations,
                            events: trace.events()?,
                        });
                    }
                };
            layer_results.sort_by(|left, right| left.0.cmp(&right.0));
            for (node_id, output, bytes, idempotency_key) in layer_results {
                variables.insert(node_id.clone(), output.clone());
                outputs.insert(node_id.clone(), output);
                executed_nodes.insert(node_id.clone());
                let _ = trace.completed(&node_id, bytes)?;
                if let Some(key) = idempotency_key {
                    let mut cache = self
                        .idempotency
                        .lock()
                        .map_err(|_| ExecutorError::LockPoisoned)?;
                    cache.insert(
                        key,
                        outputs.get(&node_id).cloned().unwrap_or(Value::Null),
                        self.config.max_idempotency_entries,
                    );
                }
            }
        }
        let _ = trace.emit(ExecutionEvent::new(
            "",
            ExecutionEventKind::Completed,
            None,
            "workflow execution completed",
        ))?;
        scope.finish()?;
        Ok(ExecutionOutcome::Completed {
            outputs,
            events: trace.events()?,
            compensation: completed_compensations,
        })
    }

    fn run_layer(
        &self,
        nodes: &[Node],
        variables: &BTreeMap<String, Value>,
        scope: &EffectScope,
        trace: &Trace,
        compensation: &mut CompensationEngine,
    ) -> Result<Vec<LayerResult>, ExecutorError> {
        let mut results = Vec::new();
        let chunk_size = self.config.max_concurrency.max(1);
        for chunk in nodes.chunks(chunk_size) {
            let mut pending = Vec::new();
            for node in chunk {
                let parameters = node
                    .parameters
                    .iter()
                    .filter_map(|(key, value)| {
                        serde_json::to_value(value)
                            .ok()
                            .map(|value| (key.clone(), interpolate_value(value, variables)))
                    })
                    .collect::<BTreeMap<_, _>>();
                let idempotency_key = parameters
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .map(|key| format!("{}:{}:{}", self.workflow_hash, node.id, key));
                let mut start_event = ExecutionEvent::new(
                    "",
                    ExecutionEventKind::Started,
                    Some(node.id.clone()),
                    "node execution started",
                );
                start_event.effect = Some(node.effective_effect());
                start_event.data = json!({"kind": format!("{:?}", node.kind)});
                let _ = trace.emit(start_event)?;
                if let Some(key) = &idempotency_key {
                    let cache_hit = self
                        .idempotency
                        .lock()
                        .map_err(|_| ExecutorError::LockPoisoned)?
                        .get(key);
                    if let Some(output) = cache_hit {
                        let bytes =
                            serde_json::to_vec(&output).map_or(usize::MAX, |data| data.len());
                        self.record_successful_compensation(&node.id, compensation);
                        results.push((node.id.clone(), output, bytes, None));
                        continue;
                    }
                }
                let context = NodeContext {
                    execution_id: scope.id().to_owned(),
                    node_id: node.id.clone(),
                    variables: variables.clone(),
                    parameters,
                    scope: scope.clone(),
                };
                pending.push((node.clone(), context, idempotency_key));
            }
            let mut handles = Vec::new();
            for (node, context, key) in pending {
                let runner = Arc::clone(&self.runner);
                let node_id = node.id.clone();
                handles.push((
                    node_id.clone(),
                    thread::spawn(move || {
                        let result = runner.run(&node, &context);
                        (node_id, result, key)
                    }),
                ));
            }
            let mut first_error = None;
            for (handle_node_id, handle) in handles {
                let joined = match handle.join() {
                    Ok(joined) => joined,
                    Err(_) => {
                        scope.cancellation_token().cancel();
                        if first_error.is_none() {
                            first_error = Some(ExecutorError::ThreadPanic(format!(
                                "node thread panicked: {handle_node_id}"
                            )));
                        }
                        continue;
                    }
                };
                let (node_id, output, idempotency_key) = joined;
                match output {
                    Ok(output) => {
                        let bytes =
                            serde_json::to_vec(&output).map_or(usize::MAX, |data| data.len());
                        if bytes > self.config.max_output_bytes {
                            scope.cancellation_token().cancel();
                            if first_error.is_none() {
                                first_error = Some(ExecutorError::OutputTooLarge {
                                    node_id,
                                    limit: self.config.max_output_bytes,
                                });
                            }
                        } else {
                            self.record_successful_compensation(&node_id, compensation);
                            results.push((node_id, output, bytes, idempotency_key));
                        }
                    }
                    Err(error) => {
                        scope.cancellation_token().cancel();
                        let error_text = error.to_string();
                        let mut event = ExecutionEvent::new(
                            "",
                            ExecutionEventKind::Failed,
                            Some(node_id.clone()),
                            error_text.clone(),
                        );
                        event.effect = self.plan.node(&node_id).map(Node::effective_effect);
                        if let Err(trace_error) = trace.emit(event)
                            && first_error.is_none()
                        {
                            first_error = Some(ExecutorError::Trace(trace_error));
                        }
                        if first_error.is_none() {
                            first_error = Some(ExecutorError::NodeFailed {
                                node_id,
                                error: error_text,
                            });
                        }
                    }
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
        }
        Ok(results)
    }

    pub(crate) fn authorize_node(&self, node: &Node) -> Result<GateDecision, ExecutorError> {
        let effect = node.effective_effect();
        let requirements = if node.capabilities.is_empty() {
            self.plan.workflow.capabilities.clone()
        } else {
            node.capabilities.clone()
        };
        if requirements.is_empty()
            && is_pure_control_node(node.kind)
            && effect == EffectLevel::Pure
            && node.effect_scope.is_none()
        {
            return Ok(GateDecision::Allowed);
        }
        let requirements = if requirements.is_empty() {
            return Ok(GateDecision::Denied(PendingConfirmation {
                node_id: node.id.clone(),
                capability: format!("workflow.node.{:?}", node.kind).to_ascii_lowercase(),
                resource: resources(node)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| format!("node:{}", node.id)),
                effect,
                reason: "missing capability declaration".to_owned(),
            }));
        } else {
            requirements
        };
        let resources = resources(node);
        for (capability_index, requirement) in requirements.iter().enumerate() {
            let parameters = requirement
                .parameters
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect::<Map<String, Value>>();
            for (resource_index, resource) in resources.iter().enumerate() {
                let request = AuthorizationRequest {
                    capability: Capability {
                        name: requirement.name.clone(),
                        parameters: Value::Object(parameters.clone()),
                    },
                    resource: resource.clone(),
                    effect: effect_class(effect),
                    sensitive: node
                        .effect_scope
                        .as_ref()
                        .is_some_and(|scope| scope.sensitive_data),
                    batch: node
                        .parameters
                        .get("batch")
                        .and_then(|value| serde_json::to_value(value).ok())
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    cross_boundary_write: node
                        .effect_scope
                        .as_ref()
                        .is_some_and(|scope| scope.boundary_name() != "local"),
                    workflow_hash: self.workflow_hash.clone(),
                    dependency_lock_hash: self
                        .plan
                        .workflow
                        .dependencies_lock_hash
                        .clone()
                        .unwrap_or_default(),
                    signer: self.plan.workflow.signer.clone().unwrap_or_default(),
                    policy_version: self
                        .plan
                        .workflow
                        .policy_version
                        .clone()
                        .unwrap_or_default(),
                };
                let grant_id = format!(
                    "{}:{}:{}:{}:{}",
                    self.config.grant_id_prefix,
                    node.id,
                    requirement.name,
                    capability_index,
                    resource_index
                );
                let decision = self
                    .broker
                    .lock()
                    .map_err(|_| ExecutorError::LockPoisoned)?
                    .authorize(&grant_id, &request, current_time_ms());
                match decision {
                    AuthorizationDecision::Allowed => {}
                    AuthorizationDecision::RequiresConfirmation { reason } => {
                        return Ok(GateDecision::Pending(PendingConfirmation {
                            node_id: node.id.clone(),
                            capability: requirement.name.clone(),
                            resource: resource.clone(),
                            effect,
                            reason: format!("{reason:?}"),
                        }));
                    }
                    AuthorizationDecision::Denied(reason) => {
                        return Ok(GateDecision::Denied(PendingConfirmation {
                            node_id: node.id.clone(),
                            capability: requirement.name.clone(),
                            resource: resource.clone(),
                            effect,
                            reason: format!("{reason:?}"),
                        }));
                    }
                }
            }
        }
        Ok(GateDecision::Allowed)
    }

    fn compensate(
        &self,
        engine: &mut CompensationEngine,
        variables: &BTreeMap<String, Value>,
        scope: &EffectScope,
        trace: &Trace,
    ) -> Result<Vec<CompensationResult>, ExecutorError> {
        let compensation_scope = EffectScope::with_id(format!("{}-compensation", scope.id()));
        let runner = crate::compensation::ExecutorCompensationRunner {
            executor: self,
            plan: self.plan.clone(),
            variables: variables.clone(),
            scope: compensation_scope.clone(),
        };
        let results = engine.run(&runner, Some(trace))?;
        compensation_scope.finish()?;
        Ok(results)
    }

    fn record_successful_compensation(&self, node_id: &str, compensation: &mut CompensationEngine) {
        if let Some(node) = self.plan.node(node_id)
            && matches!(
                node.effective_effect(),
                EffectLevel::Reversible | EffectLevel::Compensable
            )
            && let Some(plan) = node.compensation.clone()
        {
            compensation.record(node.id.clone(), plan);
        }
    }

    pub(crate) fn run_compensation_node(
        &self,
        node: &Node,
        context: &NodeContext,
    ) -> Result<Value, NodeError> {
        self.runner.run(node, context)
    }

    pub(crate) fn max_output_bytes(&self) -> usize {
        self.config.max_output_bytes
    }
}

#[derive(Debug)]
pub(crate) enum GateDecision {
    Allowed,
    Pending(PendingConfirmation),
    Denied(PendingConfirmation),
}

fn validate_config(config: &ExecutorConfig) -> Result<(), ExecutorError> {
    if config.max_concurrency == 0
        || config.max_trace_events == 0
        || config.max_output_bytes == 0
        || config.grant_id_prefix.trim().is_empty()
    {
        Err(ExecutorError::InvalidConfig)
    } else {
        Ok(())
    }
}

fn is_pure_control_node(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Start
            | NodeKind::End
            | NodeKind::Input
            | NodeKind::Output
            | NodeKind::Condition
            | NodeKind::Merge
            | NodeKind::Transform
    )
}

fn effect_class(level: EffectLevel) -> EffectClass {
    match level {
        EffectLevel::Pure => EffectClass::Pure,
        EffectLevel::Reversible => EffectClass::Reversible,
        EffectLevel::Compensable => EffectClass::Compensable,
        EffectLevel::Irreversible => EffectClass::Irreversible,
    }
}

fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u64::MAX as u128) as u64
        })
}
