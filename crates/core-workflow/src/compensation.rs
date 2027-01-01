//! Best-effort, strict-LIFO compensation for completed effectful nodes.

use crate::trace::{ExecutionEvent, ExecutionEventKind, Trace, TraceError};
use crate::{
    executor::{GateDecision, NodeContext, NodeRunner, WorkflowExecutor},
    plan::{WorkflowPlan, interpolate_value},
    scope::EffectScope,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sparkflow_core_ir::{CompensationAction, CompensationPlan};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompensationStatus {
    Compensated,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationResult {
    pub node_id: String,
    pub action: String,
    pub status: CompensationStatus,
    pub message: String,
    #[serde(default)]
    pub output: Value,
}

#[derive(Debug, Error)]
pub enum CompensationError {
    #[error("compensation trace failed: {0}")]
    Trace(#[from] TraceError),
}

pub trait CompensationActionRunner: Send + Sync {
    fn run_compensation(&self, action: &CompensationAction) -> Result<Value, String>;

    fn run_compensation_with_timeout(
        &self,
        action: &CompensationAction,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let started = std::time::Instant::now();
        let result = self.run_compensation(action);
        if started.elapsed().as_millis() > u128::from(timeout_ms) {
            Err(format!("compensation exceeded timeout of {timeout_ms}ms"))
        } else {
            result
        }
    }
}

#[derive(Debug)]
pub(crate) struct ExecutorCompensationRunner<'a, R> {
    pub(crate) executor: &'a WorkflowExecutor<R>,
    pub(crate) plan: WorkflowPlan,
    pub(crate) variables: std::collections::BTreeMap<String, Value>,
    pub(crate) scope: EffectScope,
}

impl<'a, R> CompensationActionRunner for ExecutorCompensationRunner<'a, R>
where
    R: NodeRunner + 'static,
{
    fn run_compensation(&self, action: &CompensationAction) -> Result<Value, String> {
        self.run_compensation_with_timeout(action, u64::MAX)
    }

    fn run_compensation_with_timeout(
        &self,
        action: &CompensationAction,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let started = std::time::Instant::now();
        let Some(node) = self.plan.node(&action.node) else {
            return Err(format!("unknown compensation node '{}'", action.node));
        };
        match self
            .executor
            .authorize_node(node)
            .map_err(|error| error.to_string())?
        {
            GateDecision::Allowed => {}
            GateDecision::Pending(request) => {
                return Err(format!(
                    "compensation requires confirmation for node '{}' capability '{}' resource '{}'",
                    request.node_id, request.capability, request.resource
                ));
            }
            GateDecision::Denied(request) => {
                return Err(format!(
                    "compensation denied for node '{}' capability '{}' resource '{}'",
                    request.node_id, request.capability, request.resource
                ));
            }
        }
        let parameters = action
            .parameters
            .iter()
            .map(|(key, value)| {
                (
                    key.clone(),
                    interpolate_value(Value::String(value.clone()), &self.variables),
                )
            })
            .collect();
        let context = NodeContext {
            execution_id: self.scope.id().to_owned(),
            node_id: node.id.clone(),
            variables: self.variables.clone(),
            parameters,
            scope: self.scope.clone(),
        };
        let output = self
            .executor
            .run_compensation_node(node, &context)
            .map_err(|error| error.to_string())?;
        if started.elapsed().as_millis() > u128::from(timeout_ms) {
            self.scope.cancellation_token().cancel();
            return Err(format!("compensation exceeded timeout of {timeout_ms}ms"));
        }
        let bytes = serde_json::to_vec(&output).map_or(usize::MAX, |data| data.len());
        if bytes > self.executor.max_output_bytes() {
            return Err(format!(
                "compensation output exceeds {} bytes",
                self.executor.max_output_bytes()
            ));
        }
        Ok(output)
    }
}

impl<F> CompensationActionRunner for F
where
    F: Fn(&CompensationAction) -> Result<Value, String> + Send + Sync,
{
    fn run_compensation(&self, action: &CompensationAction) -> Result<Value, String> {
        self(action)
    }
}

#[derive(Debug, Clone)]
struct CompletedEffect {
    node_id: String,
    plan: CompensationPlan,
}

/// Records successful compensable/reversible nodes and drains them in reverse order.
#[derive(Debug, Default, Clone)]
pub struct CompensationEngine {
    completed: Vec<CompletedEffect>,
}

impl CompensationEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, node_id: impl Into<String>, plan: CompensationPlan) {
        self.completed.push(CompletedEffect {
            node_id: node_id.into(),
            plan,
        });
    }

    pub fn len(&self) -> usize {
        self.completed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.completed.is_empty()
    }

    pub fn clear(&mut self) {
        self.completed.clear();
    }

    pub fn run<R: CompensationActionRunner>(
        &mut self,
        runner: &R,
        trace: Option<&Trace>,
    ) -> Result<Vec<CompensationResult>, CompensationError> {
        let mut results = Vec::new();
        while let Some(completed) = self.completed.pop() {
            let mut actions = completed.plan.actions;
            if actions.is_empty()
                && let Some(node) = completed.plan.workflow_node.clone()
            {
                actions.push(CompensationAction {
                    node,
                    parameters: std::collections::BTreeMap::new(),
                });
            }
            if actions.is_empty() {
                let result = CompensationResult {
                    node_id: completed.node_id.clone(),
                    action: String::new(),
                    status: CompensationStatus::Skipped,
                    message: "no compensation action declared".to_owned(),
                    output: Value::Null,
                };
                emit_result(trace, &result)?;
                results.push(result);
                continue;
            }
            for action in actions {
                let action_name = action.node.clone();
                let result = match runner
                    .run_compensation_with_timeout(&action, completed.plan.timeout_ms)
                {
                    Ok(output) => CompensationResult {
                        node_id: completed.node_id.clone(),
                        action: action_name,
                        status: CompensationStatus::Compensated,
                        message: "compensation completed".to_owned(),
                        output,
                    },
                    Err(message) => CompensationResult {
                        node_id: completed.node_id.clone(),
                        action: action_name,
                        status: CompensationStatus::Failed,
                        message,
                        output: Value::Null,
                    },
                };
                emit_result(trace, &result)?;
                results.push(result);
            }
        }
        Ok(results)
    }
}

fn emit_result(
    trace: Option<&Trace>,
    result: &CompensationResult,
) -> Result<(), CompensationError> {
    if let Some(trace) = trace {
        let mut event = ExecutionEvent::new(
            "",
            ExecutionEventKind::Compensation,
            Some(result.node_id.clone()),
            result.message.clone(),
        );
        event.data = serde_json::to_value(result).map_err(|_| TraceError::LockPoisoned)?;
        trace.emit(event)?;
    }
    Ok(())
}
