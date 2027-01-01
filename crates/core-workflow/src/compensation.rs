//! Best-effort, strict-LIFO compensation for completed effectful nodes.

use crate::trace::{ExecutionEvent, ExecutionEventKind, Trace, TraceError};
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
                let result = match runner.run_compensation(&action) {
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
