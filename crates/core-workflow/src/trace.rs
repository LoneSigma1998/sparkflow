//! Structured workflow execution events and audit-chain integration.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_ir::EffectLevel;
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEventKind {
    Started,
    Completed,
    Failed,
    Rejected,
    Skipped,
    Cancelled,
    Compensation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvent {
    pub execution_id: String,
    pub sequence: u64,
    pub kind: ExecutionEventKind,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub effect: Option<EffectLevel>,
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    pub message: String,
    pub output_bytes: usize,
    #[serde(default)]
    pub data: Value,
}

impl ExecutionEvent {
    pub fn new(
        execution_id: impl Into<String>,
        kind: ExecutionEventKind,
        node_id: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            execution_id: execution_id.into(),
            sequence: 0,
            kind,
            node_id,
            effect: None,
            capability: None,
            resource: None,
            message: message.into(),
            output_bytes: 0,
            data: Value::Null,
        }
    }

    /// Convert to the versioned control-plane event envelope. Node-specific
    /// fields remain in the progress message because the wire schema is
    /// intentionally smaller than the local audit event.
    pub fn to_protocol_event(&self) -> sparkflow_core_protocol::ExecutionEvent {
        use sparkflow_core_protocol::{
            CancelToken, ExecutionCompleted, ExecutionProgress, ExecutionStarted, execution_event,
        };
        let event = match self.kind {
            ExecutionEventKind::Started => execution_event::Event::Started(ExecutionStarted {
                execution_id: self.execution_id.clone(),
                started_at_unix_ms: 0,
            }),
            ExecutionEventKind::Completed => {
                execution_event::Event::Completed(ExecutionCompleted {
                    execution_id: self.execution_id.clone(),
                    success: true,
                    error_code: String::new(),
                    summary: self.message.clone(),
                })
            }
            ExecutionEventKind::Cancelled => execution_event::Event::Cancelled(CancelToken {
                token_id: self.execution_id.clone(),
                request_id: self.execution_id.clone(),
                reason: self.message.clone(),
            }),
            _ => execution_event::Event::Progress(ExecutionProgress {
                execution_id: self.execution_id.clone(),
                completed: self.sequence as u32,
                total: 0,
                message: self.message.clone(),
            }),
        };
        sparkflow_core_protocol::ExecutionEvent {
            execution_id: self.execution_id.clone(),
            sequence: self.sequence,
            event: Some(event),
        }
    }
}

#[derive(Debug, Error)]
pub enum TraceError {
    #[error("trace mutex poisoned")]
    LockPoisoned,
    #[error("trace event limit exceeded: {limit}")]
    EventLimitExceeded { limit: usize },
    #[error("audit append failed: {0}")]
    Audit(#[from] sparkflow_core_audit::AuditError),
}

#[derive(Debug)]
struct TraceState {
    next_sequence: u64,
    events: Vec<ExecutionEvent>,
}

/// Bounded structured trace writer. Events are written to the audit hash chain
/// before they become visible to callers.
pub struct Trace {
    execution_id: String,
    audit: Arc<AuditLog>,
    max_events: usize,
    state: Mutex<TraceState>,
}

impl std::fmt::Debug for Trace {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Trace")
            .field("execution_id", &self.execution_id)
            .field("max_events", &self.max_events)
            .finish_non_exhaustive()
    }
}

impl Trace {
    pub fn new(
        execution_id: impl Into<String>,
        audit: Arc<AuditLog>,
        max_events: usize,
    ) -> Result<Self, TraceError> {
        if max_events == 0 {
            return Err(TraceError::EventLimitExceeded { limit: max_events });
        }
        Ok(Self {
            execution_id: execution_id.into(),
            audit,
            max_events,
            state: Mutex::new(TraceState {
                next_sequence: 0,
                events: Vec::new(),
            }),
        })
    }

    pub fn emit(&self, mut event: ExecutionEvent) -> Result<ExecutionEvent, TraceError> {
        let mut state = self.state.lock().map_err(|_| TraceError::LockPoisoned)?;
        if state.events.len() >= self.max_events {
            return Err(TraceError::EventLimitExceeded {
                limit: self.max_events,
            });
        }
        event.execution_id = self.execution_id.clone();
        event.sequence = state.next_sequence;
        let audit_type = match event.kind {
            ExecutionEventKind::Started => "workflow.node.started",
            ExecutionEventKind::Completed => "workflow.node.completed",
            ExecutionEventKind::Failed => "workflow.node.failed",
            ExecutionEventKind::Rejected => "workflow.node.rejected",
            ExecutionEventKind::Skipped => "workflow.node.skipped",
            ExecutionEventKind::Cancelled => "workflow.cancelled",
            ExecutionEventKind::Compensation => "workflow.compensation",
        };
        self.audit.append_value(
            audit_type,
            serde_json::to_value(&event).map_err(|_| TraceError::LockPoisoned)?,
        )?;
        state.next_sequence = state.next_sequence.saturating_add(1);
        state.events.push(event.clone());
        Ok(event)
    }

    pub fn started(
        &self,
        node_id: &str,
        effect: EffectLevel,
    ) -> Result<ExecutionEvent, TraceError> {
        let mut event = ExecutionEvent::new(
            &self.execution_id,
            ExecutionEventKind::Started,
            Some(node_id.to_owned()),
            "node execution started",
        );
        event.effect = Some(effect);
        self.emit(event)
    }

    pub fn completed(
        &self,
        node_id: &str,
        output_bytes: usize,
    ) -> Result<ExecutionEvent, TraceError> {
        let mut event = ExecutionEvent::new(
            &self.execution_id,
            ExecutionEventKind::Completed,
            Some(node_id.to_owned()),
            "node execution completed",
        );
        event.output_bytes = output_bytes;
        self.emit(event)
    }

    pub fn events(&self) -> Result<Vec<ExecutionEvent>, TraceError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| TraceError::LockPoisoned)?
            .events
            .clone())
    }

    pub fn len(&self) -> Result<usize, TraceError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| TraceError::LockPoisoned)?
            .events
            .len())
    }

    pub fn is_empty(&self) -> Result<bool, TraceError> {
        Ok(self.len()? == 0)
    }

    pub fn audit_marker(&self, marker: &str) -> Result<(), TraceError> {
        self.audit.append_value(
            "workflow.marker",
            json!({"execution_id": self.execution_id, "marker": marker}),
        )?;
        Ok(())
    }
}
