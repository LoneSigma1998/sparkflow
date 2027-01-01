//! Complete Sparkflow M2 workflow runtime.
//!
//! The crate keeps graph compilation, lifecycle management, execution, dry-run
//! simulation, compensation and trace persistence in separate modules so each
//! safety boundary can be reviewed and tested independently.

pub mod compensation;
pub mod executor;
pub mod plan;
pub mod scope;
pub mod simulator;
pub mod trace;

pub use compensation::{
    CompensationActionRunner, CompensationEngine, CompensationError, CompensationResult,
    CompensationStatus,
};
pub use executor::{
    DefaultNodeRunner, ExecutionOutcome, ExecutorConfig, ExecutorError, NodeContext, NodeError,
    NodeRunner, PendingConfirmation, WorkflowExecutor,
};
pub use plan::{PlanError, WorkflowPlan, roots, topological_layers, workflow_hash};
pub use scope::{CancellationToken, EffectScope, ScopeError};
pub use simulator::{
    ConditionResult, SimulationError, SimulationNode, SimulationReport, SimulationState,
    SimulatorConfig, WorkflowSimulator,
};
pub use trace::{ExecutionEvent, ExecutionEventKind, Trace, TraceError};

/// The IR effect scope remains available under an explicit name to avoid
/// confusing the declaration with the runtime lifecycle owner.
pub use sparkflow_core_ir::EffectScope as IrEffectScope;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sparkflow_core_audit::AuditLog;
    use sparkflow_core_capability::{Capability, CapabilityBroker, EffectClass, Policy, Signature};
    use sparkflow_core_ir::{
        CapabilityRequirement, CompensationAction, CompensationPlan, Edge, Node, NodeKind,
        ResourceScope, Workflow,
    };
    use std::collections::BTreeMap;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn workflow(nodes: Vec<Node>, edges: Vec<Edge>) -> Workflow {
        Workflow {
            schema_version: 1,
            id: "wf.test".to_owned(),
            name: "Test".to_owned(),
            signer: Some("alice".to_owned()),
            dependencies_lock_hash: Some("deps".to_owned()),
            description: None,
            triggers: Vec::new(),
            nodes,
            edges,
            capabilities: Vec::new(),
            entrypoints: Vec::new(),
            policy_version: Some("p1".to_owned()),
            metadata: None,
        }
    }

    fn node(id: &str, kind: NodeKind) -> Node {
        Node {
            id: id.to_owned(),
            kind,
            label: None,
            effect: None,
            capabilities: Vec::new(),
            resources: Vec::new(),
            compensation: None,
            parameters: BTreeMap::new(),
            effect_scope: None,
        }
    }

    fn broker() -> CapabilityBroker {
        CapabilityBroker::new(
            Signature {
                signer: "alice".into(),
                algorithm: "test".into(),
                value: "sig".into(),
            },
            Policy {
                version: "p1".into(),
                allow_pure: true,
                allow_reversible: true,
                sensitive_capabilities: Vec::new(),
            },
        )
    }

    #[test]
    fn compiles_deterministic_fan_out_and_fan_in_layers() {
        let plan = WorkflowPlan::compile(&workflow(
            vec![
                node("start", NodeKind::Start),
                node("a", NodeKind::Transform),
                node("b", NodeKind::Transform),
                node("end", NodeKind::End),
            ],
            vec![
                Edge {
                    from: "start".into(),
                    to: "a".into(),
                    label: None,
                    condition: None,
                },
                Edge {
                    from: "start".into(),
                    to: "b".into(),
                    label: None,
                    condition: None,
                },
                Edge {
                    from: "a".into(),
                    to: "end".into(),
                    label: None,
                    condition: None,
                },
                Edge {
                    from: "b".into(),
                    to: "end".into(),
                    label: None,
                    condition: None,
                },
            ],
        ))
        .expect("valid plan");
        assert_eq!(
            plan.layers,
            vec![vec!["start"], vec!["a", "b"], vec!["end"]]
        );
    }

    #[test]
    fn executes_condition_branch_and_skips_false_downstream() {
        let wf = workflow(
            vec![
                node("start", NodeKind::Start),
                node("yes", NodeKind::Transform),
                node("no", NodeKind::Transform),
                node("end", NodeKind::End),
            ],
            vec![
                Edge {
                    from: "start".into(),
                    to: "yes".into(),
                    label: None,
                    condition: Some("flag == true".into()),
                },
                Edge {
                    from: "start".into(),
                    to: "no".into(),
                    label: None,
                    condition: Some("flag == false".into()),
                },
                Edge {
                    from: "yes".into(),
                    to: "end".into(),
                    label: None,
                    condition: None,
                },
                Edge {
                    from: "no".into(),
                    to: "end".into(),
                    label: None,
                    condition: None,
                },
            ],
        );
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let executor = WorkflowExecutor::new(wf, DefaultNodeRunner, broker(), audit.clone())
            .expect("executor");
        let mut vars = BTreeMap::new();
        vars.insert("flag".into(), Value::Bool(true));
        let result = executor.execute(vars).expect("execution");
        let ExecutionOutcome::Completed { events, .. } = result else {
            panic!("expected completion")
        };
        assert!(
            events
                .iter()
                .any(|event| event.node_id.as_deref() == Some("no")
                    && event.kind == ExecutionEventKind::Skipped)
        );
        assert!(audit.verify_chain().is_ok());
    }

    #[test]
    fn simulator_is_side_effect_free_and_reports_permissions() {
        let mut dangerous = node("publish", NodeKind::Publish);
        dangerous.capabilities.push(CapabilityRequirement {
            name: "network.write".into(),
            parameters: BTreeMap::new(),
        });
        dangerous.resources.push(ResourceScope {
            kind: "network".into(),
            resource: "https://example.test/api".into(),
            operation: Some("POST".into()),
        });
        dangerous.effect_scope = Some(sparkflow_core_ir::EffectScopeDeclaration {
            resources: vec!["https://example.test/api".into()],
            boundary: sparkflow_core_ir::EffectBoundary::Network,
            sensitive_data: false,
        });
        let wf = workflow(
            vec![node("start", NodeKind::Start), dangerous],
            vec![Edge {
                from: "start".into(),
                to: "publish".into(),
                label: None,
                condition: None,
            }],
        );
        let report = WorkflowSimulator::default()
            .simulate(&wf, BTreeMap::new())
            .expect("simulation");
        assert!(!report.side_effects_executed);
        assert!(report.nodes.iter().any(|item| item.node_id == "publish"
            && item.effect == sparkflow_core_ir::EffectLevel::Irreversible));
        assert!(
            report
                .blocking_items
                .iter()
                .any(|item| item.contains("publish"))
        );
    }

    #[test]
    fn capability_gate_pending_then_bound_grant_allows_execution() {
        let mut dangerous = node("publish", NodeKind::Publish);
        dangerous.capabilities.push(CapabilityRequirement {
            name: "network.write".into(),
            parameters: BTreeMap::new(),
        });
        dangerous.resources.push(ResourceScope {
            kind: "network".into(),
            resource: "https://example.test/api".into(),
            operation: None,
        });
        dangerous.effect_scope = Some(sparkflow_core_ir::EffectScopeDeclaration {
            resources: vec!["https://example.test/api".into()],
            boundary: sparkflow_core_ir::EffectBoundary::Network,
            sensitive_data: false,
        });
        let wf = workflow(vec![dangerous], Vec::new());
        let mut cap_broker = broker();
        cap_broker.register_capability(Capability {
            name: "network.write".into(),
            parameters: json!({}),
        });
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let executor =
            WorkflowExecutor::new(wf, DefaultNodeRunner, cap_broker, audit).expect("executor");
        let pending = executor.execute(BTreeMap::new()).expect("pending result");
        let ExecutionOutcome::PendingConfirmation { request, .. } = pending else {
            panic!("expected pending")
        };
        assert_eq!(request.node_id, "publish");
        let capability = Capability {
            name: request.capability.clone(),
            parameters: json!({}),
        };
        let auth = sparkflow_core_capability::AuthorizationRequest {
            capability,
            resource: request.resource.clone(),
            effect: EffectClass::Irreversible,
            sensitive: false,
            batch: false,
            cross_boundary_write: true,
            workflow_hash: executor.workflow_hash().to_owned(),
            dependency_lock_hash: "deps".into(),
            signer: "alice".into(),
            policy_version: "p1".into(),
        };
        executor
            .broker()
            .lock()
            .expect("broker lock")
            .grant_allow_once_for("workflow:publish:network.write:0:0", &auth)
            .expect("grant");
        let result = executor.execute(BTreeMap::new()).expect("execution");
        assert!(matches!(result, ExecutionOutcome::Completed { .. }));
    }

    #[test]
    fn idempotency_key_prevents_replay() {
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let mut action = node("action", NodeKind::Action);
        action
            .parameters
            .insert("idempotency_key".into(), toml::Value::String("same".into()));
        let wf = workflow(vec![action], Vec::new());
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let executor = WorkflowExecutor::new(
            wf,
            move |_: &Node, _: &NodeContext| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            },
            broker(),
            audit,
        )
        .expect("executor");
        assert!(matches!(
            executor.execute(BTreeMap::new()).expect("first"),
            ExecutionOutcome::Completed { .. }
        ));
        assert!(matches!(
            executor.execute(BTreeMap::new()).expect("second"),
            ExecutionOutcome::Completed { .. }
        ));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn compensation_is_lifo_and_audit_chain_verifies() {
        let mut first = node("first", NodeKind::Action);
        first.compensation = Some(CompensationPlan {
            workflow_node: None,
            guarantee: None,
            actions: vec![CompensationAction {
                node: "first".into(),
                parameters: BTreeMap::new(),
            }],
            timeout_ms: 1000,
        });
        let mut second = node("second", NodeKind::Action);
        second.compensation = Some(CompensationPlan {
            workflow_node: None,
            guarantee: None,
            actions: vec![CompensationAction {
                node: "second".into(),
                parameters: BTreeMap::new(),
            }],
            timeout_ms: 1000,
        });
        let fail = node("fail", NodeKind::Action);
        let wf = workflow(
            vec![first, second, fail],
            vec![
                Edge {
                    from: "first".into(),
                    to: "second".into(),
                    label: None,
                    condition: None,
                },
                Edge {
                    from: "second".into(),
                    to: "fail".into(),
                    label: None,
                    condition: None,
                },
            ],
        );
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let executor = WorkflowExecutor::new(
            wf,
            move |node: &Node, _: &NodeContext| {
                if node.id == "fail" {
                    Err(NodeError::Failed("boom".into()))
                } else {
                    Ok(json!({"node": node.id}))
                }
            },
            broker(),
            audit.clone(),
        )
        .expect("executor");
        let result = executor.execute(BTreeMap::new()).expect("result");
        let ExecutionOutcome::Failed { compensation, .. } = result else {
            panic!("expected failed")
        };
        let ids: Vec<String> = compensation.into_iter().map(|item| item.node_id).collect();
        assert_eq!(ids, vec!["second", "first"]);
        assert!(audit.verify_chain().is_ok());
    }

    #[test]
    fn effect_scope_deletes_real_file_on_finish() {
        let scope = EffectScope::new();
        let path = scope.create_temp_file("workflow-test").expect("temp file");
        assert!(path.exists());
        scope.finish().expect("cleanup");
        assert!(!path.exists());
    }

    #[test]
    fn cancellation_stops_runner_before_starting_downstream() {
        let scope = EffectScope::new();
        scope.cancel();
        let started = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&started);
        let wf = workflow(
            vec![node("start", NodeKind::Start), node("end", NodeKind::End)],
            vec![Edge {
                from: "start".into(),
                to: "end".into(),
                label: None,
                condition: None,
            }],
        );
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let executor = WorkflowExecutor::new(
            wf,
            move |_: &Node, _: &NodeContext| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(json!(null))
            },
            broker(),
            audit,
        )
        .expect("executor");
        let result = executor
            .execute_with_scope(BTreeMap::new(), scope)
            .expect("cancelled");
        assert!(matches!(result, ExecutionOutcome::Cancelled { .. }));
        assert_eq!(started.load(Ordering::SeqCst), 0);
    }
}
