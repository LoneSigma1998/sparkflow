//! Side-effect-free DAG simulation for Studio permission review.

use crate::plan::{PlanError, WorkflowPlan, evaluate_condition, interpolate_value, workflow_hash};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sparkflow_core_ir::{EffectLevel, Node, Workflow};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SimulationError {
    #[error("plan compilation failed: {0}")]
    Plan(#[from] PlanError),
    #[error("simulation output exceeds {limit} bytes for node {node_id}")]
    OutputTooLarge { node_id: String, limit: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationState {
    Simulated,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulationNode {
    pub node_id: String,
    pub effect: EffectLevel,
    pub required_permissions: Vec<String>,
    pub resources: Vec<String>,
    pub execution_order: usize,
    #[serde(default)]
    pub condition_results: Vec<ConditionResult>,
    #[serde(default)]
    pub blocked_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionResult {
    pub from: String,
    pub to: String,
    pub expression: Option<String>,
    pub evaluated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulationReport {
    pub state: SimulationState,
    pub workflow_id: String,
    pub workflow_hash: String,
    pub nodes: Vec<SimulationNode>,
    pub blocking_items: Vec<String>,
    pub side_effects_executed: bool,
}

#[derive(Debug, Clone)]
pub struct SimulatorConfig {
    pub max_output_bytes: usize,
}

impl Default for SimulatorConfig {
    fn default() -> Self {
        Self {
            max_output_bytes: 1_048_576,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WorkflowSimulator {
    pub config: SimulatorConfig,
}

impl WorkflowSimulator {
    pub fn new(config: SimulatorConfig) -> Self {
        Self { config }
    }

    pub fn simulate(
        &self,
        workflow: &Workflow,
        initial_variables: BTreeMap<String, Value>,
    ) -> Result<SimulationReport, SimulationError> {
        let plan = WorkflowPlan::compile(workflow)?;
        let hash = workflow_hash(workflow)?;
        let mut variables = initial_variables;
        let mut executed_nodes = BTreeSet::new();
        let mut nodes = Vec::new();
        let mut blocking_items = Vec::new();
        let mut execution_order = 0usize;

        for layer in &plan.layers {
            for node_id in layer {
                let Some(node) = plan.node(node_id) else {
                    continue;
                };
                let incoming = plan.incoming(node_id);
                let mut condition_results = Vec::new();
                let mut active_incoming = incoming.is_empty();
                if !incoming.is_empty() {
                    for edge in incoming {
                        let evaluated = executed_nodes.contains(&edge.from)
                            && evaluate_condition(edge.condition.as_deref(), &variables);
                        condition_results.push(ConditionResult {
                            from: edge.from.clone(),
                            to: edge.to.clone(),
                            expression: edge.condition.clone(),
                            evaluated,
                        });
                        active_incoming |= evaluated;
                    }
                }
                let mut blocked_by = Vec::new();
                if !active_incoming {
                    blocked_by.push("all incoming conditions evaluated false".to_owned());
                }
                if node.effective_effect().requires_confirmation() {
                    blocked_by.push("runtime confirmation is required".to_owned());
                }
                if !blocked_by.is_empty() {
                    blocking_items
                        .extend(blocked_by.iter().map(|item| format!("{}: {item}", node.id)));
                }
                let parameters = interpolated_parameters(node, &variables);
                let output = Value::Object(parameters.into_iter().collect::<Map<String, Value>>());
                let output_bytes =
                    serde_json::to_vec(&output).map_or(usize::MAX, |bytes| bytes.len());
                if output_bytes > self.config.max_output_bytes {
                    return Err(SimulationError::OutputTooLarge {
                        node_id: node.id.clone(),
                        limit: self.config.max_output_bytes,
                    });
                }
                if active_incoming {
                    variables.insert(node.id.clone(), output);
                    executed_nodes.insert(node.id.clone());
                    execution_order = execution_order.saturating_add(1);
                }
                nodes.push(SimulationNode {
                    node_id: node.id.clone(),
                    effect: node.effective_effect(),
                    required_permissions: permissions(workflow, node),
                    resources: resources(node),
                    execution_order,
                    condition_results,
                    blocked_by,
                });
            }
        }
        Ok(SimulationReport {
            state: SimulationState::Simulated,
            workflow_id: workflow.id.clone(),
            workflow_hash: hash,
            nodes,
            blocking_items,
            side_effects_executed: false,
        })
    }
}

fn interpolated_parameters(
    node: &Node,
    variables: &BTreeMap<String, Value>,
) -> BTreeMap<String, Value> {
    node.parameters
        .iter()
        .filter_map(|(key, value)| {
            serde_json::to_value(value)
                .ok()
                .map(|value| (key.clone(), interpolate_value(value, variables)))
        })
        .collect()
}

pub(crate) fn permissions(workflow: &Workflow, node: &Node) -> Vec<String> {
    let requirements = if node.capabilities.is_empty() {
        &workflow.capabilities
    } else {
        &node.capabilities
    };
    requirements
        .iter()
        .map(|capability| capability.name.clone())
        .collect()
}

pub(crate) fn resources(node: &Node) -> Vec<String> {
    let mut resources: Vec<String> = node
        .resources
        .iter()
        .map(|resource| resource.resource.clone())
        .collect();
    if let Some(scope) = &node.effect_scope {
        resources.extend(scope.resources.iter().cloned());
    }
    resources.sort();
    resources.dedup();
    if resources.is_empty() {
        resources.push(format!("node:{}", node.id));
    }
    resources
}
