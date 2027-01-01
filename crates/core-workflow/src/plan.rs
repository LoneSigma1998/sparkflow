//! Deterministic compilation of a validated workflow into topological layers.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparkflow_core_ir::{Edge, IrError, Node, Workflow, validate_dag};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("invalid workflow: {0}")]
    InvalidWorkflow(#[from] IrError),
    #[error("workflow has no nodes")]
    Empty,
    #[error("workflow graph is not acyclic")]
    Cycle,
    #[error("invalid compensation plan: {0}")]
    InvalidCompensation(String),
}

/// A validated workflow and its deterministic breadth-first topological layers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowPlan {
    pub workflow: Workflow,
    pub layers: Vec<Vec<String>>,
    #[serde(skip)]
    node_index: BTreeMap<String, Node>,
    #[serde(skip)]
    incoming: BTreeMap<String, Vec<Edge>>,
    #[serde(skip)]
    outgoing: BTreeMap<String, Vec<Edge>>,
}

impl WorkflowPlan {
    pub fn compile(workflow: &Workflow) -> Result<Self, PlanError> {
        validate_dag(workflow)?;
        if workflow.nodes.is_empty() {
            return Err(PlanError::Empty);
        }
        let node_index: BTreeMap<String, Node> = workflow
            .nodes
            .iter()
            .cloned()
            .map(|node| (node.id.clone(), node))
            .collect();
        for node in &workflow.nodes {
            if let Some(plan) = &node.compensation {
                let mut targets: Vec<&str> = plan
                    .actions
                    .iter()
                    .map(|action| action.node.as_str())
                    .collect();
                if let Some(target) = &plan.workflow_node {
                    targets.push(target.as_str());
                }
                for target in targets {
                    let Some(target_node) = node_index.get(target) else {
                        return Err(PlanError::InvalidCompensation(format!(
                            "node '{}' references unknown compensation target '{}'",
                            node.id, target
                        )));
                    };
                    if target_node.effective_effect()
                        == sparkflow_core_ir::EffectLevel::Irreversible
                    {
                        return Err(PlanError::InvalidCompensation(format!(
                            "node '{}' compensation targets irreversible node '{}'",
                            node.id, target
                        )));
                    }
                }
            }
        }
        let mut incoming: BTreeMap<String, Vec<Edge>> = node_index
            .keys()
            .map(|id| (id.clone(), Vec::new()))
            .collect();
        let mut outgoing: BTreeMap<String, Vec<Edge>> = node_index
            .keys()
            .map(|id| (id.clone(), Vec::new()))
            .collect();
        let mut indegree: BTreeMap<String, usize> =
            node_index.keys().map(|id| (id.clone(), 0)).collect();
        for edge in &workflow.edges {
            if let Some(targets) = incoming.get_mut(&edge.to) {
                targets.push(edge.clone());
            } else {
                return Err(PlanError::Cycle);
            }
            if let Some(targets) = outgoing.get_mut(&edge.from) {
                targets.push(edge.clone());
            } else {
                return Err(PlanError::Cycle);
            }
            if let Some(degree) = indegree.get_mut(&edge.to) {
                *degree = degree.saturating_add(1);
            } else {
                return Err(PlanError::Cycle);
            }
        }
        for edges in incoming.values_mut() {
            edges.sort_by(|left, right| {
                (&left.from, &left.to, &left.condition, &left.label).cmp(&(
                    &right.from,
                    &right.to,
                    &right.condition,
                    &right.label,
                ))
            });
        }
        for edges in outgoing.values_mut() {
            edges.sort_by(|left, right| {
                (&left.to, &left.condition, &left.label).cmp(&(
                    &right.to,
                    &right.condition,
                    &right.label,
                ))
            });
        }

        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter_map(|(id, degree)| (*degree == 0).then_some(id.clone()))
            .collect();
        let mut layers = Vec::new();
        let mut visited = 0usize;
        while !ready.is_empty() {
            let layer: Vec<String> = ready.iter().cloned().collect();
            visited += layer.len();
            let mut next = BTreeSet::new();
            for id in &layer {
                if let Some(edges) = outgoing.get(id) {
                    for edge in edges {
                        if let Some(degree) = indegree.get_mut(&edge.to) {
                            *degree = degree.saturating_sub(1);
                            if *degree == 0 {
                                next.insert(edge.to.clone());
                            }
                        }
                    }
                }
            }
            layers.push(layer);
            ready = next;
        }
        if visited != node_index.len() {
            return Err(PlanError::Cycle);
        }
        Ok(Self {
            workflow: workflow.clone(),
            layers,
            node_index,
            incoming,
            outgoing,
        })
    }

    pub fn node(&self, id: &str) -> Option<&Node> {
        self.node_index.get(id)
    }

    pub fn incoming(&self, id: &str) -> &[Edge] {
        self.incoming.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn outgoing(&self, id: &str) -> &[Edge] {
        self.outgoing.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn node_count(&self) -> usize {
        self.node_index.len()
    }
}

/// Compile only the layers when callers do not need the indexed plan.
pub fn topological_layers(workflow: &Workflow) -> Result<Vec<Vec<String>>, PlanError> {
    Ok(WorkflowPlan::compile(workflow)?.layers)
}

/// Return source nodes in stable order. Useful for entrypoint diagnostics.
pub fn roots(workflow: &Workflow) -> Result<Vec<String>, PlanError> {
    validate_dag(workflow)?;
    let targets: BTreeSet<&str> = workflow.edges.iter().map(|edge| edge.to.as_str()).collect();
    Ok(workflow
        .nodes
        .iter()
        .filter(|node| !targets.contains(node.id.as_str()))
        .map(|node| node.id.clone())
        .collect())
}

pub fn workflow_hash(workflow: &Workflow) -> Result<String, PlanError> {
    let mut normalized = workflow.clone();
    normalized
        .nodes
        .sort_by(|left, right| left.id.cmp(&right.id));
    normalized.edges.sort_by(|left, right| {
        (&left.from, &left.to, &left.condition, &left.label).cmp(&(
            &right.from,
            &right.to,
            &right.condition,
            &right.label,
        ))
    });
    normalized
        .capabilities
        .sort_by(|left, right| left.name.cmp(&right.name));
    for node in &mut normalized.nodes {
        node.capabilities
            .sort_by(|left, right| left.name.cmp(&right.name));
    }
    let canonical = sparkflow_core_ir::canonical_json(&normalized)?;
    Ok(Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// A small helper used by tests and simulators to process layers without mutation.
pub fn layer_queue(layers: &[Vec<String>]) -> VecDeque<String> {
    layers
        .iter()
        .flat_map(|layer| layer.iter().cloned())
        .collect()
}

pub(crate) fn resolve_value(
    path: &str,
    variables: &BTreeMap<String, serde_json::Value>,
) -> Option<serde_json::Value> {
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    if let Some(value) = variables.get(path) {
        return Some(value.clone());
    }
    let mut segments = path.split('.');
    let first = segments.next()?;
    let mut value = variables.get(first)?.clone();
    for segment in segments {
        value = value.get(segment)?.clone();
    }
    Some(value)
}

pub(crate) fn interpolate_value(
    value: serde_json::Value,
    variables: &BTreeMap<String, serde_json::Value>,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => interpolate_text(&text, variables),
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .into_iter()
                .map(|item| interpolate_value(item, variables))
                .collect(),
        ),
        serde_json::Value::Object(values) => serde_json::Value::Object(
            values
                .into_iter()
                .map(|(key, item)| (key, interpolate_value(item, variables)))
                .collect(),
        ),
        primitive => primitive,
    }
}

fn interpolate_text(
    text: &str,
    variables: &BTreeMap<String, serde_json::Value>,
) -> serde_json::Value {
    let mut cursor = 0usize;
    let mut output = String::with_capacity(text.len());
    while let Some((start, open, close)) = next_template(text, cursor) {
        let Some(close_offset) = text[start + open.len()..].find(close) else {
            break;
        };
        let end = start + open.len() + close_offset;
        output.push_str(&text[cursor..start]);
        let path = &text[start + open.len()..end];
        let replacement = resolve_value(path, variables)
            .map(|value| match value {
                serde_json::Value::String(text) => text,
                other => other.to_string(),
            })
            .unwrap_or_default();
        output.push_str(&replacement);
        cursor = end + close.len();
    }
    output.push_str(&text[cursor..]);
    if let Some((start, open, close)) = next_template(text, 0)
        && start == 0
        && text.ends_with(close)
        && text.len() > open.len() + close.len()
    {
        let path_end = text.len() - close.len();
        if let Some(value) = resolve_value(&text[open.len()..path_end], variables) {
            return value;
        }
    }
    serde_json::Value::String(output)
}

fn next_template(text: &str, cursor: usize) -> Option<(usize, &'static str, &'static str)> {
    [("${", "}"), ("{{", "}}")]
        .into_iter()
        .filter_map(|(open, close)| {
            text[cursor..]
                .find(open)
                .map(|offset| (cursor + offset, open, close))
        })
        .min_by_key(|(start, _, _)| *start)
}

pub(crate) fn evaluate_condition(
    expression: Option<&str>,
    variables: &BTreeMap<String, serde_json::Value>,
) -> bool {
    let Some(expression) = expression.map(str::trim) else {
        return true;
    };
    if expression.is_empty() {
        return true;
    }
    if let Some(parts) = split_boolean(expression, "||") {
        return parts
            .into_iter()
            .any(|part| evaluate_condition(Some(part), variables));
    }
    if let Some(parts) = split_boolean(expression, "&&") {
        return parts
            .into_iter()
            .all(|part| evaluate_condition(Some(part), variables));
    }
    let negated = expression.starts_with('!');
    let expression = expression.strip_prefix('!').map_or(expression, str::trim);
    for operator in ["==", "!=", ">=", "<=", ">", "<"] {
        if let Some(index) = find_operator(expression, operator) {
            let left = parse_condition_value(&expression[..index], variables);
            let right = parse_condition_value(&expression[index + operator.len()..], variables);
            let result = compare_values(&left, &right, operator);
            return if negated { !result } else { result };
        }
    }
    let result = parse_condition_value(expression, variables).is_truthy();
    if negated { !result } else { result }
}

fn find_operator(expression: &str, operator: &str) -> Option<usize> {
    let mut quote = None;
    let mut escaped = false;
    for (index, character) in expression.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            continue;
        }
        if expression[index..].starts_with(operator) {
            return Some(index);
        }
    }
    None
}

fn split_boolean<'a>(expression: &'a str, operator: &str) -> Option<Vec<&'a str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote = None;
    let mut escaped = false;
    for (index, character) in expression.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            continue;
        }
        if expression[index..].starts_with(operator) {
            parts.push(expression[start..index].trim());
            start = index + operator.len();
        }
    }
    parts.push(expression[start..].trim());
    (parts.len() > 1).then_some(parts)
}

fn parse_condition_value(
    text: &str,
    variables: &BTreeMap<String, serde_json::Value>,
) -> serde_json::Value {
    let text = text.trim();
    if let Some(value) = resolve_value(text, variables) {
        return value;
    }
    serde_json::from_str(text).unwrap_or_else(|_| serde_json::Value::String(text.to_owned()))
}

fn compare_values(left: &serde_json::Value, right: &serde_json::Value, operator: &str) -> bool {
    match operator {
        "==" => left == right,
        "!=" => left != right,
        ">" | "<" | ">=" | "<=" => {
            let Some(left) = left.as_f64() else {
                return false;
            };
            let Some(right) = right.as_f64() else {
                return false;
            };
            match operator {
                ">" => left > right,
                "<" => left < right,
                ">=" => left >= right,
                "<=" => left <= right,
                _ => false,
            }
        }
        _ => false,
    }
}

trait Truthy {
    fn is_truthy(&self) -> bool;
}

impl Truthy for serde_json::Value {
    fn is_truthy(&self) -> bool {
        match self {
            serde_json::Value::Bool(value) => *value,
            serde_json::Value::Null => false,
            serde_json::Value::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
            serde_json::Value::String(value) => {
                !value.is_empty()
                    && !matches!(value.to_ascii_lowercase().as_str(), "false" | "0" | "null")
            }
            serde_json::Value::Array(values) => !values.is_empty(),
            serde_json::Value::Object(values) => !values.is_empty(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolation_is_single_pass() {
        let variables = BTreeMap::from([
            ("first".to_owned(), serde_json::json!("${second}")),
            ("second".to_owned(), serde_json::json!("expanded")),
        ]);
        let value = interpolate_value(serde_json::json!("value=${first}"), &variables);
        assert_eq!(value, serde_json::json!("value=${second}"));
    }

    #[test]
    fn condition_parser_ignores_operators_inside_quotes() {
        let variables = BTreeMap::from([
            ("text".to_owned(), serde_json::json!("x == y")),
            ("joined".to_owned(), serde_json::json!("a && b || c")),
        ]);
        assert!(!evaluate_condition(Some(r#"text != "x == y""#), &variables));
        assert!(evaluate_condition(Some(r#"text == "x == y""#), &variables));
        assert!(evaluate_condition(
            Some(r#"joined == "a && b || c""#),
            &variables
        ));
    }
}
