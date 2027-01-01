use crate::{EffectLevel, IrError, Layout, NodeKind, Workflow, WorkflowDocument};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(crate) fn validate_workflow(workflow: &Workflow) -> Result<(), IrError> {
    if workflow.schema_version != 1 {
        return Err(IrError::UnsupportedSchema(workflow.schema_version));
    }
    if workflow.id.trim().is_empty() || workflow.name.trim().is_empty() {
        return Err(IrError::InvalidWorkflow(
            "id and name must be non-empty".into(),
        ));
    }
    if workflow.nodes.is_empty() {
        return Err(IrError::InvalidWorkflow(
            "workflow must contain at least one node".into(),
        ));
    }
    for node in &workflow.nodes {
        if node.id.trim().is_empty() {
            return Err(IrError::InvalidWorkflow("node id must be non-empty".into()));
        }
        if node.effective_effect() == EffectLevel::Compensable && node.compensation.is_none() {
            return Err(IrError::InvalidWorkflow(format!(
                "compensable node '{}' requires a compensation plan",
                node.id
            )));
        }
        if node.kind == NodeKind::Payment && node.effect == Some(EffectLevel::Pure) {
            return Err(IrError::InvalidWorkflow(format!(
                "irreversible node '{}' cannot declare pure effect",
                node.id
            )));
        }
        for capability in &node.capabilities {
            let normalized = capability.name.to_ascii_lowercase();
            if [
                "network_write",
                "publish",
                "payment",
                "exfiltrate",
                "external_write",
            ]
            .iter()
            .any(|needle| normalized.contains(needle))
                && node.effective_effect() != EffectLevel::Irreversible
            {
                return Err(IrError::InvalidWorkflow(format!(
                    "node '{}' capability '{}' requires irreversible effect",
                    node.id, capability.name
                )));
            }
        }
    }
    let mut ids = BTreeSet::new();
    for node in &workflow.nodes {
        if !ids.insert(node.id.as_str()) {
            return Err(IrError::InvalidWorkflow(format!(
                "duplicate node id '{}'",
                node.id
            )));
        }
    }
    for edge in &workflow.edges {
        if !ids.contains(edge.from.as_str()) || !ids.contains(edge.to.as_str()) {
            return Err(IrError::InvalidWorkflow(format!(
                "edge references unknown node '{} -> {}'",
                edge.from, edge.to
            )));
        }
        if edge.from == edge.to {
            return Err(IrError::InvalidWorkflow(format!(
                "self-loop at node '{}'",
                edge.from
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_layout(layout: &Layout) -> Result<(), IrError> {
    if layout.schema_version != 1 {
        return Err(IrError::UnsupportedSchema(layout.schema_version));
    }
    if layout.workflow_id.trim().is_empty() {
        return Err(IrError::InvalidLayout(
            "workflow_id must be non-empty".into(),
        ));
    }
    let mut ids = BTreeSet::new();
    for node in &layout.nodes {
        if node.id.trim().is_empty() || !node.x.is_finite() || !node.y.is_finite() {
            return Err(IrError::InvalidLayout(format!(
                "invalid layout node '{}'",
                node.id
            )));
        }
        if node.width <= 0.0
            || node.height <= 0.0
            || !node.width.is_finite()
            || !node.height.is_finite()
        {
            return Err(IrError::InvalidLayout(format!(
                "invalid dimensions for '{}'",
                node.id
            )));
        }
        if !ids.insert(node.id.as_str()) {
            return Err(IrError::InvalidLayout(format!(
                "duplicate layout node id '{}'",
                node.id
            )));
        }
    }
    Ok(())
}

/// Validates that the workflow graph is a directed acyclic graph.
pub fn validate_dag(workflow: &Workflow) -> Result<(), IrError> {
    validate_workflow(workflow)?;
    let mut indegree: BTreeMap<&str, usize> = workflow
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), 0))
        .collect();
    let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in &workflow.edges {
        *indegree
            .get_mut(edge.to.as_str())
            .expect("validated edge target") += 1;
        outgoing
            .entry(edge.from.as_str())
            .or_default()
            .push(edge.to.as_str());
    }
    let mut queue = VecDeque::new();
    for (id, degree) in &indegree {
        if *degree == 0 {
            queue.push_back(*id);
        }
    }
    let mut visited = 0usize;
    while let Some(id) = queue.pop_front() {
        visited += 1;
        if let Some(targets) = outgoing.get(id) {
            for target in targets {
                let degree = indegree.get_mut(target).expect("validated edge target");
                *degree -= 1;
                if *degree == 0 {
                    queue.push_back(target);
                }
            }
        }
    }
    if visited != workflow.nodes.len() {
        return Err(IrError::InvalidWorkflow(
            "workflow graph contains a cycle".into(),
        ));
    }
    Ok(())
}

/// Converts a serializable value into a recursively key-sorted JSON value.
fn sort_value(value: Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<_> = object.into_iter().collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut sorted = Map::new();
            for (key, value) in entries {
                sorted.insert(key, sort_value(value));
            }
            Value::Object(sorted)
        }
        Value::Array(values) => Value::Array(values.into_iter().map(sort_value).collect()),
        primitive => primitive,
    }
}

fn document_value(document: &WorkflowDocument) -> Result<Value, IrError> {
    let value = serde_json::to_value(document)
        .map_err(|error| IrError::CanonicalSerialization(error.to_string()))?;
    Ok(sort_value(value))
}

/// Returns canonical compact JSON with recursively sorted object keys.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, IrError> {
    let value = serde_json::to_value(value)
        .map_err(|error| IrError::CanonicalSerialization(error.to_string()))?;
    serde_json::to_string(&sort_value(value))
        .map_err(|error| IrError::CanonicalSerialization(error.to_string()))
}

pub fn canonical_serialization(document: &WorkflowDocument) -> Result<String, IrError> {
    document_value(document).and_then(|value| {
        serde_json::to_string(&value)
            .map_err(|error| IrError::CanonicalSerialization(error.to_string()))
    })
}

/// SHA-256 hash of the canonical workflow + layout JSON envelope.
pub fn canonical_hash(document: &WorkflowDocument) -> Result<String, IrError> {
    let serialized = canonical_serialization(document)?;
    let digest = Sha256::digest(serialized.as_bytes());
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EffectLevel, parse_files};

    const WORKFLOW: &str = r#"
schema_version = 1
id = "wf.example"
name = "Example"

[[nodes]]
id = "start"
kind = "start"

[[nodes]]
id = "write"
kind = "write_file"

[[nodes]]
id = "end"
kind = "end"

[[edges]]
from = "start"
to = "write"

[[edges]]
from = "write"
to = "end"
"#;

    const LAYOUT: &str = r#"{
      "schema_version": 1,
      "workflow_id": "wf.example",
      "nodes": [
        {"id":"start", "x":0, "y":0},
        {"id":"write", "x":200, "y":0},
        {"id":"end", "x":400, "y":0}
      ]
    }"#;

    #[test]
    fn parses_and_hashes_deterministically() {
        let document = parse_files(WORKFLOW, LAYOUT).expect("valid document");
        assert_eq!(
            document.workflow.nodes[1].effective_effect(),
            EffectLevel::Reversible
        );
        let first = document.content_hash().expect("hash");
        let second = document.content_hash().expect("hash");
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn rejects_unknown_workflow_field() {
        let invalid = format!("{WORKFLOW}\nunknown = true\n");
        assert!(matches!(
            parse_files(&invalid, LAYOUT),
            Err(IrError::WorkflowParse(_))
        ));
    }

    #[test]
    fn rejects_cycle() {
        let cycle = WORKFLOW.replace(
            "from = \"write\"\nto = \"end\"",
            "from = \"write\"\nto = \"start\"",
        );
        assert!(
            matches!(parse_files(&cycle, LAYOUT), Err(IrError::InvalidWorkflow(message)) if message.contains("cycle"))
        );
    }

    #[test]
    fn forces_network_kind_irreversible() {
        let workflow = WORKFLOW.replace(
            "kind = \"write_file\"",
            "kind = \"http\"\neffect = \"pure\"",
        );
        let document = parse_files(&workflow, LAYOUT).expect("http is classified irreversible");
        assert_eq!(
            document.workflow.nodes[1].effective_effect(),
            EffectLevel::Irreversible
        );
    }
}
