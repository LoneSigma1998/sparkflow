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
    if workflow.nodes.len() > 512 {
        return Err(IrError::InvalidWorkflow(
            "workflow exceeds 512 nodes".into(),
        ));
    }
    if workflow.edges.len() > 2048 {
        return Err(IrError::InvalidWorkflow(
            "workflow exceeds 2048 edges".into(),
        ));
    }
    if !valid_workflow_id(&workflow.id) {
        return Err(IrError::InvalidWorkflow(
            "workflow id has invalid format".into(),
        ));
    }
    let known_nodes: BTreeSet<&str> = workflow.nodes.iter().map(|node| node.id.as_str()).collect();
    for capability in &workflow.capabilities {
        if is_high_risk_capability(&capability.name) {
            return Err(IrError::InvalidWorkflow(format!(
                "workflow capability '{}' requires an irreversible effect scope",
                capability.name
            )));
        }
    }
    for node in &workflow.nodes {
        if !valid_node_id(&node.id) {
            return Err(IrError::InvalidWorkflow(format!(
                "node '{}' has invalid id format",
                node.id
            )));
        }
        if node.effective_effect() == EffectLevel::Compensable && node.compensation.is_none() {
            return Err(IrError::InvalidWorkflow(format!(
                "compensable node '{}' requires a compensation plan",
                node.id
            )));
        }
        if let Some(plan) = &node.compensation {
            if plan.actions.is_empty() && plan.workflow_node.is_none() {
                return Err(IrError::InvalidWorkflow(format!(
                    "node '{}' has an empty compensation plan",
                    node.id
                )));
            }
            if let Some(target) = &plan.workflow_node
                && !known_nodes.contains(target.as_str())
            {
                return Err(IrError::InvalidWorkflow(format!(
                    "node '{}' compensation references unknown node '{}'",
                    node.id, target
                )));
            }
        }
        if node.effective_effect() == EffectLevel::Irreversible && node.effect_scope.is_none() {
            return Err(IrError::InvalidWorkflow(format!(
                "irreversible node '{}' requires effect_scope",
                node.id
            )));
        }
        if let Some(scope) = &node.effect_scope
            && (scope.resources.is_empty()
                || scope
                    .resources
                    .iter()
                    .any(|resource| resource.trim().is_empty()))
        {
            return Err(IrError::InvalidWorkflow(format!(
                "node '{}' effect_scope requires non-empty resources",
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
            if is_high_risk_capability(&capability.name)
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

fn valid_workflow_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (3..=128).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn valid_node_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn is_high_risk_capability(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase().replace(['.', '-'], "_");
    [
        "network_write",
        "http_write",
        "publish",
        "payment",
        "exfiltrate",
        "external_write",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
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

fn workflow_value(document: &WorkflowDocument) -> Result<Value, IrError> {
    let mut workflow = document.workflow.clone();
    workflow.nodes.sort_by(|left, right| left.id.cmp(&right.id));
    workflow.edges.sort_by(|left, right| {
        (&left.from, &left.to, &left.condition, &left.label).cmp(&(
            &right.from,
            &right.to,
            &right.condition,
            &right.label,
        ))
    });
    workflow
        .capabilities
        .sort_by(|left, right| left.name.cmp(&right.name));
    for node in &mut workflow.nodes {
        node.capabilities
            .sort_by(|left, right| left.name.cmp(&right.name));
    }
    let value = serde_json::to_value(&workflow)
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
    workflow_value(document).and_then(|value| {
        serde_json::to_string(&value)
            .map_err(|error| IrError::CanonicalSerialization(error.to_string()))
    })
}

/// SHA-256 hash of canonical workflow logic. Layout coordinates are intentionally excluded.
pub fn canonical_hash(document: &WorkflowDocument) -> Result<String, IrError> {
    let serialized = canonical_serialization(document)?;
    let digest = Sha256::digest(serialized.as_bytes());
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Edge, EffectLevel, parse_files, parse_workflow};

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
            "kind = \"http\"\neffect = \"pure\"\neffect_scope = { resources = [\"https://example.test\"], boundary = \"network\" }",
        );
        let document = parse_files(&workflow, LAYOUT).expect("http is classified irreversible");
        assert_eq!(
            document.workflow.nodes[1].effective_effect(),
            EffectLevel::Irreversible
        );
    }

    #[test]
    fn layout_motion_does_not_change_workflow_hash() {
        let document = parse_files(WORKFLOW, LAYOUT).expect("valid document");
        let moved = LAYOUT.replace("\"x\":200", "\"x\":201");
        let moved_document = parse_files(WORKFLOW, &moved).expect("valid moved layout");
        assert_eq!(
            document.content_hash().expect("hash"),
            moved_document.content_hash().expect("hash")
        );
    }

    #[test]
    fn parse_workflow_rejects_cycle_without_layout() {
        let cycle = WORKFLOW.replace(
            "from = \"write\"\nto = \"end\"",
            "from = \"write\"\nto = \"start\"",
        );
        assert!(parse_workflow(&cycle).is_err());
    }

    #[test]
    fn detailed_capability_rejects_unknown_fields() {
        let invalid = WORKFLOW.replace(
            "name = \"Example\"",
            "name = \"Example\"\ncapabilities = [{ name = \"file.read\", typo = \"deny\" }]",
        );
        assert!(parse_workflow(&invalid).is_err());
    }

    #[test]
    fn golden_workflow_toml_uses_production_parser() {
        let workflow = include_str!("../../../protocols/workflow-schema/golden/workflow-v1.toml");
        let parsed = parse_workflow(workflow).expect("golden workflow parses");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.nodes.len(), 3);
    }

    #[test]
    fn fail_closed_effect_compensation_and_capacity_controls() {
        let mut over_nodes = parse_workflow(WORKFLOW).expect("base workflow");
        let mut extra = over_nodes.nodes[0].clone();
        for index in 0..512 {
            extra.id = format!("extra{index}");
            over_nodes.nodes.push(extra.clone());
        }
        assert!(
            over_nodes.validate().is_err(),
            "node capacity must be bounded"
        );

        let mut over_edges = parse_workflow(WORKFLOW).expect("base workflow");
        over_edges.edges = (0..2_049)
            .map(|index| Edge {
                from: "start".into(),
                to: "write".into(),
                label: Some(index.to_string()),
                condition: None,
            })
            .collect();
        assert!(
            over_edges.validate().is_err(),
            "edge capacity must be bounded"
        );

        let best_effort = r#"
schema_version = 1
id = "wf.effects"
name = "Effects"
[[nodes]]
id = "start"
kind = "start"
[[nodes]]
id = "action"
kind = "action"
effect = "reversible"
compensation = { guarantee = "best_effort", workflow_node = "start" }
[[edges]]
from = "start"
to = "action"
"#;
        let parsed: crate::Workflow = toml::from_str(best_effort).expect("best effort parses");
        assert_eq!(
            parsed.nodes[1].effective_effect(),
            EffectLevel::Irreversible
        );
        assert!(
            parse_workflow(best_effort).is_err(),
            "irreversible needs scope"
        );

        let empty_compensation = best_effort.replace(
            "compensation = { guarantee = \"best_effort\", workflow_node = \"start\" }",
            "compensation = { guarantee = \"verified\" }",
        );
        assert!(parse_workflow(&empty_compensation).is_err());
        let unknown_compensation =
            best_effort.replace("workflow_node = \"start\"", "workflow_node = \"missing\"");
        assert!(parse_workflow(&unknown_compensation).is_err());

        let dotted_high_risk = WORKFLOW.replace(
            "kind = \"write_file\"",
            "kind = \"action\"\ncapabilities = [\"network.write\"]",
        );
        assert!(parse_workflow(&dotted_high_risk).is_err());
        let top_level_high_risk = WORKFLOW.replace(
            "name = \"Example\"",
            "name = \"Example\"\ncapabilities = [\"http_write\"]",
        );
        assert!(parse_workflow(&top_level_high_risk).is_err());

        let mut invalid_id = parse_workflow(WORKFLOW).expect("base workflow");
        invalid_id.id = "Bad ID".into();
        assert!(
            invalid_id.validate().is_err(),
            "workflow id format is closed"
        );
        let mut invalid_node = parse_workflow(WORKFLOW).expect("base workflow");
        invalid_node.nodes[0].id = "BadNode".into();
        assert!(invalid_node.validate().is_err(), "node id format is closed");
    }
}
