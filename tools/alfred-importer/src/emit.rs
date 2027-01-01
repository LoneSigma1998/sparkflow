use crate::{ImportError, ImportReport};
use serde::Serialize;
use sparkflow_core_ir::{
    CapabilityRequirement, Layout, LayoutNode, Node, NodeKind, Workflow, WorkflowMetadata,
};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn write_outputs(
    quarantine_dir: &Path,
    report: &ImportReport,
) -> Result<(PathBuf, PathBuf, PathBuf), ImportError> {
    let report_path = quarantine_dir.join("import-report.json");
    write_json(&report_path, report)?;
    let workflow = workflow_from_report(report);
    let layout = layout_from_report(report, &workflow.id);
    let workflow_path = quarantine_dir.join("workflow.toml");
    let layout_path = quarantine_dir.join("layout.json");
    let workflow_text = toml::to_string_pretty(&workflow)?;
    let layout_text = format!("{}\n", serde_json::to_string_pretty(&layout)?);
    sparkflow_core_ir::parse_files(&workflow_text, &layout_text)
        .map_err(|error| ImportError::Ir(error.to_string()))?;
    fs::write(&workflow_path, workflow_text)?;
    fs::write(&layout_path, layout_text)?;
    Ok((report_path, workflow_path, layout_path))
}

fn workflow_from_report(report: &ImportReport) -> Workflow {
    let workflow_id = format!("alfred-{}", &report.source_sha256[..16]);
    let nodes = report
        .nodes
        .iter()
        .map(|node| {
            let kind = node_kind(&node.node_type, &node.capabilities);
            let effect = kind.implied_effect();
            let mut parameters = BTreeMap::new();
            parameters.insert("enabled".into(), toml::Value::Boolean(false));
            parameters.insert("quarantined".into(), toml::Value::Boolean(true));
            parameters.insert(
                "blocking_reasons".into(),
                toml::Value::Array(
                    node.blocking_reasons
                        .iter()
                        .cloned()
                        .map(toml::Value::String)
                        .collect(),
                ),
            );
            Node {
                id: node.id.clone(),
                kind,
                label: node.title.clone().or_else(|| Some(node.node_type.clone())),
                effect: Some(effect),
                capabilities: node
                    .capabilities
                    .iter()
                    .map(|name| CapabilityRequirement {
                        name: name.clone(),
                        parameters: BTreeMap::new(),
                    })
                    .collect(),
                resources: Vec::new(),
                compensation: None,
                parameters,
                effect_scope: None,
            }
        })
        .collect();
    Workflow {
        schema_version: 1,
        id: workflow_id,
        name: "Imported Alfred workflow".into(),
        signer: None,
        dependencies_lock_hash: None,
        description: Some(
            "Quarantined static import. All execution remains disabled until review.".into(),
        ),
        triggers: Vec::new(),
        nodes,
        edges: Vec::new(),
        capabilities: Vec::new(),
        entrypoints: Vec::new(),
        policy_version: Some("v1".into()),
        metadata: Some(WorkflowMetadata {
            tags: vec![
                "quarantined".into(),
                "disabled".into(),
                format!("source_sha256:{}", report.source_sha256),
            ],
            author: Some("alfred-importer".into()),
        }),
    }
}

fn layout_from_report(report: &ImportReport, workflow_id: &str) -> Layout {
    Layout {
        schema_version: 1,
        workflow_id: workflow_id.into(),
        nodes: report
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| LayoutNode {
                id: node.id.clone(),
                x: (index as f64 % 4.0) * 240.0,
                y: (index as f64 / 4.0).floor() * 140.0,
                width: 160.0,
                height: 100.0,
                collapsed: false,
            })
            .collect(),
        groups: Vec::new(),
    }
}

fn node_kind(node_type: &str, capabilities: &[String]) -> NodeKind {
    let lower = node_type.to_ascii_lowercase();
    if lower.contains("script")
        || capabilities
            .iter()
            .any(|cap| cap == "script-filter" || cap == "run-script")
    {
        NodeKind::Script
    } else if lower.contains("hotkey") || lower.contains("keyword") || lower.contains("snippet") {
        NodeKind::Input
    } else if lower.contains("openurl") || lower.contains("open url") {
        NodeKind::Command
    } else {
        NodeKind::Action
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), ImportError> {
    let mut file = File::create(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}
