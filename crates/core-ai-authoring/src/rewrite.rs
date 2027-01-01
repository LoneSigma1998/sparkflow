use crate::state::permission_diff;
use serde::{Deserialize, Serialize};
use sparkflow_core_ir::{Node, Workflow, parse_files, parse_workflow};
use toml::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetPlatform {
    MacOs,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteResult {
    pub workflow_toml: String,
    pub changes: Vec<String>,
    pub permission_diff: crate::PermissionDiff,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CrossPlatformRewriter;

impl CrossPlatformRewriter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Rewrites a workflow with an explicit layout and revalidates both files.
    pub fn rewrite(
        &self,
        workflow_toml: &str,
        layout_json: &str,
        from: TargetPlatform,
        to: TargetPlatform,
    ) -> Result<RewriteResult, crate::AuthoringError> {
        if from == to {
            return Err(crate::AuthoringError::PermissionReview(
                "source and target platforms are identical".into(),
            ));
        }
        let original = parse_files(workflow_toml, layout_json)
            .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?;
        let comments = standalone_comments(workflow_toml);
        let mut workflow = original.workflow.clone();
        let changes = rewrite_workflow_ast(&mut workflow, from, to);
        let mut rewritten = toml::to_string_pretty(&workflow)
            .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?;
        append_comments(&mut rewritten, &comments);
        let updated = parse_files(&rewritten, layout_json)
            .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?;
        let old_diff = permission_diff(
            &original,
            original
                .content_hash()
                .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?,
        );
        let new_diff = permission_diff(
            &updated,
            updated
                .content_hash()
                .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?,
        );
        let mut warnings = Vec::new();
        if changes.is_empty() {
            warnings.push("no platform-specific command was found".into());
        }
        if old_diff.highest_risk != new_diff.highest_risk {
            warnings.push("platform rewrite changed the highest effect risk".into());
        }
        Ok(RewriteResult {
            workflow_toml: rewritten,
            changes,
            permission_diff: diff_permissions(old_diff, new_diff),
            warnings,
        })
    }

    /// Convenience form for callers that only have workflow.toml. Layout is generated from nodes.
    pub fn rewrite_workflow(
        &self,
        workflow_toml: &str,
        from: TargetPlatform,
        to: TargetPlatform,
    ) -> Result<RewriteResult, crate::AuthoringError> {
        let workflow = parse_workflow(workflow_toml)
            .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?;
        let nodes = workflow
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                serde_json::json!({ "id": node.id, "x": index as f64 * 220.0, "y": 0.0 })
            })
            .collect::<Vec<_>>();
        let layout = serde_json::json!({
            "schema_version": 1,
            "workflow_id": workflow.id,
            "nodes": nodes
        });
        let layout_json = serde_json::to_string(&layout)
            .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?;
        self.rewrite(workflow_toml, &layout_json, from, to)
    }
}

const COMMAND_KEYS: [&str; 5] = ["command", "program", "executable", "application", "shell"];
const PATH_KEYS: [&str; 5] = ["path", "file", "directory", "resource", "resources"];

fn rewrite_workflow_ast(
    workflow: &mut Workflow,
    from: TargetPlatform,
    to: TargetPlatform,
) -> Vec<String> {
    let mut changes = Vec::new();
    for node in &mut workflow.nodes {
        rewrite_node(node, from, to, &mut changes);
    }
    for capability in &mut workflow.capabilities {
        for (key, value) in &mut capability.parameters {
            if PATH_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                let normalized = normalize_path(value, from, to);
                if normalized != *value {
                    *value = normalized;
                    changes.push("normalized workflow capability path".into());
                }
            }
        }
    }
    changes
}

fn rewrite_node(
    node: &mut Node,
    from: TargetPlatform,
    to: TargetPlatform,
    changes: &mut Vec<String>,
) {
    for (key, value) in &mut node.parameters {
        let key_lower = key.to_ascii_lowercase();
        if COMMAND_KEYS.contains(&key_lower.as_str()) {
            rewrite_command_value(value, from, to, key_lower == "arguments", changes);
        } else if PATH_KEYS.contains(&key_lower.as_str()) {
            rewrite_path_value(value, from, to, changes);
        } else if key_lower == "arguments" {
            rewrite_command_value(value, from, to, true, changes);
        }
    }
    for resource in &mut node.resources {
        let normalized = normalize_path(&resource.resource, from, to);
        if normalized != resource.resource {
            resource.resource = normalized;
            changes.push("normalized declared resource path".into());
        }
    }
    if let Some(scope) = &mut node.effect_scope {
        for resource in &mut scope.resources {
            let normalized = normalize_path(resource, from, to);
            if normalized != *resource {
                *resource = normalized;
                changes.push("normalized effect scope path".into());
            }
        }
    }
    for capability in &mut node.capabilities {
        for (key, value) in &mut capability.parameters {
            if PATH_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                let normalized = normalize_path(value, from, to);
                if normalized != *value {
                    *value = normalized;
                    changes.push("normalized capability resource path".into());
                }
            }
        }
    }
}

fn rewrite_command_value(
    value: &mut Value,
    from: TargetPlatform,
    to: TargetPlatform,
    first_only: bool,
    changes: &mut Vec<String>,
) {
    match value {
        Value::String(command) => {
            if let Some(mapped) = map_command_string(command, from, to) {
                changes.push(format!("{command} -> {mapped}"));
                *command = mapped;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter_mut().enumerate() {
                if first_only && index > 0 {
                    break;
                }
                rewrite_command_value(value, from, to, first_only, changes);
            }
        }
        Value::Table(table) => {
            for (key, value) in table {
                let key_lower = key.to_ascii_lowercase();
                if COMMAND_KEYS.contains(&key_lower.as_str()) || key_lower == "arguments" {
                    rewrite_command_value(value, from, to, key_lower == "arguments", changes);
                }
            }
        }
        _ => {}
    }
}

fn rewrite_path_value(
    value: &mut Value,
    from: TargetPlatform,
    to: TargetPlatform,
    changes: &mut Vec<String>,
) {
    match value {
        Value::String(path) => {
            let normalized = normalize_path(path, from, to);
            if normalized != *path {
                *path = normalized;
                changes.push("normalized platform path parameter".into());
            }
        }
        Value::Array(values) => {
            for value in values {
                rewrite_path_value(value, from, to, changes);
            }
        }
        Value::Table(table) => {
            for (_, value) in table.iter_mut() {
                rewrite_path_value(value, from, to, changes);
            }
        }
        _ => {}
    }
}

fn map_command_string(command: &str, from: TargetPlatform, to: TargetPlatform) -> Option<String> {
    let mut parts = command.splitn(2, char::is_whitespace);
    let executable = parts.next().unwrap_or_default();
    let mapped = match (from, to, executable) {
        (TargetPlatform::MacOs, TargetPlatform::Windows, "open") => "start",
        (TargetPlatform::MacOs, TargetPlatform::Windows, "pbcopy") => "clip",
        (TargetPlatform::MacOs, TargetPlatform::Windows, "pbpaste") => "powershell",
        (TargetPlatform::MacOs, TargetPlatform::Windows, "osascript") => "powershell",
        (TargetPlatform::Windows, TargetPlatform::MacOs, "start") => "open",
        (TargetPlatform::Windows, TargetPlatform::MacOs, "clip") => "pbcopy",
        (TargetPlatform::Windows, TargetPlatform::MacOs, "powershell") => "osascript",
        _ => return None,
    };
    let suffix = parts.next().unwrap_or_default();
    if suffix.is_empty() {
        Some(mapped.to_owned())
    } else {
        Some(format!("{mapped} {suffix}"))
    }
}

fn normalize_path(path: &str, from: TargetPlatform, to: TargetPlatform) -> String {
    match (from, to) {
        (TargetPlatform::Windows, TargetPlatform::MacOs) => path
            .replace("C:\\Users\\", "/Users/")
            .replace("C:/Users/", "/Users/")
            .replace("%USERPROFILE%", "$HOME"),
        (TargetPlatform::MacOs, TargetPlatform::Windows) => path
            .replace("$HOME/", "C:\\Users\\%USERNAME%\\")
            .replace("/Users/", "C:\\Users\\"),
        _ => path.to_owned(),
    }
}

fn standalone_comments(input: &str) -> Vec<String> {
    input
        .lines()
        .filter_map(|line| {
            if line.trim_start().starts_with('#') {
                return Some(line.to_owned());
            }
            comment_suffix(line).map(str::to_owned)
        })
        .collect()
}

fn comment_suffix(line: &str) -> Option<&str> {
    let mut quote = None;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        if character == '"' || character == '\'' {
            if quote == Some(character) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(character);
            }
        } else if character == '#' && quote.is_none() {
            return Some(&line[index..]);
        }
    }
    None
}

fn append_comments(output: &mut String, comments: &[String]) {
    if comments.is_empty() {
        return;
    }
    if !output.ends_with('\n') {
        output.push('\n');
    }
    output.push('\n');
    for comment in comments {
        output.push_str(comment);
        output.push('\n');
    }
}

fn diff_permissions(
    old: crate::PermissionDiff,
    new: crate::PermissionDiff,
) -> crate::PermissionDiff {
    let added = new
        .capabilities
        .iter()
        .filter(|capability| !old.capabilities.contains(capability))
        .cloned()
        .collect::<Vec<_>>();
    let sensitive = new.sensitive_resources.clone();
    crate::PermissionDiff {
        capabilities: new.capabilities,
        capabilities_added: added.clone(),
        added_capabilities: added,
        resources: new.resources,
        sensitive_resources: sensitive,
        sensitive_resource_warnings: new.sensitive_resource_warnings,
        canonical_hash: new.canonical_hash,
        highest_risk: new.highest_risk,
        requires_runtime_confirmation: new.requires_runtime_confirmation,
        approved_by_user: false,
    }
}
