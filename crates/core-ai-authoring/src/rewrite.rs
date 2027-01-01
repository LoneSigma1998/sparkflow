use crate::state::permission_diff;
use serde::{Deserialize, Serialize};
use sparkflow_core_ir::{parse_files, parse_workflow};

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
        let (rewritten, changes) = rewrite_text(workflow_toml, from, to);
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
        let nodes = workflow.nodes.iter().enumerate().map(|(index, node)| serde_json::json!({ "id": node.id, "x": index as f64 * 220.0, "y": 0.0 })).collect::<Vec<_>>();
        let layout =
            serde_json::json!({ "schema_version": 1, "workflow_id": workflow.id, "nodes": nodes });
        self.rewrite(
            workflow_toml,
            &serde_json::to_string(&layout)
                .map_err(|error| crate::AuthoringError::TypeCheck(error.to_string()))?,
            from,
            to,
        )
    }
}

fn rewrite_text(input: &str, from: TargetPlatform, to: TargetPlatform) -> (String, Vec<String>) {
    let mappings: &[(&str, &str)] = match (from, to) {
        (TargetPlatform::MacOs, TargetPlatform::Windows) => &[
            ("open", "start"),
            ("pbcopy", "clip"),
            ("pbpaste", "powershell"),
            ("osascript", "powershell"),
        ],
        (TargetPlatform::Windows, TargetPlatform::MacOs) => &[
            ("start", "open"),
            ("clip", "pbcopy"),
            ("powershell", "osascript"),
        ],
        _ => &[],
    };
    let mut result = String::with_capacity(input.len());
    let mut changes = Vec::new();
    for line in input.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let is_command_parameter = ["command", "program", "executable", "shell", "application"]
            .iter()
            .any(|name| lower.contains(name));
        let mut rewritten_line = line.to_owned();
        if is_command_parameter {
            for (from_command, to_command) in mappings {
                let old = format!("\"{from_command}\"");
                let new = format!("\"{to_command}\"");
                let count = rewritten_line.matches(&old).count();
                if count > 0 {
                    rewritten_line = rewritten_line.replace(&old, &new);
                    changes.push(format!(
                        "{from_command} -> {to_command} ({count} occurrence(s))"
                    ));
                }
            }
        }
        result.push_str(&rewritten_line);
    }
    let normalized = normalize_paths(&result, from, to);
    if normalized != result {
        changes.push("normalized platform path parameters".into());
    }
    (normalized, changes)
}

fn normalize_paths(input: &str, from: TargetPlatform, to: TargetPlatform) -> String {
    match (from, to) {
        (TargetPlatform::Windows, TargetPlatform::MacOs) => input
            .replace("C:\\\\Users\\\\", "/Users/")
            .replace("C:/Users/", "/Users/")
            .replace("%USERPROFILE%", "$HOME"),
        (TargetPlatform::MacOs, TargetPlatform::Windows) => input
            .replace("$HOME/", "C:\\\\Users\\\\%USERNAME%\\\\")
            .replace("/Users/", "C:\\\\Users\\\\"),
        _ => input.to_owned(),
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
        sensitive_resources: sensitive.clone(),
        sensitive_resource_warnings: new.sensitive_resource_warnings,
        canonical_hash: new.canonical_hash,
        highest_risk: new.highest_risk,
        requires_runtime_confirmation: new.requires_runtime_confirmation,
        approved_by_user: false,
    }
}
