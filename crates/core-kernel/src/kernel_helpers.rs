use crate::{
    apps_and_system::{EffectLevel, SystemCommand},
    clipboard::ClipboardVault,
    executor::{ActionKind, ActionRequest, ExecutionEffect},
    kernel::{KernelError, PermissionChoice},
    snippets::SnippetStore,
};
use sparkflow_core_capability::{AuthorizationRequest, Capability, EffectClass};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{Key, KeyboardState, ThemeTokens, UiStateSnapshot};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn parse_key(value: &str) -> Key {
    match value.to_ascii_lowercase().as_str() {
        "up" | "arrowup" | "ctrl+p" => Key::Up,
        "down" | "arrowdown" | "ctrl+n" => Key::Down,
        "enter" | "return" => Key::Enter,
        "right" | "arrowright" => Key::Right,
        "escape" | "esc" => Key::Escape,
        "tab" => Key::Tab,
        "shiftenter" | "shift+enter" => Key::ShiftEnter,
        other => Key::Other(other.to_owned()),
    }
}

/// Parses `cmd+1`..`cmd+9`, `alt+1`..`alt+9`, `ctrl+1`..`ctrl+9`, or `⌘1`..`⌘9` into a 0-based row index (`0..=8`).
pub(super) fn parse_quick_select_index(value: &str) -> Option<usize> {
    let trimmed = value.trim();
    if let Some(digit) = trimmed.strip_prefix('⌘') {
        return parse_shortcut_digit(digit);
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "cmd+", "command+", "super+", "meta+", "alt+", "option+", "opt+", "ctrl+",
    ] {
        if let Some(digit) = lower.strip_prefix(prefix) {
            return parse_shortcut_digit(digit);
        }
    }
    None
}

fn parse_shortcut_digit(value: &str) -> Option<usize> {
    if value.len() == 1 {
        let byte = value.as_bytes()[0];
        if (b'1'..=b'9').contains(&byte) {
            return Some(usize::from(byte - b'1'));
        }
    }
    None
}

pub(super) fn permission_choice(index: usize) -> PermissionChoice {
    match index {
        0 => PermissionChoice::AllowOnce,
        1 => PermissionChoice::SessionTtl,
        2 => PermissionChoice::ScopedTrust,
        _ => PermissionChoice::Reject,
    }
}

pub(super) fn find_system_command(workflow_id: &str) -> Option<SystemCommand> {
    let normalized = workflow_id
        .strip_prefix("system.")
        .or_else(|| workflow_id.strip_prefix("system:"))?;
    SystemCommand::all().into_iter().find(|command| {
        command
            .id()
            .strip_prefix("system.")
            .is_some_and(|suffix| suffix == normalized)
    })
}

pub(super) fn authorization_request(workflow_id: &str) -> AuthorizationRequest {
    let command = find_system_command(workflow_id);
    let capability_name = if command.is_some() {
        "system.command"
    } else {
        "workflow.execute"
    };
    let effect = if let Some(cmd) = command {
        match cmd.effect() {
            EffectLevel::Pure => EffectClass::Pure,
            EffectLevel::Reversible => EffectClass::Reversible,
            EffectLevel::Compensable => EffectClass::Compensable,
            EffectLevel::Irreversible => EffectClass::Irreversible,
        }
    } else if workflow_id.starts_with("file:trash:") {
        EffectClass::Irreversible
    } else if workflow_id.starts_with("app:")
        || workflow_id.starts_with("file:")
        || workflow_id.starts_with("web:")
    {
        EffectClass::Reversible
    } else {
        EffectClass::Pure
    };
    let resource = if let Some(cmd) = command {
        cmd.id().to_owned()
    } else {
        normalize_scope_resource(workflow_id)
    };
    AuthorizationRequest {
        capability: Capability {
            name: capability_name.into(),
            parameters: serde_json::json!({}),
        },
        resource,
        effect,
        sensitive: false,
        batch: false,
        cross_boundary_write: false,
        workflow_hash: "builtin:m1".into(),
        dependency_lock_hash: "builtin:m1".into(),
        signer: "sparkflow-core".into(),
        policy_version: "1".into(),
    }
}

/// Converts a workflow ID into a ResourceScope-safe exact identifier while preserving
/// exact target identity and still failing closed on null bytes and `..` traversal.
fn normalize_scope_resource(workflow_id: &str) -> String {
    if workflow_id.is_empty() {
        return "workflow:empty".into();
    }
    if workflow_id.contains('\0') {
        return workflow_id.to_owned();
    }
    if let Some(url) = workflow_id.strip_prefix("web:") {
        let origin_and_path = url.split(['?', '#']).next().unwrap_or(url);
        let sanitized = origin_and_path
            .replace("://", "/")
            .trim_end_matches('/')
            .replace(['*', '?', '[', '\\'], "_");
        return format!("web/{}", sanitized.trim_start_matches('/'));
    }
    if workflow_id.starts_with("calc:") {
        return "calc/result".into();
    }
    if workflow_id.starts_with("text:copy:") {
        return "clipboard/copy".into();
    }
    let trimmed = workflow_id.trim_end_matches(['/', '\\']);
    let mut parts = Vec::new();
    for segment in trimmed.split(['/', '\\']) {
        if segment.is_empty() {
            continue;
        }
        if segment == ".." {
            // Preserve traversal marker so CapabilityBroker rejects it fail-closed.
            parts.push("..".to_owned());
            continue;
        }
        if segment == "." {
            continue;
        }
        let cleaned = segment.replace(['*', '?', '['], "_");
        parts.push(cleaned);
    }
    if parts.is_empty() {
        return "workflow/root".into();
    }
    let joined = parts.join("/");
    let bytes = joined.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        format!("drive_{}", joined.replacen(':', "", 1))
    } else {
        joined
    }
}

pub(super) fn build_action_request(
    workflow_id: &str,
    current_items: &[SearchItem],
    clipboard: &ClipboardVault,
    snippets: &SnippetStore,
) -> Result<ActionRequest, KernelError> {
    if workflow_id == "studio:open" {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenStudio,
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("app:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenApp {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("file:reveal:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::RevealFile {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("file:copy_path:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text: path.to_owned(),
                label: "文件路径".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(dir) = workflow_id.strip_prefix("file:open_terminal:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenTerminal {
                dir: dir.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("file:trash:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::TrashFile {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Irreversible,
        });
    }
    if let Some(path) = workflow_id
        .strip_prefix("file:open:")
        .or_else(|| workflow_id.strip_prefix("file:"))
    {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenFile {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(value) = workflow_id.strip_prefix("calc:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text: value.to_owned(),
                label: "计算结果".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(text) = workflow_id.strip_prefix("text:copy:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text: text.to_owned(),
                label: "文本".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(rest) = workflow_id.strip_prefix("web:") {
        let url = if rest.contains("://") || rest.contains(':') {
            rest.to_owned()
        } else {
            current_items
                .iter()
                .find(|item| item.id == workflow_id)
                .map(|item| item.content.clone())
                .unwrap_or_else(|| rest.to_owned())
        };
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenUrl { url },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(clip_id) = workflow_id.strip_prefix("clipboard:") {
        let text = clipboard.paste_plain_text(clip_id)?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text,
                label: "剪贴板条目".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(snippet_id) = workflow_id.strip_prefix("snippet:") {
        let latest_clip = clipboard.latest_plain_text();
        let expanded = snippets
            .expand(snippet_id, latest_clip.as_deref(), None)
            .ok_or_else(|| KernelError::Snapshot(format!("snippet not found: {snippet_id}")))?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text: expanded.text,
                label: "Snippet".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(command) = find_system_command(workflow_id) {
        let effect = match command.effect() {
            EffectLevel::Pure => ExecutionEffect::Pure,
            EffectLevel::Reversible => ExecutionEffect::Reversible,
            EffectLevel::Compensable => ExecutionEffect::Compensable,
            EffectLevel::Irreversible => ExecutionEffect::Irreversible,
        };
        return Ok(ActionRequest {
            workflow_id: command.id().to_owned(),
            kind: ActionKind::SystemCommand {
                command: command.id().to_owned(),
            },
            effect,
        });
    }
    if let Some(raw_cmd) = workflow_id.strip_prefix("system:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::SystemCommand {
                command: raw_cmd.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    Ok(ActionRequest {
        workflow_id: workflow_id.to_owned(),
        kind: ActionKind::Workflow {
            workflow_id: workflow_id.to_owned(),
        },
        effect: ExecutionEffect::Pure,
    })
}

pub(super) fn snapshot_for(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    query: &str,
    items: &[SearchItem],
) -> UiStateSnapshot {
    crate::ui::list_snapshot(sequence, keyboard, theme, query, items)
}

pub(super) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
