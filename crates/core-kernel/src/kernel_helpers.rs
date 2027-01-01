use crate::{
    apps_and_system::{EffectLevel, SystemCommand},
    calculator::Calculator,
    kernel::PermissionChoice,
};
use sparkflow_core_capability::{AuthorizationRequest, Capability, EffectClass};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    Component, Key, KeyboardState, List, ListItem, Metric, PrimitiveCommon, SemanticNode,
    ThemeTokens, UiCapabilities, UiStateSnapshot,
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn parse_key(value: &str) -> Key {
    match value.to_ascii_lowercase().as_str() {
        "up" | "arrowup" => Key::Up,
        "down" | "arrowdown" => Key::Down,
        "enter" => Key::Enter,
        "right" | "arrowright" => Key::Right,
        "escape" | "esc" => Key::Escape,
        "tab" => Key::Tab,
        "shiftenter" | "shift+enter" => Key::ShiftEnter,
        other => Key::Other(other.to_owned()),
    }
}

pub(super) fn permission_choice(index: usize) -> PermissionChoice {
    match index {
        0 => PermissionChoice::AllowOnce,
        1 => PermissionChoice::SessionTtl,
        2 => PermissionChoice::ScopedTrust,
        _ => PermissionChoice::Reject,
    }
}

pub(super) fn authorization_request(workflow_id: &str) -> AuthorizationRequest {
    let command = SystemCommand::all()
        .into_iter()
        .find(|command| command.id() == workflow_id);
    let capability_name = if command.is_some() {
        "system.command"
    } else {
        "workflow.execute"
    };
    let effect = match command.map(|command| command.effect()) {
        Some(EffectLevel::Pure) | None => EffectClass::Pure,
        Some(EffectLevel::Reversible) => EffectClass::Reversible,
        Some(EffectLevel::Compensable) => EffectClass::Compensable,
        Some(EffectLevel::Irreversible) => EffectClass::Irreversible,
    };
    AuthorizationRequest {
        capability: Capability {
            name: capability_name.into(),
            parameters: serde_json::json!({}),
        },
        resource: workflow_id.into(),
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

pub(super) fn snapshot_for(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    query: &str,
    items: &[SearchItem],
) -> UiStateSnapshot {
    let rows = items
        .iter()
        .map(|item| {
            SemanticNode::new(
                item.id.clone(),
                item.title.clone(),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(item.id.clone(), item.title.clone()),
                    title: item.title.clone(),
                    subtitle: Some(item.content.clone()),
                    status: Some(item.source.clone()),
                }),
            )
        })
        .collect::<Vec<_>>();
    let list = SemanticNode::new(
        "results",
        "搜索结果",
        Component::List(List {
            common: PrimitiveCommon::new("results", "搜索结果"),
            items: items.iter().map(|item| item.title.clone()).collect(),
            selected_index: keyboard.selected_index,
            empty_label: "没有结果".into(),
        }),
    )
    .with_children(rows);
    let search = SemanticNode::new(
        "query",
        "搜索输入",
        Component::SearchField(sparkflow_ui_protocol::SearchField {
            common: PrimitiveCommon::new("query", "搜索输入"),
            placeholder: "搜索应用、文件或动作".into(),
            query: query.into(),
            shortcut: Some("⌘K".into()),
        }),
    );
    let mut children = vec![search, list];
    if let Ok(result) = Calculator.evaluate(query) {
        children.push(SemanticNode::new(
            "metric",
            "计算结果",
            Component::Metric(Metric {
                common: PrimitiveCommon::new("metric", "计算结果"),
                label: "结果".into(),
                value: result.display,
                unit: result.unit,
                trend: None,
            }),
        ));
    }
    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence,
        keyboard,
        capabilities: UiCapabilities {
            theme: theme.clone(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "Sparkflow",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Sparkflow"),
                items: vec!["Sparkflow".into()],
                selected_index: 0,
                empty_label: "".into(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

pub(super) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
