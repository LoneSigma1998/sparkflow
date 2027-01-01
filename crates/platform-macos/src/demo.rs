//! Deterministic local snapshots for screenshots and native-shell development.

use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, Component, Field, FieldType, Form,
    KeyboardMode, KeyboardState, List, ListItem, MediaPreview, Metric, Notice, NoticeTone,
    PrimitiveCommon, Progress, Resource, ResourceList, RiskBadge, RiskLevel, SearchField,
    SemanticNode, StatusDot, StatusState, Stream, ThemeTokens, Trend, UiCapabilities,
    UiStateSnapshot,
};

fn common(id: &str, label: &str) -> PrimitiveCommon {
    PrimitiveCommon::new(id, label)
}

fn node(id: &str, label: &str, component: Component) -> SemanticNode {
    SemanticNode::new(id, label, component)
}

/// Returns a complete snapshot containing every protocol primitive once.
///
/// This fixture intentionally uses ordinary daily-driver content so the shell
/// can be screenshot-tested without a running kernel or external services.
#[must_use]
pub fn demo_snapshot(mode: KeyboardMode) -> UiStateSnapshot {
    let list_items = vec![
        "Daily standup · clipboard summary".to_owned(),
        "Calculate invoice total".to_owned(),
        "Review pending shell command".to_owned(),
    ];
    let root = node(
        "root",
        "Sparkflow daily workflow launcher",
        Component::ActionCard(ActionCard {
            common: common("root", "Sparkflow daily workflow launcher"),
            title: "Review release checklist".into(),
            summary: "Inspect the selected workflow and choose an action".into(),
            risk: RiskLevel::Low,
        }),
    )
    .with_children(vec![
        node(
            "search",
            "Search workflows",
            Component::SearchField(SearchField {
                common: common("search", "Search workflows"),
                placeholder: "搜索工作流".into(),
                query: String::new(),
                shortcut: Some("⌘K".into()),
            }),
        ),
        node(
            "workflow-list",
            "Workflow list",
            Component::List(List {
                common: common("workflow-list", "Workflow list"),
                items: list_items,
                selected_index: 0,
                empty_label: "没有匹配的工作流".into(),
            }),
        ),
        node(
            "workflow-row",
            "Daily standup workflow",
            Component::ListItem(ListItem {
                common: common("workflow-row", "Daily standup workflow"),
                title: "Daily standup · clipboard summary".into(),
                subtitle: Some("Clipboard → summarize → paste".into()),
                status: Some("unread".into()),
            }),
        ),
        node(
            "workflow-status",
            "Workflow unread status",
            Component::StatusDot(StatusDot {
                common: common("workflow-status", "Workflow unread status"),
                state: StatusState::Unread,
            }),
        ),
        node(
            "action",
            "Review release checklist action",
            Component::ActionCard(ActionCard {
                common: common("action", "Review release checklist action"),
                title: "Review release checklist".into(),
                summary: "Open the release notes and stage the final command".into(),
                risk: RiskLevel::Low,
            }),
        ),
        node(
            "command",
            "Command preview",
            Component::CodeBlock(CodeBlock {
                common: common("command", "Command preview"),
                language: "shell".into(),
                code: "git status --short && cargo test -p sparkflow-bar".into(),
                line_numbers: false,
            }),
        ),
        node(
            "resources",
            "Workflow resources",
            Component::ResourceList(ResourceList {
                common: common("resources", "Workflow resources"),
                resources: vec![
                    Resource {
                        name: "README.md".into(),
                        kind: "file".into(),
                        scope: "~/Projects/sparkflow".into(),
                        sensitive: false,
                    },
                    Resource {
                        name: "release.sh".into(),
                        kind: "file".into(),
                        scope: "~/Projects/sparkflow/scripts".into(),
                        sensitive: true,
                    },
                ],
            }),
        ),
        node(
            "risk",
            "Action risk low",
            Component::RiskBadge(RiskBadge {
                common: common("risk", "Action risk low"),
                level: RiskLevel::Low,
                text: "Low risk · local files only".into(),
            }),
        ),
        node(
            "execute",
            "Execute workflow",
            Component::Button(Button {
                common: common("execute", "Execute workflow"),
                label: "执行".into(),
                action: "execute".into(),
                kind: ButtonKind::Primary,
                disabled: false,
            }),
        ),
        node(
            "keyboard",
            "Keyboard shortcut hint",
            Component::KeyboardHint(sparkflow_ui_protocol::KeyboardHintPrimitive {
                common: common("keyboard", "Keyboard shortcut hint"),
                key: "Enter".into(),
                label: "执行".into(),
            }),
        ),
        node(
            "metric",
            "Invoice total",
            Component::Metric(Metric {
                common: common("metric", "Invoice total"),
                label: "Invoice total".into(),
                value: "1,248.00".into(),
                unit: Some("USD".into()),
                trend: Some(Trend::Flat),
            }),
        ),
        node(
            "preview",
            "Clipboard image preview",
            Component::MediaPreview(MediaPreview {
                common: common("preview", "Clipboard image preview"),
                source: "asset://clipboard-latest.png".into(),
                alt_text: "Latest clipboard image".into(),
                width: 160,
                height: 96,
                mime_type: "image/png".into(),
            }),
        ),
        node(
            "buffer",
            "File Buffer tag",
            Component::Chip(Chip {
                common: common("buffer", "File Buffer tag"),
                text: "File Buffer · 2 files".into(),
                tone: ChipTone::Neutral,
                removable: false,
            }),
        ),
        node(
            "form",
            "Workflow parameters",
            Component::Form(Form {
                common: common("form", "Workflow parameters"),
                title: "Workflow parameters".into(),
                field_ids: vec!["path-field".into()],
                submit_label: "保存".into(),
            }),
        ),
        node(
            "path-field",
            "Output path",
            Component::Field(Field {
                common: common("path-field", "Output path"),
                name: "output_path".into(),
                label: "Output path".into(),
                value: "~/Desktop/release-notes.md".into(),
                input_type: FieldType::Path,
                required: true,
                options: Vec::new(),
                error: None,
            }),
        ),
        node(
            "progress",
            "Workflow progress",
            Component::Progress(Progress {
                common: common("progress", "Workflow progress"),
                value: 0.65,
                label: "Preparing release notes".into(),
                indeterminate: false,
                cancel_action: Some("cancel".into()),
            }),
        ),
        node(
            "stream",
            "Workflow output stream",
            Component::Stream(Stream {
                common: common("stream", "Workflow output stream"),
                label: "Recent output".into(),
                lines: vec!["Checked 2 files".into(), "Waiting for confirmation".into()],
                done: false,
            }),
        ),
        node(
            "notice",
            "Confirmation notice",
            Component::Notice(Notice {
                common: common("notice", "Confirmation notice"),
                title: "Confirmation required".into(),
                body: "The command will update a local release note.".into(),
                tone: NoticeTone::Info,
            }),
        ),
    ]);

    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 1,
        keyboard: keyboard_state(mode),
        capabilities: UiCapabilities {
            theme: ThemeTokens::default(),
            ..UiCapabilities::default()
        },
        root,
        execution: None,
    }
}

fn keyboard_state(mode: KeyboardMode) -> KeyboardState {
    match mode {
        KeyboardMode::List => KeyboardState::new(mode, 3, 0),
        KeyboardMode::PopoverForm => KeyboardState::popover_form(1),
        KeyboardMode::PermissionConfirm => KeyboardState::permission_confirm(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{UiLimits, validate_snapshot};

    #[test]
    fn demo_contains_all_eighteen_primitives() {
        let snapshot = demo_snapshot(KeyboardMode::List);
        let kinds = snapshot
            .root
            .children
            .iter()
            .map(|child| child.component.kind())
            .collect::<Vec<_>>();
        assert_eq!(kinds.len(), Component::known_kinds().len());
        for kind in Component::known_kinds() {
            assert!(kinds.contains(&kind));
        }
        validate_snapshot(&snapshot, &UiLimits::default()).expect("demo snapshot validates");
    }

    #[test]
    fn demo_switches_keyboard_mode() {
        let snapshot = demo_snapshot(KeyboardMode::PermissionConfirm);
        assert_eq!(snapshot.keyboard.mode, KeyboardMode::PermissionConfirm);
        assert_eq!(snapshot.keyboard.hint.entries.len(), 3);
    }
}
