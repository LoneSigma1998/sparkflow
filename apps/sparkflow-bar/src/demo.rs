use std::sync::Arc;

use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, ColorToken, Component, Field,
    FieldType, Form, KeyboardHintPrimitive, KeyboardMode, KeyboardState, List, ListItem,
    MediaPreview, Metric, Notice, NoticeTone, PrimitiveCommon, Progress, Resource, ResourceList,
    RiskBadge, RiskLevel, SearchField, SemanticNode, StatusDot, StatusState, Stream, ThemeTokens,
    UiCapabilities, UiStateSnapshot,
};

use crate::runtime::LocalSnapshotRuntime;

/// A local adapter with the complete 18-primitive presentation surface.
pub type DemoRuntime = LocalSnapshotRuntime;

/// Creates a deterministic list, calculator, or confirmation scene for the shell.
/// Every node has an accessibility label and all protocol primitives are represented once
/// so platform renderers can exercise their full semantic vocabulary.
#[must_use]
pub fn demo_snapshot(mode: crate::ScreenshotMode) -> UiStateSnapshot {
    let (
        action_title,
        action_summary,
        action_risk,
        risk_text,
        command,
        metric_label,
        metric_value,
        metric_unit,
    ) = match mode {
        crate::ScreenshotMode::List => (
            "每日工作流",
            "整理收件箱并打开日报",
            RiskLevel::Low,
            "低风险",
            "open -a Mail && open ~/Documents/Daily.md",
            "最近结果",
            "",
            None,
        ),
        crate::ScreenshotMode::Calc => (
            "计算器",
            "计算 128 × 24",
            RiskLevel::Low,
            "低风险",
            "128 * 24",
            "计算结果",
            "3,072",
            Some("bytes"),
        ),
        crate::ScreenshotMode::Confirm => (
            "删除临时构建产物",
            "将移除 ~/Library/Caches/Sparkflow 中的 42 个文件",
            RiskLevel::High,
            "需要确认",
            "find ~/Library/Caches/Sparkflow -type f -delete",
            "待处理文件",
            "42",
            Some("files"),
        ),
    };
    let items = vec![
        "每日工作流".to_owned(),
        "计算器 · 128 × 24".to_owned(),
        "整理剪贴板".to_owned(),
        "待确认的高危命令".to_owned(),
    ];
    let resources = match mode {
        crate::ScreenshotMode::List => vec![
            Resource {
                name: "~/Documents/Daily.md".into(),
                kind: "file".into(),
                scope: "本机".into(),
                sensitive: false,
            },
            Resource {
                name: "mail://inbox".into(),
                kind: "url".into(),
                scope: "当前会话".into(),
                sensitive: false,
            },
        ],
        crate::ScreenshotMode::Calc => vec![
            Resource {
                name: "calculator://expression".into(),
                kind: "file".into(),
                scope: "本地计算器".into(),
                sensitive: false,
            },
            Resource {
                name: "clipboard://selection".into(),
                kind: "clipboard".into(),
                scope: "当前会话".into(),
                sensitive: false,
            },
        ],
        crate::ScreenshotMode::Confirm => vec![
            Resource {
                name: "~/Library/Caches/Sparkflow".into(),
                kind: "directory".into(),
                scope: "本机".into(),
                sensitive: false,
            },
            Resource {
                name: "clipboard://selection".into(),
                kind: "clipboard".into(),
                scope: "当前会话".into(),
                sensitive: true,
            },
        ],
    };
    let children = vec![
        node(
            "list-item-daily",
            "每日工作流，最近使用",
            Component::ListItem(ListItem {
                common: common("list-item-daily", "每日工作流，最近使用"),
                title: "每日工作流".into(),
                subtitle: Some("整理收件箱并打开日报".into()),
                status: Some("unread".into()),
            }),
        ),
        node(
            "list-item-calculator",
            "计算器结果",
            Component::ListItem(ListItem {
                common: common("list-item-calculator", "计算器结果"),
                title: "计算器 · 128 × 24".into(),
                subtitle: Some("128 × 24 = 3,072".into()),
                status: None,
            }),
        ),
        node(
            "list-item-clipboard",
            "剪贴板工作流",
            Component::ListItem(ListItem {
                common: common("list-item-clipboard", "剪贴板工作流"),
                title: "整理剪贴板".into(),
                subtitle: Some("File Buffer · 2 项".into()),
                status: None,
            }),
        ),
        node(
            "list-item-danger",
            "待确认的高危命令",
            Component::ListItem(ListItem {
                common: common("list-item-danger", "待确认的高危命令"),
                title: "待确认的高危命令".into(),
                subtitle: Some("需要确认 · 不可逆操作".into()),
                status: Some("pending".into()),
            }),
        ),
        node(
            "status-running",
            "每日工作流正在执行",
            Component::StatusDot(StatusDot {
                common: common("status-running", "每日工作流正在执行"),
                state: if matches!(mode, crate::ScreenshotMode::Confirm) {
                    StatusState::Pending
                } else {
                    StatusState::Idle
                },
            }),
        ),
        node(
            "action-card",
            action_title,
            Component::ActionCard(ActionCard {
                common: common("action-card", action_title),
                title: action_title.into(),
                summary: action_summary.into(),
                risk: action_risk,
            }),
        ),
        node(
            "code-block",
            "将执行的终端命令",
            Component::CodeBlock(CodeBlock {
                common: common("code-block", "将执行的终端命令"),
                language: "shell".into(),
                code: command.into(),
                line_numbers: false,
            }),
        ),
        node(
            "resource-list",
            "受影响的文件资源",
            Component::ResourceList(ResourceList {
                common: common("resource-list", "受影响的文件资源"),
                resources,
            }),
        ),
        node(
            "risk-badge",
            risk_text,
            Component::RiskBadge(RiskBadge {
                common: common("risk-badge", risk_text),
                level: action_risk,
                text: risk_text.into(),
            }),
        ),
        node(
            "confirm-button",
            "确认执行删除操作",
            Component::Button(Button {
                common: common("confirm-button", "确认执行删除操作"),
                label: "确认执行".into(),
                action: "permission_confirm".into(),
                kind: ButtonKind::Destructive,
                disabled: false,
            }),
        ),
        node(
            "decision-session",
            "本次会话授权",
            Component::Button(Button {
                common: common("decision-session", "本次会话授权"),
                label: "本次会话".into(),
                action: "permission_session".into(),
                kind: ButtonKind::Secondary,
                disabled: false,
            }),
        ),
        node(
            "decision-scoped",
            "限定范围授权",
            Component::Button(Button {
                common: common("decision-scoped", "限定范围授权"),
                label: "限定范围".into(),
                action: "permission_scoped".into(),
                kind: ButtonKind::Secondary,
                disabled: false,
            }),
        ),
        node(
            "decision-reject",
            "拒绝高风险动作",
            Component::Button(Button {
                common: common("decision-reject", "拒绝高风险动作"),
                label: "拒绝".into(),
                action: "permission_reject".into(),
                kind: ButtonKind::Destructive,
                disabled: false,
            }),
        ),
        node(
            "keyboard-hint",
            "键盘操作提示",
            Component::KeyboardHint(KeyboardHintPrimitive {
                common: common("keyboard-hint", "键盘操作提示"),
                key: "Tab".into(),
                label: "切换决策".into(),
            }),
        ),
        node(
            "metric",
            "计算器结果",
            Component::Metric(Metric {
                common: common("metric", "计算器结果"),
                label: metric_label.into(),
                value: metric_value.into(),
                unit: metric_unit.map(str::to_owned),
                trend: None,
            }),
        ),
        node(
            "media-preview",
            "文件预览缩略图",
            Component::MediaPreview(MediaPreview {
                common: common("media-preview", "文件预览缩略图"),
                source: "asset:preview-placeholder".into(),
                alt_text: "PNG 文件缩略图".into(),
                width: 160,
                height: 96,
                mime_type: "image/png".into(),
            }),
        ),
        node(
            "file-chip",
            "File Buffer 标签",
            Component::Chip(Chip {
                common: common("file-chip", "File Buffer 标签"),
                text: "File Buffer · 2 项".into(),
                tone: ChipTone::Accent,
                removable: true,
            }),
        ),
        node(
            "settings-form",
            "工作流参数表单",
            Component::Form(Form {
                common: common("settings-form", "工作流参数表单"),
                title: "清理范围".into(),
                field_ids: vec!["path-field".into(), "mode-field".into()],
                submit_label: "保存设置".into(),
            }),
        ),
        node(
            "path-field",
            "清理路径",
            Component::Field(Field {
                common: common("path-field", "清理路径"),
                name: "path".into(),
                label: "路径".into(),
                value: "~/Library/Caches/Sparkflow".into(),
                input_type: FieldType::Path,
                required: true,
                options: Vec::new(),
                error: None,
            }),
        ),
        node(
            "progress",
            "清理进度",
            Component::Progress(Progress {
                common: common("progress", "清理进度"),
                value: 0.65,
                label: "正在检查文件".into(),
                indeterminate: false,
                cancel_action: Some("cancel_cleanup".into()),
            }),
        ),
        node(
            "stream",
            "命令输出",
            Component::Stream(Stream {
                common: common("stream", "命令输出"),
                label: "终端输出".into(),
                lines: vec![
                    "Scanning Sparkflow cache…".into(),
                    "42 files match the cleanup policy".into(),
                ],
                done: false,
            }),
        ),
        node(
            "notice",
            if matches!(mode, crate::ScreenshotMode::Confirm) {
                "确认说明"
            } else {
                "操作提示"
            },
            Component::Notice(Notice {
                common: common(
                    "notice",
                    if matches!(mode, crate::ScreenshotMode::Confirm) {
                        "确认说明"
                    } else {
                        "操作提示"
                    },
                ),
                title: match mode {
                    crate::ScreenshotMode::List => "快捷提示".into(),
                    crate::ScreenshotMode::Calc => "计算提示".into(),
                    crate::ScreenshotMode::Confirm => "请确认后继续".into(),
                },
                body: match mode {
                    crate::ScreenshotMode::List => "按 ⌘L 大字预览，或按 ⌘1–9 快速执行".into(),
                    crate::ScreenshotMode::Calc => "按 ⌘C 复制结果，按 ⌘L 全屏大字展示".into(),
                    crate::ScreenshotMode::Confirm => {
                        "此操作会删除本机缓存文件，不会影响工作流配置。".into()
                    }
                },
                tone: if matches!(mode, crate::ScreenshotMode::Confirm) {
                    NoticeTone::Warning
                } else {
                    NoticeTone::Info
                },
            }),
        ),
    ];

    let root = node(
        "workflow-list",
        "工作流列表",
        Component::List(List {
            common: common("workflow-list", "工作流列表"),
            items,
            selected_index: match mode {
                crate::ScreenshotMode::List => 0,
                crate::ScreenshotMode::Calc => 1,
                crate::ScreenshotMode::Confirm => 3,
            },
            empty_label: "没有匹配的工作流".into(),
        }),
    )
    .with_children({
        let mut all = vec![node(
            "search",
            "搜索应用、文件、命令或工作流",
            Component::SearchField(SearchField {
                common: common("search", "搜索应用、文件、命令或工作流"),
                placeholder: "搜索应用、文件、命令或工作流".into(),
                query: if matches!(mode, crate::ScreenshotMode::Calc) {
                    "128 * 24".into()
                } else {
                    String::new()
                },
                shortcut: Some("⌘K".into()),
            }),
        )];
        all.extend(children);
        all
    });

    let capabilities = UiCapabilities {
        theme: plain_surface_theme(),
        ..UiCapabilities::default()
    };
    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 0,
        keyboard: keyboard_state(mode),
        capabilities,
        root,
        execution: None,
    }
}

fn common(id: &str, label: &str) -> PrimitiveCommon {
    PrimitiveCommon::new(id, label)
}

fn node(id: &str, label: &str, component: Component) -> SemanticNode {
    SemanticNode::new(id, label, component)
}

fn plain_surface_theme() -> ThemeTokens {
    let mut theme = ThemeTokens::default();
    theme.colors.surface = ColorToken::new("#FAFBFC");
    theme.colors.surface_subtle = ColorToken::new("#F4F6F8");
    theme.colors.text = ColorToken::new("#0F172A");
    theme.colors.text_muted = ColorToken::new("#64748B");
    theme.colors.accent = ColorToken::new("#2563EB");
    theme.colors.risk = ColorToken::new("#DC2626");
    theme.colors.success = ColorToken::new("#15803D");
    theme.colors.border = ColorToken::new("#E2E8F0");
    theme.radii.window = 16;
    theme.radii.card = 10;
    theme.radii.control = 10;
    theme
}

/// Convenience constructor for callers that need an owned runtime object.
#[must_use]
pub fn demo_runtime(mode: crate::ScreenshotMode) -> Arc<DemoRuntime> {
    Arc::new(LocalSnapshotRuntime::new(demo_snapshot(mode)))
}

fn keyboard_state(mode: crate::ScreenshotMode) -> KeyboardState {
    match mode {
        crate::ScreenshotMode::List => KeyboardState::new(KeyboardMode::List, 4, 0),
        crate::ScreenshotMode::Calc => {
            KeyboardState::new(KeyboardMode::List, 4, 1).with_search_query("128 * 24")
        }
        crate::ScreenshotMode::Confirm => {
            let mut state = KeyboardState::permission_confirm(4);
            state.selected_index = 3;
            state
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use sparkflow_ui_protocol::{UiLimits, validate_snapshot};

    #[test]
    fn demo_contains_all_eighteen_primitives() {
        let snapshot = demo_snapshot(crate::ScreenshotMode::List);
        let mut kinds = BTreeSet::new();
        collect(&snapshot.root, &mut kinds);
        assert_eq!(kinds.len(), 18);
        for kind in Component::known_kinds() {
            assert!(kinds.contains(kind), "missing primitive {kind}");
        }
    }

    #[test]
    fn demo_modes_keep_selection_and_keyboard_hint_in_sync() {
        let list = demo_snapshot(crate::ScreenshotMode::List);
        let calc = demo_snapshot(crate::ScreenshotMode::Calc);
        let confirm = demo_snapshot(crate::ScreenshotMode::Confirm);
        assert_eq!(list.keyboard.mode, KeyboardMode::List);
        assert_eq!(list.keyboard.selected_index, 0);
        assert_eq!(calc.keyboard.mode, KeyboardMode::List);
        assert_eq!(calc.keyboard.selected_index, 1);
        assert_eq!(calc.keyboard.search_query, "128 * 24");
        assert_eq!(confirm.keyboard.mode, KeyboardMode::PermissionConfirm);
        assert_eq!(confirm.keyboard.selected_index, 3);
        assert_eq!(confirm.keyboard.decision_count, 4);
        assert_eq!(confirm.keyboard.hint.entries.len(), 3);
    }

    #[test]
    fn demo_snapshot_validates() {
        validate_snapshot(
            &demo_snapshot(crate::ScreenshotMode::List),
            &UiLimits::default(),
        )
        .expect("demo validates");
    }

    fn collect(node: &SemanticNode, kinds: &mut BTreeSet<&'static str>) {
        kinds.insert(node.component.kind());
        for child in &node.children {
            collect(child, kinds);
        }
    }
}
