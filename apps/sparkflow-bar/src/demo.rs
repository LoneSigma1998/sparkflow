use std::sync::Arc;

use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, ColorToken, Component, Field,
    FieldType, Form, KeyboardHintPrimitive, KeyboardState, List, ListItem, MediaPreview, Metric,
    Notice, NoticeTone, PrimitiveCommon, Progress, Resource, ResourceList, RiskBadge, RiskLevel,
    SearchField, SemanticNode, StatusDot, StatusState, Stream, ThemeTokens, UiCapabilities,
    UiStateSnapshot,
};

use crate::runtime::LocalSnapshotRuntime;

/// A local adapter with the complete 18-primitive presentation surface.
pub type DemoRuntime = LocalSnapshotRuntime;

/// Creates the deterministic confirmation scene used by the shell's first launch and
/// screenshot mode.  Every node has an accessibility label and all protocol primitives are
/// represented once so platform renderers can exercise their full semantic vocabulary.
#[must_use]
pub fn demo_snapshot() -> UiStateSnapshot {
    let items = vec![
        "每日工作流".to_owned(),
        "计算器 · 128 × 24".to_owned(),
        "整理剪贴板".to_owned(),
        "待确认的高危命令".to_owned(),
    ];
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
            "status-running",
            "每日工作流正在执行",
            Component::StatusDot(StatusDot {
                common: common("status-running", "每日工作流正在执行"),
                state: StatusState::Running,
            }),
        ),
        node(
            "action-card",
            "待确认的高危命令",
            Component::ActionCard(ActionCard {
                common: common("action-card", "待确认的高危命令"),
                title: "删除临时构建产物".into(),
                summary: "将移除 ~/Library/Caches/Sparkflow 中的 42 个文件".into(),
                risk: RiskLevel::High,
            }),
        ),
        node(
            "code-block",
            "将执行的终端命令",
            Component::CodeBlock(CodeBlock {
                common: common("code-block", "将执行的终端命令"),
                language: "shell".into(),
                code: "find ~/Library/Caches/Sparkflow -type f -delete".into(),
                line_numbers: false,
            }),
        ),
        node(
            "resource-list",
            "受影响的文件资源",
            Component::ResourceList(ResourceList {
                common: common("resource-list", "受影响的文件资源"),
                resources: vec![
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
            }),
        ),
        node(
            "risk-badge",
            "高风险，需要确认",
            Component::RiskBadge(RiskBadge {
                common: common("risk-badge", "高风险，需要确认"),
                level: RiskLevel::High,
                text: "需要确认".into(),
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
                label: "计算结果".into(),
                value: "3,072".into(),
                unit: Some("bytes".into()),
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
            "确认说明",
            Component::Notice(Notice {
                common: common("notice", "确认说明"),
                title: "请确认后继续".into(),
                body: "此操作会删除本机缓存文件，不会影响工作流配置。".into(),
                tone: NoticeTone::Warning,
            }),
        ),
    ];

    let root = node(
        "workflow-list",
        "工作流列表",
        Component::List(List {
            common: common("workflow-list", "工作流列表"),
            items,
            selected_index: 0,
            empty_label: "没有匹配的工作流".into(),
        }),
    )
    .with_children({
        let mut all = vec![node(
            "search",
            "搜索工作流",
            Component::SearchField(SearchField {
                common: common("search", "搜索工作流"),
                placeholder: "搜索工作流".into(),
                query: String::new(),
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
        keyboard: KeyboardState::permission_confirm(2),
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
pub fn demo_runtime() -> Arc<DemoRuntime> {
    Arc::new(LocalSnapshotRuntime::new(demo_snapshot()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use sparkflow_ui_protocol::{UiLimits, validate_snapshot};

    #[test]
    fn demo_contains_all_eighteen_primitives() {
        let snapshot = demo_snapshot();
        let mut kinds = BTreeSet::new();
        collect(&snapshot.root, &mut kinds);
        assert_eq!(kinds.len(), 18);
        for kind in Component::known_kinds() {
            assert!(kinds.contains(kind), "missing primitive {kind}");
        }
    }

    #[test]
    fn demo_snapshot_validates() {
        validate_snapshot(&demo_snapshot(), &UiLimits::default()).expect("demo validates");
    }

    fn collect(node: &SemanticNode, kinds: &mut BTreeSet<&'static str>) {
        kinds.insert(node.component.kind());
        for child in &node.children {
            collect(child, kinds);
        }
    }
}
