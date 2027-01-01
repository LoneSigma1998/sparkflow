//! Semantic UI snapshot builders for the hot-path kernel.

use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, CodeBlock, Component, KeyboardState, List, PrimitiveCommon,
    Resource, ResourceList, RiskBadge, RiskLevel, SemanticNode, ThemeTokens, UiCapabilities,
    UiStateSnapshot,
};

pub(crate) fn confirmation_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
) -> UiStateSnapshot {
    let common = |id: &str, label: &str| PrimitiveCommon::new(id, label);
    let card = SemanticNode::new(
        "permission-card",
        "需要确认的高风险动作",
        Component::ActionCard(ActionCard {
            common: common("permission-card", "需要确认的高风险动作"),
            title: "确认高风险动作".into(),
            summary: "该动作不可逆，将记录到审计日志".into(),
            risk: RiskLevel::Critical,
        }),
    );
    let risk = SemanticNode::new(
        "risk",
        "不可逆风险",
        Component::RiskBadge(RiskBadge {
            common: common("risk", "不可逆风险"),
            level: RiskLevel::Critical,
            text: "不可逆".into(),
        }),
    );
    let buttons = ["AllowOnce", "SessionTTL", "ScopedTrust", "Reject"]
        .into_iter()
        .enumerate()
        .map(|(index, label)| {
            SemanticNode::new(
                format!("decision-{index}"),
                label,
                Component::Button(Button {
                    common: common(&format!("decision-{index}"), label),
                    label: label.into(),
                    action: format!("permission:{label}"),
                    kind: if label == "Reject" {
                        ButtonKind::Destructive
                    } else {
                        ButtonKind::Primary
                    },
                    disabled: false,
                }),
            )
        })
        .collect();
    let code = SemanticNode::new(
        "command",
        "待执行动作",
        Component::CodeBlock(CodeBlock {
            common: common("command", "待执行动作"),
            language: "text".into(),
            code: "system command pending confirmation".into(),
            line_numbers: false,
        }),
    );
    let resources = SemanticNode::new(
        "resources",
        "影响资源",
        Component::ResourceList(ResourceList {
            common: common("resources", "影响资源"),
            resources: vec![Resource {
                name: "系统命令".into(),
                kind: "system_command".into(),
                scope: "builtin:m1".into(),
                sensitive: false,
            }],
        }),
    );
    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence,
        keyboard: keyboard.clone(),
        capabilities: UiCapabilities {
            theme: theme.clone(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "权限确认",
            Component::ActionCard(ActionCard {
                common: common("root", "权限确认"),
                title: "权限确认".into(),
                summary: "请选择一个授权范围".into(),
                risk: RiskLevel::Critical,
            }),
        )
        .with_children(vec![
            card,
            risk,
            code,
            resources,
            SemanticNode::new(
                "buttons",
                "授权按钮",
                Component::List(List {
                    common: common("buttons", "授权按钮"),
                    items: vec![
                        "AllowOnce".into(),
                        "SessionTTL".into(),
                        "ScopedTrust".into(),
                        "Reject".into(),
                    ],
                    selected_index: keyboard.decision_index,
                    empty_label: "".into(),
                }),
            )
            .with_children(buttons),
        ]),
        execution: None,
    }
}

pub(crate) fn dark_theme() -> ThemeTokens {
    let mut theme = ThemeTokens::default();
    theme.colors.surface.value = "#111827".into();
    theme.colors.surface_subtle.value = "#1F2937".into();
    theme.colors.text.value = "#F9FAFB".into();
    theme.colors.text_muted.value = "#D1D5DB".into();
    theme.colors.border.value = "#374151".into();
    theme
}
