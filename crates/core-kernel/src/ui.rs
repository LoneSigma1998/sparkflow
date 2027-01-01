//! Semantic UI snapshot builders for the hot-path kernel.

use crate::{
    apps_and_system::{EffectLevel, SystemCommand},
    calculator::Calculator,
    universal_actions::ContextualAction,
};
use sparkflow_core_capability::AuthorizationRequest;
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, Component, KeyboardState, List,
    ListItem, Metric, Notice, NoticeTone, PrimitiveCommon, Resource, ResourceList, RiskBadge,
    RiskLevel, SearchField, SemanticNode, ThemeTokens, UiCapabilities, UiStateSnapshot,
};
use std::path::{Path, PathBuf};

pub(crate) const SEARCH_PLACEHOLDER: &str = "搜索应用、文件、命令或工作流";
const MAX_CODE_PREVIEW_BYTES: usize = 4_096;

pub(crate) fn list_snapshot(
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
                non_empty_label(&item.title, "结果项"),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(
                        item.id.clone(),
                        non_empty_label(&item.title, "结果项"),
                    ),
                    title: item.title.clone(),
                    subtitle: Some(truncate_utf8(&item.content, 240)),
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
            selected_index: keyboard.selected_index.min(items.len().saturating_sub(1)),
            empty_label: "没有匹配结果".into(),
        }),
    )
    .with_children(rows);
    let search = SemanticNode::new(
        "query",
        "搜索输入",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "搜索输入"),
            placeholder: SEARCH_PLACEHOLDER.into(),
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
    let selected = items.get(keyboard.selected_index).or_else(|| items.first());
    children.extend(detail_nodes_for_item(query, selected));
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

pub(crate) fn popover_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    query: &str,
    target: &SearchItem,
    actions: &[ContextualAction],
) -> UiStateSnapshot {
    let selected_index = keyboard.field_index.min(actions.len().saturating_sub(1));
    let rows = actions
        .iter()
        .map(|action| {
            let status = if action.requires_confirmation {
                "需确认"
            } else {
                "通用动作"
            };
            SemanticNode::new(
                format!("ua:{}", action.id),
                non_empty_label(&action.title, "动作"),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(
                        format!("ua:{}", action.id),
                        non_empty_label(&action.title, "动作"),
                    ),
                    title: action.title.clone(),
                    subtitle: Some(truncate_utf8(&action.subtitle, 200)),
                    status: Some(status.into()),
                }),
            )
        })
        .collect::<Vec<_>>();
    let list = SemanticNode::new(
        "results",
        "通用动作列表",
        Component::List(List {
            common: PrimitiveCommon::new("results", "通用动作列表"),
            items: actions.iter().map(|action| action.title.clone()).collect(),
            selected_index,
            empty_label: "无可用动作".into(),
        }),
    )
    .with_children(rows);
    let search = SemanticNode::new(
        "query",
        "搜索输入",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "搜索输入"),
            placeholder: SEARCH_PLACEHOLDER.into(),
            query: query.into(),
            shortcut: Some("⌘K".into()),
        }),
    );
    let active_action = actions.get(selected_index);
    let (risk, badge_text) = match active_action {
        Some(action) if action.requires_confirmation => (RiskLevel::Critical, "不可逆 · 需确认"),
        _ => (RiskLevel::None, "Universal Actions"),
    };
    let card_title = active_action
        .map(|action| format!("{} · {}", action.title, target.title))
        .unwrap_or_else(|| target.title.clone());
    let card_summary = active_action
        .map(|action| action.subtitle.clone())
        .unwrap_or_else(|| "按 ↑/↓ 选择动作，Enter 执行，Esc 返回列表".into());
    let code = active_action
        .map(|action| action.workflow_id.clone())
        .unwrap_or_else(|| target.id.clone());
    let children = vec![
        search,
        list,
        SemanticNode::new(
            "detail-card",
            "动作预览",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "动作预览"),
                title: card_title,
                summary: card_summary,
                risk,
            }),
        ),
        SemanticNode::new(
            "detail-risk",
            "风险等级",
            Component::RiskBadge(RiskBadge {
                common: PrimitiveCommon::new("detail-risk", "风险等级"),
                level: risk,
                text: badge_text.into(),
            }),
        ),
        SemanticNode::new(
            "detail-resources",
            "目标资源",
            Component::ResourceList(ResourceList {
                common: PrimitiveCommon::new("detail-resources", "目标资源"),
                resources: vec![Resource {
                    name: non_empty_label(&target.title, "目标"),
                    kind: target.source.clone(),
                    scope: truncate_utf8(&target.content, 512),
                    sensitive: risk == RiskLevel::Critical,
                }],
            }),
        ),
        SemanticNode::new(
            "detail-code",
            "动作标识",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("detail-code", "动作标识"),
                language: "text".into(),
                code: truncate_utf8(&code, MAX_CODE_PREVIEW_BYTES),
                line_numbers: false,
            }),
        ),
    ];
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
            "Universal Actions",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Universal Actions"),
                items: vec!["Universal Actions".into()],
                selected_index: 0,
                empty_label: "".into(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

fn detail_nodes_for_item(query: &str, item: Option<&SearchItem>) -> Vec<SemanticNode> {
    let Some(item) = item else {
        return vec![SemanticNode::new(
            "detail-card",
            "上下文预览",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "上下文预览"),
                title: "准备就绪".into(),
                summary: "输入关键词搜索应用、文件、命令或工作流；输入 / 或 ~ 浏览文件，输入 cb / sn 查看剪贴板与 Snippets".into(),
                risk: RiskLevel::None,
            }),
        )];
    };

    let (card_title, summary, risk, badge_text, res_kind, res_scope, code_lang, code_body) =
        if let Some(value) = item.id.strip_prefix("calc:") {
            (
                format!("计算结果 · {value}"),
                format!("按 Enter 复制结果 · 表达式 {}", query.trim()),
                RiskLevel::None,
                "纯计算 · 可直接复制".to_owned(),
                "calculator".to_owned(),
                "clipboard".to_owned(),
                "text".to_owned(),
                value.to_owned(),
            )
        } else if let Some(path) = item.id.strip_prefix("app:") {
            (
                item.title.clone(),
                "应用程序 · 按 Enter 启动，按 → 查看通用动作".to_owned(),
                RiskLevel::None,
                "本地应用".to_owned(),
                "application".to_owned(),
                path.to_owned(),
                "path".to_owned(),
                path.to_owned(),
            )
        } else if let Some(path) = item.id.strip_prefix("file:") {
            let is_dir = item.source == "directory" || Path::new(path).is_dir();
            let meta_summary = file_meta_summary(path, is_dir);
            (
                item.title.clone(),
                meta_summary,
                RiskLevel::None,
                if is_dir {
                    "目录 · 按 Enter 进入".to_owned()
                } else {
                    "本地文件 · 按 → 打开动作".to_owned()
                },
                if is_dir { "directory" } else { "file" }.to_owned(),
                path.to_owned(),
                "path".to_owned(),
                path.to_owned(),
            )
        } else if let Some(clip_id) = item.id.strip_prefix("clipboard:") {
            let source_app = item
                .source
                .strip_prefix("clipboard:")
                .unwrap_or("Clipboard");
            (
                "剪贴板历史".to_owned(),
                format!("来源应用：{source_app} · 按 Enter 复制纯文本"),
                RiskLevel::None,
                "本地加密剪贴板".to_owned(),
                "clipboard".to_owned(),
                clip_id.to_owned(),
                "text".to_owned(),
                item.content.clone(),
            )
        } else if item.id.starts_with("snippet:") {
            let group = item.source.strip_prefix("snippet:").unwrap_or("default");
            (
                format!("Snippet · {}", item.title),
                format!("分组：{group} · 实时展开预览，按 Enter 复制"),
                RiskLevel::None,
                "动态模板展开".to_owned(),
                "snippet".to_owned(),
                group.to_owned(),
                "text".to_owned(),
                item.content.clone(),
            )
        } else if let Some(url) = item.id.strip_prefix("web:") {
            let resolved = if url.starts_with("https://") || url.starts_with("http://") {
                url
            } else {
                item.content.as_str()
            };
            (
                item.title.clone(),
                "将在默认浏览器打开 HTTPS 链接".to_owned(),
                RiskLevel::Low,
                "HTTPS 外部链接".to_owned(),
                "web_url".to_owned(),
                resolved.to_owned(),
                "url".to_owned(),
                resolved.to_owned(),
            )
        } else if item.id == "studio:open" {
            (
                "Sparkflow Studio".to_owned(),
                "按需拉起冷路径工作流编辑器与权限治理中心，关闭即释放全部内存".to_owned(),
                RiskLevel::None,
                "冷路径按需启动".to_owned(),
                "studio".to_owned(),
                "studio:open".to_owned(),
                "text".to_owned(),
                "studio:open".to_owned(),
            )
        } else if let Some(command) = find_system_command(&item.id) {
            let (risk, badge, summary) = match command.effect() {
                EffectLevel::Irreversible => (
                    RiskLevel::Critical,
                    "不可逆 · 需四按钮确认",
                    "高风险系统命令，执行前将触发四按钮权限确认并写入审计链",
                ),
                EffectLevel::Reversible => (
                    RiskLevel::Low,
                    "可逆系统命令",
                    "受 CapabilityBroker 放行的原生参数化系统命令",
                ),
                EffectLevel::Compensable => {
                    (RiskLevel::Medium, "可补偿操作", "需要授权校验的系统命令")
                }
                EffectLevel::Pure => (
                    RiskLevel::None,
                    "只读模式切换",
                    "在当前面板内切换只读视图，不产生外部副作用",
                ),
            };
            (
                command.title().to_owned(),
                summary.to_owned(),
                risk,
                badge.to_owned(),
                "system_command".to_owned(),
                command.id().to_owned(),
                "text".to_owned(),
                command.id().to_owned(),
            )
        } else {
            (
                item.title.clone(),
                if item.content.is_empty() {
                    "按 Enter 执行当前条目".to_owned()
                } else {
                    truncate_utf8(&item.content, 200)
                },
                RiskLevel::None,
                item.source.clone(),
                item.source.clone(),
                item.id.clone(),
                "text".to_owned(),
                item.content.clone(),
            )
        };

    vec![
        SemanticNode::new(
            "detail-card",
            "选中项详情",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "选中项详情"),
                title: card_title,
                summary,
                risk,
            }),
        ),
        SemanticNode::new(
            "detail-risk",
            "风险等级",
            Component::RiskBadge(RiskBadge {
                common: PrimitiveCommon::new("detail-risk", "风险等级"),
                level: risk,
                text: badge_text,
            }),
        ),
        SemanticNode::new(
            "detail-resources",
            "关联资源",
            Component::ResourceList(ResourceList {
                common: PrimitiveCommon::new("detail-resources", "关联资源"),
                resources: vec![Resource {
                    name: non_empty_label(&item.title, "资源"),
                    kind: res_kind,
                    scope: truncate_utf8(&res_scope, 512),
                    sensitive: risk == RiskLevel::Critical,
                }],
            }),
        ),
        SemanticNode::new(
            "detail-code",
            "内容预览",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("detail-code", "内容预览"),
                language: code_lang,
                code: truncate_utf8(&code_body, MAX_CODE_PREVIEW_BYTES),
                line_numbers: false,
            }),
        ),
    ]
}

fn file_meta_summary(path: &str, is_dir: bool) -> String {
    if is_dir {
        return "目录 · 按 Enter 进入子目录，Tab 补全路径，→ 打开 Universal Actions".into();
    }
    if let Ok(metadata) = std::fs::metadata(path) {
        let size = format_byte_size(metadata.len());
        return format!("文件 · {size} · 按 Enter 打开，→ 打开 Universal Actions");
    }
    "文件 · 按 Enter 打开，→ 打开 Universal Actions".into()
}

fn format_byte_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn find_system_command(workflow_id: &str) -> Option<SystemCommand> {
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

fn non_empty_label(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

pub(crate) fn confirmation_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    request: Option<&AuthorizationRequest>,
) -> UiStateSnapshot {
    let common = |id: &str, label: &str| PrimitiveCommon::new(id, label);
    let title = request
        .map(|value| value.capability.name.clone())
        .unwrap_or_else(|| "确认高风险动作".into());
    let resource = request
        .map(|value| value.resource.clone())
        .unwrap_or_else(|| "unassigned".into());
    let resource_kind = request
        .map(|value| match value.capability.name.as_str() {
            "clipboard.destroy" => "clipboard_record",
            "file.trash" => "file",
            "system.command" => "system_command",
            _ => "workflow",
        })
        .unwrap_or("workflow");
    let card = SemanticNode::new(
        "permission-card",
        "需要确认的高风险动作",
        Component::ActionCard(ActionCard {
            common: common("permission-card", "需要确认的高风险动作"),
            title: title.clone(),
            summary: format!("动作 {resource} 需要明确授权，并将记录到审计日志"),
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
                    } else if index == keyboard.decision_index {
                        ButtonKind::Primary
                    } else {
                        ButtonKind::Secondary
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
            code: resource.clone(),
            line_numbers: false,
        }),
    );
    let resources = SemanticNode::new(
        "resources",
        "影响资源",
        Component::ResourceList(ResourceList {
            common: common("resources", "影响资源"),
            resources: vec![Resource {
                name: title,
                kind: resource_kind.into(),
                scope: resource,
                sensitive: request.map(|value| value.sensitive).unwrap_or(false),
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

pub(crate) fn attach_file_buffer_chips(snapshot: &mut UiStateSnapshot, paths: &[PathBuf]) {
    for path in paths {
        let label = path.to_string_lossy().into_owned();
        let id = format!("buffer-{label}");
        if snapshot.root.children.iter().any(|child| child.id == id) {
            continue;
        }
        snapshot.root.children.push(SemanticNode::new(
            id.clone(),
            "只读文件缓冲区",
            Component::Chip(Chip {
                common: PrimitiveCommon::new(id, "只读文件缓冲区"),
                text: label,
                tone: ChipTone::Accent,
                removable: false,
            }),
        ));
    }
}

pub(crate) fn attach_focus_notice(
    snapshot: &mut UiStateSnapshot,
    status: crate::universal_actions::FocusStatus,
) {
    if let Some(body) = crate::universal_actions::focus_notice(status) {
        snapshot.root.children.push(SemanticNode::new(
            "focus-notice",
            "焦点恢复降级",
            Component::Notice(Notice {
                common: PrimitiveCommon::new("focus-notice", "焦点恢复降级"),
                title: status.as_str().into(),
                body,
                tone: NoticeTone::Warning,
            }),
        ));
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
