//! Deterministic Universal Actions ranking and focus restoration state.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionOrigin {
    UserDefault,
    Workspace,
    ExactType,
    History,
    Official,
    Community,
}
impl ActionOrigin {
    fn rank(self) -> u8 {
        match self {
            Self::UserDefault => 0,
            Self::Workspace => 1,
            Self::ExactType => 2,
            Self::History => 3,
            Self::Official => 4,
            Self::Community => 5,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    SelectedText,
    FilePath,
    Url,
    FileBuffer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusStatus {
    Restored,
    BestEffort,
    Unsupported,
    PermissionDenied,
}
impl FocusStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restored => "restored",
            Self::BestEffort => "best_effort",
            Self::Unsupported => "unsupported",
            Self::PermissionDenied => "permission_denied",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniversalAction {
    pub id: String,
    pub title: String,
    pub origin: ActionOrigin,
    pub resource: ResourceKind,
    pub enabled: bool,
    pub focus: FocusStatus,
}
#[derive(Clone, Debug, Default)]
pub struct ActionCatalog {
    actions: Vec<UniversalAction>,
}
impl ActionCatalog {
    pub fn new(actions: Vec<UniversalAction>) -> Self {
        Self { actions }
    }
    pub fn register(&mut self, action: UniversalAction) {
        if self.actions.len() < 4096 {
            self.actions.push(action);
        }
    }
    pub fn rank(&self, resource: ResourceKind) -> Vec<UniversalAction> {
        let mut values = self
            .actions
            .iter()
            .filter(|a| a.resource == resource && a.enabled)
            .cloned()
            .collect::<Vec<_>>();
        values.sort_by(|a, b| {
            a.origin
                .rank()
                .cmp(&b.origin.rank())
                .then_with(|| {
                    a.title
                        .to_ascii_lowercase()
                        .cmp(&b.title.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        values
    }
    pub fn all(&self) -> &[UniversalAction] {
        &self.actions
    }
}
pub fn built_in_actions() -> ActionCatalog {
    ActionCatalog::new(vec![
        UniversalAction {
            id: "copy".into(),
            title: "复制到剪贴板".into(),
            origin: ActionOrigin::Official,
            resource: ResourceKind::SelectedText,
            enabled: true,
            focus: FocusStatus::Restored,
        },
        UniversalAction {
            id: "open-url".into(),
            title: "打开链接".into(),
            origin: ActionOrigin::Official,
            resource: ResourceKind::Url,
            enabled: true,
            focus: FocusStatus::BestEffort,
        },
        UniversalAction {
            id: "reveal-file".into(),
            title: "在 Finder 中显示".into(),
            origin: ActionOrigin::Official,
            resource: ResourceKind::FilePath,
            enabled: true,
            focus: FocusStatus::Restored,
        },
    ])
}
pub fn focus_notice(status: FocusStatus) -> Option<String> {
    match status {
        FocusStatus::Restored => None,
        FocusStatus::BestEffort => Some("焦点已尽力恢复，目标应用可能未完全接收输入".into()),
        FocusStatus::Unsupported => Some("当前平台不支持焦点恢复".into()),
        FocusStatus::PermissionDenied => Some("系统辅助功能权限不足，无法恢复焦点".into()),
    }
}
use crate::apps_and_system::{EffectLevel, SystemCommand};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextualAction {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub workflow_id: String,
    pub requires_confirmation: bool,
}

/// Builds context-aware Alfred 6 Universal Actions for the currently selected search item.
pub fn contextual_actions_for_item(
    item: &sparkflow_core_search::SearchItem,
) -> Vec<ContextualAction> {
    if let Some(path) = item.id.strip_prefix("app:") {
        return vec![
            ContextualAction {
                id: "open".into(),
                title: "打开".into(),
                subtitle: format!("启动应用 {}", item.title),
                workflow_id: item.id.clone(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "reveal".into(),
                title: "在访达中显示".into(),
                subtitle: format!("定位 {}", path),
                workflow_id: format!("file:reveal:{path}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "copy_path".into(),
                title: "复制路径".into(),
                subtitle: path.to_owned(),
                workflow_id: format!("file:copy_path:{path}"),
                requires_confirmation: false,
            },
        ];
    }
    if let Some(path) = item
        .id
        .strip_prefix("file:reveal:")
        .or_else(|| item.id.strip_prefix("file:open:"))
        .or_else(|| item.id.strip_prefix("file:"))
    {
        return vec![
            ContextualAction {
                id: "open".into(),
                title: "打开".into(),
                subtitle: format!("使用默认应用打开 {}", item.title),
                workflow_id: format!("file:open:{path}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "reveal".into(),
                title: "在访达中显示".into(),
                subtitle: format!("在文件管理器中定位 {}", path),
                workflow_id: format!("file:reveal:{path}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "copy_path".into(),
                title: "复制路径".into(),
                subtitle: path.to_owned(),
                workflow_id: format!("file:copy_path:{path}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "file_buffer".into(),
                title: "加入只读文件缓冲区".into(),
                subtitle: "为当前会话打开不可变只读文件缓冲".into(),
                workflow_id: format!("file:buffer:{path}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "open_terminal".into(),
                title: "在终端打开".into(),
                subtitle: format!("在终端打开目录 {}", path),
                workflow_id: format!("file:open_terminal:{path}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "trash".into(),
                title: "移到废纸篓".into(),
                subtitle: "不可逆操作 · 需明确确认后执行".into(),
                workflow_id: format!("file:trash:{path}"),
                requires_confirmation: true,
            },
        ];
    }
    if let Some(ext_id) = item.id.strip_prefix("settings:") {
        let deep_link = format!("x-apple.systempreferences:{ext_id}");
        return vec![
            ContextualAction {
                id: "open-settings".into(),
                title: "打开系统设置".into(),
                subtitle: format!("打开 {}", item.title),
                workflow_id: item.id.clone(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "copy-settings-url".into(),
                title: "复制深度链接".into(),
                subtitle: deep_link.clone(),
                workflow_id: format!("text:copy:{deep_link}"),
                requires_confirmation: false,
            },
        ];
    }
    if let Some(url) = item.id.strip_prefix("bookmark:") {
        return vec![
            ContextualAction {
                id: "open-bookmark".into(),
                title: "在浏览器打开".into(),
                subtitle: url.to_owned(),
                workflow_id: item.id.clone(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "copy-bookmark-url".into(),
                title: "复制链接".into(),
                subtitle: url.to_owned(),
                workflow_id: format!("text:copy:{url}"),
                requires_confirmation: false,
            },
        ];
    }
    if let Some(cmd) = item.id.strip_prefix("terminal:run:") {
        return vec![
            ContextualAction {
                id: "run-terminal".into(),
                title: "在终端执行".into(),
                subtitle: "不可逆终端命令 · 需四按钮确认".into(),
                workflow_id: item.id.clone(),
                requires_confirmation: true,
            },
            ContextualAction {
                id: "copy-terminal-cmd".into(),
                title: "复制命令".into(),
                subtitle: cmd.to_owned(),
                workflow_id: format!("text:copy:{cmd}"),
                requires_confirmation: false,
            },
        ];
    }
    if let Some(url) = item.id.strip_prefix("web:") {
        let resolved_url = if url.starts_with("https://") || url.starts_with("http://") {
            url
        } else {
            item.content.as_str()
        };
        return vec![
            ContextualAction {
                id: "open-url".into(),
                title: "在浏览器打开".into(),
                subtitle: resolved_url.to_owned(),
                workflow_id: format!("web:{resolved_url}"),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "copy-url".into(),
                title: "复制链接".into(),
                subtitle: resolved_url.to_owned(),
                workflow_id: format!("text:copy:{resolved_url}"),
                requires_confirmation: false,
            },
        ];
    }
    if let Some(value) = item.id.strip_prefix("calc:") {
        return vec![ContextualAction {
            id: "copy-calc".into(),
            title: "复制结果".into(),
            subtitle: format!("复制 {value} 到剪贴板"),
            workflow_id: item.id.clone(),
            requires_confirmation: false,
        }];
    }
    if item.id.starts_with("clipboard:") {
        return vec![ContextualAction {
            id: "copy-clipboard".into(),
            title: "复制到剪贴板".into(),
            subtitle: "写入纯文本到系统剪贴板".into(),
            workflow_id: item.id.clone(),
            requires_confirmation: false,
        }];
    }
    if item.id.starts_with("snippet:") {
        return vec![ContextualAction {
            id: "expand-snippet".into(),
            title: "展开并复制 Snippet".into(),
            subtitle: "动态展开变量并写入系统剪贴板".into(),
            workflow_id: item.id.clone(),
            requires_confirmation: false,
        }];
    }
    if let Some(word) = item.id.strip_prefix("dict:copy:") {
        return vec![
            ContextualAction {
                id: "copy-definition".into(),
                title: "复制释义".into(),
                subtitle: format!("复制 “{word}” 的完整词典释义"),
                workflow_id: item.id.clone(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "copy-word".into(),
                title: "复制单词".into(),
                subtitle: word.to_owned(),
                workflow_id: format!("text:copy:{word}"),
                requires_confirmation: false,
            },
        ];
    }
    if item.id == "studio:open" {
        return vec![ContextualAction {
            id: "open-studio".into(),
            title: "打开 Sparkflow Studio".into(),
            subtitle: "按需拉起冷路径工作流编辑器".into(),
            workflow_id: "studio:open".into(),
            requires_confirmation: false,
        }];
    }
    if let Some(command) = find_system_command(&item.id) {
        return vec![ContextualAction {
            id: "execute-system".into(),
            title: format!("执行 {}", command.title()),
            subtitle: if command.effect() == EffectLevel::Irreversible {
                "不可逆系统命令 · 需四按钮确认".into()
            } else {
                "受 CapabilityBroker 校验的系统命令".into()
            },
            workflow_id: command.id().into(),
            requires_confirmation: command.effect() == EffectLevel::Irreversible,
        }];
    }
    vec![
        ContextualAction {
            id: "execute".into(),
            title: "执行".into(),
            subtitle: item.title.clone(),
            workflow_id: item.id.clone(),
            requires_confirmation: false,
        },
        ContextualAction {
            id: "copy-text".into(),
            title: "复制到剪贴板".into(),
            subtitle: item.title.clone(),
            workflow_id: format!("text:copy:{}", item.title),
            requires_confirmation: false,
        },
    ]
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

pub fn universal_search_items(
    actions: &[UniversalAction],
) -> Vec<sparkflow_core_search::SearchItem> {
    actions
        .iter()
        .map(|action| {
            let mut item = sparkflow_core_search::SearchItem::new(
                format!("action:{}", action.id),
                action.title.clone(),
                action.focus.as_str(),
            );
            item.source = "universal_action".into();
            item
        })
        .collect()
}

/// Filters Universal Actions by live typed query across title, English action id,
/// subtitle, and CJK Pinyin initials (Alfred type-to-filter feel).
pub fn filter_contextual_actions(
    actions: &[ContextualAction],
    filter_query: &str,
) -> Vec<ContextualAction> {
    let query = filter_query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return actions.to_vec();
    }
    let mut ranked = Vec::new();
    for (original_index, action) in actions.iter().enumerate() {
        let title_lower = action.title.to_lowercase();
        let id_lower = action.id.to_ascii_lowercase();
        let subtitle_lower = action.subtitle.to_lowercase();
        let pinyin = sparkflow_core_search::pinyin_initials(&action.title);
        let tier = if title_lower == query || id_lower == query || pinyin == query {
            Some((0_u8, 0_usize))
        } else if title_lower.starts_with(&query)
            || id_lower.starts_with(&query)
            || pinyin.starts_with(&query)
        {
            Some((1_u8, 0_usize))
        } else if let Some(pos) = title_lower
            .find(&query)
            .or_else(|| id_lower.find(&query))
            .or_else(|| pinyin.find(&query))
        {
            Some((2_u8, pos))
        } else {
            subtitle_lower.find(&query).map(|pos| (3_u8, pos))
        };
        if let Some((rank, pos)) = tier {
            ranked.push((rank, pos, original_index, action.clone()));
        }
    }
    ranked.sort_by_key(|(rank, pos, idx, _)| (*rank, *pos, *idx));
    ranked.into_iter().map(|(_, _, _, action)| action).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_excludes_disabled_actions_before_sorting() {
        let catalog = ActionCatalog::new(vec![
            UniversalAction {
                id: "disabled".into(),
                title: "A disabled action".into(),
                origin: ActionOrigin::UserDefault,
                resource: ResourceKind::SelectedText,
                enabled: false,
                focus: FocusStatus::Restored,
            },
            UniversalAction {
                id: "enabled".into(),
                title: "B enabled action".into(),
                origin: ActionOrigin::Community,
                resource: ResourceKind::SelectedText,
                enabled: true,
                focus: FocusStatus::Restored,
            },
        ]);
        let ranked = catalog.rank(ResourceKind::SelectedText);
        assert_eq!(
            ranked
                .iter()
                .map(|action| action.id.as_str())
                .collect::<Vec<_>>(),
            ["enabled"]
        );
    }
}
