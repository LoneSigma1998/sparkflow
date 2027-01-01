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
