use serde::{Deserialize, Serialize};

/// The three mutually exclusive keyboard semantic states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardMode {
    List,
    PopoverForm,
    PermissionConfirm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyboardHint {
    pub mode: KeyboardMode,
    pub entries: Vec<KeyboardHintEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyboardHintEntry {
    pub key: String,
    pub label: String,
}

impl KeyboardHint {
    #[must_use]
    pub fn for_mode(mode: KeyboardMode) -> Self {
        let entries = match mode {
            KeyboardMode::List => vec![
                KeyboardHintEntry::new("↑/↓", "选择"),
                KeyboardHintEntry::new("Enter", "执行"),
                KeyboardHintEntry::new("→", "打开操作"),
                KeyboardHintEntry::new("Shift+Enter", "进入 Studio"),
                KeyboardHintEntry::new("Esc", "关闭"),
            ],
            KeyboardMode::PopoverForm => vec![
                KeyboardHintEntry::new("Tab", "下一个字段"),
                KeyboardHintEntry::new("Enter", "提交"),
                KeyboardHintEntry::new("Esc", "返回"),
            ],
            KeyboardMode::PermissionConfirm => vec![
                KeyboardHintEntry::new("Tab", "切换决策"),
                KeyboardHintEntry::new("Enter", "确认当前决策"),
                KeyboardHintEntry::new("Esc", "拒绝"),
            ],
        };
        Self { mode, entries }
    }
}

impl KeyboardHintEntry {
    fn new(key: &str, label: &str) -> Self {
        Self {
            key: key.into(),
            label: label.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    Up,
    Down,
    Enter,
    ShiftEnter,
    Right,
    Escape,
    Tab,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum KeyboardAction {
    MoveSelection { from: usize, to: usize },
    Execute,
    OpenPopover,
    OpenStudio,
    Close,
    FocusNextField { index: usize },
    CompleteSearch,
    ClearSearch,
    SubmitForm,
    FocusDecision { index: usize },
    Confirm { decision_index: usize },
    Reject { decision_index: usize },
    Noop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyboardState {
    pub mode: KeyboardMode,
    pub selected_index: usize,
    pub item_count: usize,
    pub field_index: usize,
    pub field_count: usize,
    pub decision_index: usize,
    pub decision_count: usize,
    pub hint: KeyboardHint,
    pub search_query: String,
}

impl KeyboardState {
    #[must_use]
    pub fn new(mode: KeyboardMode, item_count: usize, selected_index: usize) -> Self {
        let item_count = item_count.max(1);
        let selected_index = selected_index.min(item_count - 1);
        Self {
            mode,
            selected_index,
            item_count,
            field_index: 0,
            field_count: 1,
            decision_index: 0,
            decision_count: 2,
            hint: KeyboardHint::for_mode(mode),
            search_query: String::new(),
        }
    }

    #[must_use]
    pub fn popover_form(field_count: usize) -> Self {
        let mut state = Self::new(KeyboardMode::PopoverForm, 1, 0);
        state.field_count = field_count.max(1);
        state
    }

    #[must_use]
    pub fn permission_confirm(decision_count: usize) -> Self {
        let mut state = Self::new(KeyboardMode::PermissionConfirm, 1, 0);
        state.decision_count = decision_count.max(2);
        state
    }

    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = query.into();
        self
    }

    #[must_use]
    pub fn reduce(&self, key: Key) -> Transition {
        let mut next = self.clone();
        let action = match self.mode {
            KeyboardMode::List => reduce_list(self, &mut next, key),
            KeyboardMode::PopoverForm => reduce_form(self, &mut next, key),
            KeyboardMode::PermissionConfirm => reduce_permission(self, &mut next, key),
        };
        next.hint = KeyboardHint::for_mode(next.mode);
        Transition {
            state: next,
            action,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub state: KeyboardState,
    pub action: KeyboardAction,
}

fn reduce_list(current: &KeyboardState, next: &mut KeyboardState, key: Key) -> KeyboardAction {
    match key {
        Key::Up => {
            let to = if current.selected_index == 0 {
                current.item_count - 1
            } else {
                current.selected_index - 1
            };
            next.selected_index = to;
            KeyboardAction::MoveSelection {
                from: current.selected_index,
                to,
            }
        }
        Key::Down => {
            let to = (current.selected_index + 1) % current.item_count;
            next.selected_index = to;
            KeyboardAction::MoveSelection {
                from: current.selected_index,
                to,
            }
        }
        Key::Enter => KeyboardAction::Execute,
        Key::Right => {
            next.mode = KeyboardMode::PopoverForm;
            KeyboardAction::OpenPopover
        }
        Key::ShiftEnter => KeyboardAction::OpenStudio,
        Key::Escape => {
            if current.search_query.is_empty() {
                KeyboardAction::Close
            } else {
                next.search_query.clear();
                KeyboardAction::ClearSearch
            }
        }
        Key::Tab => KeyboardAction::CompleteSearch,
        _ => KeyboardAction::Noop,
    }
}

fn reduce_form(current: &KeyboardState, next: &mut KeyboardState, key: Key) -> KeyboardAction {
    match key {
        Key::Tab => {
            let index = (current.field_index + 1) % current.field_count;
            next.field_index = index;
            KeyboardAction::FocusNextField { index }
        }
        Key::Up | Key::Down => {
            let index = if matches!(key, Key::Up) {
                if current.field_index == 0 {
                    current.field_count - 1
                } else {
                    current.field_index - 1
                }
            } else {
                (current.field_index + 1) % current.field_count
            };
            next.field_index = index;
            KeyboardAction::FocusNextField { index }
        }
        Key::Enter => KeyboardAction::SubmitForm,
        Key::Escape => {
            next.mode = KeyboardMode::List;
            KeyboardAction::Close
        }
        _ => KeyboardAction::Noop,
    }
}

fn reduce_permission(
    current: &KeyboardState,
    next: &mut KeyboardState,
    key: Key,
) -> KeyboardAction {
    match key {
        Key::Tab => {
            let index = (current.decision_index + 1) % current.decision_count;
            next.decision_index = index;
            KeyboardAction::FocusDecision { index }
        }
        Key::Enter => {
            if current.decision_index.saturating_add(1) == current.decision_count {
                next.mode = KeyboardMode::List;
                KeyboardAction::Reject {
                    decision_index: current.decision_index,
                }
            } else {
                next.mode = KeyboardMode::List;
                KeyboardAction::Confirm {
                    decision_index: current.decision_index,
                }
            }
        }
        Key::Escape => {
            next.mode = KeyboardMode::List;
            KeyboardAction::Reject {
                decision_index: current.decision_index,
            }
        }
        _ => KeyboardAction::Noop,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionButton {
    Confirm,
    Reject,
}

/// Stateful facade around [`KeyboardState`] for shell event loops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyboardReducer {
    state: KeyboardState,
}

impl KeyboardReducer {
    #[must_use]
    pub fn new(state: KeyboardState) -> Self {
        Self { state }
    }

    #[must_use]
    pub const fn state(&self) -> &KeyboardState {
        &self.state
    }

    /// Applies one key and retains the resulting state.
    pub fn dispatch(&mut self, key: Key) -> KeyboardAction {
        let transition = self.state.reduce(key);
        self.state = transition.state;
        transition.action
    }
}
