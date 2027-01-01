use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;

use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, SemanticNode, ThemeTokens, UiIntent, UiIntentKind,
    UiStateSnapshot,
};

/// Immutable state and intent boundary shared by native shells.
///
/// Implementations must keep shell-facing operations free of blocking IO.  A shell calls
/// [`BarRuntime::snapshot`] on its render thread and emits intents from event handlers.
pub trait BarRuntime: Send + Sync {
    /// Returns the latest immutable state using an atomic reference-counted handle.
    fn snapshot(&self) -> Arc<UiStateSnapshot>;

    /// Sends an intent to the runtime.  Stale sequence numbers are ignored.
    fn dispatch(&self, intent: UiIntent);

    /// Returns the token-only theme used by the current snapshot.
    fn theme(&self) -> ThemeTokens;
}

#[derive(Debug)]
struct RuntimeState {
    snapshot: ArcSwap<UiStateSnapshot>,
    latest_sequence: AtomicU64,
    update_lock: Mutex<()>,
}

/// In-process snapshot adapter used by the native shells before Core is connected.
#[derive(Debug)]
pub struct LocalSnapshotRuntime {
    state: RuntimeState,
}

impl LocalSnapshotRuntime {
    #[must_use]
    pub fn new(snapshot: UiStateSnapshot) -> Self {
        let latest_sequence = snapshot.sequence;
        Self {
            state: RuntimeState {
                snapshot: ArcSwap::from_pointee(snapshot),
                latest_sequence: AtomicU64::new(latest_sequence),
                update_lock: Mutex::new(()),
            },
        }
    }

    fn update_snapshot(&self, intent: &UiIntent) {
        let _guard = self
            .state
            .update_lock
            .lock()
            .expect("runtime mutex poisoned");
        let latest = self.state.latest_sequence.load(Ordering::Acquire);
        if intent.sequence <= latest {
            return;
        }
        self.state
            .latest_sequence
            .store(intent.sequence, Ordering::Release);
        let mut snapshot = (*self.state.snapshot.load_full()).clone();
        snapshot.sequence = intent.sequence;
        match &intent.kind {
            UiIntentKind::SearchChanged { query } => {
                snapshot.keyboard.search_query = query.clone();
                let mut apply = |component: &mut Component| {
                    if let Component::SearchField(field) = component {
                        field.query = query.clone();
                    }
                };
                update_tree(&mut snapshot.root, &mut apply);
            }
            UiIntentKind::Select { index } => {
                let mut bounded_index = *index;
                let mut apply = |component: &mut Component| {
                    if let Component::List(list) = component {
                        bounded_index = (*index).min(list.items.len().saturating_sub(1));
                        list.selected_index = bounded_index;
                    }
                };
                update_tree(&mut snapshot.root, &mut apply);
                snapshot.keyboard.selected_index = bounded_index;
            }
            UiIntentKind::KeyPress { key } => {
                if let Some(key) = parse_key(key) {
                    let transition = snapshot.keyboard.reduce(key);
                    snapshot.keyboard = transition.state;
                }
            }
            UiIntentKind::PermissionDecision { allowed } => {
                snapshot.keyboard.mode = KeyboardMode::List;
                let mut apply = |component: &mut Component| {
                    if let Component::Notice(notice) = component {
                        notice.body = if *allowed {
                            "已确认，可继续执行".into()
                        } else {
                            "已拒绝，操作未执行".into()
                        };
                    }
                };
                update_tree(&mut snapshot.root, &mut apply);
            }
            UiIntentKind::Dismiss => snapshot.keyboard.mode = KeyboardMode::List,
            UiIntentKind::Execute { .. }
            | UiIntentKind::OpenPopover { .. }
            | UiIntentKind::OpenStudio { .. }
            | UiIntentKind::CancelExecution { .. } => {}
        }
        self.state.snapshot.store(Arc::new(snapshot));
    }
}

impl BarRuntime for LocalSnapshotRuntime {
    fn snapshot(&self) -> Arc<UiStateSnapshot> {
        self.state.snapshot.load_full()
    }

    fn dispatch(&self, intent: UiIntent) {
        self.update_snapshot(&intent);
    }

    fn theme(&self) -> ThemeTokens {
        self.snapshot().capabilities.theme.clone()
    }
}

fn update_tree<F: FnMut(&mut Component)>(node: &mut SemanticNode, update: &mut F) {
    update(&mut node.component);
    for child in &mut node.children {
        update_tree(child, update);
    }
}

fn parse_key(value: &str) -> Option<Key> {
    match value.trim().to_ascii_lowercase().as_str() {
        "up" | "arrowup" | "↑" => Some(Key::Up),
        "down" | "arrowdown" | "↓" => Some(Key::Down),
        "enter" | "return" => Some(Key::Enter),
        "shift+enter" | "shiftenter" => Some(Key::ShiftEnter),
        "right" | "arrowright" | "→" => Some(Key::Right),
        "escape" | "esc" => Some(Key::Escape),
        "tab" => Some(Key::Tab),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::demo_snapshot;
    use sparkflow_ui_protocol::KeyboardState;

    #[test]
    fn stale_intents_do_not_replace_snapshot() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot());
        runtime.dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "new".into(),
            },
        ));
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "old".into(),
            },
        ));
        assert_eq!(runtime.snapshot().sequence, 2);
        assert_eq!(runtime.snapshot().keyboard.search_query, "new");
    }

    #[test]
    fn search_intent_updates_nested_search_component() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot());
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "clipboard".into(),
            },
        ));
        let snapshot = runtime.snapshot();
        let search = snapshot
            .root
            .children
            .iter()
            .find_map(|child| match &child.component {
                Component::SearchField(field) => Some(field),
                _ => None,
            })
            .expect("demo includes search");
        assert_eq!(search.query, "clipboard");
    }

    #[test]
    fn keyboard_intents_use_protocol_reducer() {
        let mut snapshot = demo_snapshot();
        snapshot.keyboard = KeyboardState::new(KeyboardMode::List, 4, 0);
        let runtime = LocalSnapshotRuntime::new(snapshot);
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress { key: "down".into() },
        ));
        assert_eq!(runtime.snapshot().keyboard.selected_index, 1);
    }
}
