//! Windows UI Automation semantic tree generated without native handles.
use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{Component, KeyboardMode, RiskLevel, SemanticNode, UiStateSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiaControlType {
    Window,
    Pane,
    Edit,
    List,
    ListItem,
    Button,
    Text,
    CheckBox,
    ProgressBar,
    Image,
    Group,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiaNode {
    pub automation_id: String,
    pub name: String,
    pub control_type: UiaControlType,
    pub risk_announcement: Option<String>,
    pub focused: bool,
    pub enabled: bool,
    pub children: Vec<UiaNode>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiaTree {
    pub root: UiaNode,
    pub focused_id: Option<String>,
}

#[derive(Default)]
struct FocusTracker {
    focused_id: Option<String>,
    button_index: usize,
}
impl FocusTracker {
    fn choose(&mut self, id: &str) -> bool {
        if self.focused_id.is_none() {
            self.focused_id = Some(id.to_owned());
            true
        } else {
            false
        }
    }
}

pub fn build_uia_tree(snapshot: &UiStateSnapshot) -> UiaTree {
    let mut tracker = FocusTracker::default();
    let child = build_node(&snapshot.root, snapshot, &mut tracker, None);
    UiaTree {
        root: UiaNode {
            automation_id: "sparkflow-window".into(),
            name: "Sparkflow".into(),
            control_type: UiaControlType::Window,
            risk_announcement: None,
            focused: false,
            enabled: true,
            children: vec![child],
        },
        focused_id: tracker.focused_id,
    }
}

fn build_node(
    node: &SemanticNode,
    snapshot: &UiStateSnapshot,
    tracker: &mut FocusTracker,
    list_item_index: Option<usize>,
) -> UiaNode {
    let (control_type, enabled, risk) = match &node.component {
        Component::SearchField(_) => (UiaControlType::Edit, true, None),
        Component::List(_) => (UiaControlType::List, true, None),
        Component::ListItem(_) => (UiaControlType::ListItem, true, None),
        Component::Button(v) => (UiaControlType::Button, !v.disabled, None),
        Component::RiskBadge(v) => (
            UiaControlType::Text,
            true,
            risk_announcement(v.level, &v.text),
        ),
        Component::ActionCard(v) => (
            UiaControlType::Group,
            true,
            risk_announcement(v.risk, &v.summary),
        ),
        Component::Progress(_) => (UiaControlType::ProgressBar, true, None),
        Component::MediaPreview(_) => (UiaControlType::Image, true, None),
        Component::Form(_) => (UiaControlType::Group, true, None),
        Component::Field(_) => (UiaControlType::Edit, true, None),
        _ => (UiaControlType::Text, true, None),
    };
    let should_focus = match &node.component {
        Component::SearchField(_) => snapshot.keyboard.mode == KeyboardMode::List,
        Component::Field(_) => {
            snapshot.keyboard.mode == KeyboardMode::PopoverForm
                && node
                    .id
                    .ends_with(&snapshot.keyboard.field_index.to_string())
        }
        Component::Button(_) => {
            let index = tracker.button_index;
            tracker.button_index = tracker.button_index.saturating_add(1);
            snapshot.keyboard.mode == KeyboardMode::PermissionConfirm
                && index == snapshot.keyboard.decision_index
        }
        Component::ListItem(_) => list_item_index == Some(snapshot.keyboard.selected_index),
        _ => false,
    };
    let focused = should_focus && tracker.choose(&node.id);
    let mut children = node
        .children
        .iter()
        .enumerate()
        .map(|(index, child)| {
            let list_index = matches!(node.component, Component::List(_)).then_some(index);
            build_node(child, snapshot, tracker, list_index)
        })
        .collect::<Vec<_>>();
    if let Component::List(list) = &node.component {
        let has_explicit_items = children
            .iter()
            .any(|child| child.control_type == UiaControlType::ListItem);
        if !has_explicit_items {
            for (index, item) in list.items.iter().enumerate() {
                let id = format!("{}-{}", node.id, index);
                let selected = index == list.selected_index;
                let item_node = UiaNode {
                    automation_id: id.clone(),
                    name: if item.trim().is_empty() {
                        format!("Result {}", index + 1)
                    } else {
                        item.clone()
                    },
                    control_type: UiaControlType::ListItem,
                    risk_announcement: None,
                    focused: selected && tracker.choose(&id),
                    enabled: true,
                    children: Vec::new(),
                };
                children.push(item_node);
            }
        }
    }
    UiaNode {
        automation_id: node.id.clone(),
        name: node_name(node),
        control_type,
        risk_announcement: risk,
        focused,
        enabled,
        children,
    }
}
fn node_name(node: &SemanticNode) -> String {
    if !node.accessibility_label.trim().is_empty() {
        return node.accessibility_label.clone();
    }
    match &node.component {
        Component::Button(value) if !value.label.trim().is_empty() => value.label.clone(),
        Component::ListItem(value) if !value.title.trim().is_empty() => value.title.clone(),
        Component::SearchField(value) if !value.placeholder.trim().is_empty() => {
            value.placeholder.clone()
        }
        _ => node.component.kind().replace('_', " "),
    }
}
fn risk_announcement(level: RiskLevel, text: &str) -> Option<String> {
    (!matches!(level, RiskLevel::None)).then(|| format!("{level:?} risk: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{
        ButtonKind, Component, KeyboardMode, KeyboardState, List, ListItem, PrimitiveCommon,
        SearchField, SemanticNode, UiCapabilities, UiStateSnapshot,
    };
    fn snapshot(root: SemanticNode, mode: KeyboardMode) -> UiStateSnapshot {
        UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(mode, 2, 1),
            capabilities: UiCapabilities::default(),
            root,
            execution: None,
        }
    }
    fn count_focus(node: &UiaNode) -> usize {
        usize::from(node.focused) + node.children.iter().map(count_focus).sum::<usize>()
    }
    #[test]
    fn query_id_gets_focus_and_tree_has_one_focus() {
        let root = SemanticNode::new(
            "query",
            "",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("query", ""),
                placeholder: "Find".into(),
                query: "".into(),
                shortcut: None,
            }),
        );
        let mut test_snapshot = snapshot(root, KeyboardMode::List);
        test_snapshot.keyboard.selected_index = 0;
        let tree = build_uia_tree(&test_snapshot);
        assert_eq!(tree.focused_id.as_deref(), Some("query"));
        assert_eq!(count_focus(&tree.root), 1);
    }
    #[test]
    fn explicit_list_items_are_not_duplicated_and_status_is_not_risk() {
        let item = SemanticNode::new(
            "item-1",
            "Item",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("item-1", "Item"),
                title: "Item".into(),
                subtitle: None,
                status: Some("applications".into()),
            }),
        );
        let root = SemanticNode::new(
            "list",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("list", "Results"),
                items: vec!["A".into(), "B".into()],
                selected_index: 0,
                empty_label: "None".into(),
            }),
        )
        .with_children(vec![item]);
        let tree = build_uia_tree(&snapshot(root, KeyboardMode::List));
        assert_eq!(tree.root.children[0].children.len(), 1);
        assert!(
            tree.root.children[0].children[0]
                .risk_announcement
                .is_none()
        );
        assert_eq!(count_focus(&tree.root), 0);
    }
    #[test]
    fn permission_focus_is_unique() {
        let first = SemanticNode::new(
            "allow",
            "Allow",
            Component::Button(sparkflow_ui_protocol::Button {
                common: PrimitiveCommon::new("allow", "Allow"),
                label: "Allow".into(),
                action: "allow".into(),
                kind: ButtonKind::Primary,
                disabled: false,
            }),
        );
        let second = SemanticNode::new(
            "deny",
            "Deny",
            Component::Button(sparkflow_ui_protocol::Button {
                common: PrimitiveCommon::new("deny", "Deny"),
                label: "Deny".into(),
                action: "deny".into(),
                kind: ButtonKind::Destructive,
                disabled: false,
            }),
        );
        let root = SemanticNode::new(
            "root",
            "Root",
            Component::Form(sparkflow_ui_protocol::Form {
                common: PrimitiveCommon::new("root", "Root"),
                title: "Confirm".into(),
                field_ids: vec![],
                submit_label: "Allow".into(),
            }),
        )
        .with_children(vec![first, second]);
        let tree = build_uia_tree(&snapshot(root, KeyboardMode::PermissionConfirm));
        assert_eq!(count_focus(&tree.root), 1);
        assert_eq!(tree.focused_id.as_deref(), Some("allow"));
    }
}
