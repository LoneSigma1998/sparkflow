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

pub fn build_uia_tree(snapshot: &UiStateSnapshot) -> UiaTree {
    let mut focused_id = None;
    let root = build_node(
        &snapshot.root,
        snapshot.keyboard.mode,
        snapshot.keyboard.selected_index,
        &mut focused_id,
    );
    let root = UiaNode {
        automation_id: "sparkflow-window".into(),
        name: "Sparkflow".into(),
        control_type: UiaControlType::Window,
        risk_announcement: None,
        focused: false,
        enabled: true,
        children: vec![root],
    };
    UiaTree { root, focused_id }
}
fn build_node(
    node: &SemanticNode,
    mode: KeyboardMode,
    selected: usize,
    focused_id: &mut Option<String>,
) -> UiaNode {
    let (control_type, enabled, risk) = match &node.component {
        Component::SearchField(_) => (UiaControlType::Edit, true, None),
        Component::List(_) => (UiaControlType::List, true, None),
        Component::ListItem(v) => (UiaControlType::ListItem, true, v.status.clone()),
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
        Component::StatusDot(v) => (
            UiaControlType::Text,
            true,
            Some(format!("Status {:?}", v.state)),
        ),
        Component::Progress(_) => (UiaControlType::ProgressBar, true, None),
        Component::MediaPreview(v) => (UiaControlType::Image, true, Some(v.alt_text.clone())),
        Component::Form(_) => (UiaControlType::Group, true, None),
        Component::Field(_) => (UiaControlType::Edit, true, None),
        _ => (UiaControlType::Text, true, None),
    };
    let focused = match &node.component {
        Component::SearchField(_) => mode == KeyboardMode::List && node.id == "search",
        Component::ListItem(_) => node.id.ends_with(&selected.to_string()),
        Component::Button(_) => mode == KeyboardMode::PermissionConfirm,
        _ => false,
    };
    if focused {
        *focused_id = Some(node.id.clone());
    }
    let mut children = node
        .children
        .iter()
        .map(|child| build_node(child, mode, selected, focused_id))
        .collect::<Vec<_>>();
    if let Component::List(list) = &node.component {
        for (idx, item) in list.items.iter().enumerate() {
            let id = format!("{}-{}", node.id, idx);
            let selected_item = idx == list.selected_index;
            let item_node = UiaNode {
                automation_id: id.clone(),
                name: if item.trim().is_empty() {
                    format!("Result {}", idx + 1)
                } else {
                    item.clone()
                },
                control_type: UiaControlType::ListItem,
                risk_announcement: None,
                focused: selected_item,
                enabled: true,
                children: Vec::new(),
            };
            if selected_item {
                *focused_id = Some(id);
            }
            children.push(item_node);
        }
    }
    UiaNode {
        automation_id: node.id.clone(),
        name: if node.accessibility_label.trim().is_empty() {
            fallback_name(node)
        } else {
            node.accessibility_label.clone()
        },
        control_type,
        risk_announcement: risk,
        focused,
        enabled,
        children,
    }
}
fn fallback_name(node: &SemanticNode) -> String {
    match &node.component {
        Component::Button(v) => v.label.clone(),
        Component::ListItem(v) => v.title.clone(),
        Component::Notice(v) => v.title.clone(),
        Component::SearchField(v) => v.placeholder.clone(),
        _ => node.component.kind().replace('_', " "),
    }
}
fn risk_announcement(level: RiskLevel, text: &str) -> Option<String> {
    if matches!(level, RiskLevel::None) {
        None
    } else {
        Some(format!("{level:?} risk: {text}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{
        Component, KeyboardMode, KeyboardState, List, PrimitiveCommon, SemanticNode,
        UiCapabilities, UiStateSnapshot,
    };
    #[test]
    fn tree_has_names_and_focus() {
        let root = SemanticNode::new(
            "list",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("list", "Results"),
                items: vec!["Alpha".into(), "Beta".into()],
                selected_index: 1,
                empty_label: "None".into(),
            }),
        );
        let snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 2, 1),
            capabilities: UiCapabilities::default(),
            root,
            execution: None,
        };
        let tree = build_uia_tree(&snap);
        assert_eq!(tree.root.name, "Sparkflow");
        assert_eq!(tree.focused_id.as_deref(), Some("list-1"));
        fn walk(n: &UiaNode) {
            assert!(!n.name.is_empty());
            for c in &n.children {
                walk(c)
            }
        }
        walk(&tree.root);
    }
    #[test]
    fn risk_announcement_is_present() {
        assert_eq!(
            risk_announcement(RiskLevel::High, "delete"),
            Some("High risk: delete".into())
        );
    }
}
