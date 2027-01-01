//! Windows UI Automation semantic tree generated without native handles.
//!
//! Exposes complete UIA roles, accessible names, focus targets, selection
//! state, and toggle semantics including `Chip` (`TabItem` + toggle state) and
//! `MediaPreview` (`Image` + `alt_text` / media metadata).

use crate::preview::is_chip_active;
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
    TabItem,
    ProgressBar,
    Image,
    Group,
}

/// UIA TogglePattern state for filter chips and toggleable controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiaToggleState {
    Off,
    On,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiaNode {
    pub automation_id: String,
    pub name: String,
    pub control_type: UiaControlType,
    pub risk_announcement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<UiaToggleState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_text: Option<String>,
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
            selected: None,
            toggle_state: None,
            help_text: None,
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
    let (control_type, enabled, risk, selected, toggle_state, help_text) = match &node.component {
        Component::SearchField(v) => (
            UiaControlType::Edit,
            true,
            None,
            None,
            None,
            v.common.description.clone(),
        ),
        Component::List(v) => (
            UiaControlType::List,
            true,
            None,
            None,
            None,
            v.common.description.clone(),
        ),
        Component::ListItem(v) => (
            UiaControlType::ListItem,
            true,
            None,
            Some(list_item_index == Some(snapshot.keyboard.selected_index)),
            None,
            v.common.description.clone().or_else(|| v.subtitle.clone()),
        ),
        Component::Button(v) => (
            UiaControlType::Button,
            !v.disabled,
            None,
            None,
            None,
            v.common.description.clone(),
        ),
        Component::RiskBadge(v) => (
            UiaControlType::Text,
            true,
            risk_announcement(v.level, &v.text),
            None,
            None,
            v.common.description.clone(),
        ),
        Component::ActionCard(v) => (
            UiaControlType::Group,
            true,
            risk_announcement(v.risk, &v.summary),
            None,
            None,
            v.common.description.clone(),
        ),
        Component::Progress(v) => (
            UiaControlType::ProgressBar,
            true,
            None,
            None,
            None,
            v.common.description.clone(),
        ),
        Component::Chip(v) => {
            let active = is_chip_active(v.tone);
            let toggle = if active {
                UiaToggleState::On
            } else {
                UiaToggleState::Off
            };
            let help = v.common.description.clone().or_else(|| {
                Some(if v.removable {
                    "可移除筛选胶囊".into()
                } else {
                    "筛选胶囊".into()
                })
            });
            (
                UiaControlType::TabItem,
                true,
                None,
                Some(active),
                Some(toggle),
                help,
            )
        }
        Component::MediaPreview(v) => {
            let help = v
                .common
                .description
                .clone()
                .or_else(|| Some(format!("{} ({}×{})", v.mime_type, v.width, v.height)));
            (UiaControlType::Image, true, None, None, None, help)
        }
        Component::Form(v) => (
            UiaControlType::Group,
            true,
            None,
            None,
            None,
            v.common.description.clone(),
        ),
        Component::Field(v) => (
            UiaControlType::Edit,
            true,
            None,
            None,
            None,
            v.common.description.clone(),
        ),
        _ => (
            UiaControlType::Text,
            true,
            None,
            None,
            None,
            node.component
                .common()
                .and_then(|common| common.description.clone()),
        ),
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
                let is_selected = index == list.selected_index;
                let item_node = UiaNode {
                    automation_id: id.clone(),
                    name: if item.trim().is_empty() {
                        format!("Result {}", index + 1)
                    } else {
                        item.clone()
                    },
                    control_type: UiaControlType::ListItem,
                    risk_announcement: None,
                    selected: Some(is_selected),
                    toggle_state: None,
                    help_text: None,
                    focused: is_selected && tracker.choose(&id),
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
        selected,
        toggle_state,
        help_text,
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
        Component::Chip(value) if !value.text.trim().is_empty() => value.text.clone(),
        Component::MediaPreview(value) if !value.alt_text.trim().is_empty() => {
            value.alt_text.clone()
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
        ButtonKind, Chip, ChipTone, Component, KeyboardMode, KeyboardState, List, ListItem,
        MediaPreview, PrimitiveCommon, SearchField, SemanticNode, UiCapabilities, UiStateSnapshot,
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

    #[test]
    fn chip_and_media_preview_expose_complete_uia_roles_names_and_toggle_states() {
        let active_chip = SemanticNode::new(
            "chip-image",
            "",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("chip-image", ""),
                text: "图片".into(),
                tone: ChipTone::Accent,
                removable: false,
            }),
        );
        let inactive_chip = SemanticNode::new(
            "chip-link",
            "链接筛选",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("chip-link", "链接筛选"),
                text: "链接".into(),
                tone: ChipTone::Neutral,
                removable: true,
            }),
        );
        let preview = SemanticNode::new(
            "clip-preview",
            "",
            Component::MediaPreview(MediaPreview {
                common: PrimitiveCommon::new("clip-preview", ""),
                source: "asset:clip-thumb".into(),
                alt_text: "屏幕截图预览".into(),
                width: 800,
                height: 450,
                mime_type: "image/png".into(),
            }),
        );
        let root = SemanticNode::new(
            "query",
            "搜索剪贴板",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("query", "搜索剪贴板"),
                placeholder: "搜索剪贴板".into(),
                query: String::new(),
                shortcut: None,
            }),
        )
        .with_children(vec![active_chip, inactive_chip, preview]);

        let tree = build_uia_tree(&snapshot(root, KeyboardMode::List));
        let children = &tree.root.children[0].children;
        assert_eq!(children.len(), 3);

        // Active chip -> TabItem, selected=true, toggle_state=On, falls back to chip.text.
        assert_eq!(children[0].automation_id, "chip-image");
        assert_eq!(children[0].control_type, UiaControlType::TabItem);
        assert_eq!(children[0].name, "图片");
        assert_eq!(children[0].selected, Some(true));
        assert_eq!(children[0].toggle_state, Some(UiaToggleState::On));

        // Inactive removable chip -> TabItem, selected=false, toggle_state=Off, explicit label.
        assert_eq!(children[1].automation_id, "chip-link");
        assert_eq!(children[1].control_type, UiaControlType::TabItem);
        assert_eq!(children[1].name, "链接筛选");
        assert_eq!(children[1].selected, Some(false));
        assert_eq!(children[1].toggle_state, Some(UiaToggleState::Off));
        assert_eq!(children[1].help_text.as_deref(), Some("可移除筛选胶囊"));

        // MediaPreview -> Image, falls back to alt_text, carries MIME and dimensions.
        assert_eq!(children[2].automation_id, "clip-preview");
        assert_eq!(children[2].control_type, UiaControlType::Image);
        assert_eq!(children[2].name, "屏幕截图预览");
        assert_eq!(children[2].selected, None);
        assert_eq!(children[2].toggle_state, None);
        assert_eq!(
            children[2].help_text.as_deref(),
            Some("image/png (800×450)")
        );
    }
}
