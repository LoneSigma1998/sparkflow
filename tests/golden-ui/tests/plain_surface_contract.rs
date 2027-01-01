//! Golden UI, Plain Surface, and native accessibility contracts.
//!
//! These tests consume the deterministic demo adapter exposed by `sparkflow-bar`,
//! then run the same geometry/render/accessibility planners used by the shells.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use sparkflow_bar::{ScreenshotMode, demo_snapshot};
use sparkflow_platform_macos::{PanelLayout, PlainSurfaceTheme, RgbColor};
use sparkflow_platform_windows::{
    D2dDrawCommand, LayoutInput, PlainSurfaceLayout, UiaControlType, UiaNode, build_uia_tree,
    compile_render_plan,
};
use sparkflow_ui_protocol::{
    Component, KeyboardHint, KeyboardMode, KeyboardState, SemanticNode, UiStateSnapshot,
};

const GOLDEN_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/golden");
const PRIMITIVES: [&str; 18] = [
    "search_field",
    "list",
    "list_item",
    "status_dot",
    "action_card",
    "code_block",
    "resource_list",
    "risk_badge",
    "button",
    "keyboard_hint",
    "metric",
    "media_preview",
    "chip",
    "form",
    "field",
    "progress",
    "stream",
    "notice",
];

#[derive(Debug, Clone, Copy)]
enum Scene {
    List,
    PopoverForm,
    PermissionConfirm,
}

impl Scene {
    const ALL: [Self; 3] = [Self::List, Self::PopoverForm, Self::PermissionConfirm];
    const fn name(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::PopoverForm => "popover-form",
            Self::PermissionConfirm => "permission-confirm",
        }
    }
    const fn keyboard_mode(self) -> KeyboardMode {
        match self {
            Self::List => KeyboardMode::List,
            Self::PopoverForm => KeyboardMode::PopoverForm,
            Self::PermissionConfirm => KeyboardMode::PermissionConfirm,
        }
    }
    fn snapshot(self) -> UiStateSnapshot {
        let mut snapshot = match self {
            Self::PermissionConfirm => demo_snapshot(ScreenshotMode::Confirm),
            Self::List | Self::PopoverForm => demo_snapshot(ScreenshotMode::List),
        };
        snapshot.keyboard = match self {
            Self::List => KeyboardState::new(KeyboardMode::List, 4, 0),
            Self::PopoverForm => KeyboardState::popover_form(2),
            Self::PermissionConfirm => {
                let mut state = KeyboardState::permission_confirm(4);
                state.selected_index = 3;
                state
            }
        };
        snapshot
    }
}

#[test]
fn plain_surface_geometry_matches_design_at_supported_dpi() {
    let mac_layout = PanelLayout::plain_surface();
    assert_eq!(mac_layout.search_height, 38.0);
    assert_eq!(mac_layout.row_height, 38.0);
    for dpi_percent in [100, 125, 150, 200] {
        let scale = dpi_percent as f32 / 100.0;
        let input = LayoutInput {
            width: (900.0 * scale) as i32,
            height: (520.0 * scale) as i32,
            dpi_percent,
            row_count: 4,
            focused: false,
        };
        let geometry = PlainSurfaceLayout::compute(input).expect("supported Plain Surface DPI");
        assert_eq!(
            geometry.search.box_rect.height,
            (38.0 * scale).round() as i32
        );
        assert_eq!(
            geometry.search.icon_rect.width,
            (18.0 * scale).round() as i32
        );
        assert_eq!(
            geometry.search.icon_rect.height,
            (18.0 * scale).round() as i32
        );
        assert_eq!(
            geometry.search.icon_viewbox.width,
            (20.0 * scale).round() as i32
        );
        assert_eq!(
            geometry.search.icon_viewbox.height,
            (20.0 * scale).round() as i32
        );
        assert_eq!(geometry.search.icon_stroke_tenths, 18);
        assert_eq!(geometry.search.text_gap, (8.0 * scale).round() as i32);
        assert!(geometry.search.shortcut_rect.is_some());
        let focused = PlainSurfaceLayout::compute(LayoutInput {
            focused: true,
            ..input
        })
        .expect("focused Plain Surface DPI");
        assert!(
            focused.search.shortcut_rect.is_none(),
            "⌘K must hide on focus"
        );
    }
}

#[test]
fn each_real_scene_contains_exactly_the_eighteen_semantic_primitives() {
    for scene in Scene::ALL {
        let mut counts = BTreeMap::<&'static str, usize>::new();
        collect_kinds(&scene.snapshot().root, &mut counts);
        assert_eq!(counts.len(), PRIMITIVES.len(), "scene {}", scene.name());
        for primitive in PRIMITIVES {
            assert!(
                counts.get(primitive).copied().unwrap_or_default() >= 1,
                "scene {} lacks {primitive}",
                scene.name()
            );
        }
    }
}

#[test]
fn list_rows_and_idle_status_follow_plain_surface_rules() {
    for scene in Scene::ALL {
        let snapshot = scene.snapshot();
        let list = find_list_component(&snapshot.root)
            .and_then(|component| match component {
                Component::List(list) => Some(list),
                _ => None,
            })
            .expect("generated snapshot has a list");
        assert!(list.selected_index < list.items.len());
        assert!(list.items.iter().all(|item| !item.contains(['\n', '\r'])));
        let rows = collect_components(&snapshot.root)
            .into_iter()
            .filter_map(|component| match component {
                Component::ListItem(row) => Some(row),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|row| !row.title.contains(['\n', '\r'])));
        assert!(
            rows.iter().any(|row| row.subtitle.is_some()),
            "selected rows expose secondary context"
        );
        let layout = PlainSurfaceLayout::compute(LayoutInput {
            row_count: list.items.len(),
            ..LayoutInput::default()
        })
        .expect("layout");
        let plan = compile_render_plan(&snapshot, &layout).expect("render plan");
        let idle_dot_count = plan.commands.iter().filter(|command| matches!(command, D2dDrawCommand::FillRect { rect, .. } if rect.width == 6 && rect.height == 6)).count();
        let expected_visible_status_dots = usize::from(matches!(scene, Scene::PermissionConfirm));
        assert_eq!(
            idle_dot_count, expected_visible_status_dots,
            "only pending/running states may paint a status dot"
        );
    }
}

#[test]
fn keyboard_hints_are_mode_local_and_have_no_navigation_conflicts() {
    for scene in Scene::ALL {
        let snapshot = scene.snapshot();
        assert_eq!(snapshot.keyboard.mode, scene.keyboard_mode());
        let hint = &snapshot.keyboard.hint;
        assert_eq!(hint.mode, scene.keyboard_mode());
        assert_unique_keys(hint);
        let keys = hint
            .entries
            .iter()
            .map(|entry| entry.key.as_str())
            .collect::<BTreeSet<_>>();
        match scene {
            Scene::List => assert_eq!(
                keys,
                BTreeSet::from(["↑/↓", "Enter", "→", "Shift+Enter", "Esc"])
            ),
            Scene::PopoverForm | Scene::PermissionConfirm => {
                assert_eq!(keys, BTreeSet::from(["Tab", "Enter", "Esc"]));
                assert!(!keys.contains("↑/↓"));
                assert!(!keys.contains("→"));
                assert!(!keys.contains("Shift+Enter"));
            }
        }
    }
}

#[test]
fn theme_tokens_meet_contrast_and_monochrome_restraint() {
    for theme in [PlainSurfaceTheme::light(), PlainSurfaceTheme::dark()] {
        assert!(contrast(theme.text, theme.surface) >= 7.0);
        assert!(contrast(theme.text_muted, theme.surface) >= 4.5);
        assert!(contrast(theme.accent, theme.surface) >= 3.0);
        assert!(contrast(theme.risk, theme.surface) >= 3.0);
        for neutral in [
            theme.surface,
            theme.surface_subtle,
            theme.text,
            theme.text_muted,
            theme.border,
        ] {
            assert!(
                channel_spread(neutral) <= 48,
                "neutral token is too chromatic: {neutral:?}"
            );
        }
    }
    let theme = &Scene::List.snapshot().capabilities.theme;
    for value in [
        &theme.colors.surface.value,
        &theme.colors.surface_subtle.value,
        &theme.colors.text.value,
        &theme.colors.text_muted.value,
        &theme.colors.border.value,
    ] {
        assert!(RgbColor::from_hex(value).is_some(), "invalid token {value}");
    }
}

#[test]
fn render_plan_has_icon_stroke_and_focus_visibility_contract() {
    let snapshot = Scene::List.snapshot();
    let unfocused = PlainSurfaceLayout::compute(LayoutInput {
        focused: false,
        ..LayoutInput::default()
    })
    .expect("layout");
    let focused = PlainSurfaceLayout::compute(LayoutInput {
        focused: true,
        ..LayoutInput::default()
    })
    .expect("layout");
    let unfocused_plan = compile_render_plan(&snapshot, &unfocused).expect("render plan");
    let focused_plan = compile_render_plan(&snapshot, &focused).expect("render plan");
    assert!(unfocused_plan.commands.iter().any(|command| matches!(command, D2dDrawCommand::DrawIcon { stroke_width, .. } if (*stroke_width - 1.8).abs() < f32::EPSILON)));
    let has_shortcut = |plan: &sparkflow_platform_windows::RenderPlan| {
        plan.commands
            .iter()
            .any(|command| matches!(command, D2dDrawCommand::DrawText { text, .. } if text == "⌘K"))
    };
    assert!(has_shortcut(&unfocused_plan));
    assert!(!has_shortcut(&focused_plan));
}

#[test]
fn deterministic_golden_snapshots_are_stable_and_structurally_complete() {
    for scene in Scene::ALL {
        let snapshot = scene.snapshot();
        let normalized = normalize(serde_json::to_value(&snapshot).expect("serialize snapshot"));
        let actual = format!(
            "{}\n",
            serde_json::to_string_pretty(&normalized).expect("pretty JSON")
        );
        let path = golden_path(scene);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            fs::write(&path, &actual).expect("write golden snapshot");
        }
        let expected = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("missing golden {} ({error}); run UPDATE_GOLDEN=1 cargo test -p sparkflow-golden-ui-suite", path.display()))
            .replace("\r\n", "\n");
        assert_eq!(expected, actual, "golden drift in {}", scene.name());
        let reparsed: Value = serde_json::from_str(&expected).expect("golden is valid JSON");
        assert_eq!(
            reparsed,
            normalized,
            "golden shape changed in {}",
            scene.name()
        );
        assert_structural_snapshot(&reparsed, scene);
    }
}

#[test]
fn voiceover_and_uia_accessibility_contracts_cover_interactive_nodes() {
    for scene in Scene::ALL {
        let snapshot = scene.snapshot();
        let uia = build_uia_tree(&snapshot);
        let mut uia_nodes = BTreeMap::new();
        flatten_uia(&uia.root, &mut uia_nodes);
        let interactive = collect_nodes(&snapshot.root)
            .into_iter()
            .filter(|node| is_interactive(&node.component))
            .collect::<Vec<_>>();
        assert!(!interactive.is_empty());
        let list_item_indices = collect_list_item_indices(&snapshot.root);
        let mut selected_rows = 0;
        for node in interactive {
            assert!(
                voiceover_role(&node.component).is_some(),
                "{} has no VoiceOver role",
                node.id
            );
            assert!(
                !node.accessibility_label.trim().is_empty(),
                "{} has no accessible name",
                node.id
            );
            let common = node
                .component
                .common()
                .expect("interactive primitive has common metadata");
            assert!(!common.accessibility_label.trim().is_empty());
            let state =
                accessibility_state(node, &snapshot, list_item_indices.get(&node.id).copied());
            assert!(state.expanded.is_some(), "{} lacks expanded state", node.id);
            assert!(
                state.value.is_some() || state.selected.is_some(),
                "{} lacks value/selected state",
                node.id
            );
            let uia_node = uia_nodes
                .get(node.id.as_str())
                .unwrap_or_else(|| panic!("UIA node {} missing", node.id));
            assert!(
                !uia_node.name.trim().is_empty(),
                "UIA name missing for {}",
                node.id
            );
            assert!(matches!(
                uia_node.control_type,
                UiaControlType::Edit
                    | UiaControlType::List
                    | UiaControlType::ListItem
                    | UiaControlType::Button
                    | UiaControlType::Group
            ));
            if matches!(node.component, Component::ListItem(_)) && state.selected == Some(true) {
                selected_rows += 1;
            }
        }
        assert_eq!(
            selected_rows,
            1,
            "scene {} must have exactly one selected list row",
            scene.name()
        );
        assert_focus_path(&uia.root, uia.focused_id.as_deref(), scene);
    }
}

#[derive(Debug)]
struct AccessibilityState {
    value: Option<String>,
    selected: Option<bool>,
    expanded: Option<bool>,
}

fn accessibility_state(
    node: &SemanticNode,
    snapshot: &UiStateSnapshot,
    list_item_index: Option<usize>,
) -> AccessibilityState {
    match &node.component {
        Component::SearchField(field) => AccessibilityState {
            value: Some(field.query.clone()),
            selected: None,
            expanded: Some(false),
        },
        Component::List(_) => AccessibilityState {
            value: Some(String::new()),
            selected: None,
            expanded: Some(false),
        },
        Component::ListItem(row) => AccessibilityState {
            value: row.subtitle.clone().or_else(|| Some(row.title.clone())),
            selected: Some(list_item_index == Some(snapshot.keyboard.selected_index)),
            expanded: Some(false),
        },
        Component::Button(button) => AccessibilityState {
            value: Some(button.label.clone()),
            selected: Some(false),
            expanded: Some(false),
        },
        Component::Form(form) => AccessibilityState {
            value: Some(form.title.clone()),
            selected: None,
            expanded: Some(true),
        },
        Component::Field(field) => AccessibilityState {
            value: Some(field.value.clone()),
            selected: None,
            expanded: Some(false),
        },
        _ => AccessibilityState {
            value: None,
            selected: Some(false),
            expanded: Some(false),
        },
    }
}

fn collect_list_item_indices(root: &SemanticNode) -> BTreeMap<String, usize> {
    let mut indices = BTreeMap::new();
    let mut next_index = 0;
    collect_list_item_indices_inner(root, &mut next_index, &mut indices);
    indices
}

fn collect_list_item_indices_inner(
    node: &SemanticNode,
    next_index: &mut usize,
    indices: &mut BTreeMap<String, usize>,
) {
    if matches!(node.component, Component::ListItem(_)) {
        indices.insert(node.id.clone(), *next_index);
        *next_index += 1;
    }
    for child in &node.children {
        collect_list_item_indices_inner(child, next_index, indices);
    }
}

fn is_interactive(component: &Component) -> bool {
    matches!(
        component,
        Component::SearchField(_)
            | Component::List(_)
            | Component::ListItem(_)
            | Component::Button(_)
            | Component::Form(_)
            | Component::Field(_)
    )
}

fn voiceover_role(component: &Component) -> Option<&'static str> {
    Some(match component {
        Component::SearchField(_) | Component::Field(_) => "text_field",
        Component::List(_) => "list",
        Component::ListItem(_) => "row",
        Component::Button(_) => "button",
        Component::Form(_) => "group",
        _ => return None,
    })
}

fn assert_focus_path(root: &UiaNode, focused_id: Option<&str>, scene: Scene) {
    let id = focused_id
        .or_else(|| {
            if matches!(scene, Scene::PopoverForm) {
                find_first_type(root, UiaControlType::Edit)
            } else {
                None
            }
        })
        .expect("each scene has a keyboard focus target");
    let mut path = Vec::new();
    assert!(
        find_path(root, id, &mut path),
        "focus target {id} is not reachable"
    );
    assert!(!path.is_empty());
}

fn find_first_type(node: &UiaNode, kind: UiaControlType) -> Option<&str> {
    if node.control_type == kind {
        return Some(node.automation_id.as_str());
    }
    node.children
        .iter()
        .find_map(|child| find_first_type(child, kind))
}

fn find_path(node: &UiaNode, id: &str, path: &mut Vec<String>) -> bool {
    path.push(node.automation_id.clone());
    if node.automation_id == id {
        return true;
    }
    if node.children.iter().any(|child| find_path(child, id, path)) {
        return true;
    }
    path.pop();
    false
}

fn flatten_uia<'a>(node: &'a UiaNode, out: &mut BTreeMap<&'a str, &'a UiaNode>) {
    out.insert(node.automation_id.as_str(), node);
    for child in &node.children {
        flatten_uia(child, out);
    }
}

fn collect_nodes(root: &SemanticNode) -> Vec<&SemanticNode> {
    let mut nodes = Vec::new();
    collect_nodes_inner(root, &mut nodes);
    nodes
}

fn collect_nodes_inner<'a>(node: &'a SemanticNode, out: &mut Vec<&'a SemanticNode>) {
    out.push(node);
    for child in &node.children {
        collect_nodes_inner(child, out);
    }
}

fn collect_components(root: &SemanticNode) -> Vec<&Component> {
    collect_nodes(root)
        .into_iter()
        .map(|node| &node.component)
        .collect()
}

fn find_list_component(root: &SemanticNode) -> Option<&Component> {
    if matches!(root.component, Component::List(_)) {
        return Some(&root.component);
    }
    root.children.iter().find_map(find_list_component)
}

fn collect_kinds(node: &SemanticNode, counts: &mut BTreeMap<&'static str, usize>) {
    *counts.entry(node.component.kind()).or_default() += 1;
    for child in &node.children {
        collect_kinds(child, counts);
    }
}

fn assert_unique_keys(hint: &KeyboardHint) {
    let mut keys = BTreeSet::new();
    for entry in &hint.entries {
        assert!(
            keys.insert(entry.key.as_str()),
            "duplicate key {}",
            entry.key
        );
        assert!(!entry.label.trim().is_empty());
    }
}

fn golden_path(scene: Scene) -> PathBuf {
    Path::new(GOLDEN_DIR).join(format!("{}.json", scene.name()))
}

fn normalize(value: Value) -> Value {
    match value {
        Value::Object(object) => {
            let sorted = object
                .into_iter()
                .map(|(key, value)| (key, normalize(value)))
                .collect::<BTreeMap<_, _>>();
            Value::Object(sorted.into_iter().collect::<Map<_, _>>())
        }
        Value::Array(array) => Value::Array(array.into_iter().map(normalize).collect()),
        value => value,
    }
}

fn assert_structural_snapshot(snapshot: &Value, scene: Scene) {
    assert_eq!(
        snapshot.get("protocol_version").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        snapshot.pointer("/keyboard/mode").and_then(Value::as_str),
        Some(match scene {
            Scene::List => "list",
            Scene::PopoverForm => "popover_form",
            Scene::PermissionConfirm => "permission_confirm",
        })
    );
    let root = snapshot.get("root").expect("root in golden");
    let mut kinds = BTreeSet::new();
    collect_json_kinds(root, &mut kinds);
    assert_eq!(
        kinds,
        PRIMITIVES.iter().map(|kind| (*kind).to_owned()).collect()
    );
}

fn collect_json_kinds(node: &Value, kinds: &mut BTreeSet<String>) {
    if let Some(kind) = node.pointer("/component/type").and_then(Value::as_str) {
        kinds.insert(kind.to_owned());
    }
    if let Some(children) = node.get("children").and_then(Value::as_array) {
        for child in children {
            collect_json_kinds(child, kinds);
        }
    }
}

fn contrast(foreground: RgbColor, background: RgbColor) -> f64 {
    let foreground = luminance(foreground);
    let background = luminance(background);
    let (lighter, darker) = if foreground > background {
        (foreground, background)
    } else {
        (background, foreground)
    };
    (lighter + 0.05) / (darker + 0.05)
}

fn luminance(color: RgbColor) -> f64 {
    fn channel(value: u8) -> f64 {
        let value = f64::from(value) / 255.0;
        if value <= 0.03928 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(color.red) + 0.7152 * channel(color.green) + 0.0722 * channel(color.blue)
}

fn channel_spread(color: RgbColor) -> u8 {
    let max = color.red.max(color.green).max(color.blue);
    let min = color.red.min(color.green).min(color.blue);
    max - min
}
