use sparkflow_core_ai_authoring::{CrossPlatformRewriter, TargetPlatform};
use sparkflow_core_ir::{NodeKind, parse_workflow};
use sparkflow_platform_macos::PanelLayout;
use sparkflow_platform_windows::{
    ClipboardFormat, ClipboardMonitorPolicy, DpiScale, FileSearchPolicy, ImeCompositionState,
    ImeKey, LayoutInput, PlainSurfaceLayout,
};
use sparkflow_ui_protocol::Component;

#[test]
fn platform_capability_contracts_share_ui_primitive_surface() {
    assert!(PanelLayout::plain_surface().is_valid());
    for percent in [100, 150, 200] {
        let scale = DpiScale::from_percent(percent).expect("supported DPI");
        let logical = 38;
        assert!(
            scale
                .physical_to_logical(scale.logical_to_physical(logical))
                .abs_diff(logical)
                <= 1
        );
    }
    let mut ime = ImeCompositionState::new();
    ime.start();
    assert!(!ime.should_forward_key(ImeKey::Return));
    assert!(!ime.should_forward_key(ImeKey::ProcessKey));
    ime.end();
    assert!(ime.should_forward_key(ImeKey::Return));

    let geometry = PlainSurfaceLayout::compute(LayoutInput::default()).expect("Windows layout");
    assert_eq!(geometry.primitives.len(), Component::known_kinds().len());
    for kind in Component::known_kinds() {
        assert!(
            geometry
                .primitives
                .values()
                .any(|primitive| primitive.kind == kind),
            "Windows fallback omitted semantic primitive {kind}"
        );
    }
    assert!(FileSearchPolicy::default().read_only);
    let sensitive = ClipboardMonitorPolicy::for_format(ClipboardFormat::AuthenticationToken);
    assert!(sensitive.exclude_from_monitor_processing);
    assert!(!sensitive.can_include_in_history);
    assert!(!sensitive.allow_format);
}

#[test]
fn cross_platform_rewrite_changes_only_ast_values_and_preserves_comments_and_node_kinds() {
    let workflow = r#"
schema_version = 1
id = "wf.platform"
name = "Platform rewrite"
# preserve this author comment

[[nodes]]
id = "start"
kind = "start"

[[nodes]]
id = "open"
kind = "command"
effect = "reversible"
config = { command = "open", path = "$HOME/Documents" }

[[nodes]]
id = "done"
kind = "end"

[[edges]]
from = "start"
to = "open"

[[edges]]
from = "open"
to = "done"
"#;
    let before = parse_workflow(workflow).expect("source workflow parses");
    let result = CrossPlatformRewriter::new()
        .rewrite_workflow(workflow, TargetPlatform::MacOs, TargetPlatform::Windows)
        .expect("cross-platform rewrite");
    assert!(
        result
            .workflow_toml
            .contains("# preserve this author comment")
    );
    assert!(result.workflow_toml.contains("start"));
    let after = parse_workflow(&result.workflow_toml).expect("rewritten workflow parses");
    let before_kinds = before
        .nodes
        .iter()
        .map(|node| node.kind)
        .collect::<Vec<_>>();
    let after_kinds = after.nodes.iter().map(|node| node.kind).collect::<Vec<_>>();
    assert_eq!(before_kinds, after_kinds);
    assert_eq!(before_kinds[1], NodeKind::Command);
    assert!(
        result
            .changes
            .iter()
            .any(|change| change.contains("open -> start"))
    );

    let reverse = CrossPlatformRewriter::new()
        .rewrite_workflow(
            &result.workflow_toml,
            TargetPlatform::Windows,
            TargetPlatform::MacOs,
        )
        .expect("reverse cross-platform rewrite");
    assert!(
        reverse
            .workflow_toml
            .contains("# preserve this author comment")
    );
    let round_trip = parse_workflow(&reverse.workflow_toml).expect("round-trip parses");
    assert_eq!(
        round_trip
            .nodes
            .iter()
            .map(|node| node.kind)
            .collect::<Vec<_>>(),
        before_kinds
    );
    assert!(
        reverse
            .changes
            .iter()
            .any(|change| change.contains("start -> open"))
    );
}
