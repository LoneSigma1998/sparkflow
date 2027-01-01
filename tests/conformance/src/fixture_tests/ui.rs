use sparkflow_ui_protocol::{
    ColorToken, Component, Key, KeyboardAction, KeyboardHint, KeyboardMode, KeyboardState,
    ThemeTokens, UiCapabilities,
};
use std::collections::BTreeSet;

#[test]
fn ui_protocol_has_exactly_eighteen_semantic_primitives() {
    let kinds = Component::known_kinds();
    assert_eq!(kinds.len(), 18);
    let unique = kinds.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(unique.len(), kinds.len(), "primitive kinds must be unique");
    let capabilities = UiCapabilities::default();
    assert_eq!(
        capabilities.protocol_version,
        sparkflow_ui_protocol::UI_PROTOCOL_VERSION
    );
    assert_eq!(capabilities.supported_components.len(), 18);
    assert_eq!(
        capabilities
            .supported_components
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        unique
    );
}

#[test]
fn ui_theme_is_token_only_and_rejects_markup_or_freeform_colors() {
    assert!(ColorToken::try_new("#AABBCC").is_some());
    assert!(ColorToken::try_new("#AABBCCDD").is_some());
    for value in [
        "rgb(1,2,3)",
        "url(javascript:alert(1))",
        "<style>body{}",
        "var(--evil)",
    ] {
        assert!(
            ColorToken::try_new(value).is_none(),
            "non-token value accepted: {value}"
        );
    }
    let theme = ThemeTokens::default();
    let serialized = serde_json::to_value(&theme).expect("theme serialization");
    assert!(serialized.get("html").is_none());
    assert!(serialized.get("css").is_none());
    assert!(serialized.get("layout").is_none());
    let unknown = serde_json::from_value::<ThemeTokens>(serde_json::json!({
        "colors": serde_json::to_value(&theme.colors).unwrap(),
        "typography": serde_json::to_value(&theme.typography).unwrap(),
        "radii": serde_json::to_value(&theme.radii).unwrap(),
        "spacing": serde_json::to_value(&theme.spacing).unwrap(),
        "density": "comfortable",
        "css": "body { display: grid }"
    }));
    assert!(unknown.is_err(), "freeform CSS must fail closed");
}

#[test]
fn keyboard_hints_are_unique_within_each_of_three_modes() {
    for mode in [
        KeyboardMode::List,
        KeyboardMode::PopoverForm,
        KeyboardMode::PermissionConfirm,
    ] {
        let hint = KeyboardHint::for_mode(mode);
        assert_eq!(hint.mode, mode);
        let keys = hint
            .entries
            .iter()
            .map(|entry| entry.key.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(keys.len(), hint.entries.len(), "duplicate key in {mode:?}");
    }
    assert_eq!(
        KeyboardState::new(KeyboardMode::List, 2, 0)
            .reduce(Key::Enter)
            .action,
        KeyboardAction::Execute
    );
    assert_eq!(
        KeyboardState::popover_form(2).reduce(Key::Enter).action,
        KeyboardAction::SubmitForm
    );
    assert_eq!(
        KeyboardState::permission_confirm(2)
            .reduce(Key::Enter)
            .action,
        KeyboardAction::Confirm { decision_index: 0 }
    );
    assert_eq!(
        KeyboardState::permission_confirm(2)
            .reduce(Key::Tab)
            .state
            .decision_index,
        1
    );
}
