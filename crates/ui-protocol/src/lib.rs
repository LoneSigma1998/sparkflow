#![forbid(unsafe_code)]
#![doc = "Pure, deterministic semantic UI protocol types and reducers."]

mod reducer;
mod types;
mod validate;

pub use reducer::{
    DecisionButton, Key, KeyboardAction, KeyboardHint, KeyboardHintEntry, KeyboardMode,
    KeyboardReducer, KeyboardState, Transition,
};
pub use types::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, ColorToken, ColorTokens, Component,
    Density, ExecutionEvent, ExecutionEventKind, Field, FieldType, FontWeight, Form,
    KeyboardHintPrimitive, List, ListItem, MediaPreview, Metric, Notice, NoticeTone,
    PrimitiveCommon, Progress, RadiusTokens, Resource, ResourceList, RiskBadge, RiskLevel,
    SearchField, SemanticNode, SpacingTokens, StatusDot, StatusState, Stream, ThemeTokens, Trend,
    TypographyTokens, UiCapabilities, UiIntent, UiIntentKind, UiStateSnapshot, UnknownComponent,
};
pub use validate::{
    UiLimits, UiSafetyValidator, ValidationError, normalize_tree, validate_snapshot,
    validate_theme, validate_tree,
};

/// Current wire version for the semantic UI protocol.
pub const UI_PROTOCOL_VERSION: u16 = 1;

/// Compatibility aliases for callers that use the protocol vocabulary directly.
pub type SemanticPrimitive = Component;
pub type UiComponent = Component;
pub type SafetyLimits = UiLimits;

/// A monotonic intent receiver. Older or duplicate intents are dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentSequencer {
    latest_sequence: u64,
}

impl Default for IntentSequencer {
    fn default() -> Self {
        Self::new()
    }
}

impl IntentSequencer {
    #[must_use]
    pub const fn new() -> Self {
        Self { latest_sequence: 0 }
    }

    #[must_use]
    pub const fn latest_sequence(self) -> u64 {
        self.latest_sequence
    }

    /// Accepts an intent only when its sequence is strictly newer.
    pub fn accept(&mut self, intent: &UiIntent) -> bool {
        if intent.sequence <= self.latest_sequence {
            return false;
        }
        self.latest_sequence = intent.sequence;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_intents_are_dropped() {
        let mut sequencer = IntentSequencer::new();
        let fresh = UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: "wf".into(),
            },
        );
        let old = UiIntent::new(1, UiIntentKind::Dismiss);
        assert!(sequencer.accept(&fresh));
        assert!(!sequencer.accept(&old));
        assert!(!sequencer.accept(&fresh));
        assert_eq!(sequencer.latest_sequence(), 2);
    }

    #[test]
    fn semantic_nodes_round_trip() {
        let node = SemanticNode::new(
            "search",
            "Search workflows",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("search", "Search workflows"),
                placeholder: "Find a workflow".into(),
                query: "".into(),
                shortcut: Some("Cmd+K".into()),
            }),
        );
        let json = serde_json::to_string(&node).expect("node serializes");
        let decoded: SemanticNode = serde_json::from_str(&json).expect("node deserializes");
        assert_eq!(decoded.id, "search");
        assert!(validate_tree(&decoded, &UiLimits::default()).is_ok());
    }

    #[test]
    fn unknown_component_gets_accessible_fallback() {
        let unknown = UnknownComponent::new("vendor_widget", "Unavailable component");
        let fallback = unknown.into_fallback("fallback");
        assert_eq!(fallback.accessibility_label, "Unavailable component");
        assert!(matches!(fallback.component, Component::Notice(_)));
    }

    #[test]
    fn unknown_wire_component_deserializes_to_fallback_marker() {
        let node: SemanticNode = serde_json::from_str(
            r#"{"id":"vendor","accessibility_label":"Vendor widget","component":{"type":"vendor_widget","value":{}}}"#,
        )
        .expect("unknown component is tolerated");
        let normalized = normalize_tree(node);
        assert!(matches!(normalized.component, Component::Notice(_)));
        assert_eq!(normalized.accessibility_label, "Vendor widget");
    }

    #[test]
    fn protocol_conformance_and_golden_vectors_are_loaded() {
        let valid: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/conformance/valid.json"
        ))
        .expect("valid UI conformance vector parses");
        let golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/golden/ui-v1.json"
        ))
        .expect("UI golden parses");
        assert_eq!(valid["schema_version"].as_u64(), Some(1));
        assert_eq!(golden["schema_version"].as_u64(), Some(1));
        assert!(valid["root"]["accessibility_label"].is_string());
        assert!(golden["root"]["accessibility_label"].is_string());

        let invalid: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/conformance/invalid.json"
        ))
        .expect("invalid UI conformance vector parses");
        assert!(invalid["root"]["accessibility_label"].is_null());

        let unknown: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/conformance/unknown-field.json"
        ))
        .expect("unknown-field UI vector parses");
        assert!(unknown["root"]["html"].is_string());

        let oversized: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/conformance/oversized.json"
        ))
        .expect("oversized UI vector parses");
        assert!(oversized["root"]["children"].as_array().map_or(0, Vec::len) > 100);
    }

    #[test]
    fn keyboard_modes_have_distinct_semantics() {
        let list = KeyboardState::new(KeyboardMode::List, 3, 2);
        assert_eq!(list.reduce(Key::Enter).action, KeyboardAction::Execute);

        let confirm = KeyboardState::permission_confirm(2);
        assert_eq!(confirm.reduce(Key::Tab).state.decision_index, 1);
        assert_eq!(confirm.reduce(Key::Enter).action, KeyboardAction::Confirm);
        assert_eq!(confirm.reduce(Key::Escape).action, KeyboardAction::Reject);

        let mut reducer = KeyboardReducer::new(list);
        assert_eq!(
            reducer.dispatch(Key::Down),
            KeyboardAction::MoveSelection { from: 2, to: 0 }
        );
        assert_eq!(reducer.state().selected_index, 0);
    }

    #[test]
    fn color_tokens_are_bounded() {
        assert!(ColorToken::try_new("#AABBCC").is_some());
        assert!(ColorToken::try_new("rgb(1,2,3)").is_none());
        let mut theme = ThemeTokens::default();
        theme.colors.accent = ColorToken::new("url(javascript:)");
        assert!(matches!(
            validate_theme(&theme),
            Err(ValidationError::InvalidColorToken { .. })
        ));
    }

    #[test]
    fn safety_validator_normalizes_unknown_nodes() {
        let unknown = SemanticNode::new(
            "vendor",
            "Vendor widget",
            Component::Unknown(UnknownComponent::new("vendor_widget", "Unavailable")),
        );
        let validator = UiSafetyValidator::default();
        let normalized = validator
            .normalize_and_validate(unknown)
            .expect("fallback validates");
        assert!(matches!(normalized.component, Component::Notice(_)));
    }
}
