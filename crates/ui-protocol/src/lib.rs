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
    SearchField, SelectOption, SemanticNode, SpacingTokens, StatusDot, StatusState, Stream,
    ThemeTokens, Trend, TypographyTokens, UiCapabilities, UiIntent, UiIntentKind, UiStateSnapshot,
    UnknownComponent,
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
        let valid: UiStateSnapshot = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/conformance/valid.json"
        ))
        .expect("valid UI conformance vector deserializes into production types");
        validate_snapshot(&valid, &UiLimits::default()).expect("valid vector validates");
        let golden: UiStateSnapshot = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/golden/ui-v1.json"
        ))
        .expect("UI golden deserializes into production types");
        validate_snapshot(&golden, &UiLimits::default()).expect("golden vector validates");
        assert_eq!(valid.protocol_version, 1);
        assert_eq!(golden.protocol_version, 1);

        let invalid = serde_json::from_str::<UiStateSnapshot>(include_str!(
            "../../../protocols/ui-schema/conformance/invalid.json"
        ));
        assert!(invalid.is_err());

        let unknown = serde_json::from_str::<UiStateSnapshot>(include_str!(
            "../../../protocols/ui-schema/conformance/unknown-field.json"
        ));
        assert!(unknown.is_err());

        let oversized: UiStateSnapshot = serde_json::from_str(include_str!(
            "../../../protocols/ui-schema/conformance/oversized.json"
        ))
        .expect("oversized vector deserializes before safety validation");
        let tight_limits = UiLimits {
            max_nodes: 100,
            ..UiLimits::default()
        };
        assert!(validate_snapshot(&oversized, &tight_limits).is_err());
    }

    #[test]
    fn keyboard_modes_have_distinct_semantics() {
        let list = KeyboardState::new(KeyboardMode::List, 3, 2);
        assert_eq!(list.reduce(Key::Enter).action, KeyboardAction::Execute);

        let confirm = KeyboardState::permission_confirm(2);
        assert_eq!(confirm.reduce(Key::Tab).state.decision_index, 1);
        assert_eq!(
            confirm.reduce(Key::Enter).action,
            KeyboardAction::Confirm { decision_index: 0 }
        );
        assert_eq!(
            confirm.reduce(Key::Escape).action,
            KeyboardAction::Reject { decision_index: 0 }
        );
        assert_eq!(confirm.reduce(Key::Enter).state.mode, KeyboardMode::List);

        let four_decisions = KeyboardState::permission_confirm(4);
        let second = four_decisions.reduce(Key::Tab).state;
        assert_eq!(
            second.reduce(Key::Enter).action,
            KeyboardAction::Confirm { decision_index: 1 }
        );
        let fourth = four_decisions
            .reduce(Key::Tab)
            .state
            .reduce(Key::Tab)
            .state
            .reduce(Key::Tab)
            .state;
        assert_eq!(
            fourth.reduce(Key::Enter).action,
            KeyboardAction::Reject { decision_index: 3 }
        );

        let rejected = confirm.reduce(Key::Tab).state.reduce(Key::Enter);
        assert_eq!(
            rejected.action,
            KeyboardAction::Reject { decision_index: 1 }
        );
        assert_eq!(rejected.state.mode, KeyboardMode::List);

        let form = KeyboardState::popover_form(3);
        assert_eq!(form.reduce(Key::Down).state.field_index, 1);
        assert_eq!(form.reduce(Key::Up).state.field_index, 2);
        assert_eq!(form.reduce(Key::Escape).action, KeyboardAction::Close);

        let search = KeyboardState::new(KeyboardMode::List, 1, 0).with_search_query("daily");
        let cleared = search.reduce(Key::Escape);
        assert_eq!(cleared.action, KeyboardAction::ClearSearch);
        assert!(cleared.state.search_query.is_empty());
        assert_eq!(cleared.state.mode, KeyboardMode::List);
        assert_eq!(
            search.reduce(Key::Tab).action,
            KeyboardAction::CompleteSearch
        );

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

    #[test]
    fn media_and_stream_limits_fail_closed() {
        let media = SemanticNode::new(
            "image",
            "Image",
            Component::MediaPreview(MediaPreview {
                common: PrimitiveCommon::new("image", "Image"),
                source: "https://evil.example/image.png".into(),
                alt_text: "Image".into(),
                width: 1,
                height: 1,
                mime_type: "image/png".into(),
            }),
        );
        assert!(matches!(
            validate_tree(&media, &UiLimits::default()),
            Err(ValidationError::InvalidMedia { .. })
        ));
        let mut zero_media = media.clone();
        if let Component::MediaPreview(value) = &mut zero_media.component {
            value.width = 0;
        }
        assert!(matches!(
            validate_tree(&zero_media, &UiLimits::default()),
            Err(ValidationError::InvalidMedia { .. })
        ));
        let stream = SemanticNode::new(
            "stream",
            "Stream",
            Component::Stream(Stream {
                common: PrimitiveCommon::new("stream", "Stream"),
                label: "Output".into(),
                lines: vec!["a".into(), "b".into()],
                done: false,
            }),
        );
        assert!(matches!(
            validate_tree(
                &stream,
                &UiLimits {
                    max_stream_events: 1,
                    ..UiLimits::default()
                }
            ),
            Err(ValidationError::StreamLimitExceeded { limit: 1 })
        ));
    }

    #[test]
    fn unknown_fallback_drops_untrusted_children() {
        let unknown = SemanticNode::new(
            "vendor",
            "Vendor widget",
            Component::Unknown(UnknownComponent::new("vendor_widget", "Unavailable")),
        )
        .with_children(vec![SemanticNode::new(
            "child",
            "Child",
            Component::Notice(Notice {
                common: PrimitiveCommon::new("child", "Child"),
                title: "Child".into(),
                body: "body".into(),
                tone: NoticeTone::Info,
            }),
        )]);
        let normalized = normalize_tree(unknown);
        assert!(normalized.children.is_empty());
    }
}
