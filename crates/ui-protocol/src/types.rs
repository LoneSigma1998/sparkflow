use crate::reducer::KeyboardState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A token-only theme. No CSS, HTML, selectors, or free-form layout values are representable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeTokens {
    pub colors: ColorTokens,
    pub typography: TypographyTokens,
    pub radii: RadiusTokens,
    pub spacing: SpacingTokens,
    pub density: Density,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColorTokens {
    pub surface: ColorToken,
    pub surface_subtle: ColorToken,
    pub text: ColorToken,
    pub text_muted: ColorToken,
    pub accent: ColorToken,
    pub risk: ColorToken,
    pub success: ColorToken,
    pub border: ColorToken,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColorToken {
    /// `#RRGGBB` or `#RRGGBBAA` only.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypographyTokens {
    pub family: String,
    pub body_size: u16,
    pub caption_size: u16,
    pub heading_size: u16,
    pub body_weight: FontWeight,
    pub heading_weight: FontWeight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FontWeight {
    Regular,
    Medium,
    Semibold,
    Bold,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RadiusTokens {
    pub window: u16,
    pub card: u16,
    pub control: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpacingTokens {
    pub x_small: u16,
    pub small: u16,
    pub medium: u16,
    pub large: u16,
    pub x_large: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Density {
    Compact,
    Comfortable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiCapabilities {
    pub protocol_version: u16,
    pub supported_components: Vec<String>,
    pub max_nodes: u32,
    pub max_text_bytes: u32,
    pub max_depth: u16,
    pub max_image_pixels: u64,
    pub supports_streaming: bool,
    pub supports_permission_confirmation: bool,
    pub theme: ThemeTokens,
}

impl Default for UiCapabilities {
    fn default() -> Self {
        Self {
            protocol_version: crate::UI_PROTOCOL_VERSION,
            supported_components: Component::known_kinds()
                .iter()
                .map(|kind| (*kind).to_owned())
                .collect(),
            max_nodes: 1_024,
            max_text_bytes: 256 * 1024,
            max_depth: 32,
            max_image_pixels: 20_000_000,
            supports_streaming: true,
            supports_permission_confirmation: true,
            theme: ThemeTokens::default(),
        }
    }
}

impl Default for ThemeTokens {
    fn default() -> Self {
        Self {
            colors: ColorTokens {
                surface: ColorToken::new("#FFFFFF"),
                surface_subtle: ColorToken::new("#F5F7FA"),
                text: ColorToken::new("#111827"),
                text_muted: ColorToken::new("#6B7280"),
                accent: ColorToken::new("#2563EB"),
                risk: ColorToken::new("#B91C1C"),
                success: ColorToken::new("#15803D"),
                border: ColorToken::new("#D1D5DB"),
            },
            typography: TypographyTokens {
                family: "system-ui".into(),
                body_size: 14,
                caption_size: 12,
                heading_size: 16,
                body_weight: FontWeight::Regular,
                heading_weight: FontWeight::Semibold,
            },
            radii: RadiusTokens {
                window: 12,
                card: 8,
                control: 6,
            },
            spacing: SpacingTokens {
                x_small: 4,
                small: 8,
                medium: 12,
                large: 16,
                x_large: 24,
            },
            density: Density::Comfortable,
        }
    }
}

impl ColorToken {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }

    #[must_use]
    pub fn try_new(value: impl Into<String>) -> Option<Self> {
        let token = Self::new(value);
        token.is_valid().then_some(token)
    }

    #[must_use]
    pub fn is_valid(&self) -> bool {
        let bytes = self.value.as_bytes();
        (bytes.len() == 7 || bytes.len() == 9)
            && bytes.first() == Some(&b'#')
            && bytes[1..].iter().all(u8::is_ascii_hexdigit)
    }
}

/// One semantic node in the UI tree. Every node carries an accessibility label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticNode {
    pub id: String,
    pub accessibility_label: String,
    pub component: Component,
    #[serde(default)]
    pub children: Vec<Self>,
}

impl SemanticNode {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        accessibility_label: impl Into<String>,
        component: Component,
    ) -> Self {
        Self {
            id: id.into(),
            accessibility_label: accessibility_label.into(),
            component,
            children: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_children(mut self, children: Vec<Self>) -> Self {
        self.children = children;
        self
    }
}

/// The fixed semantic primitive vocabulary. `Unknown` is retained only long enough to produce a safe fallback.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Component {
    SearchField(SearchField),
    List(List),
    ListItem(ListItem),
    StatusDot(StatusDot),
    ActionCard(ActionCard),
    CodeBlock(CodeBlock),
    ResourceList(ResourceList),
    RiskBadge(RiskBadge),
    Button(Button),
    KeyboardHint(KeyboardHintPrimitive),
    Metric(Metric),
    MediaPreview(MediaPreview),
    Chip(Chip),
    Form(Form),
    Field(Field),
    Progress(Progress),
    Stream(Stream),
    Notice(Notice),
    Unknown(UnknownComponent),
}

impl<'de> Deserialize<'de> for Component {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let known = matches!(
            kind,
            "search_field"
                | "list"
                | "list_item"
                | "status_dot"
                | "action_card"
                | "code_block"
                | "resource_list"
                | "risk_badge"
                | "button"
                | "keyboard_hint"
                | "metric"
                | "media_preview"
                | "chip"
                | "form"
                | "field"
                | "progress"
                | "stream"
                | "notice"
        );
        if !known {
            let fallback_label = value
                .get("accessibility_label")
                .and_then(Value::as_str)
                .or_else(|| {
                    value
                        .get("value")
                        .and_then(|inner| inner.get("fallback_label"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("Unsupported component")
                .to_owned();
            return Ok(Self::Unknown(UnknownComponent::new(kind, fallback_label)));
        }
        #[derive(Deserialize)]
        #[serde(tag = "type", content = "value", rename_all = "snake_case")]
        enum KnownComponent {
            SearchField(SearchField),
            List(List),
            ListItem(ListItem),
            StatusDot(StatusDot),
            ActionCard(ActionCard),
            CodeBlock(CodeBlock),
            ResourceList(ResourceList),
            RiskBadge(RiskBadge),
            Button(Button),
            KeyboardHint(KeyboardHintPrimitive),
            Metric(Metric),
            MediaPreview(MediaPreview),
            Chip(Chip),
            Form(Form),
            Field(Field),
            Progress(Progress),
            Stream(Stream),
            Notice(Notice),
        }
        let component =
            serde_json::from_value::<KnownComponent>(value).map_err(serde::de::Error::custom)?;
        Ok(match component {
            KnownComponent::SearchField(value) => Self::SearchField(value),
            KnownComponent::List(value) => Self::List(value),
            KnownComponent::ListItem(value) => Self::ListItem(value),
            KnownComponent::StatusDot(value) => Self::StatusDot(value),
            KnownComponent::ActionCard(value) => Self::ActionCard(value),
            KnownComponent::CodeBlock(value) => Self::CodeBlock(value),
            KnownComponent::ResourceList(value) => Self::ResourceList(value),
            KnownComponent::RiskBadge(value) => Self::RiskBadge(value),
            KnownComponent::Button(value) => Self::Button(value),
            KnownComponent::KeyboardHint(value) => Self::KeyboardHint(value),
            KnownComponent::Metric(value) => Self::Metric(value),
            KnownComponent::MediaPreview(value) => Self::MediaPreview(value),
            KnownComponent::Chip(value) => Self::Chip(value),
            KnownComponent::Form(value) => Self::Form(value),
            KnownComponent::Field(value) => Self::Field(value),
            KnownComponent::Progress(value) => Self::Progress(value),
            KnownComponent::Stream(value) => Self::Stream(value),
            KnownComponent::Notice(value) => Self::Notice(value),
        })
    }
}

impl Component {
    #[must_use]
    pub const fn known_kinds() -> [&'static str; 18] {
        [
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
        ]
    }

    #[must_use]
    pub fn common(&self) -> Option<&PrimitiveCommon> {
        match self {
            Self::SearchField(value) => Some(&value.common),
            Self::List(value) => Some(&value.common),
            Self::ListItem(value) => Some(&value.common),
            Self::StatusDot(value) => Some(&value.common),
            Self::ActionCard(value) => Some(&value.common),
            Self::CodeBlock(value) => Some(&value.common),
            Self::ResourceList(value) => Some(&value.common),
            Self::RiskBadge(value) => Some(&value.common),
            Self::Button(value) => Some(&value.common),
            Self::KeyboardHint(value) => Some(&value.common),
            Self::Metric(value) => Some(&value.common),
            Self::MediaPreview(value) => Some(&value.common),
            Self::Chip(value) => Some(&value.common),
            Self::Form(value) => Some(&value.common),
            Self::Field(value) => Some(&value.common),
            Self::Progress(value) => Some(&value.common),
            Self::Stream(value) => Some(&value.common),
            Self::Notice(value) => Some(&value.common),
            Self::Unknown(_) => None,
        }
    }

    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SearchField(_) => "search_field",
            Self::List(_) => "list",
            Self::ListItem(_) => "list_item",
            Self::StatusDot(_) => "status_dot",
            Self::ActionCard(_) => "action_card",
            Self::CodeBlock(_) => "code_block",
            Self::ResourceList(_) => "resource_list",
            Self::RiskBadge(_) => "risk_badge",
            Self::Button(_) => "button",
            Self::KeyboardHint(_) => "keyboard_hint",
            Self::Metric(_) => "metric",
            Self::MediaPreview(_) => "media_preview",
            Self::Chip(_) => "chip",
            Self::Form(_) => "form",
            Self::Field(_) => "field",
            Self::Progress(_) => "progress",
            Self::Stream(_) => "stream",
            Self::Notice(_) => "notice",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrimitiveCommon {
    pub id: String,
    pub accessibility_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl PrimitiveCommon {
    #[must_use]
    pub fn new(id: impl Into<String>, accessibility_label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            accessibility_label: accessibility_label.into(),
            description: None,
        }
    }

    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

macro_rules! common_struct {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            pub common: PrimitiveCommon,
            $(pub $field: $ty),*
        }
    };
}

common_struct!(SearchField { placeholder: String, query: String, shortcut: Option<String> });
common_struct!(List { items: Vec<String>, selected_index: usize, empty_label: String });
common_struct!(ListItem { title: String, subtitle: Option<String>, status: Option<String> });
common_struct!(StatusDot { state: StatusState });
common_struct!(ActionCard {
    title: String,
    summary: String,
    risk: RiskLevel
});
common_struct!(CodeBlock {
    language: String,
    code: String,
    line_numbers: bool
});
common_struct!(ResourceList { resources: Vec<Resource> });
common_struct!(RiskBadge {
    level: RiskLevel,
    text: String
});
common_struct!(Button {
    label: String,
    action: String,
    kind: ButtonKind,
    disabled: bool
});
common_struct!(KeyboardHintPrimitive {
    key: String,
    label: String
});
common_struct!(Metric { label: String, value: String, unit: Option<String>, trend: Option<Trend> });
common_struct!(MediaPreview {
    source: String,
    alt_text: String,
    width: u32,
    height: u32
});
common_struct!(Chip {
    text: String,
    tone: ChipTone,
    removable: bool
});
common_struct!(Form { title: String, field_ids: Vec<String>, submit_label: String });
common_struct!(Field {
    name: String,
    label: String,
    value: String,
    input_type: FieldType,
    required: bool
});
common_struct!(Progress {
    value: f32,
    label: String,
    indeterminate: bool
});
common_struct!(Stream { label: String, lines: Vec<String>, done: bool });
common_struct!(Notice {
    title: String,
    body: String,
    tone: NoticeTone
});

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    pub name: String,
    pub kind: String,
    pub scope: String,
    pub sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownComponent {
    pub kind: String,
    pub fallback_label: String,
}

impl UnknownComponent {
    #[must_use]
    pub fn new(kind: impl Into<String>, fallback_label: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            fallback_label: fallback_label.into(),
        }
    }

    #[must_use]
    pub fn into_fallback(self, id: impl Into<String>) -> SemanticNode {
        let label = if self.fallback_label.trim().is_empty() {
            "Unsupported component"
        } else {
            self.fallback_label.as_str()
        };
        let id = id.into();
        SemanticNode::new(
            id.clone(),
            label,
            Component::Notice(Notice {
                common: PrimitiveCommon::new(id, label),
                title: "Unsupported component".into(),
                body: format!("{} is unavailable in this client", self.kind),
                tone: NoticeTone::Warning,
            }),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusState {
    Idle,
    Pending,
    Running,
    Unread,
    Success,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    None,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonKind {
    Primary,
    Secondary,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trend {
    Up,
    Down,
    Flat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChipTone {
    Neutral,
    Accent,
    Risk,
    Success,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    Text,
    Secret,
    Number,
    Path,
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeTone {
    Info,
    Warning,
    Error,
    Success,
}

/// Complete immutable state consumed by a shell renderer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiStateSnapshot {
    pub protocol_version: u16,
    pub sequence: u64,
    pub keyboard: KeyboardState,
    pub capabilities: UiCapabilities,
    pub root: SemanticNode,
    #[serde(default)]
    pub execution: Option<ExecutionEvent>,
}

/// An input intent sent from a shell to Core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiIntent {
    pub sequence: u64,
    pub kind: UiIntentKind,
}

impl UiIntent {
    #[must_use]
    pub const fn new(sequence: u64, kind: UiIntentKind) -> Self {
        Self { sequence, kind }
    }

    #[must_use]
    pub const fn is_newer_than(&self, last_sequence: u64) -> bool {
        self.sequence > last_sequence
    }

    #[must_use]
    pub const fn is_stale(&self, last_sequence: u64) -> bool {
        self.sequence <= last_sequence
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum UiIntentKind {
    SearchChanged { query: String },
    Select { index: usize },
    Execute { workflow_id: String },
    OpenPopover { workflow_id: String },
    OpenStudio { workflow_id: String },
    KeyPress { key: String },
    PermissionDecision { allowed: bool },
    Dismiss,
    CancelExecution { execution_id: String },
}

/// Streaming execution events emitted by Core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionEvent {
    pub execution_id: String,
    pub sequence: u64,
    pub kind: ExecutionEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEventKind {
    Started,
    Progress,
    Output,
    Completed,
    Failed,
    Cancelled,
}
