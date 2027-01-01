use crate::reducer::KeyboardState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A token-only theme. No CSS, HTML, selectors, or free-form layout values are representable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeTokens {
    pub colors: ColorTokens,
    pub typography: TypographyTokens,
    pub radii: RadiusTokens,
    pub spacing: SpacingTokens,
    pub density: Density,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ColorToken {
    /// `#RRGGBB` or `#RRGGBBAA` only.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct RadiusTokens {
    pub window: u16,
    pub card: u16,
    pub control: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    Spacious,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiCapabilities {
    pub protocol_version: u16,
    pub supported_components: Vec<String>,
    pub max_nodes: u32,
    pub max_text_bytes: u32,
    pub max_depth: u16,
    pub max_image_pixels: u64,
    pub max_stream_events: u32,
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
            max_stream_events: 4_096,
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
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticNode {
    pub id: String,
    pub accessibility_label: String,
    pub component: Component,
    #[serde(default)]
    pub children: Vec<Self>,
}

impl<'de> Deserialize<'de> for SemanticNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let input =
            serde_json::from_value::<SemanticNodeInput>(value).map_err(serde::de::Error::custom)?;
        let component = match (input.component, input.kind, input.props) {
            (Some(component), None, None) => component,
            (None, Some(kind), Some(props)) => {
                schema_component(&input.id, &input.accessibility_label, &kind, props)
                    .map_err(serde::de::Error::custom)?
            }
            _ => {
                return Err(serde::de::Error::custom(
                    "semantic node must use component or type+props",
                ));
            }
        };
        Ok(Self {
            id: input.id,
            accessibility_label: input.accessibility_label,
            component,
            children: input.children,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SemanticNodeInput {
    id: String,
    accessibility_label: String,
    #[serde(default)]
    component: Option<Component>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    props: Option<Value>,
    #[serde(default)]
    children: Vec<SemanticNode>,
}

fn schema_component(id: &str, label: &str, kind: &str, props: Value) -> Result<Component, String> {
    let mut props = props
        .as_object()
        .cloned()
        .ok_or_else(|| "semantic props must be an object".to_owned())?;
    props.insert(
        "common".to_owned(),
        serde_json::json!({"id": id, "accessibility_label": label}),
    );
    match kind {
        "risk_badge" => {
            if !props.contains_key("text") {
                let text = props
                    .get("reason")
                    .cloned()
                    .unwrap_or_else(|| Value::String(label.to_owned()));
                props.insert("text".to_owned(), text);
            }
        }
        "button" => {
            props
                .entry("kind".to_owned())
                .or_insert_with(|| Value::String("primary".to_owned()));
            props
                .entry("disabled".to_owned())
                .or_insert(Value::Bool(false));
        }
        "keyboard_hint" => {
            let key = props
                .remove("keys")
                .and_then(|value| value.as_array().and_then(|keys| keys.first().cloned()))
                .unwrap_or_else(|| Value::String("Enter".to_owned()));
            props.insert("key".to_owned(), key);
            let label_value = props
                .remove("text")
                .unwrap_or_else(|| Value::String(label.to_owned()));
            props.insert("label".to_owned(), label_value);
        }
        "media_preview" => {
            if let Some(alt) = props.remove("alt") {
                props.insert("alt_text".to_owned(), alt);
            }
            props
                .entry("mime_type".to_owned())
                .or_insert_with(|| Value::String("image/png".to_owned()));
        }
        "progress" => {
            props
                .entry("indeterminate".to_owned())
                .or_insert_with(|| Value::Bool(false));
            props
                .entry("label".to_owned())
                .or_insert_with(|| Value::String(label.to_owned()));
            props
                .entry("cancel_action".to_owned())
                .or_insert(Value::Null);
        }
        "field" => {
            props
                .entry("options".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            props.entry("error".to_owned()).or_insert(Value::Null);
            props
                .entry("value".to_owned())
                .or_insert_with(|| Value::String(String::new()));
            props
                .entry("input_type".to_owned())
                .or_insert_with(|| Value::String("text".to_owned()));
            props
                .entry("required".to_owned())
                .or_insert(Value::Bool(false));
        }
        "search_field" => {
            props
                .entry("query".to_owned())
                .or_insert_with(|| Value::String(String::new()));
            props.entry("shortcut".to_owned()).or_insert(Value::Null);
        }
        "list" => {
            props.remove("selection_mode");
            props
                .entry("items".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            props
                .entry("selected_index".to_owned())
                .or_insert(Value::from(0));
            props
                .entry("empty_label".to_owned())
                .or_insert_with(|| Value::String("No results".to_owned()));
        }
        "list_item" => {
            props
                .entry("title".to_owned())
                .or_insert_with(|| Value::String(label.to_owned()));
            props.entry("subtitle".to_owned()).or_insert(Value::Null);
            props.entry("status".to_owned()).or_insert(Value::Null);
        }
        "action_card" => {
            props
                .entry("summary".to_owned())
                .or_insert_with(|| Value::String(String::new()));
            props
                .entry("risk".to_owned())
                .or_insert_with(|| Value::String("none".to_owned()));
        }
        "code_block" => {
            props
                .entry("line_numbers".to_owned())
                .or_insert(Value::Bool(false));
        }
        "metric" => {
            props.entry("unit".to_owned()).or_insert(Value::Null);
            props.entry("trend".to_owned()).or_insert(Value::Null);
        }
        "chip" => {
            props
                .entry("tone".to_owned())
                .or_insert_with(|| Value::String("neutral".to_owned()));
            props
                .entry("removable".to_owned())
                .or_insert(Value::Bool(false));
        }
        "form" => {
            props
                .entry("field_ids".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            props
                .entry("submit_label".to_owned())
                .or_insert_with(|| Value::String("Submit".to_owned()));
        }
        "stream" => {
            props
                .entry("lines".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            props.entry("done".to_owned()).or_insert(Value::Bool(false));
        }
        "notice" => {
            if let Some(message) = props.remove("message") {
                props.insert("body".to_owned(), message);
            }
            props
                .entry("body".to_owned())
                .or_insert_with(|| Value::String(String::new()));
            props
                .entry("title".to_owned())
                .or_insert_with(|| Value::String(label.to_owned()));
            props
                .entry("tone".to_owned())
                .or_insert_with(|| Value::String("info".to_owned()));
        }
        _ => return Ok(Component::Unknown(UnknownComponent::new(kind, label))),
    }
    let wire = serde_json::json!({"type": kind, "value": Value::Object(props)});
    serde_json::from_value(wire).map_err(|error| error.to_string())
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
        #[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
        #[serde(deny_unknown_fields)]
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
    height: u32,
    mime_type: String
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
    required: bool,
    options: Vec<SelectOption>,
    error: Option<String>
});
common_struct!(Progress {
    value: f32,
    label: String,
    indeterminate: bool,
    cancel_action: Option<String>
});
common_struct!(Stream { label: String, lines: Vec<String>, done: bool });
common_struct!(Notice {
    title: String,
    body: String,
    tone: NoticeTone
});

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub name: String,
    pub kind: String,
    pub scope: String,
    pub sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectOption {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    Select,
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
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UiStateSnapshot {
    pub protocol_version: u16,
    pub sequence: u64,
    pub keyboard: KeyboardState,
    pub capabilities: UiCapabilities,
    pub root: SemanticNode,
    #[serde(default)]
    pub execution: Option<ExecutionEvent>,
}

impl<'de> Deserialize<'de> for UiStateSnapshot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        if let Ok(snapshot) = serde_json::from_value::<InternalSnapshot>(value.clone()) {
            return Ok(snapshot.into());
        }
        let schema =
            serde_json::from_value::<SchemaSnapshot>(value).map_err(serde::de::Error::custom)?;
        let mut capabilities = UiCapabilities::default();
        capabilities.supported_components = schema.capabilities.unwrap_or_else(|| {
            Component::known_kinds()
                .iter()
                .map(|kind| (*kind).to_owned())
                .collect()
        });
        capabilities.max_nodes = schema.limits.max_nodes as u32;
        capabilities.max_text_bytes = schema.limits.max_text_bytes as u32;
        capabilities.max_depth = schema.limits.max_depth as u16;
        capabilities.max_image_pixels = schema.limits.max_image_pixels;
        capabilities.max_stream_events = schema.limits.max_stream_events.unwrap_or(4_096) as u32;
        capabilities.theme = schema.theme.into_theme();
        Ok(Self {
            protocol_version: schema.schema_version as u16,
            sequence: 0,
            keyboard: crate::reducer::KeyboardState::new(crate::reducer::KeyboardMode::List, 1, 0),
            capabilities,
            root: schema.root,
            execution: None,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InternalSnapshot {
    protocol_version: u16,
    sequence: u64,
    keyboard: KeyboardState,
    capabilities: UiCapabilities,
    root: SemanticNode,
    #[serde(default)]
    execution: Option<ExecutionEvent>,
}

impl From<InternalSnapshot> for UiStateSnapshot {
    fn from(value: InternalSnapshot) -> Self {
        Self {
            protocol_version: value.protocol_version,
            sequence: value.sequence,
            keyboard: value.keyboard,
            capabilities: value.capabilities,
            root: value.root,
            execution: value.execution,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaSnapshot {
    schema_version: u32,
    root: SemanticNode,
    theme: SchemaTheme,
    limits: SchemaLimits,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaLimits {
    max_nodes: usize,
    max_text_bytes: usize,
    max_depth: usize,
    max_image_pixels: u64,
    #[serde(default)]
    max_stream_events: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaTheme {
    colors: SchemaColors,
    typography: SchemaTypography,
    radii: SchemaRadii,
    spacing: SchemaSpacing,
    density: Density,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaColors {
    surface: String,
    text: String,
    accent: String,
    danger: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaTypography {
    family: String,
    size: u16,
    weight: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaRadii {
    window: u16,
    card: u16,
    control: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaSpacing {
    xs: u16,
    sm: u16,
    md: u16,
    lg: u16,
}

impl SchemaTheme {
    fn into_theme(self) -> ThemeTokens {
        let weight = match self.typography.weight {
            0..=400 => FontWeight::Regular,
            401..=500 => FontWeight::Medium,
            501..=700 => FontWeight::Semibold,
            _ => FontWeight::Bold,
        };
        ThemeTokens {
            colors: ColorTokens {
                surface: ColorToken::new(self.colors.surface),
                surface_subtle: ColorToken::new("#F5F7FA"),
                text: ColorToken::new(self.colors.text),
                text_muted: ColorToken::new("#6B7280"),
                accent: ColorToken::new(self.colors.accent),
                risk: ColorToken::new(self.colors.danger),
                success: ColorToken::new("#15803D"),
                border: ColorToken::new("#D1D5DB"),
            },
            typography: TypographyTokens {
                family: self.typography.family,
                body_size: self.typography.size,
                caption_size: self.typography.size.saturating_sub(2),
                heading_size: self.typography.size.saturating_add(2),
                body_weight: weight,
                heading_weight: weight,
            },
            radii: RadiusTokens {
                window: self.radii.window,
                card: self.radii.card,
                control: self.radii.control,
            },
            spacing: SpacingTokens {
                x_small: self.spacing.xs,
                small: self.spacing.sm,
                medium: self.spacing.md,
                large: self.spacing.lg,
                x_large: self.spacing.lg.saturating_add(self.spacing.md),
            },
            density: self.density,
        }
    }
}

/// An input intent sent from a shell to Core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
