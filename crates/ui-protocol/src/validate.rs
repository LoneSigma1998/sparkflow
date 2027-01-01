use crate::types::{ColorToken, Component, SemanticNode, ThemeTokens, UiStateSnapshot};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiLimits {
    pub max_nodes: usize,
    pub max_text_bytes: usize,
    pub max_depth: usize,
    pub max_image_pixels: u64,
    pub max_stream_events: usize,
}

impl Default for UiLimits {
    fn default() -> Self {
        Self {
            max_nodes: 1_024,
            max_text_bytes: 256 * 1024,
            max_depth: 32,
            max_image_pixels: 20_000_000,
            max_stream_events: 4_096,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    NodeLimitExceeded { limit: usize },
    TextLimitExceeded { limit: usize },
    DepthLimitExceeded { limit: usize },
    ImagePixelsExceeded { limit: u64 },
    MissingAccessibilityLabel { node_id: String },
    EmptyNodeId,
    UnknownComponent { node_id: String, kind: String },
    InvalidColorToken { value: String },
    InvalidProgress { node_id: String },
    InvalidMedia { node_id: String },
    StreamLimitExceeded { limit: usize },
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NodeLimitExceeded { limit } => {
                write!(formatter, "UI node limit exceeded ({limit})")
            }
            Self::TextLimitExceeded { limit } => {
                write!(formatter, "UI text byte limit exceeded ({limit})")
            }
            Self::DepthLimitExceeded { limit } => {
                write!(formatter, "UI nesting depth exceeded ({limit})")
            }
            Self::ImagePixelsExceeded { limit } => {
                write!(formatter, "UI image pixel limit exceeded ({limit})")
            }
            Self::MissingAccessibilityLabel { node_id } => {
                write!(formatter, "missing accessibility label for {node_id}")
            }
            Self::EmptyNodeId => formatter.write_str("UI node id cannot be empty"),
            Self::UnknownComponent { node_id, kind } => {
                write!(formatter, "unknown component {kind} at {node_id}")
            }
            Self::InvalidColorToken { value } => write!(formatter, "invalid color token {value}"),
            Self::InvalidProgress { node_id } => write!(formatter, "invalid progress at {node_id}"),
            Self::InvalidMedia { node_id } => write!(formatter, "invalid media at {node_id}"),
            Self::StreamLimitExceeded { limit } => {
                write!(formatter, "stream event limit exceeded ({limit})")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

/// Validates a semantic tree against hard resource and accessibility limits.
pub fn validate_tree(root: &SemanticNode, limits: &UiLimits) -> Result<(), ValidationError> {
    let mut state = VisitState::default();
    visit(root, 1, limits, &mut state)
}

/// Validates all UI state limits, including the root semantic tree.
pub fn validate_snapshot(
    snapshot: &UiStateSnapshot,
    limits: &UiLimits,
) -> Result<(), ValidationError> {
    validate_theme(&snapshot.capabilities.theme)?;
    validate_tree(&snapshot.root, limits)
}

/// Validates that every color token is a bounded hexadecimal color.
pub fn validate_theme(theme: &ThemeTokens) -> Result<(), ValidationError> {
    let colors = [
        &theme.colors.surface,
        &theme.colors.surface_subtle,
        &theme.colors.text,
        &theme.colors.text_muted,
        &theme.colors.accent,
        &theme.colors.risk,
        &theme.colors.success,
        &theme.colors.border,
    ];
    for color in colors {
        validate_color(color)?;
    }
    Ok(())
}

fn validate_color(color: &ColorToken) -> Result<(), ValidationError> {
    if color.is_valid() {
        Ok(())
    } else {
        Err(ValidationError::InvalidColorToken {
            value: color.value.clone(),
        })
    }
}

/// Replaces every unknown component with an accessible warning notice.
pub fn normalize_tree(mut root: SemanticNode) -> SemanticNode {
    normalize_node(&mut root);
    root
}

fn normalize_node(node: &mut SemanticNode) {
    if let Component::Unknown(unknown) = &node.component {
        let mut unknown = unknown.clone();
        if unknown.fallback_label == "Unsupported component"
            && !node.accessibility_label.trim().is_empty()
        {
            unknown.fallback_label = node.accessibility_label.clone();
        }
        let fallback = unknown.into_fallback(node.id.clone());
        node.accessibility_label = fallback.accessibility_label;
        node.component = fallback.component;
        node.children.clear();
    }
    for child in &mut node.children {
        normalize_node(child);
    }
}

#[derive(Default)]
struct VisitState {
    nodes: usize,
    text_bytes: usize,
}

fn visit(
    node: &SemanticNode,
    depth: usize,
    limits: &UiLimits,
    state: &mut VisitState,
) -> Result<(), ValidationError> {
    if depth > limits.max_depth {
        return Err(ValidationError::DepthLimitExceeded {
            limit: limits.max_depth,
        });
    }
    state.nodes += 1;
    if state.nodes > limits.max_nodes {
        return Err(ValidationError::NodeLimitExceeded {
            limit: limits.max_nodes,
        });
    }
    if node.id.trim().is_empty() {
        return Err(ValidationError::EmptyNodeId);
    }
    if node.accessibility_label.trim().is_empty() {
        return Err(ValidationError::MissingAccessibilityLabel {
            node_id: node.id.clone(),
        });
    }
    state.text_bytes = state.text_bytes.saturating_add(node.id.len());
    state.text_bytes = state
        .text_bytes
        .saturating_add(node.accessibility_label.len());
    if state.text_bytes > limits.max_text_bytes {
        return Err(ValidationError::TextLimitExceeded {
            limit: limits.max_text_bytes,
        });
    }
    if let Some(common) = node.component.common() {
        add_text(&common.id, limits, state)?;
        add_text(&common.accessibility_label, limits, state)?;
        if let Some(description) = &common.description {
            add_text(description, limits, state)?;
        }
    }
    validate_component(node, limits, state)?;
    for child in &node.children {
        visit(child, depth + 1, limits, state)?;
    }
    Ok(())
}

fn add_text(value: &str, limits: &UiLimits, state: &mut VisitState) -> Result<(), ValidationError> {
    state.text_bytes = state.text_bytes.saturating_add(value.len());
    if state.text_bytes > limits.max_text_bytes {
        Err(ValidationError::TextLimitExceeded {
            limit: limits.max_text_bytes,
        })
    } else {
        Ok(())
    }
}

fn validate_component(
    node: &SemanticNode,
    limits: &UiLimits,
    state: &mut VisitState,
) -> Result<(), ValidationError> {
    match &node.component {
        Component::SearchField(value) => {
            add_text(&value.placeholder, limits, state)?;
            add_text(&value.query, limits, state)?;
            if let Some(shortcut) = &value.shortcut {
                add_text(shortcut, limits, state)?;
            }
        }
        Component::List(value) => {
            if value.selected_index >= value.items.len().max(1) {
                return Err(ValidationError::InvalidProgress {
                    node_id: node.id.clone(),
                });
            }
            for item in &value.items {
                add_text(item, limits, state)?;
            }
            add_text(&value.empty_label, limits, state)?;
        }
        Component::ListItem(value) => {
            add_text(&value.title, limits, state)?;
            if let Some(subtitle) = &value.subtitle {
                add_text(subtitle, limits, state)?;
            }
            if let Some(status) = &value.status {
                add_text(status, limits, state)?;
            }
        }
        Component::StatusDot(value) => add_text(&value.common.accessibility_label, limits, state)?,
        Component::ActionCard(value) => {
            add_text(&value.title, limits, state)?;
            add_text(&value.summary, limits, state)?;
        }
        Component::CodeBlock(value) => {
            add_text(&value.language, limits, state)?;
            add_text(&value.code, limits, state)?;
        }
        Component::ResourceList(value) => {
            for resource in &value.resources {
                add_text(&resource.name, limits, state)?;
                add_text(&resource.kind, limits, state)?;
                add_text(&resource.scope, limits, state)?;
            }
        }
        Component::RiskBadge(value) => add_text(&value.text, limits, state)?,
        Component::Button(value) => {
            add_text(&value.label, limits, state)?;
            add_text(&value.action, limits, state)?;
        }
        Component::KeyboardHint(value) => {
            add_text(&value.key, limits, state)?;
            add_text(&value.label, limits, state)?;
        }
        Component::Metric(value) => {
            add_text(&value.label, limits, state)?;
            add_text(&value.value, limits, state)?;
            if let Some(unit) = &value.unit {
                add_text(unit, limits, state)?;
            }
        }
        Component::MediaPreview(value) => {
            add_text(&value.source, limits, state)?;
            add_text(&value.alt_text, limits, state)?;
            if value.width == 0 || value.height == 0 {
                return Err(ValidationError::InvalidMedia {
                    node_id: node.id.clone(),
                });
            }
            let pixels = u64::from(value.width).saturating_mul(u64::from(value.height));
            if pixels > limits.max_image_pixels {
                return Err(ValidationError::ImagePixelsExceeded {
                    limit: limits.max_image_pixels,
                });
            }
            if !valid_media_uri(&value.source) || !valid_mime(&value.mime_type) {
                return Err(ValidationError::InvalidMedia {
                    node_id: node.id.clone(),
                });
            }
        }
        Component::Chip(value) => add_text(&value.text, limits, state)?,
        Component::Form(value) => {
            add_text(&value.title, limits, state)?;
            add_text(&value.submit_label, limits, state)?;
            for field in &value.field_ids {
                add_text(field, limits, state)?;
            }
        }
        Component::Field(value) => {
            add_text(&value.name, limits, state)?;
            add_text(&value.label, limits, state)?;
            add_text(&value.value, limits, state)?;
        }
        Component::Progress(value) => {
            add_text(&value.label, limits, state)?;
            if !value.indeterminate
                && (!value.value.is_finite() || !(0.0..=1.0).contains(&value.value))
            {
                return Err(ValidationError::InvalidProgress {
                    node_id: node.id.clone(),
                });
            }
            if let Some(action) = &value.cancel_action {
                add_text(action, limits, state)?;
            }
        }
        Component::Stream(value) => {
            add_text(&value.label, limits, state)?;
            if value.lines.len() > limits.max_stream_events {
                return Err(ValidationError::StreamLimitExceeded {
                    limit: limits.max_stream_events,
                });
            }
            for line in &value.lines {
                add_text(line, limits, state)?;
            }
        }
        Component::Notice(value) => {
            add_text(&value.title, limits, state)?;
            add_text(&value.body, limits, state)?;
        }
        Component::Unknown(value) => {
            return Err(ValidationError::UnknownComponent {
                node_id: node.id.clone(),
                kind: value.kind.clone(),
            });
        }
    }
    Ok(())
}

fn valid_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    )
}

fn valid_media_uri(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.contains('\0')
    {
        return false;
    }
    lower.starts_with("data:image/") || lower.starts_with("file:") || lower.starts_with("asset:")
}

/// Reusable safety circuit breaker for untrusted semantic UI payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UiSafetyValidator {
    pub limits: UiLimits,
}

impl UiSafetyValidator {
    #[must_use]
    pub const fn new(limits: UiLimits) -> Self {
        Self { limits }
    }

    pub fn validate(&self, root: &SemanticNode) -> Result<(), ValidationError> {
        validate_tree(root, &self.limits)
    }

    pub fn normalize_and_validate(
        &self,
        root: SemanticNode,
    ) -> Result<SemanticNode, ValidationError> {
        let normalized = normalize_tree(root);
        self.validate(&normalized)?;
        Ok(normalized)
    }
}
