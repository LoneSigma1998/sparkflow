//! Bounded global snippet trigger buffering and placeholder expansion.
//!
//! Secure Input is checked before every key is touched. When it is active the
//! buffer is cleared and no key is retained, which covers password fields and
//! terminals running `sudo` even if the state changes while a stream is live.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const MAX_BUFFER_CHARS: usize = 64;
const MAX_SNIPPETS: usize = 1_024;
const MAX_TEMPLATE_BYTES: usize = 16 * 1024;
const MAX_EXPANSION_BYTES: usize = 64 * 1024;

/// Shared secure-input state. Production adapters can update this from the
/// platform event tap, while tests can toggle it deterministically.
#[derive(Clone, Debug)]
pub struct SecureInputGuard {
    secure: Arc<AtomicBool>,
    override_set: Arc<AtomicBool>,
}

/// Platform adapters can implement this trait when they obtain the state from
/// the native secure-input API. The guard itself implements it for tests and
/// for the helper's event-tap adapter.
pub trait SecureInputDetector: Send + Sync {
    fn is_secure_input_enabled(&self) -> bool;
}

impl Default for SecureInputGuard {
    fn default() -> Self {
        Self::new(false)
    }
}

impl SecureInputGuard {
    pub fn new(secure_input_enabled: bool) -> Self {
        Self {
            secure: Arc::new(AtomicBool::new(secure_input_enabled)),
            override_set: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Uses the native platform detector when available. Tests can call
    /// `set_secure_input` to install a deterministic override.
    #[must_use]
    pub fn native() -> Self {
        Self {
            secure: Arc::new(AtomicBool::new(false)),
            override_set: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_secure_input_enabled(&self) -> bool {
        self.is_enabled()
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        if self.override_set.load(Ordering::Acquire) {
            return self.secure.load(Ordering::Acquire);
        }
        crate::macos::secure_input_enabled()
    }

    pub fn set_secure_input(&self, enabled: bool) {
        self.secure.store(enabled, Ordering::Release);
        self.override_set.store(true, Ordering::Release);
    }

    pub fn pause(&self) {
        self.set_secure_input(true);
    }

    pub fn resume(&self) {
        self.set_secure_input(false);
    }

    pub fn clear_override(&self) {
        self.override_set.store(false, Ordering::Release);
    }

    pub fn is_active(&self) -> bool {
        self.is_secure_input_enabled()
    }
}

impl SecureInputDetector for SecureInputGuard {
    fn is_secure_input_enabled(&self) -> bool {
        self.is_enabled()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SnippetError {
    #[error("snippet trigger cannot be empty")]
    EmptyTrigger,
    #[error("snippet trigger exceeds {MAX_BUFFER_CHARS} characters")]
    TriggerTooLong,
    #[error("snippet template exceeds {MAX_TEMPLATE_BYTES} bytes")]
    TemplateTooLarge,
    #[error("too many snippets are registered")]
    TooManySnippets,
    #[error("expanded snippet exceeds {MAX_EXPANSION_BYTES} bytes")]
    ExpansionTooLarge,
}

/// Values used for the four supported dynamic placeholders.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlaceholderContext {
    pub date: String,
    pub time: String,
    pub clipboard: String,
    pub cursor: String,
}

impl PlaceholderContext {
    pub fn current() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let (date, time) = format_utc_date_time(now);
        Self {
            date,
            time,
            clipboard: String::new(),
            cursor: String::new(),
        }
    }

    pub fn with_clipboard(mut self, value: impl Into<String>) -> Self {
        self.clipboard = value.into();
        self
    }

    pub fn with_cursor(mut self, value: impl Into<String>) -> Self {
        self.cursor = value.into();
        self
    }
}

/// Expands only the placeholders owned by the helper. Unknown placeholders are
/// preserved literally so user-authored snippets remain forwards compatible.
pub fn expand_placeholders(
    template: &str,
    context: &PlaceholderContext,
) -> Result<String, SnippetError> {
    let mut output = String::with_capacity(template.len());
    let mut cursor = 0;
    while let Some(relative_open) = template[cursor..].find('{') {
        let open = cursor + relative_open;
        output.push_str(&template[cursor..open]);
        let after_open = open + 1;
        let Some(relative_close) = template[after_open..].find('}') else {
            output.push_str(&template[open..]);
            cursor = template.len();
            break;
        };
        let close = after_open + relative_close;
        if let Some(relative_nested) = template[after_open..close].find('{') {
            let nested = after_open + relative_nested;
            output.push_str(&template[open..nested]);
            if output.len() > MAX_EXPANSION_BYTES {
                return Err(SnippetError::ExpansionTooLarge);
            }
            cursor = nested;
            continue;
        }
        let name = &template[after_open..close];
        let replacement = match name {
            "date" => Some(context.date.as_str()),
            "time" => Some(context.time.as_str()),
            "clipboard" => Some(context.clipboard.as_str()),
            "cursor" => Some(context.cursor.as_str()),
            _ => None,
        };
        if let Some(value) = replacement {
            output.push_str(value);
        } else {
            output.push('{');
            output.push_str(name);
            output.push('}');
        }
        if output.len() > MAX_EXPANSION_BYTES {
            return Err(SnippetError::ExpansionTooLarge);
        }
        cursor = close + 1;
    }
    if cursor < template.len() {
        output.push_str(&template[cursor..]);
    }
    if output.len() > MAX_EXPANSION_BYTES {
        return Err(SnippetError::ExpansionTooLarge);
    }
    Ok(output)
}

/// A bounded trigger recognizer and snippet table.
#[derive(Clone, Debug)]
pub struct SnippetExpander {
    snippets: HashMap<String, String>,
    buffer: VecDeque<char>,
    secure_input: SecureInputGuard,
    context: PlaceholderContext,
}

/// Alias for integrations that expose the bounded recognizer as a buffer.
pub type SnippetBuffer = SnippetExpander;

impl Default for SnippetExpander {
    fn default() -> Self {
        Self::new()
    }
}

impl SnippetExpander {
    pub fn new() -> Self {
        Self::with_guard(SecureInputGuard::default())
    }

    pub fn with_guard(secure_input: SecureInputGuard) -> Self {
        Self {
            snippets: HashMap::new(),
            buffer: VecDeque::with_capacity(MAX_BUFFER_CHARS),
            secure_input,
            context: PlaceholderContext::current(),
        }
    }

    pub fn secure_input_guard(&self) -> SecureInputGuard {
        self.secure_input.clone()
    }

    pub fn register(
        &mut self,
        trigger: impl Into<String>,
        template: impl Into<String>,
    ) -> Result<(), SnippetError> {
        let trigger = trigger.into();
        let template = template.into();
        let trigger_chars = trigger.chars().count();
        if trigger_chars == 0 {
            return Err(SnippetError::EmptyTrigger);
        }
        if trigger_chars > MAX_BUFFER_CHARS {
            return Err(SnippetError::TriggerTooLong);
        }
        if template.len() > MAX_TEMPLATE_BYTES {
            return Err(SnippetError::TemplateTooLarge);
        }
        if !self.snippets.contains_key(&trigger) && self.snippets.len() >= MAX_SNIPPETS {
            return Err(SnippetError::TooManySnippets);
        }
        self.snippets.insert(trigger, template);
        Ok(())
    }

    pub fn add_snippet(
        &mut self,
        trigger: impl Into<String>,
        template: impl Into<String>,
    ) -> Result<(), SnippetError> {
        self.register(trigger, template)
    }

    pub fn register_snippet(
        &mut self,
        trigger: impl Into<String>,
        template: impl Into<String>,
    ) -> Result<(), SnippetError> {
        self.register(trigger, template)
    }

    pub fn unregister(&mut self, trigger: &str) -> bool {
        self.snippets.remove(trigger).is_some()
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    pub fn buffer_contents(&self) -> String {
        if self.secure_input.is_enabled() {
            String::new()
        } else {
            self.buffer.iter().collect()
        }
    }

    pub fn buffer_len(&self) -> usize {
        if self.secure_input.is_enabled() {
            0
        } else {
            self.buffer.len()
        }
    }

    pub fn set_secure_input(&self, enabled: bool) {
        self.secure_input.set_secure_input(enabled);
    }

    pub fn set_context(&mut self, context: PlaceholderContext) {
        self.context = context;
    }

    pub fn context(&self) -> &PlaceholderContext {
        &self.context
    }

    pub fn expand(
        &self,
        trigger: &str,
        context: &PlaceholderContext,
    ) -> Result<String, SnippetError> {
        let template = self
            .snippets
            .get(trigger)
            .ok_or(SnippetError::EmptyTrigger)?;
        expand_placeholders(template, context)
    }

    pub fn expand_registered(&self, trigger: &str) -> Result<String, SnippetError> {
        self.expand(trigger, &self.context)
    }

    /// Feeds one key and returns expanded text when a registered trigger is
    /// recognized. Secure Input causes the key to be discarded immediately.
    pub fn feed_key(&mut self, key: char) -> Option<String> {
        if self.secure_input.is_enabled() {
            self.buffer.clear();
            return None;
        }
        if matches!(key, '\r' | '\n' | '\t' | '\u{1b}') || ('\u{f700}'..='\u{f8ff}').contains(&key)
        {
            self.buffer.clear();
            return None;
        }
        if key == '\u{8}' || key == '\u{7f}' {
            self.buffer.pop_back();
            return None;
        }
        if key.is_control() {
            return None;
        }
        if self.buffer.len() == MAX_BUFFER_CHARS {
            self.buffer.pop_front();
        }
        self.buffer.push_back(key);
        let current: String = self.buffer.iter().collect();
        let trigger = self
            .snippets
            .keys()
            .filter(|candidate| current.ends_with(candidate.as_str()))
            .max_by_key(|candidate| candidate.chars().count())
            .cloned();
        let trigger = trigger?;
        let template = self.snippets.get(&trigger)?;
        let expanded = expand_placeholders(template, &self.context).ok()?;
        let trigger_len = trigger.chars().count();
        for _ in 0..trigger_len {
            self.buffer.pop_back();
        }
        Some(expanded)
    }

    pub fn feed_char(&mut self, key: char) -> Option<String> {
        self.feed_key(key)
    }

    pub fn process_key(&mut self, key: char) -> Option<String> {
        self.feed_key(key)
    }

    /// Clears recognition state after the active window changes.
    pub fn reset_for_window_change(&mut self) {
        self.buffer.clear();
    }
}

/// Converts a UNIX timestamp to stable UTC `YYYY-MM-DD` and `HH:MM:SS`
/// strings without adding a platform-specific date dependency.
fn format_utc_date_time(seconds: u64) -> (String, String) {
    let days = seconds / 86_400;
    let day_seconds = seconds % 86_400;
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;

    // Civil date conversion from days since 1970-01-01.
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    (
        format!("{year:04}-{month:02}-{day:02}"),
        format!("{hour:02}:{minute:02}:{second:02}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_all_supported_placeholders() {
        let context = PlaceholderContext {
            date: "2027-01-01".into(),
            time: "10:11:12".into(),
            clipboard: "clip".into(),
            cursor: "cursor".into(),
        };
        assert_eq!(
            expand_placeholders("{date} {time} {clipboard} {cursor}", &context).expect("expand"),
            "2027-01-01 10:11:12 clip cursor"
        );
    }

    #[test]
    fn trigger_expands_and_buffer_remains_bounded() {
        let mut expander = SnippetExpander::new();
        expander
            .register(":hi", "Hello {cursor}")
            .expect("register");
        expander.set_context(PlaceholderContext::default().with_cursor("there"));
        for key in "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".chars() {
            assert!(expander.feed_key(key).is_none());
        }
        assert_eq!(expander.buffer_contents().chars().count(), MAX_BUFFER_CHARS);
        assert_eq!(expander.feed_key(':'), None);
        assert_eq!(expander.feed_key('h'), None);
        assert_eq!(expander.feed_key('i'), Some("Hello there".into()));
        assert!(!expander.buffer_contents().ends_with(":hi"));
    }

    #[test]
    fn secure_input_drops_current_and_future_keystrokes() {
        let guard = SecureInputGuard::new(false);
        let mut expander = SnippetExpander::with_guard(guard.clone());
        expander.register(":secret", "value").expect("register");
        assert_eq!(expander.feed_key(':'), None);
        guard.pause();
        assert_eq!(expander.feed_key('s'), None);
        assert!(expander.buffer_contents().is_empty());
        guard.resume();
        assert_eq!(expander.feed_key(':'), None);
        assert_eq!(expander.feed_key('s'), None);
    }

    #[test]
    fn expansion_limit_rejects_large_output() {
        let context = PlaceholderContext {
            clipboard: "x".repeat(MAX_EXPANSION_BYTES + 1),
            ..PlaceholderContext::default()
        };
        assert_eq!(
            expand_placeholders("{clipboard}", &context),
            Err(SnippetError::ExpansionTooLarge)
        );
    }

    #[test]
    fn nested_outer_braces_preserve_and_expand_inner_placeholder() {
        let context = PlaceholderContext {
            date: "2027-01-01".into(),
            ..PlaceholderContext::default()
        };
        assert_eq!(
            expand_placeholders("if (ok) { \"{date}\" }", &context).expect("expand"),
            "if (ok) { \"2027-01-01\" }"
        );
    }

    #[test]
    fn line_and_navigation_boundaries_reset_buffer() {
        let mut expander = SnippetExpander::new();
        expander.register(":x", "expanded").expect("register");
        for boundary in ['\r', '\n', '\t', '\u{1b}', '\u{f700}'] {
            expander.feed_key('a');
            expander.feed_key(boundary);
            assert_eq!(expander.buffer_len(), 0);
        }
        expander.feed_key('a');
        expander.reset_for_window_change();
        assert_eq!(expander.buffer_len(), 0);
    }
}
