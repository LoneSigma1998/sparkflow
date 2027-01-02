//! Bounded global snippet trigger buffering and placeholder expansion.
//!
//! Secure Input is checked before every key is touched. When it is active the
//! buffer is cleared and no key is retained, which covers password fields and
//! terminals running `sudo` even if the state changes while a stream is live.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const MAX_BUFFER_CHARS: usize = 64;
const MAX_SNIPPETS: usize = 1_024;
const MAX_TEMPLATE_BYTES: usize = 16 * 1024;
pub const MAX_EXPANSION_BYTES: usize = 64 * 1024;
pub const MAX_SNIPPETS_FILE_BYTES: usize = 1024 * 1024;

/// Shared secure-input state. Production adapters can update this from the
/// platform event tap, while tests can toggle it deterministically.
#[derive(Clone, Debug)]
pub struct SecureInputGuard {
    secure: Arc<AtomicBool>,
    override_set: Arc<AtomicBool>,
    secure_epoch: Arc<AtomicU64>,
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
            secure_epoch: Arc::new(AtomicU64::new(u64::from(secure_input_enabled))),
        }
    }

    /// Uses the native platform detector when available. Tests can call
    /// `set_secure_input` to install a deterministic override.
    #[must_use]
    pub fn native() -> Self {
        Self {
            secure: Arc::new(AtomicBool::new(false)),
            override_set: Arc::new(AtomicBool::new(false)),
            secure_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    #[must_use]
    pub fn secure_epoch(&self) -> u64 {
        self.secure_epoch.load(Ordering::Acquire)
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
        if enabled {
            self.secure_epoch.fetch_add(1, Ordering::AcqRel);
        }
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
    #[error("snippets file is a symlink and was rejected")]
    SymlinkRejected,
    #[error("snippets file exceeds {MAX_SNIPPETS_FILE_BYTES} bytes")]
    FileTooLarge,
    #[error("failed to read snippets file: {0}")]
    Io(String),
    #[error("invalid snippets JSON: {0}")]
    InvalidJson(String),
}

/// Detailed result of a triggered snippet expansion including backspace and cursor positioning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetExpansion {
    pub trigger: String,
    pub text: String,
    /// Number of character deletions needed to remove the typed trigger before inserting `text`.
    pub backspace_count: usize,
    /// Character index (0-based Unicode scalar offset) where the caret should land inside `text`.
    pub cursor_offset: usize,
    /// Number of Left-Arrow key presses from the end of `text` to reach `cursor_offset`.
    pub cursor_back_steps: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnippetFileEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    trigger: Option<String>,
    #[serde(default)]
    keyword: Option<String>,
    #[serde(default)]
    group: Option<String>,
    template: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    auto_expand: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnippetFileWrapper {
    #[serde(default)]
    schema_version: Option<u32>,
    snippets: Vec<SnippetFileEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SnippetFilePayload {
    List(Vec<SnippetFileEntry>),
    Wrapped(SnippetFileWrapper),
    Map(HashMap<String, String>),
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

/// Expands placeholders and computes `(expanded_text, cursor_offset_chars, cursor_back_steps)`.
///
/// Unknown placeholders are preserved literally so user-authored snippets remain forwards compatible.
pub fn expand_placeholders_detailed(
    template: &str,
    context: &PlaceholderContext,
) -> Result<(String, usize, usize), SnippetError> {
    let mut output = String::with_capacity(template.len());
    let mut cursor_char_offset: Option<usize> = None;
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
            "cursor" => {
                cursor_char_offset.get_or_insert_with(|| output.chars().count());
                Some(context.cursor.as_str())
            }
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
    let total_chars = output.chars().count();
    let resolved_offset = cursor_char_offset.unwrap_or(total_chars).min(total_chars);
    let back_steps = total_chars.saturating_sub(resolved_offset);
    Ok((output, resolved_offset, back_steps))
}

/// Expands only the placeholders owned by the helper. Unknown placeholders are
/// preserved literally so user-authored snippets remain forwards compatible.
pub fn expand_placeholders(
    template: &str,
    context: &PlaceholderContext,
) -> Result<String, SnippetError> {
    expand_placeholders_detailed(template, context).map(|(text, _, _)| text)
}

/// A bounded trigger recognizer and snippet table.
#[derive(Clone, Debug)]
pub struct SnippetExpander {
    snippets: HashMap<String, String>,
    buffer: VecDeque<char>,
    secure_input: SecureInputGuard,
    last_secure_epoch: u64,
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
        let last_secure_epoch = secure_input.secure_epoch();
        Self {
            snippets: HashMap::new(),
            buffer: VecDeque::with_capacity(MAX_BUFFER_CHARS),
            secure_input,
            last_secure_epoch,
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

    #[must_use]
    pub fn snippet_count(&self) -> usize {
        self.snippets.len()
    }

    /// Loads user-defined snippets from a bounded JSON string.
    ///
    /// Accepts:
    /// - A JSON array of snippet objects (`[{"trigger": ":sig", "template": "..."}]` or `keyword`)
    /// - A wrapped object (`{"snippets": [...]}`)
    /// - A trigger-to-template object (`{":sig": "Best,\n{cursor}"}`)
    pub fn load_from_json_str(&mut self, raw: &str) -> Result<usize, SnippetError> {
        if raw.len() > MAX_SNIPPETS_FILE_BYTES {
            return Err(SnippetError::FileTooLarge);
        }
        let payload: SnippetFilePayload = serde_json::from_str(raw)
            .map_err(|error| SnippetError::InvalidJson(error.to_string()))?;
        let mut loaded = 0usize;
        match payload {
            SnippetFilePayload::List(entries) => {
                loaded += self.register_entries(entries)?;
            }
            SnippetFilePayload::Wrapped(wrapper) => {
                let _ = wrapper.schema_version;
                loaded += self.register_entries(wrapper.snippets)?;
            }
            SnippetFilePayload::Map(map) => {
                let mut pairs: Vec<(String, String)> = map.into_iter().collect();
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                for (trigger, template) in pairs {
                    self.register(trigger, template)?;
                    loaded += 1;
                }
            }
        }
        Ok(loaded)
    }

    fn register_entries(&mut self, entries: Vec<SnippetFileEntry>) -> Result<usize, SnippetError> {
        let mut loaded = 0usize;
        for entry in entries {
            let _ = (&entry.id, &entry.group);
            if entry.enabled == Some(false) || entry.auto_expand == Some(false) {
                continue;
            }
            let trigger = entry.trigger.or(entry.keyword).ok_or_else(|| {
                SnippetError::InvalidJson("snippet entry missing trigger/keyword".into())
            })?;
            self.register(trigger, entry.template)?;
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Loads snippets from a regular JSON file with strict symlink and size checks.
    pub fn load_from_file(&mut self, path: &Path) -> Result<usize, SnippetError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|error| SnippetError::Io(format!("{}: {error}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(SnippetError::SymlinkRejected);
        }
        if !meta.is_file() {
            return Err(SnippetError::Io(format!(
                "{}: expected a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_SNIPPETS_FILE_BYTES as u64 {
            return Err(SnippetError::FileTooLarge);
        }
        let file = fs::File::open(path)
            .map_err(|error| SnippetError::Io(format!("{}: {error}", path.display())))?;
        let mut buf = Vec::new();
        file.take((MAX_SNIPPETS_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|error| SnippetError::Io(format!("{}: {error}", path.display())))?;
        if buf.len() > MAX_SNIPPETS_FILE_BYTES {
            return Err(SnippetError::FileTooLarge);
        }
        let text = String::from_utf8(buf)
            .map_err(|error| SnippetError::InvalidJson(format!("non-UTF-8 file: {error}")))?;
        self.load_from_json_str(&text)
    }

    /// Loads `<data_dir>/snippets.json` when present; returns `Ok(0)` when absent.
    pub fn load_from_data_dir(&mut self, data_dir: &Path) -> Result<usize, SnippetError> {
        let candidate = data_dir.join("snippets.json");
        match fs::symlink_metadata(&candidate) {
            Ok(_) => self.load_from_file(&candidate),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(SnippetError::Io(format!(
                "{}: {error}",
                candidate.display()
            ))),
        }
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
        self.last_secure_epoch = self.secure_input.secure_epoch();
    }

    pub fn buffer_contents(&self) -> String {
        if self.secure_input.is_enabled()
            || self.secure_input.secure_epoch() != self.last_secure_epoch
        {
            String::new()
        } else {
            self.buffer.iter().collect()
        }
    }

    pub fn buffer_len(&self) -> usize {
        if self.secure_input.is_enabled()
            || self.secure_input.secure_epoch() != self.last_secure_epoch
        {
            0
        } else {
            self.buffer.len()
        }
    }

    pub fn set_secure_input(&mut self, enabled: bool) {
        self.secure_input.set_secure_input(enabled);
        if enabled {
            self.buffer.clear();
            self.last_secure_epoch = self.secure_input.secure_epoch();
        }
    }

    pub fn set_context(&mut self, context: PlaceholderContext) {
        self.context = context;
    }

    pub fn context(&self) -> &PlaceholderContext {
        &self.context
    }

    pub fn expand_detailed(
        &self,
        trigger: &str,
        context: &PlaceholderContext,
    ) -> Result<SnippetExpansion, SnippetError> {
        let template = self
            .snippets
            .get(trigger)
            .ok_or(SnippetError::EmptyTrigger)?;
        let (text, cursor_offset, cursor_back_steps) =
            expand_placeholders_detailed(template, context)?;
        Ok(SnippetExpansion {
            trigger: trigger.to_owned(),
            text,
            backspace_count: trigger.chars().count(),
            cursor_offset,
            cursor_back_steps,
        })
    }

    pub fn expand(
        &self,
        trigger: &str,
        context: &PlaceholderContext,
    ) -> Result<String, SnippetError> {
        self.expand_detailed(trigger, context)
            .map(|expansion| expansion.text)
    }

    pub fn expand_registered(&self, trigger: &str) -> Result<String, SnippetError> {
        self.expand(trigger, &self.context)
    }

    /// Feeds one key and returns detailed expansion info (text, backspace count, cursor offset)
    /// when a registered trigger is recognized. Secure Input causes the key to be discarded immediately.
    pub fn feed_key_detailed(&mut self, key: char) -> Option<SnippetExpansion> {
        let epoch = self.secure_input.secure_epoch();
        if self.secure_input.is_enabled() {
            self.buffer.clear();
            self.last_secure_epoch = epoch;
            return None;
        }
        if epoch != self.last_secure_epoch {
            self.buffer.clear();
            self.last_secure_epoch = epoch;
        }
        if key == '\u{8}' || key == '\u{7f}' {
            self.buffer.pop_back();
            return None;
        }
        if ('\u{00}'..='\u{1f}').contains(&key)
            || ('\u{f700}'..='\u{f8ff}').contains(&key)
            || key.is_control()
        {
            self.buffer.clear();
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
        let expansion = self.expand_detailed(&trigger, &self.context).ok()?;
        let trigger_len = expansion.backspace_count;
        for _ in 0..trigger_len {
            self.buffer.pop_back();
        }
        Some(expansion)
    }

    /// Feeds one key and returns expanded text when a registered trigger is
    /// recognized. Secure Input causes the key to be discarded immediately.
    pub fn feed_key(&mut self, key: char) -> Option<String> {
        self.feed_key_detailed(key).map(|expansion| expansion.text)
    }

    pub fn feed_char(&mut self, key: char) -> Option<String> {
        self.feed_key(key)
    }

    pub fn process_key(&mut self, key: char) -> Option<String> {
        self.feed_key(key)
    }

    /// Clears recognition state after the active window changes.
    pub fn reset_for_window_change(&mut self) {
        self.clear();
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

    #[test]
    fn detailed_expansion_computes_exact_backspace_and_cursor_back_steps() {
        let mut expander = SnippetExpander::new();
        expander.set_context(PlaceholderContext {
            date: "2027-01-02".into(),
            time: "08:00:00".into(),
            clipboard: "clip".into(),
            cursor: String::new(),
        });
        expander
            .register(":sig", "Best,\n{cursor}\n-- {date}")
            .expect("register");
        let mut expansion = None;
        for ch in ":sig".chars() {
            expansion = expander.feed_key_detailed(ch);
        }
        let expansion = expansion.expect("expanded");
        assert_eq!(expansion.trigger, ":sig");
        assert_eq!(expansion.backspace_count, 4);
        assert_eq!(expansion.text, "Best,\n\n-- 2027-01-02");
        assert_eq!(expansion.cursor_offset, 6);
        assert_eq!(expansion.cursor_back_steps, 14);
    }

    #[test]
    fn loads_snippets_from_array_wrapped_and_map_json_and_rejects_unknown_fields() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("snippets.json");
        std::fs::write(
            &file,
            r#"{
              "schema_version": 1,
              "snippets": [
                {"id": "s1", "keyword": ":hi", "group": "work", "template": "Hello {cursor}!"},
                {"trigger": ":off", "template": "disabled", "enabled": false}
              ]
            }"#,
        )
        .expect("write snippets");

        let mut expander = SnippetExpander::new();
        assert_eq!(expander.load_from_data_dir(tmp.path()).expect("load"), 1);
        assert_eq!(expander.snippet_count(), 1);
        let detail = expander
            .expand_detailed(":hi", &PlaceholderContext::default())
            .expect("expand");
        assert_eq!(detail.text, "Hello !");
        assert_eq!(detail.backspace_count, 3);
        assert_eq!(detail.cursor_offset, 6);
        assert_eq!(detail.cursor_back_steps, 1);

        // Simple map format works too
        assert_eq!(
            expander
                .load_from_json_str(r#"{":dt": "{date}"}"#)
                .expect("load map"),
            1
        );
        assert_eq!(expander.snippet_count(), 2);

        // Unknown fields on structured entries fail closed
        assert!(
            expander
                .load_from_json_str(r#"[{"trigger":":bad","template":"x","rogue":1}]"#)
                .is_err()
        );

        // Absent snippets.json in data_dir is Ok(0)
        let empty_dir = tempfile::tempdir().expect("empty dir");
        assert_eq!(
            expander
                .load_from_data_dir(empty_dir.path())
                .expect("missing ok"),
            0
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_from_file_rejects_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("real.json");
        let link = tmp.path().join("link.json");
        std::fs::write(&target, r#"{":a":"b"}"#).expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let mut expander = SnippetExpander::new();
        assert_eq!(
            expander.load_from_file(&link),
            Err(SnippetError::SymlinkRejected)
        );
    }

    #[test]
    fn set_secure_input_true_clears_buffer_and_prevents_cross_password_trigger() {
        let mut expander = SnippetExpander::new();
        expander.register(":sig", "Best regards").expect("register");
        assert_eq!(expander.feed_key(':'), None);
        assert_eq!(expander.feed_key('s'), None);
        assert_eq!(expander.buffer_contents(), ":s");

        // Entering a password field clears the buffer immediately even if no keys arrive during Secure Input.
        expander.set_secure_input(true);
        assert!(expander.buffer_contents().is_empty());
        assert_eq!(expander.buffer_len(), 0);

        // Exiting the password field must not allow ":s" + "ig" to concatenate and trigger.
        expander.set_secure_input(false);
        assert!(expander.buffer_contents().is_empty());
        assert_eq!(expander.feed_key('i'), None);
        assert_eq!(expander.feed_key('g'), None);
        assert_eq!(expander.buffer_contents(), "ig");
    }

    #[test]
    fn shared_guard_pause_resume_without_keys_discards_pre_password_buffer() {
        let guard = SecureInputGuard::new(false);
        let mut expander = SnippetExpander::with_guard(guard.clone());
        expander.register(":sig", "Best regards").expect("register");
        assert_eq!(expander.feed_key(':'), None);
        assert_eq!(expander.feed_key('s'), None);

        guard.pause();
        guard.resume();
        assert!(expander.buffer_contents().is_empty());
        assert_eq!(expander.buffer_len(), 0);
        assert_eq!(expander.feed_key('i'), None);
        assert_eq!(expander.feed_key('g'), None);
        assert_eq!(expander.buffer_contents(), "ig");
    }

    #[test]
    fn ascii_control_keys_clear_buffer_while_backspace_pops_one_char() {
        let mut expander = SnippetExpander::new();
        expander.register(":sig", "Best regards").expect("register");

        // Every ASCII control byte in 0x00..=0x1F except BS (0x08) must clear the buffer.
        for byte in 0x00u8..=0x1fu8 {
            if byte == 0x08 {
                continue;
            }
            expander.clear();
            assert_eq!(expander.feed_key(':'), None);
            assert_eq!(expander.feed_key('s'), None);
            assert_eq!(expander.feed_key(byte as char), None);
            assert_eq!(
                expander.buffer_len(),
                0,
                "control key 0x{byte:02x} must clear buffer"
            );
            assert_eq!(expander.feed_key('i'), None);
            assert_eq!(expander.feed_key('g'), None);
        }

        // Explicit backspace (BS 0x08 and DEL 0x7F) only pops the previous character.
        for bs in ['\u{8}', '\u{7f}'] {
            expander.clear();
            assert_eq!(expander.feed_key(':'), None);
            assert_eq!(expander.feed_key('s'), None);
            assert_eq!(expander.feed_key('x'), None);
            assert_eq!(expander.feed_key(bs), None);
            assert_eq!(expander.buffer_contents(), ":s");
            assert_eq!(expander.feed_key('i'), None);
            assert_eq!(expander.feed_key('g'), Some("Best regards".into()));
        }
    }
}
