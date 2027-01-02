//! Safe macOS offline system dictionary bridge backed by
//! `CoreServices/DictionaryServices` (`DCSCopyTextDefinition`).
//!
//! Enforces strict UTF-8 validation, a 128-byte query length cap, a 4 KiB
//! UTF-8 output cap, RAII `CFRelease` ownership, `autoreleasepool` scoping,
//! and a bounded 64-entry LRU cache so repeated queries never hit cold disk
//! reads or leak CoreFoundation/Objective-C objects. Returns `None` on
//! non-macOS targets.

use std::collections::HashMap;

/// Maximum accepted query byte length for system dictionary lookups.
pub const MAX_DICTIONARY_WORD_BYTES: usize = 128;
/// Maximum returned definition byte length (4 KiB).
pub const MAX_DICTIONARY_RESULT_BYTES: usize = 4_096;
/// Bounded LRU cache capacity for offline system dictionary lookups.
pub const MAX_DICTIONARY_CACHE_ENTRIES: usize = 64;

#[derive(Debug, Clone)]
struct DictionaryCacheEntry {
    value: Option<String>,
    last_used: u64,
}

/// Strictly bounded LRU cache for dictionary lookup hits and misses.
#[derive(Debug, Clone)]
pub(crate) struct BoundedDictionaryCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<String, DictionaryCacheEntry>,
}

impl BoundedDictionaryCache {
    #[must_use]
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            tick: 0,
            entries: HashMap::with_capacity(cap.min(64)),
        }
    }

    pub(crate) fn get(&mut self, key: &str) -> Option<Option<String>> {
        let entry = self.entries.get_mut(key)?;
        self.tick = self.tick.saturating_add(1);
        entry.last_used = self.tick;
        Some(entry.value.clone())
    }

    pub(crate) fn insert(&mut self, key: String, value: Option<String>) {
        self.tick = self.tick.saturating_add(1);
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.value = value;
            existing.last_used = self.tick;
            return;
        }
        while self.entries.len() >= self.capacity {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            key,
            DictionaryCacheEntry {
                value,
                last_used: self.tick,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Sanitizes and validates a dictionary query word.
/// Rejects empty strings, strings exceeding [`MAX_DICTIONARY_WORD_BYTES`], and
/// any control or NUL characters.
#[must_use]
pub(crate) fn sanitize_dictionary_query(word: &str) -> Option<&str> {
    let trimmed = word.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DICTIONARY_WORD_BYTES {
        return None;
    }
    if trimmed.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return None;
    }
    Some(trimmed)
}

/// Normalizes and truncates a UTF-8 definition string to at most `max_bytes`,
/// preserving UTF-8 character boundaries and appending `…` when truncated.
#[must_use]
pub(crate) fn truncate_dictionary_output(
    raw: &str,
    max_bytes: usize,
    was_truncated: bool,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || max_bytes == 0 {
        return None;
    }
    if !was_truncated && trimmed.len() <= max_bytes {
        return Some(trimmed.to_owned());
    }
    const ELLIPSIS: &str = "…";
    let budget = max_bytes.saturating_sub(ELLIPSIS.len());
    let mut end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > budget {
            break;
        }
        end = next;
    }
    let mut out = trimmed[..end].trim_end().to_owned();
    if max_bytes >= ELLIPSIS.len() {
        out.push_str(ELLIPSIS);
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(target_os = "macos")]
fn dictionary_cache() -> &'static std::sync::Mutex<BoundedDictionaryCache> {
    use std::sync::{Mutex, OnceLock};

    static CACHE: OnceLock<Mutex<BoundedDictionaryCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BoundedDictionaryCache::new(MAX_DICTIONARY_CACHE_ENTRIES)))
}

#[cfg(target_os = "macos")]
fn lookup_system_dictionary_uncached(query: &str) -> Option<String> {
    use std::ffi::c_void;
    use std::ptr::null;

    use objc2::rc::autoreleasepool;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CFRange {
        location: isize,
        length: isize,
    }

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type DCSDictionaryRef = *const c_void;
    type CFStringEncoding = u32;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn DCSCopyTextDefinition(
            dictionary: DCSDictionaryRef,
            text_string: CFStringRef,
            range: CFRange,
        ) -> CFStringRef;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: CFStringEncoding,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetLength(the_string: CFStringRef) -> isize;
        fn CFStringGetBytes(
            the_string: CFStringRef,
            range: CFRange,
            encoding: CFStringEncoding,
            loss_byte: u8,
            is_external_representation: u8,
            buffer: *mut u8,
            max_buf_len: isize,
            used_buf_len: *mut isize,
        ) -> isize;
        fn CFRelease(cf: CFTypeRef);
    }

    struct CfOwned(CFTypeRef);

    impl CfOwned {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            (!ptr.is_null()).then_some(Self(ptr))
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CoreFoundation object created/copied
                // by `CFStringCreateWithBytes` or `DCSCopyTextDefinition`.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    autoreleasepool(|_| {
        let query_bytes = query.as_bytes();
        // SAFETY: `query_bytes` is valid UTF-8 with length <= 128 bytes.
        let cf_word = CfOwned::new(unsafe {
            CFStringCreateWithBytes(
                null(),
                query_bytes.as_ptr(),
                query_bytes.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        })?;

        // SAFETY: `cf_word.0` is a valid non-null CFStringRef.
        let word_utf16_len = unsafe { CFStringGetLength(cf_word.0) };
        if word_utf16_len <= 0 {
            return None;
        }

        let range = CFRange {
            location: 0,
            length: word_utf16_len,
        };
        // SAFETY: Passing NULL dictionary queries the user's default system dictionaries;
        // `range` is bounded by `CFStringGetLength(cf_word.0)`.
        let cf_def = CfOwned::new(unsafe { DCSCopyTextDefinition(null(), cf_word.0, range) })?;

        // SAFETY: `cf_def.0` is a valid non-null CFStringRef returned by DictionaryServices.
        let def_utf16_len = unsafe { CFStringGetLength(cf_def.0) };
        if def_utf16_len <= 0 {
            return None;
        }

        // Read at most `MAX_DICTIONARY_RESULT_BYTES` UTF-8 bytes directly without
        // allocating unbounded memory for giant dictionary entries.
        let mut buf = vec![0u8; MAX_DICTIONARY_RESULT_BYTES];
        let mut used_len: isize = 0;
        // SAFETY: `buf` has capacity `MAX_DICTIONARY_RESULT_BYTES` and `used_len` is valid.
        let converted_utf16 = unsafe {
            CFStringGetBytes(
                cf_def.0,
                CFRange {
                    location: 0,
                    length: def_utf16_len,
                },
                K_CF_STRING_ENCODING_UTF8,
                0,
                0,
                buf.as_mut_ptr(),
                buf.len() as isize,
                &mut used_len,
            )
        };
        if used_len <= 0 {
            return None;
        }
        let used = (used_len as usize).min(buf.len());
        let text = std::str::from_utf8(&buf[..used]).ok()?;
        let truncated = converted_utf16 < def_utf16_len;
        truncate_dictionary_output(text, MAX_DICTIONARY_RESULT_BYTES, truncated)
    })
}

/// Looks up `word` in the built-in offline macOS system dictionary via
/// `DCSCopyTextDefinition`, backed by a bounded 64-entry LRU cache and
/// wrapped in `objc2::rc::autoreleasepool`.
///
/// Returns `None` if `word` fails validation, no offline dictionary entry
/// exists, or when compiled on non-macOS targets.
#[cfg(target_os = "macos")]
#[must_use]
pub fn lookup_system_dictionary(word: &str) -> Option<String> {
    let query = sanitize_dictionary_query(word)?;
    if let Some(cached) = dictionary_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(query)
    {
        return cached;
    }
    let result = lookup_system_dictionary_uncached(query);
    dictionary_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(query.to_owned(), result.clone());
    result
}

/// Non-macOS fallback stub: always returns `None`.
#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn lookup_system_dictionary(word: &str) -> Option<String> {
    let _ = sanitize_dictionary_query(word)?;
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_query_enforces_utf8_control_and_128_byte_bounds() {
        assert_eq!(sanitize_dictionary_query(""), None);
        assert_eq!(sanitize_dictionary_query("   \t  "), None);
        assert_eq!(sanitize_dictionary_query("hello\0world"), None);
        assert_eq!(sanitize_dictionary_query("line\nbreak"), None);
        assert_eq!(sanitize_dictionary_query("  apple  "), Some("apple"));

        let exact_128 = "a".repeat(MAX_DICTIONARY_WORD_BYTES);
        assert_eq!(
            sanitize_dictionary_query(&exact_128),
            Some(exact_128.as_str())
        );

        let over_128 = "a".repeat(MAX_DICTIONARY_WORD_BYTES + 1);
        assert_eq!(sanitize_dictionary_query(&over_128), None);
        assert_eq!(lookup_system_dictionary(&over_128), None);
        assert_eq!(lookup_system_dictionary("bad\0word"), None);
    }

    #[test]
    fn truncate_output_respects_4kib_cap_and_cjk_char_boundaries() {
        let short =
            truncate_dictionary_output("  apple | noun  ", MAX_DICTIONARY_RESULT_BYTES, false)
                .expect("short string");
        assert_eq!(short, "apple | noun");

        let huge_ascii = "x".repeat(MAX_DICTIONARY_RESULT_BYTES + 500);
        let out_ascii = truncate_dictionary_output(&huge_ascii, MAX_DICTIONARY_RESULT_BYTES, false)
            .expect("truncated ascii");
        assert!(out_ascii.len() <= MAX_DICTIONARY_RESULT_BYTES);
        assert!(out_ascii.ends_with('…'));

        let huge_cjk = "词典释义".repeat(1_000);
        let out_cjk = truncate_dictionary_output(&huge_cjk, MAX_DICTIONARY_RESULT_BYTES, true)
            .expect("truncated cjk");
        assert!(out_cjk.len() <= MAX_DICTIONARY_RESULT_BYTES);
        assert!(out_cjk.ends_with('…'));
        assert!(std::str::from_utf8(out_cjk.as_bytes()).is_ok());
    }

    #[test]
    fn bounded_dictionary_cache_evicts_lru_and_caches_hits_and_misses() {
        let mut cache = BoundedDictionaryCache::new(3);
        cache.insert("apple".into(), Some("fruit".into()));
        cache.insert("missing".into(), None);
        cache.insert("pear".into(), Some("green fruit".into()));
        assert_eq!(cache.len(), 3);

        // Touch "apple" so "missing" becomes the LRU entry.
        assert_eq!(cache.get("apple"), Some(Some("fruit".into())));
        assert_eq!(cache.get("missing"), Some(None));
        // Touch "apple" again so "pear" becomes the oldest.
        assert_eq!(cache.get("apple"), Some(Some("fruit".into())));

        cache.insert("orange".into(), Some("citrus".into()));
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.get("pear"), None, "LRU entry must be evicted");
        assert_eq!(cache.get("orange"), Some(Some("citrus".into())));

        let mut cap64 = BoundedDictionaryCache::new(MAX_DICTIONARY_CACHE_ENTRIES);
        for idx in 0..100 {
            cap64.insert(format!("word-{idx}"), Some(format!("def-{idx}")));
        }
        assert_eq!(cap64.len(), MAX_DICTIONARY_CACHE_ENTRIES);
        assert_eq!(MAX_DICTIONARY_CACHE_ENTRIES, 64);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_system_dictionary_lookup_handles_common_word_and_nonsense_safely() {
        assert_eq!(
            lookup_system_dictionary("zzzzzz_nonexistent_sparkflow_token_999"),
            None
        );
        if let Some(definition) = lookup_system_dictionary("apple") {
            assert!(!definition.is_empty());
            assert!(definition.len() <= MAX_DICTIONARY_RESULT_BYTES);
            assert!(
                definition.to_ascii_lowercase().contains("apple")
                    || definition.contains("果")
                    || definition.contains("tree"),
                "unexpected dictionary definition for 'apple': {definition}"
            );
            // Second lookup hits the bounded LRU cache and returns the identical result.
            assert_eq!(lookup_system_dictionary("apple"), Some(definition));
        }
    }
}
