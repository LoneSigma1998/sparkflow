//! Compile-time strippable diagnostic JSONL tracing (`#[cfg(feature = "diag-trace")]`).
//!
//! When built with default features (`diag-trace` OFF), every entry point in
//! this module compiles down to an `#[inline(always)]` no-op with zero binary
//! footprint, zero runtime branches, zero environment variable reads, and zero
//! file handles.
//!
//! When compiled with `--features diag-trace` and `SPARKFLOW_TRACE_FILE=<path>`
//! is set at runtime, structured JSONL events are appended to a regular,
//! non-symlink file capped at [`MAX_TRACE_FILE_BYTES`] (16 MiB).
//!
//! # Privacy Invariant
//! Raw search queries, clipboard contents, and user input text are NEVER
//! accepted or serialized by this module — only lengths (`query_len`,
//! `text_len`), event names, timings, window geometry, memory footprints,
//! hotkey specs, and frontmost bundle identifiers.

/// Environment variable selecting the JSONL output file when `diag-trace` is
/// compiled in.
pub const TRACE_FILE_ENV: &str = "SPARKFLOW_TRACE_FILE";

/// Hard per-file byte limit (16 MiB) preventing diagnostic traces from filling
/// the disk during long soak sessions.
pub const MAX_TRACE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Returns whether diagnostic tracing was compiled into this binary.
#[must_use]
#[inline(always)]
pub const fn is_compiled_in() -> bool {
    cfg!(feature = "diag-trace")
}

#[cfg(feature = "diag-trace")]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::path::{Component as PathComponent, Path};
    use std::sync::OnceLock;
    use std::sync::mpsc::{self, SyncSender};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::{Value, json};

    use crate::preview::{has_disallowed_symlink, is_blocked_special_path};

    use super::{MAX_TRACE_FILE_BYTES, TRACE_FILE_ENV};

    /// Bounded async queue depth between the UI thread and the background
    /// trace writer thread so UI emission is strictly non-blocking.
    const TRACE_QUEUE_CAPACITY: usize = 256;

    #[cfg(unix)]
    const fn unix_nofollow_nonblock_flags() -> i32 {
        #[cfg(target_os = "macos")]
        {
            const O_NONBLOCK: i32 = 0x0004;
            const O_NOFOLLOW: i32 = 0x0100;
            O_NONBLOCK | O_NOFOLLOW
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            const O_NONBLOCK: i32 = 0x0800;
            const O_NOFOLLOW: i32 = 0x20000;
            O_NONBLOCK | O_NOFOLLOW
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            const O_NONBLOCK: i32 = 0x0800;
            const O_NOFOLLOW: i32 = 0x10000;
            O_NONBLOCK | O_NOFOLLOW
        }
        #[cfg(not(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )))]
        {
            0
        }
    }

    /// Thread-safe, symlink-rejecting, byte-capped JSONL trace writer.
    pub struct TraceSink {
        file: File,
        bytes_written: u64,
        max_bytes: u64,
    }

    impl TraceSink {
        /// Opens `path` for appending if and only if it is not a symlink,
        /// has no disallowed parent symlinks or blocked roots (`/net`, `/dev`),
        /// and resolves to a regular file with `0o600` permissions.
        pub fn open(path: &Path) -> Result<Self, String> {
            Self::open_with_limit(path, MAX_TRACE_FILE_BYTES)
        }

        /// Opens `path` with an explicit byte cap (used in unit tests).
        pub fn open_with_limit(path: &Path, max_bytes: u64) -> Result<Self, String> {
            if path.as_os_str().is_empty() {
                return Err("trace path must not be empty".to_owned());
            }
            if path
                .components()
                .any(|component| matches!(component, PathComponent::ParentDir))
            {
                return Err("trace path must not contain parent traversal".to_owned());
            }
            if is_blocked_special_path(path) {
                return Err(
                    "refusing to write diagnostic trace under blocked special path".to_owned(),
                );
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && has_disallowed_symlink(parent)
            {
                return Err(
                    "refusing to write diagnostic trace under symlinked parent directory"
                        .to_owned(),
                );
            }
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err("refusing to write diagnostic trace to symlink".to_owned());
                    }
                    if !meta.file_type().is_file() {
                        return Err("trace target must be a regular file".to_owned());
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("could not inspect trace path: {err}")),
            }

            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let flags = unix_nofollow_nonblock_flags();
                if flags != 0 {
                    options.custom_flags(flags);
                }
                options.mode(0o600);
            }

            let file = options
                .open(path)
                .map_err(|err| format!("could not open trace file: {err}"))?;
            let meta = file
                .metadata()
                .map_err(|err| format!("could not stat opened trace file: {err}"))?;
            if !meta.file_type().is_file() {
                return Err("opened trace target is not a regular file".to_owned());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Enforce `fchmod(fd, 0o600)` even when appending to an existing file.
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|err| {
                        format!("could not enforce 0600 permissions on trace file: {err}")
                    })?;
            }

            Ok(Self {
                file,
                bytes_written: meta.len(),
                max_bytes,
            })
        }

        /// Appends one JSONL record if it fits within `max_bytes`.
        /// Returns `true` when written, `false` when dropped due to cap or I/O error.
        pub fn write_record(&mut self, record: &Value) -> bool {
            let Ok(mut line) = serde_json::to_string(record) else {
                return false;
            };
            line.push('\n');
            let len = line.len() as u64;
            if self.bytes_written.saturating_add(len) > self.max_bytes {
                return false;
            }
            if self.file.write_all(line.as_bytes()).is_err() {
                return false;
            }
            let _ = self.file.flush();
            self.bytes_written = self.bytes_written.saturating_add(len);
            true
        }

        #[must_use]
        pub const fn bytes_written(&self) -> u64 {
            self.bytes_written
        }
    }

    static GLOBAL_SENDER: OnceLock<Option<SyncSender<Value>>> = OnceLock::new();

    fn global_sender() -> Option<&'static SyncSender<Value>> {
        GLOBAL_SENDER
            .get_or_init(|| {
                let raw = std::env::var_os(TRACE_FILE_ENV)?;
                if raw.is_empty() {
                    return None;
                }
                let mut sink = TraceSink::open(Path::new(&raw)).ok()?;
                let (tx, rx) = mpsc::sync_channel::<Value>(TRACE_QUEUE_CAPACITY);
                let spawn = thread::Builder::new()
                    .name("sparkflow-diag-trace".to_owned())
                    .spawn(move || {
                        while let Ok(record) = rx.recv() {
                            let _ = sink.write_record(&record);
                        }
                    });
                spawn.ok().map(|_| tx)
            })
            .as_ref()
    }

    pub(crate) fn now_unix_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0)
    }

    pub(crate) fn emit(record: Value) {
        if let Some(sender) = global_sender() {
            // Strictly non-blocking on the UI thread; drop frames if disk lags.
            let _ = sender.try_send(record);
        }
    }

    pub(crate) fn round_ms(value: f64) -> f64 {
        if value.is_finite() {
            (value * 1000.0).round() / 1000.0
        } else {
            0.0
        }
    }

    pub(crate) fn round_pt(value: f64) -> f64 {
        if value.is_finite() {
            (value * 100.0).round() / 100.0
        } else {
            0.0
        }
    }

    pub(crate) fn build_panel_show(mode: &str, width: f64, height: f64, top_y: f64) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "panel.show",
            "mode": mode,
            "width": round_pt(width),
            "height": round_pt(height),
            "top_y": round_pt(top_y),
        })
    }

    pub(crate) fn build_panel_hide(mode: &str) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "panel.hide",
            "mode": mode,
        })
    }

    pub(crate) fn build_panel_presentation_change(
        from_mode: &str,
        to_mode: &str,
        width: f64,
        height: f64,
        top_y: f64,
    ) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "panel.presentation_change",
            "from_mode": from_mode,
            "to_mode": to_mode,
            "width": round_pt(width),
            "height": round_pt(height),
            "top_y": round_pt(top_y),
        })
    }

    pub(crate) fn build_refresh_frame(
        duration_ms: f64,
        mode: &str,
        item_count: usize,
        query_len: usize,
        seq: u64,
        phys_footprint_bytes: Option<u64>,
    ) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "refresh.frame",
            "duration_ms": round_ms(duration_ms),
            "mode": mode,
            "item_count": item_count,
            "query_len": query_len,
            "seq": seq,
            "phys_footprint_bytes": phys_footprint_bytes,
        })
    }

    pub(crate) fn build_hotkey_register(hotkey: &str, ok: bool) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "hotkey.register",
            "hotkey": hotkey,
            "ok": ok,
        })
    }

    pub(crate) fn build_hotkey_trigger(hotkey: &str, elapsed_to_visible_ms: f64) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "hotkey.trigger",
            "hotkey": hotkey,
            "elapsed_to_visible_ms": round_ms(elapsed_to_visible_ms),
        })
    }

    pub(crate) fn build_focus_capture(bundle_id: Option<&str>) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "focus.capture",
            "bundle_id": bundle_id,
        })
    }

    pub(crate) fn build_focus_restore(bundle_id: Option<&str>, restored: bool) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "focus.restore",
            "bundle_id": bundle_id,
            "restored": restored,
        })
    }

    pub(crate) fn build_large_type_show(text_len: usize) -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "large_type.show",
            "text_len": text_len,
        })
    }

    pub(crate) fn build_large_type_hide() -> Value {
        json!({
            "ts_ms": now_unix_ms(),
            "event": "large_type.hide",
        })
    }
}

#[cfg(feature = "diag-trace")]
pub use imp::TraceSink;

#[cfg(feature = "diag-trace")]
pub fn panel_show(mode: &str, width: f64, height: f64, top_y: f64) {
    imp::emit(imp::build_panel_show(mode, width, height, top_y));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn panel_show(_mode: &str, _width: f64, _height: f64, _top_y: f64) {}

#[cfg(feature = "diag-trace")]
pub fn panel_hide(mode: &str) {
    imp::emit(imp::build_panel_hide(mode));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn panel_hide(_mode: &str) {}

#[cfg(feature = "diag-trace")]
pub fn panel_presentation_change(
    from_mode: &str,
    to_mode: &str,
    width: f64,
    height: f64,
    top_y: f64,
) {
    imp::emit(imp::build_panel_presentation_change(
        from_mode, to_mode, width, height, top_y,
    ));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn panel_presentation_change(
    _from_mode: &str,
    _to_mode: &str,
    _width: f64,
    _height: f64,
    _top_y: f64,
) {
}

#[cfg(feature = "diag-trace")]
pub fn refresh_frame(
    duration_ms: f64,
    mode: &str,
    item_count: usize,
    query_len: usize,
    seq: u64,
    phys_footprint_bytes: Option<u64>,
) {
    imp::emit(imp::build_refresh_frame(
        duration_ms,
        mode,
        item_count,
        query_len,
        seq,
        phys_footprint_bytes,
    ));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn refresh_frame(
    _duration_ms: f64,
    _mode: &str,
    _item_count: usize,
    _query_len: usize,
    _seq: u64,
    _phys_footprint_bytes: Option<u64>,
) {
}

#[cfg(feature = "diag-trace")]
pub fn hotkey_register(hotkey: &str, ok: bool) {
    imp::emit(imp::build_hotkey_register(hotkey, ok));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn hotkey_register(_hotkey: &str, _ok: bool) {}

#[cfg(feature = "diag-trace")]
pub fn hotkey_trigger(hotkey: &str, elapsed_to_visible_ms: f64) {
    imp::emit(imp::build_hotkey_trigger(hotkey, elapsed_to_visible_ms));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn hotkey_trigger(_hotkey: &str, _elapsed_to_visible_ms: f64) {}

#[cfg(feature = "diag-trace")]
pub fn focus_capture(bundle_id: Option<&str>) {
    imp::emit(imp::build_focus_capture(bundle_id));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn focus_capture(_bundle_id: Option<&str>) {}

#[cfg(feature = "diag-trace")]
pub fn focus_restore(bundle_id: Option<&str>, restored: bool) {
    imp::emit(imp::build_focus_restore(bundle_id, restored));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn focus_restore(_bundle_id: Option<&str>, _restored: bool) {}

#[cfg(feature = "diag-trace")]
pub fn large_type_show(text_len: usize) {
    imp::emit(imp::build_large_type_show(text_len));
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn large_type_show(_text_len: usize) {}

#[cfg(feature = "diag-trace")]
pub fn large_type_hide() {
    imp::emit(imp::build_large_type_hide());
}

#[cfg(not(feature = "diag-trace"))]
#[inline(always)]
pub fn large_type_hide() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "diag-trace"))]
    #[test]
    fn default_build_is_compiled_out_with_zero_side_effects() {
        assert!(!is_compiled_in());
        // Calling every trace API in default builds must be a clean no-op.
        panel_show("compact_bar", 660.0, 64.0, 736.0);
        panel_presentation_change("compact_bar", "compact_list", 660.0, 249.0, 736.0);
        refresh_frame(0.42, "compact_list", 3, 6, 42, Some(48_000_000));
        hotkey_register("alt+space", true);
        hotkey_trigger("alt+space", 12.5);
        focus_capture(Some("com.apple.Safari"));
        focus_restore(Some("com.apple.Safari"), true);
        large_type_show(12);
        large_type_hide();
        panel_hide("compact_list");
    }

    #[cfg(feature = "diag-trace")]
    #[test]
    fn diag_trace_writes_valid_redacted_jsonl_and_enforces_limits() {
        use std::collections::BTreeSet;
        use std::time::{SystemTime, UNIX_EPOCH};

        assert!(is_compiled_in());

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sparkflow-diag-trace-{stamp}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let trace_path = dir.join("events.jsonl");

        let mut sink = TraceSink::open(&trace_path).expect("open regular trace file");
        let records = [
            imp::build_hotkey_register("alt+space", true),
            imp::build_hotkey_trigger("alt+space", 8.125),
            imp::build_focus_capture(Some("com.apple.Terminal")),
            imp::build_panel_show("compact_bar", 660.0, 64.0, 736.0),
            imp::build_panel_presentation_change(
                "compact_bar",
                "compact_list",
                660.0,
                249.0,
                736.0,
            ),
            imp::build_refresh_frame(1.2345, "compact_list", 4, 7, 19, Some(52_428_800)),
            imp::build_large_type_show(24),
            imp::build_large_type_hide(),
            imp::build_panel_hide("compact_list"),
            imp::build_focus_restore(Some("com.apple.Terminal"), true),
        ];
        for record in &records {
            assert!(sink.write_record(record));
        }

        let raw = std::fs::read_to_string(&trace_path).expect("read jsonl");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), records.len());

        let forbidden_keys: BTreeSet<&str> = [
            "query",
            "search_query",
            "text",
            "clipboard",
            "content",
            "input",
            "password",
        ]
        .into_iter()
        .collect();

        let mut seen_events = Vec::new();
        for line in lines {
            let parsed: serde_json::Value = serde_json::from_str(line).expect("valid json line");
            let obj = parsed.as_object().expect("json object");
            assert!(obj.get("ts_ms").and_then(|v| v.as_u64()).is_some());
            let event = obj
                .get("event")
                .and_then(|v| v.as_str())
                .expect("event field");
            seen_events.push(event.to_owned());
            for key in obj.keys() {
                assert!(
                    !forbidden_keys.contains(key.as_str()),
                    "privacy violation: forbidden key '{key}' found in trace line: {line}"
                );
            }
        }

        assert_eq!(
            seen_events,
            vec![
                "hotkey.register",
                "hotkey.trigger",
                "focus.capture",
                "panel.show",
                "panel.presentation_change",
                "refresh.frame",
                "large_type.show",
                "large_type.hide",
                "panel.hide",
                "focus.restore",
            ]
        );

        // Enforce byte cap: once capped, further records are silently dropped.
        let capped_path = dir.join("capped.jsonl");
        let mut capped = TraceSink::open_with_limit(&capped_path, 120).expect("open capped");
        assert!(capped.write_record(&imp::build_panel_hide("compact_bar")));
        assert!(!capped.write_record(&imp::build_panel_presentation_change(
            "compact_bar",
            "dual_pane",
            760.0,
            460.0,
            736.0
        )));
        assert!(capped.bytes_written() <= 120);

        // Enforce blocked special path & parent traversal rejection.
        assert!(TraceSink::open(std::path::Path::new("/net/host/trace.jsonl")).is_err());
        assert!(TraceSink::open(std::path::Path::new("/dev/null")).is_err());
        assert!(TraceSink::open(std::path::Path::new("/tmp/../tmp/trace.jsonl")).is_err());

        // Enforce symlink rejection, parent symlink rejection, FIFO non-blocking rejection,
        // and 0o600 fchmod on pre-existing permissive files on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let link_path = dir.join("evil-link.jsonl");
            std::os::unix::fs::symlink(&trace_path, &link_path).expect("create symlink");
            let err = TraceSink::open(&link_path)
                .err()
                .expect("symlink must be rejected");
            assert!(err.contains("symlink"), "unexpected error: {err}");

            let linked_dir = dir.join("linked-dir");
            let real_sub = dir.join("real-sub");
            std::fs::create_dir_all(&real_sub).expect("create real sub");
            std::os::unix::fs::symlink(&real_sub, &linked_dir).expect("symlink dir");
            let err = TraceSink::open(&linked_dir.join("trace.jsonl"))
                .err()
                .expect("symlinked parent directory must be rejected");
            assert!(err.contains("symlink"), "unexpected error: {err}");

            let permissive = dir.join("permissive.jsonl");
            std::fs::write(&permissive, "").expect("create permissive file");
            std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o644))
                .expect("set 0644");
            let _sink = TraceSink::open(&permissive).expect("open existing regular file");
            let mode = std::fs::metadata(&permissive)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "TraceSink::open must enforce fchmod 0o600");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
