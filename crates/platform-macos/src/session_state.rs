//! Shared monotonic UI sequence allocator, canonical clipboard hotkey intent
//! builder, and sequence-gated auto-hide tracking for the macOS shell.
//!
//! Kept in pure cross-platform Rust so both macOS AppKit sessions and non-macOS
//! CI test suites verify the exact same sequence and hide-gating invariants.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

/// Canonical key dispatched when the user triggers the secondary clipboard
/// global hotkey (regardless of the physical hotkey binding such as
/// `cmd+shift+v` or a custom `--clipboard-hotkey` like `ctrl+alt+c`).
pub const CANONICAL_OPEN_SMART_CLIPBOARD_KEY: &str = "open-smart-clipboard";

/// Single shared monotonic sequence allocator used across every entry point in
/// a macOS launcher session: global hotkeys (`⌥Space`, `⇧⌘V` / custom
/// clipboard hotkey), keyboard events, `NSTextField` search edits, mouse
/// clicks/buttons, status-bar Studio actions, and permission confirmation
/// decisions.
#[derive(Debug, Clone)]
pub struct SharedSequence {
    counter: Arc<AtomicU64>,
}

impl SharedSequence {
    /// Creates a new shared sequence allocator initialized to the current
    /// snapshot sequence.
    #[must_use]
    pub fn new(initial: u64) -> Self {
        Self {
            counter: Arc::new(AtomicU64::new(initial)),
        }
    }

    /// Allocates the next strictly increasing monotonic sequence ID.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.counter
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Advances the internal counter to at least `snapshot_sequence` whenever
    /// refreshing from `SnapshotSource`.
    ///
    /// If the runtime independently bumped `snapshot.sequence` (for example via
    /// `dispatch_decision` or a `PasteDeliveryNotice`), the shell's very next
    /// [`Self::next_sequence`] call is guaranteed to be `> snapshot_sequence`
    /// and will never be dropped as stale.
    pub fn sync_from_snapshot(&self, snapshot_sequence: u64) {
        self.counter.fetch_max(snapshot_sequence, Ordering::AcqRel);
    }

    /// Returns the latest observed or allocated sequence value.
    #[must_use]
    pub fn current(&self) -> u64 {
        self.counter.load(Ordering::Acquire)
    }
}

/// Builds the canonical Smart Clipboard open intent using the shared session
/// sequence allocator (never emitting the raw physical hotkey string or a
/// disjoint sequence namespace).
#[must_use]
pub fn open_smart_clipboard_intent(sequence: &SharedSequence) -> UiIntent {
    UiIntent::new(
        sequence.next_sequence(),
        UiIntentKind::KeyPress {
            key: CANONICAL_OPEN_SMART_CLIPBOARD_KEY.to_owned(),
        },
    )
}

/// Arms the auto-hide check for an executable action dispatched at `sequence`.
pub fn arm_pending_hide(pending_hide_sequence: &Cell<Option<u64>>, sequence: u64) {
    pending_hide_sequence.set(Some(sequence));
}

/// Clears any pending auto-hide check (for example when the panel is explicitly
/// dismissed).
pub fn clear_pending_hide(pending_hide_sequence: &Cell<Option<u64>>) {
    pending_hide_sequence.set(None);
}

/// Tracks user-initiated search edits versus explicit programmatic query
/// replacements (`ClearSearch`, directory `Tab` completion, `cb` / `⇧⌘V`
/// Smart Clipboard hotkey, or button/Enter navigation) so `refresh_session`
/// never clobbers live CJK IME composition or overwrites fresh user typing with
/// stale out-of-order warm-plugin snapshots.
#[derive(Debug, Default)]
pub struct SearchSyncGuard {
    latest_edit_seq: Cell<u64>,
    programmatic_replace_seq: Cell<Option<u64>>,
}

impl SearchSyncGuard {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            latest_edit_seq: Cell::new(0),
            programmatic_replace_seq: Cell::new(None),
        }
    }

    /// Records a user typing event dispatched at `sequence`.
    pub fn record_user_edit(&self, sequence: u64) {
        self.latest_edit_seq
            .set(self.latest_edit_seq.get().max(sequence));
        self.programmatic_replace_seq.set(None);
    }

    /// Marks that an explicit programmatic query update (such as `Tab`
    /// autocomplete, `ClearSearch`, or `open-smart-clipboard`) was dispatched
    /// at `sequence` and should be reflected once `snapshot.sequence >= sequence`.
    pub fn mark_programmatic_replace(&self, sequence: u64) {
        self.latest_edit_seq
            .set(self.latest_edit_seq.get().max(sequence));
        self.programmatic_replace_seq.set(Some(sequence));
    }

    /// Decides whether `refresh_session` may call `NSTextField::setStringValue`
    /// with `snapshot_query`.
    #[must_use]
    pub fn should_sync_search_field(
        &self,
        current_text: &str,
        snapshot_query: &str,
        snapshot_seq: u64,
        has_marked_text: bool,
        is_editing: bool,
    ) -> bool {
        // 1. Absolute CJK / Japanese IME guard: never touch the field while
        //    marked composition text is active.
        if has_marked_text {
            return false;
        }

        // 2. Consume a satisfied programmatic replacement if the field already
        //    matches (avoids resetting caret position unnecessarily).
        if current_text == snapshot_query {
            if let Some(req) = self.programmatic_replace_seq.get()
                && snapshot_seq >= req
            {
                self.programmatic_replace_seq.set(None);
            }
            return false;
        }

        // 3. Explicit programmatic replacement (`ClearSearch`, `Tab`, `cb` hotkey)
        //    once the runtime snapshot has reached or passed that sequence.
        if let Some(req) = self.programmatic_replace_seq.get() {
            if snapshot_seq >= req {
                self.programmatic_replace_seq.set(None);
                return true;
            }
            return false;
        }

        // 4. Drop stale out-of-order snapshots older than the user's last edit.
        let latest_edit = self.latest_edit_seq.get();
        if snapshot_seq < latest_edit {
            return false;
        }

        // 5. While the field editor is actively editing after user input, never
        //    let an unsolicited async warm-plugin refresh overwrite the buffer
        //    or yank the caret back to the end.
        if is_editing && latest_edit > 0 {
            return false;
        }

        true
    }
}

/// Formats a single clean, redacted startup diagnostic line emitted to stderr
/// only when `SPARKFLOW_VERBOSE=1` is set.
#[must_use]
pub fn format_verbose_startup_line(
    hotkey_display: &str,
    hotkey_status: &str,
    accessibility_trusted: bool,
    clipboard_monitor_status: &str,
    initial_refresh_ms: f64,
) -> String {
    format!(
        "sparkflow-platform-macos: startup hotkey={hotkey_display} ({hotkey_status}) accessibility_trusted={accessibility_trusted} clipboard_monitor={clipboard_monitor_status} initial_refresh_ms={initial_refresh_ms:.3}"
    )
}

/// Returns whether verbose startup diagnostics are enabled via `SPARKFLOW_VERBOSE`.
#[must_use]
pub fn is_verbose_enabled() -> bool {
    std::env::var("SPARKFLOW_VERBOSE")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

/// Evaluates whether an intent-completion refresh at `snapshot_sequence` should
/// consume the armed `pending_hide_sequence` and run `should_hide_hook`.
///
/// Returns `true` (and clears the armed sequence) ONLY once
/// `snapshot_sequence >= pending_seq`. Asset-redraw refreshes must NEVER call
/// this helper.
#[must_use]
pub fn should_consume_pending_hide(
    pending_hide_sequence: &Cell<Option<u64>>,
    snapshot_sequence: u64,
) -> bool {
    match pending_hide_sequence.get() {
        Some(pending_seq) if snapshot_sequence >= pending_seq => {
            pending_hide_sequence.set(None);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_sequence_stays_strictly_monotonic_across_hotkey_cjk_keys_and_runtime_sync() {
        let seq = SharedSequence::new(10);
        let mut accepted = Vec::new();
        let runtime_sequence = Cell::new(10u64);

        let mut dispatch = |intent: UiIntent| {
            let current = runtime_sequence.get();
            assert!(
                intent.sequence > current,
                "intent seq {} must be > runtime seq {}",
                intent.sequence,
                current
            );
            runtime_sequence.set(intent.sequence);
            accepted.push(intent);
        };

        // 1. Secondary clipboard hotkey (⇧⌘V or custom ctrl+alt+c) -> s+1, canonical key.
        let open_intent = open_smart_clipboard_intent(&seq);
        assert_eq!(open_intent.sequence, 11);
        assert_eq!(
            open_intent.kind,
            UiIntentKind::KeyPress {
                key: CANONICAL_OPEN_SMART_CLIPBOARD_KEY.to_owned(),
            }
        );
        dispatch(open_intent);
        seq.sync_from_snapshot(runtime_sequence.get());

        // 2. Typing CJK text -> s+2.
        dispatch(UiIntent::new(
            seq.next_sequence(),
            UiIntentKind::SearchChanged {
                query: "剪贴板测试".to_owned(),
            },
        ));
        // 3. Down arrow -> s+3.
        dispatch(UiIntent::new(
            seq.next_sequence(),
            UiIntentKind::KeyPress {
                key: "down".to_owned(),
            },
        ));
        // 4. Enter -> s+4.
        dispatch(UiIntent::new(
            seq.next_sequence(),
            UiIntentKind::KeyPress {
                key: "enter".to_owned(),
            },
        ));
        // 5. Esc -> s+5.
        dispatch(UiIntent::new(seq.next_sequence(), UiIntentKind::Dismiss));

        // 6. Simulate Runtime advancing sequence independently (e.g. dispatch_decision
        //    or PasteDeliveryNotice) while hidden, then shell refreshes on reopen.
        runtime_sequence.set(25);
        seq.sync_from_snapshot(runtime_sequence.get());

        // 7. Reopen and type again -> guaranteed > 25 (26), never dropped as stale.
        dispatch(UiIntent::new(
            seq.next_sequence(),
            UiIntentKind::SearchChanged {
                query: "重新输入".to_owned(),
            },
        ));

        let seqs: Vec<u64> = accepted.iter().map(|i| i.sequence).collect();
        assert_eq!(seqs, vec![11, 12, 13, 14, 15, 26]);
        assert!(
            seqs.iter().all(|&s| s < 1_000_000),
            "must never jump by +1_000_000 or +2_000_000: {seqs:?}"
        );
    }

    #[test]
    fn sync_from_snapshot_never_moves_counter_backwards() {
        let seq = SharedSequence::new(5);
        assert_eq!(seq.next_sequence(), 6);
        assert_eq!(seq.next_sequence(), 7);
        // Stale snapshot refresh with older sequence 6 must NOT rewind counter.
        seq.sync_from_snapshot(6);
        assert_eq!(seq.current(), 7);
        assert_eq!(seq.next_sequence(), 8);
    }

    #[test]
    fn pending_hide_sequence_waits_for_matching_completion_and_ignores_stale_redraws() {
        let pending = Cell::new(None);
        // Arm for Enter dispatched at sequence 42 while snapshot is still at 41.
        arm_pending_hide(&pending, 42);

        // Stale completion refresh at sequence 41 must NOT consume pending_hide_sequence.
        assert!(!should_consume_pending_hide(&pending, 41));
        assert_eq!(pending.get(), Some(42));

        // Actual completion at sequence 42 consumes it once.
        assert!(should_consume_pending_hide(&pending, 42));
        assert_eq!(pending.get(), None);

        // Subsequent completion does not double-fire.
        assert!(!should_consume_pending_hide(&pending, 43));

        // Clear helper resets explicitly.
        arm_pending_hide(&pending, 50);
        clear_pending_hide(&pending);
        assert!(!should_consume_pending_hide(&pending, 50));
    }

    #[test]
    fn search_sync_guard_protects_ime_composition_from_all_overwrites() {
        let guard = SearchSyncGuard::new();
        // Even with programmatic replace armed and a newer sequence, active IME
        // marked text must block `setStringValue`.
        guard.mark_programmatic_replace(10);
        assert!(!guard.should_sync_search_field("nihao", "", 10, true, true));
        assert!(!guard.should_sync_search_field("nihao", "你好", 15, true, false));
    }

    #[test]
    fn search_sync_guard_drops_stale_async_snapshots_and_preserves_typing() {
        let guard = SearchSyncGuard::new();
        // User types "s" (seq 1) -> "sp" (seq 2) -> "spa" (seq 3).
        guard.record_user_edit(1);
        guard.record_user_edit(2);
        guard.record_user_edit(3);

        // Out-of-order warm-plugin snapshot for "s" (seq 1) arrives -> MUST NOT overwrite "spa".
        assert!(!guard.should_sync_search_field("spa", "s", 1, false, true));
        assert!(!guard.should_sync_search_field("spa", "sp", 2, false, false));

        // Async warm-plugin merge bumps seq to 4 but still carries old query "sp"
        // while user is actively editing -> MUST NOT overwrite "spa".
        assert!(!guard.should_sync_search_field("spa", "sp", 4, false, true));

        // Matching query never triggers redundant setStringValue (preserves mid-string caret).
        assert!(!guard.should_sync_search_field("spa", "spa", 3, false, true));
    }

    #[test]
    fn search_sync_guard_allows_explicit_clear_search_tab_completion_and_cb_hotkey() {
        let guard = SearchSyncGuard::new();
        guard.record_user_edit(5);

        // 1. Directory Tab completion dispatched at seq 6.
        guard.mark_programmatic_replace(6);
        // Stale seq 5 snapshot carrying "~/Doc" is ignored.
        assert!(!guard.should_sync_search_field("~/Doc", "~/Doc", 5, false, true));
        assert!(!guard.should_sync_search_field("~/Doc", "~/D", 5, false, true));
        // Snapshot seq 6 with completed "~/Documents/" is applied!
        assert!(guard.should_sync_search_field("~/Doc", "~/Documents/", 6, false, true));
        // Programmatic flag is consumed after applying once.
        assert!(!guard.should_sync_search_field("~/Documents/", "~/Doc", 7, false, true));

        // 2. Explicit ClearSearch sets field to "" and marks seq 8.
        guard.mark_programmatic_replace(8);
        // Stale seq 7 carrying "~/Documents/" must NOT restore cleared text!
        assert!(!guard.should_sync_search_field("", "~/Documents/", 7, false, true));
        // Matching seq 8 carrying "" consumes the flag without redundant setStringValue.
        assert!(!guard.should_sync_search_field("", "", 8, false, true));

        // 3. Secondary clipboard hotkey (`cb` / `⇧⌘V`) at seq 9 updates field cleanly.
        guard.mark_programmatic_replace(9);
        assert!(guard.should_sync_search_field("old", "", 9, false, true));
    }

    #[test]
    fn verbose_startup_line_is_single_line_and_redacted() {
        let line = format_verbose_startup_line("⌥Space", "ok", true, "running", 1.2345);
        assert!(!line.contains('\n'));
        assert!(line.contains("hotkey=⌥Space (ok)"));
        assert!(line.contains("accessibility_trusted=true"));
        assert!(line.contains("clipboard_monitor=running"));
        assert!(line.contains("initial_refresh_ms=1.234"));
    }
}
