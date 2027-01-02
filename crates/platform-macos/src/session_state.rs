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
}
