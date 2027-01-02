//! Cross-platform Win32 panel refresh gating, monotonic intent sequence
//! synchronization, and canonical secondary hotkey intent helpers.
//!
//! Pure Rust with zero `unsafe` code so macOS, Linux, and Windows CI execute
//! the exact same refresh-vs-hide and post-approval sequence synchronization
//! state machine.

use std::sync::atomic::{AtomicU64, Ordering};

use sparkflow_ui_protocol::{KeyboardMode, UiIntentKind};

/// Canonical `UiIntentKind::KeyPress` key dispatched whenever the Windows
/// secondary clipboard global hotkey (`HOTKEY_ID_CLIPBOARD`) triggers,
/// independent of the user's configured physical key combination.
pub const CANONICAL_SMART_CLIPBOARD_KEY: &str = "open-smart-clipboard";

/// Distinguishes runtime snapshot refreshes (`WM_APP_REFRESH`) from background
/// media cache redraws (`WM_APP_MEDIA_REFRESH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelRefreshKind {
    /// Snapshot refresh (`WM_APP + 1`) triggered after intent or decision completion.
    Snapshot,
    /// Media cache redraw (`WM_APP + 2`) triggered when `sf-win-media` finishes
    /// decoding a preview or row icon bitmap. Must NEVER inspect or clear
    /// `pending_hide_sequence`.
    MediaRedraw,
}

/// Builds the canonical [`UiIntentKind`] dispatched when the secondary Smart
/// Clipboard global hotkey fires.
#[must_use]
pub fn secondary_clipboard_hotkey_intent() -> UiIntentKind {
    UiIntentKind::KeyPress {
        key: CANONICAL_SMART_CLIPBOARD_KEY.to_owned(),
    }
}

/// Tracks monotonic intent sequencing and sequence-bound auto-hide gating for
/// the Win32 launcher panel.
///
/// Guarantees:
/// 1. Media redraws (`PanelRefreshKind::MediaRedraw` / `WM_APP_MEDIA_REFRESH`)
///    NEVER inspect or clear `pending_hide_sequence`.
/// 2. Snapshot refreshes (`PanelRefreshKind::Snapshot` / `WM_APP_REFRESH`)
///    only consume `pending_hide_sequence` once `snapshot_sequence >= pending_seq`.
/// 3. Runtime-side sequence bumps (for example `Runtime::dispatch_decision`
///    allocating `S + 1`) are synchronized into `sequence` via `fetch_max` both
///    on snapshot updates and inside [`Self::next_sequence`], so the next
///    shell-dispatched keypress allocates `S + 2` (never `S + 1`) and is never
///    silently dropped.
#[derive(Debug)]
pub struct PanelSyncState {
    sequence: AtomicU64,
    snapshot_sequence: u64,
    pending_hide_sequence: Option<u64>,
}

impl PanelSyncState {
    /// Creates a new [`PanelSyncState`] seeded from the initial snapshot's sequence.
    #[must_use]
    pub const fn new(initial_snapshot_sequence: u64) -> Self {
        Self {
            sequence: AtomicU64::new(initial_snapshot_sequence),
            snapshot_sequence: initial_snapshot_sequence,
            pending_hide_sequence: None,
        }
    }

    /// Synchronizes the monotonic sequence counter whenever `self.snapshot` is
    /// replaced from `SnapshotSource`.
    pub fn sync_from_snapshot(&mut self, snapshot_sequence: u64) {
        self.snapshot_sequence = snapshot_sequence;
        self.sequence.fetch_max(snapshot_sequence, Ordering::AcqRel);
    }

    /// Allocates the next strictly increasing intent sequence, first clamping
    /// up to the latest observed snapshot sequence so runtime-side sequence
    /// bumps can never cause duplicate or stale intent sequence numbers.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.sequence
            .fetch_max(self.snapshot_sequence, Ordering::AcqRel);
        self.sequence.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Arms an auto-hide evaluation bound to `expected_sequence`.
    pub fn arm_pending_hide(&mut self, expected_sequence: u64) {
        self.pending_hide_sequence = Some(expected_sequence);
    }

    /// Clears any armed auto-hide check (for example when the panel is hidden).
    pub fn clear_pending_hide(&mut self) {
        self.pending_hide_sequence = None;
    }

    /// Returns the currently armed auto-hide sequence, if any.
    #[must_use]
    pub const fn pending_hide_sequence(&self) -> Option<u64> {
        self.pending_hide_sequence
    }

    /// Returns the last observed snapshot sequence.
    #[must_use]
    pub const fn snapshot_sequence(&self) -> u64 {
        self.snapshot_sequence
    }

    /// Returns the current monotonic sequence watermark.
    #[must_use]
    pub fn current_sequence(&self) -> u64 {
        self.sequence.load(Ordering::Acquire)
    }

    /// Decides whether `should_hide_hook` should be evaluated on this refresh
    /// tick.
    ///
    /// - On [`PanelRefreshKind::MediaRedraw`], immediately returns `false`
    ///   without inspecting or mutating `pending_hide_sequence`.
    /// - On [`PanelRefreshKind::Snapshot`], keeps `pending_hide_sequence` armed
    ///   while `snapshot_sequence < pending_seq`; once `snapshot_sequence >=
    ///   pending_seq`, consumes `pending_hide_sequence` and returns `true` iff
    ///   the panel is visible and in [`KeyboardMode::List`].
    #[must_use]
    pub fn take_hide_check_if_ready(
        &mut self,
        kind: PanelRefreshKind,
        visible: bool,
        mode: KeyboardMode,
    ) -> bool {
        if kind == PanelRefreshKind::MediaRedraw {
            return false;
        }
        let Some(pending_seq) = self.pending_hide_sequence else {
            return false;
        };
        if self.snapshot_sequence < pending_seq {
            return false;
        }
        self.pending_hide_sequence = None;
        visible && mode == KeyboardMode::List
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_redraw_never_clears_pending_hide_and_hide_waits_for_sequence_catchup() {
        let mut sync = PanelSyncState::new(10);

        // User presses Enter -> dispatches Execute intent seq 11 with auto-hide check armed.
        let exec_seq = sync.next_sequence();
        assert_eq!(exec_seq, 11);
        sync.arm_pending_hide(exec_seq);
        assert_eq!(sync.pending_hide_sequence(), Some(11));

        // 1. Background media decode completes and posts WM_APP_MEDIA_REFRESH while
        //    snapshot is still at 10 (and even if snapshot were 11). Must NEVER clear or hide!
        assert!(!sync.take_hide_check_if_ready(
            PanelRefreshKind::MediaRedraw,
            true,
            KeyboardMode::List
        ));
        assert_eq!(
            sync.pending_hide_sequence(),
            Some(11),
            "media redraw must never clear pending_hide_sequence"
        );

        // 2. An earlier stale snapshot refresh arrives (sequence 10 < 11).
        //    Must keep pending_hide_sequence armed and NOT evaluate should_hide_hook!
        sync.sync_from_snapshot(10);
        assert!(!sync.take_hide_check_if_ready(
            PanelRefreshKind::Snapshot,
            true,
            KeyboardMode::List
        ));
        assert_eq!(
            sync.pending_hide_sequence(),
            Some(11),
            "stale snapshot refresh below pending_seq must not consume pending_hide_sequence"
        );

        // 3. Another media redraw arrives right after snapshot 11 lands, before WM_APP_REFRESH.
        sync.sync_from_snapshot(11);
        assert!(!sync.take_hide_check_if_ready(
            PanelRefreshKind::MediaRedraw,
            true,
            KeyboardMode::List
        ));
        assert_eq!(
            sync.pending_hide_sequence(),
            Some(11),
            "media redraw must not consume pending_hide_sequence even after snapshot catches up"
        );

        // 4. Now WM_APP_REFRESH runs with snapshot.sequence == 11 >= 11 in List mode.
        assert!(sync.take_hide_check_if_ready(
            PanelRefreshKind::Snapshot,
            true,
            KeyboardMode::List
        ));
        assert_eq!(sync.pending_hide_sequence(), None);

        // 5. Subsequent refreshes do not re-trigger hide.
        assert!(!sync.take_hide_check_if_ready(
            PanelRefreshKind::Snapshot,
            true,
            KeyboardMode::List
        ));
    }

    #[test]
    fn pending_hide_does_not_hide_when_execute_transitions_to_permission_confirm() {
        let mut sync = PanelSyncState::new(20);
        let seq = sync.next_sequence();
        assert_eq!(seq, 21);
        sync.arm_pending_hide(seq);

        // Runtime responded with PermissionConfirm at seq 21: consume seq 21, do NOT hide.
        sync.sync_from_snapshot(21);
        assert!(!sync.take_hide_check_if_ready(
            PanelRefreshKind::Snapshot,
            true,
            KeyboardMode::PermissionConfirm
        ));
        assert_eq!(sync.pending_hide_sequence(), None);

        // Clicking Allow arms seq 22; once snapshot 22 returns to List mode, hide evaluates.
        let decision_seq = sync.next_sequence();
        assert_eq!(decision_seq, 22);
        sync.arm_pending_hide(decision_seq);
        sync.sync_from_snapshot(22);
        assert!(sync.take_hide_check_if_ready(
            PanelRefreshKind::Snapshot,
            true,
            KeyboardMode::List
        ));
        assert_eq!(sync.pending_hide_sequence(), None);
    }

    #[test]
    fn next_sequence_after_runtime_side_bump_yields_s_plus_two_never_s_plus_one() {
        let mut sync = PanelSyncState::new(40);
        assert_eq!(sync.current_sequence(), 40);

        // Simulate Runtime::dispatch_decision_with_refresh allocating S + 1 (41)
        // independently of the shell's local sequence counter.
        sync.sync_from_snapshot(41);
        assert_eq!(sync.snapshot_sequence(), 41);
        assert_eq!(sync.current_sequence(), 41);

        // The very next keypress from win32_window MUST get S + 2 (42), never 41!
        let next = sync.next_sequence();
        assert_eq!(next, 42);
        assert_eq!(sync.next_sequence(), 43);

        // Even if a higher snapshot sequence (e.g. 50) arrives directly without
        // prior shell intents, next_sequence advances cleanly to 51.
        sync.sync_from_snapshot(50);
        assert_eq!(sync.next_sequence(), 51);
    }

    #[test]
    fn secondary_clipboard_hotkey_dispatches_canonical_open_smart_clipboard_key() {
        assert_eq!(
            secondary_clipboard_hotkey_intent(),
            UiIntentKind::KeyPress {
                key: "open-smart-clipboard".to_owned(),
            }
        );
    }
}
