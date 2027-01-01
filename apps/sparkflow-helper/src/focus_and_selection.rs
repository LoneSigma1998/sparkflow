//! Front-window and selection snapshots for Universal Actions.
//!
//! The helper deliberately keeps the operating-system part behind a small
//! trait.  This gives the bar a deterministic contract while allowing the
//! macOS implementation to be replaced by the AppKit/Accessibility bridge
//! without changing the action pipeline or its four-state result.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The exact user-visible result of attempting to put focus back.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusRestoreStatus {
    Restored,
    BestEffort,
    Unsupported,
    PermissionDenied,
}

/// Metadata for the window that was active when an action was triggered.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowMetadata {
    pub bundle_id: Option<String>,
    pub pid: Option<u32>,
    pub title: Option<String>,
}

/// Selection captured from the active application.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionSnapshot {
    pub selected_text: Option<String>,
    pub file_path: Option<String>,
    pub url: Option<String>,
}

/// Immutable input captured before Universal Actions run.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FocusSnapshot {
    pub window: WindowMetadata,
    pub selection: SelectionSnapshot,
}

impl FocusSnapshot {
    /// Returns true if at least one useful selection value was captured.
    #[must_use]
    pub fn has_selection(&self) -> bool {
        self.selection.selected_text.is_some()
            || self.selection.file_path.is_some()
            || self.selection.url.is_some()
    }
}

/// A backend's honest outcome after attempting to activate a previous window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendRestoreResult {
    Restored,
    BestEffort,
    Unsupported,
    PermissionDenied,
}

impl From<BackendRestoreResult> for FocusRestoreStatus {
    fn from(result: BackendRestoreResult) -> Self {
        match result {
            BackendRestoreResult::Restored => Self::Restored,
            BackendRestoreResult::BestEffort => Self::BestEffort,
            BackendRestoreResult::Unsupported => Self::Unsupported,
            BackendRestoreResult::PermissionDenied => Self::PermissionDenied,
        }
    }
}

/// Errors returned while obtaining a snapshot or invoking the OS bridge.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum FocusError {
    #[error("Accessibility permission denied")]
    PermissionDenied,
    #[error("focus operation unsupported: {0}")]
    Unsupported(String),
    #[error("front-window snapshot is unavailable: {0}")]
    SnapshotUnavailable(String),
    #[error("focus restore failed: {0}")]
    RestoreFailed(String),
}

/// Operating-system adapter used by [`FocusController`].
pub trait FocusBackend {
    fn snapshot_active(&mut self) -> Result<FocusSnapshot, FocusError>;
    fn restore_focus(
        &mut self,
        snapshot: &FocusSnapshot,
    ) -> Result<BackendRestoreResult, FocusError>;
}

/// Coordinates a pre-action snapshot and a post-action focus restore.
#[derive(Debug)]
pub struct FocusController<B> {
    backend: B,
    snapshot: Option<FocusSnapshot>,
    pending_status: Option<FocusRestoreStatus>,
    pending_error: Option<FocusError>,
}

impl<B> FocusController<B>
where
    B: FocusBackend,
{
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            snapshot: None,
            pending_status: None,
            pending_error: None,
        }
    }

    /// Capture the active window and selection immediately before an action.
    pub fn capture(&mut self) -> Result<FocusSnapshot, FocusError> {
        self.pending_status = None;
        self.pending_error = None;
        self.snapshot = None;
        let snapshot = match self.backend.snapshot_active() {
            Ok(snapshot) => snapshot,
            Err(FocusError::PermissionDenied) => {
                self.pending_status = Some(FocusRestoreStatus::PermissionDenied);
                return Err(FocusError::PermissionDenied);
            }
            Err(error) => {
                self.pending_error = Some(error.clone());
                return Err(error);
            }
        };
        self.snapshot = Some(snapshot.clone());
        Ok(snapshot)
    }

    /// Restore the last captured focus and report the backend's exact status.
    ///
    /// A missing snapshot is an unsupported operation.  An OS error is mapped
    /// to `PermissionDenied` only when the backend explicitly reports that
    /// state, preserving the distinction from an implementation failure.
    pub fn restore(&mut self) -> Result<FocusRestoreStatus, FocusError> {
        if let Some(status) = self.pending_status.take() {
            return Ok(status);
        }
        if let Some(error) = self.pending_error.take() {
            return Err(error);
        }
        let Some(snapshot) = self.snapshot.take() else {
            return Ok(FocusRestoreStatus::Unsupported);
        };
        match self.backend.restore_focus(&snapshot) {
            Ok(result) => Ok(result.into()),
            Err(FocusError::PermissionDenied) => Ok(FocusRestoreStatus::PermissionDenied),
            Err(error) => Err(error),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<&FocusSnapshot> {
        self.snapshot.as_ref()
    }

    pub fn clear(&mut self) {
        self.snapshot = None;
        self.pending_status = None;
        self.pending_error = None;
    }

    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    #[must_use]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
}

/// Permission state exposed by the platform bridge before a restore attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessibilityPermission {
    Granted,
    Denied,
    Unknown,
}

/// Minimal macOS bridge contract.  The concrete AppKit implementation can
/// implement this trait in the platform crate while this helper remains
/// portable and compile-checkable on every target.
pub trait MacOsAccessibilityBridge {
    fn accessibility_permission(&self) -> AccessibilityPermission;
    fn active_window(&mut self) -> Result<FocusSnapshot, FocusError>;
    fn activate_window(
        &mut self,
        snapshot: &FocusSnapshot,
    ) -> Result<BackendRestoreResult, FocusError>;
}

/// Adapter that turns a macOS Accessibility bridge into a [`FocusBackend`].
pub struct MacOsFocusBackend<T> {
    bridge: T,
}

impl<T> MacOsFocusBackend<T> {
    #[must_use]
    pub fn new(bridge: T) -> Self {
        Self { bridge }
    }

    #[must_use]
    pub fn bridge(&self) -> &T {
        &self.bridge
    }

    #[must_use]
    pub fn bridge_mut(&mut self) -> &mut T {
        &mut self.bridge
    }
}

impl<T> FocusBackend for MacOsFocusBackend<T>
where
    T: MacOsAccessibilityBridge,
{
    fn snapshot_active(&mut self) -> Result<FocusSnapshot, FocusError> {
        if self.bridge.accessibility_permission() != AccessibilityPermission::Granted {
            return Err(FocusError::PermissionDenied);
        }
        self.bridge.active_window()
    }

    fn restore_focus(
        &mut self,
        snapshot: &FocusSnapshot,
    ) -> Result<BackendRestoreResult, FocusError> {
        if self.bridge.accessibility_permission() != AccessibilityPermission::Granted {
            return Ok(BackendRestoreResult::PermissionDenied);
        }
        self.bridge.activate_window(snapshot)
    }
}

/// Deterministic bridge used by unit and integration tests.
#[derive(Clone, Debug)]
pub struct MockFocusBackend {
    pub snapshot: Result<FocusSnapshot, FocusError>,
    pub restore_result: Result<BackendRestoreResult, FocusError>,
}

impl MockFocusBackend {
    #[must_use]
    pub fn successful(snapshot: FocusSnapshot, restore_result: BackendRestoreResult) -> Self {
        Self {
            snapshot: Ok(snapshot),
            restore_result: Ok(restore_result),
        }
    }
}

impl FocusBackend for MockFocusBackend {
    fn snapshot_active(&mut self) -> Result<FocusSnapshot, FocusError> {
        self.snapshot.clone()
    }

    fn restore_focus(
        &mut self,
        _snapshot: &FocusSnapshot,
    ) -> Result<BackendRestoreResult, FocusError> {
        self.restore_result.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> FocusSnapshot {
        FocusSnapshot {
            window: WindowMetadata {
                bundle_id: Some("com.example.editor".into()),
                pid: Some(42),
                title: Some("Draft".into()),
            },
            selection: SelectionSnapshot {
                selected_text: Some("hello".into()),
                file_path: Some("/tmp/draft.txt".into()),
                url: Some("https://example.test".into()),
            },
        }
    }

    #[test]
    fn controller_reports_all_four_restore_states_honestly() {
        for (backend_result, expected) in [
            (BackendRestoreResult::Restored, FocusRestoreStatus::Restored),
            (
                BackendRestoreResult::BestEffort,
                FocusRestoreStatus::BestEffort,
            ),
            (
                BackendRestoreResult::Unsupported,
                FocusRestoreStatus::Unsupported,
            ),
            (
                BackendRestoreResult::PermissionDenied,
                FocusRestoreStatus::PermissionDenied,
            ),
        ] {
            let mut controller = FocusController::new(MockFocusBackend::successful(
                sample_snapshot(),
                backend_result,
            ));
            assert!(controller.capture().is_ok());
            assert_eq!(controller.restore(), Ok(expected));
        }
    }

    #[test]
    fn no_snapshot_is_unsupported_and_restore_error_is_preserved() {
        let mut controller = FocusController::new(MockFocusBackend {
            snapshot: Ok(sample_snapshot()),
            restore_result: Err(FocusError::RestoreFailed("bridge disconnected".into())),
        });
        assert_eq!(controller.restore(), Ok(FocusRestoreStatus::Unsupported));
        assert!(controller.capture().is_ok());
        assert_eq!(
            controller.restore(),
            Err(FocusError::RestoreFailed("bridge disconnected".into()))
        );
        assert_eq!(controller.restore(), Ok(FocusRestoreStatus::Unsupported));
    }

    #[test]
    fn snapshot_unavailable_is_preserved_as_an_error() {
        let mut controller = FocusController::new(MockFocusBackend {
            snapshot: Err(FocusError::SnapshotUnavailable("window closed".into())),
            restore_result: Ok(BackendRestoreResult::Restored),
        });
        assert_eq!(
            controller.capture(),
            Err(FocusError::SnapshotUnavailable("window closed".into()))
        );
        assert_eq!(
            controller.restore(),
            Err(FocusError::SnapshotUnavailable("window closed".into()))
        );
    }

    #[derive(Debug)]
    struct PermissionBridge {
        permission: AccessibilityPermission,
    }

    impl MacOsAccessibilityBridge for PermissionBridge {
        fn accessibility_permission(&self) -> AccessibilityPermission {
            self.permission
        }

        fn active_window(&mut self) -> Result<FocusSnapshot, FocusError> {
            Ok(sample_snapshot())
        }

        fn activate_window(
            &mut self,
            _snapshot: &FocusSnapshot,
        ) -> Result<BackendRestoreResult, FocusError> {
            Ok(BackendRestoreResult::Restored)
        }
    }

    #[test]
    fn macos_accessibility_denial_is_returned_exactly() {
        let mut controller = FocusController::new(MacOsFocusBackend::new(PermissionBridge {
            permission: AccessibilityPermission::Denied,
        }));
        assert_eq!(controller.capture(), Err(FocusError::PermissionDenied));
        assert_eq!(
            controller.restore(),
            Ok(FocusRestoreStatus::PermissionDenied)
        );
    }

    #[test]
    fn snapshot_preserves_window_and_selection_metadata() {
        let expected = sample_snapshot();
        let mut controller = FocusController::new(MockFocusBackend::successful(
            expected.clone(),
            BackendRestoreResult::Restored,
        ));
        let captured = controller.capture().expect("capture should succeed");
        assert_eq!(captured, expected);
        assert!(captured.has_selection());
    }
}
