//! OS capability contracts. Implementations are injected by the Windows shell.
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSearchBackend {
    ReadDirectoryChangesW,
    EverythingSdk,
    UsnReadOnly,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSearchPolicy {
    pub default_backend: FileSearchBackend,
    pub allow_everything_plugin: bool,
    pub allow_usn_helper: bool,
    pub read_only: bool,
}
impl Default for FileSearchPolicy {
    fn default() -> Self {
        Self {
            default_backend: FileSearchBackend::ReadDirectoryChangesW,
            allow_everything_plugin: false,
            allow_usn_helper: true,
            read_only: true,
        }
    }
}
pub trait FileSearchStrategy {
    fn backend(&self) -> FileSearchBackend;
    fn search(&self, query: &str, limit: usize) -> Result<Vec<String>, FileSearchError>;
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FileSearchError {
    #[error("search backend is unavailable")]
    Unavailable,
    #[error("query must not be empty")]
    EmptyQuery,
    #[error("search result limit is too large")]
    LimitExceeded,
}
#[derive(Debug, Default)]
pub struct ReadDirectoryChangesSearch;
impl FileSearchStrategy for ReadDirectoryChangesSearch {
    fn backend(&self) -> FileSearchBackend {
        FileSearchBackend::ReadDirectoryChangesW
    }
    fn search(&self, query: &str, limit: usize) -> Result<Vec<String>, FileSearchError> {
        if query.trim().is_empty() {
            return Err(FileSearchError::EmptyQuery);
        }
        if limit > 10_000 {
            return Err(FileSearchError::LimitExceeded);
        }
        Ok(Vec::new())
    }
}
#[derive(Debug, Default)]
pub struct EverythingPlugin;
impl FileSearchStrategy for EverythingPlugin {
    fn backend(&self) -> FileSearchBackend {
        FileSearchBackend::EverythingSdk
    }
    fn search(&self, _: &str, _: usize) -> Result<Vec<String>, FileSearchError> {
        Err(FileSearchError::Unavailable)
    }
}
#[derive(Debug, Default)]
pub struct UsnReadOnlyHelper;
impl FileSearchStrategy for UsnReadOnlyHelper {
    fn backend(&self) -> FileSearchBackend {
        FileSearchBackend::UsnReadOnly
    }
    fn search(&self, _: &str, _: usize) -> Result<Vec<String>, FileSearchError> {
        Err(FileSearchError::Unavailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardFormat {
    Text,
    Html,
    Image,
    FileList,
    SensitiveText,
    Password,
    AuthenticationToken,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardMonitorPolicy {
    pub exclude_from_monitor_processing: bool,
    pub can_include_in_history: bool,
    pub allow_format: bool,
}
impl ClipboardMonitorPolicy {
    #[must_use]
    pub const fn for_format(format: ClipboardFormat) -> Self {
        let sensitive = matches!(
            format,
            ClipboardFormat::SensitiveText
                | ClipboardFormat::Password
                | ClipboardFormat::AuthenticationToken
        );
        let unknown = matches!(format, ClipboardFormat::Unknown);
        Self {
            exclude_from_monitor_processing: sensitive,
            can_include_in_history: !sensitive && !unknown,
            allow_format: !sensitive && !unknown,
        }
    }

    /// Evaluates a complete clipboard frame. One sensitive or unknown format
    /// rejects the entire frame so mixed-format data cannot bypass filtering.
    #[must_use]
    pub fn for_frame(formats: &[ClipboardFormat]) -> Self {
        if formats.is_empty()
            || formats
                .iter()
                .any(|format| !Self::for_format(*format).allow_format)
        {
            return Self {
                exclude_from_monitor_processing: true,
                can_include_in_history: false,
                allow_format: false,
            };
        }
        Self {
            exclude_from_monitor_processing: false,
            can_include_in_history: true,
            allow_format: true,
        }
    }

    /// Maps registered Win32 clipboard format names into the fail-closed policy.
    #[must_use]
    pub fn for_registered_names(names: &[&str]) -> Self {
        let formats = names
            .iter()
            .map(|name| match name.to_ascii_lowercase().as_str() {
                "excludeclipboardcontentfrommonitorprocessing"
                | "clipboard viewer ignore"
                | "password"
                | "authenticationtoken" => ClipboardFormat::SensitiveText,
                "canincludeinclipboardhistory" | "text" | "unicode text" => ClipboardFormat::Text,
                "html" | "image" | "filelist" => ClipboardFormat::Unknown,
                _ => ClipboardFormat::Unknown,
            })
            .collect::<Vec<_>>();
        Self::for_frame(&formats)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpapiEnvelope {
    pub version: u16,
    pub algorithm: String,
    pub ciphertext: Vec<u8>,
    pub scope: String,
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DpapiError {
    #[error("DPAPI provider unavailable")]
    Unavailable,
    #[error("plaintext is empty")]
    EmptyPlaintext,
    #[error("invalid envelope")]
    InvalidEnvelope,
}
pub trait DpapiProvider {
    fn protect(&self, plaintext: &[u8], scope: &str) -> Result<DpapiEnvelope, DpapiError>;
    fn unprotect(&self, envelope: &DpapiEnvelope) -> Result<Vec<u8>, DpapiError>;
}
#[derive(Debug, Default)]
pub struct UnsupportedDpapi;
impl DpapiProvider for UnsupportedDpapi {
    fn protect(&self, plaintext: &[u8], _scope: &str) -> Result<DpapiEnvelope, DpapiError> {
        if plaintext.is_empty() {
            return Err(DpapiError::EmptyPlaintext);
        }
        Err(DpapiError::Unavailable)
    }
    fn unprotect(&self, _envelope: &DpapiEnvelope) -> Result<Vec<u8>, DpapiError> {
        Err(DpapiError::Unavailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusRecoveryState {
    Restored,
    BestEffort,
    Unsupported,
    PermissionDenied,
}
impl fmt::Display for FocusRecoveryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Restored => "restored",
            Self::BestEffort => "best_effort",
            Self::Unsupported => "unsupported",
            Self::PermissionDenied => "permission_denied",
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusTarget {
    ForegroundWindow,
    PreviousWindow,
    PreviousControl,
    SelectionAnchor,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusRecovery {
    pub state: FocusRecoveryState,
    pub target: Option<FocusTarget>,
    pub attempts: u8,
}
impl FocusRecovery {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: FocusRecoveryState::Unsupported,
            target: None,
            attempts: 0,
        }
    }
    pub fn restore(&mut self, target: FocusTarget, permission: bool, available: bool) {
        self.attempts = self.attempts.saturating_add(1);
        self.target = Some(target);
        self.state = if !permission {
            FocusRecoveryState::PermissionDenied
        } else if !available {
            FocusRecoveryState::Unsupported
        } else if self.attempts == 1 {
            FocusRecoveryState::Restored
        } else {
            FocusRecoveryState::BestEffort
        };
    }
}
impl Default for FocusRecovery {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_file_policy_is_safe() {
        let p = FileSearchPolicy::default();
        assert_eq!(p.default_backend, FileSearchBackend::ReadDirectoryChangesW);
        assert!(!p.allow_everything_plugin);
        assert!(p.read_only);
    }
    #[test]
    fn clipboard_sensitive_formats_are_filtered() {
        let p = ClipboardMonitorPolicy::for_format(ClipboardFormat::Password);
        assert!(p.exclude_from_monitor_processing);
        assert!(!p.can_include_in_history);
        assert!(!p.allow_format);
        assert!(
            !ClipboardMonitorPolicy::for_frame(&[ClipboardFormat::Text, ClipboardFormat::Unknown])
                .allow_format
        );
        assert!(
            ClipboardMonitorPolicy::for_registered_names(&[
                "ExcludeClipboardContentFromMonitorProcessing"
            ])
            .exclude_from_monitor_processing
        );
    }
    #[test]
    fn focus_recovery_is_four_state() {
        let mut f = FocusRecovery::new();
        f.restore(FocusTarget::PreviousWindow, true, true);
        assert_eq!(f.state, FocusRecoveryState::Restored);
        f.restore(FocusTarget::PreviousControl, true, true);
        assert_eq!(f.state, FocusRecoveryState::BestEffort);
        f.restore(FocusTarget::ForegroundWindow, false, true);
        assert_eq!(f.state, FocusRecoveryState::PermissionDenied);
    }

    #[test]
    fn unsupported_dpapi_never_returns_plaintext_as_ciphertext() {
        let provider = UnsupportedDpapi;
        assert_eq!(
            provider.protect(b"secret", "user"),
            Err(DpapiError::Unavailable)
        );
        assert_eq!(
            provider.unprotect(&DpapiEnvelope {
                version: 1,
                algorithm: "DPAPI".into(),
                ciphertext: vec![1],
                scope: "user".into(),
            }),
            Err(DpapiError::Unavailable)
        );
    }
}
