//! Configuration, error, event, and permission choice types for [`crate::SparkflowKernel`].

use crate::{
    apps_and_system::default_app_roots,
    dictionary::{DictionaryLookupFn, SpellCheckFn},
    dynamic_commands::{RunningAppsProvider, VolumesProvider},
    spotlight::SpotlightProvider,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use thiserror::Error;

/// Hard upper bound on active built-in capability grants tracked in memory (`CARBON-P2-5`).
pub const MAX_ACTIVE_GRANTS: usize = 256;

#[derive(Debug, Default)]
pub(crate) struct BoundedActiveGrants {
    grants: HashMap<String, String>,
    order: VecDeque<String>,
}

impl BoundedActiveGrants {
    pub(crate) fn get(&self, key: &str) -> Option<&String> {
        self.grants.get(key)
    }

    pub(crate) fn insert(&mut self, key: String, grant_id: String) {
        if !self.grants.contains_key(&key) {
            if self.grants.len() >= MAX_ACTIVE_GRANTS
                && let Some(oldest) = self.order.pop_front()
            {
                self.grants.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.grants.insert(key, grant_id);
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<String> {
        let removed = self.grants.remove(key);
        if removed.is_some() {
            self.order.retain(|item| item != key);
        }
        removed
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.grants.len()
    }
}

#[derive(Clone)]
pub struct KernelConfig {
    pub data_dir: PathBuf,
    pub blob_key: [u8; 32],
    pub app_roots: Vec<PathBuf>,
    pub app_max_entries: usize,
    pub app_max_depth: usize,
    pub file_max_entries: usize,
    pub file_roots: Vec<PathBuf>,
    pub file_scan_depth: usize,
    pub clipboard_ttl: Duration,
    pub max_clipboard_entries: usize,
    pub file_buffer_ttl: Duration,
    pub dark_mode: bool,
    pub seal_key: Option<Vec<u8>>,
    /// Guardrail: defaults to `false` so unit/integration tests calling `KernelConfig::new`
    /// never trigger real OS side effects (locking screen, opening browsers/apps, etc.).
    /// Interactive desktop launches should use `KernelConfig::interactive(data_dir)` or set `true`.
    pub execute_os_actions: bool,
    /// Optional pluggable native dictionary callback for `define <word>` / `d <word>`.
    pub dictionary_lookup: Option<DictionaryLookupFn>,
    /// Optional pluggable spell-check callback for `spell <word>`.
    pub spell_check: Option<SpellCheckFn>,
    /// Optional pluggable Spotlight / OS file search provider for `'<query>`, `open `, `find `, `in `, `tags `.
    pub spotlight_provider: Option<Arc<dyn SpotlightProvider>>,
    /// Optional explicit Chromium-family JSON `Bookmarks` files for `bm` / `bm <query>`.
    /// When `None`, interactive non-test launches auto-detect common browser bookmark files.
    pub bookmark_sources: Option<Vec<PathBuf>>,
    /// Optional pluggable provider of running GUI applications for `quit`/`forcequit`/`hide`.
    pub running_apps_provider: Option<Arc<dyn RunningAppsProvider>>,
    /// Optional pluggable provider of mounted `/Volumes/*` volumes for `eject`.
    pub volumes_provider: Option<Arc<dyn VolumesProvider>>,
}

impl std::fmt::Debug for KernelConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KernelConfig")
            .field("data_dir", &self.data_dir)
            .field("app_roots", &self.app_roots)
            .field("dark_mode", &self.dark_mode)
            .field("execute_os_actions", &self.execute_os_actions)
            .field("has_dictionary_lookup", &self.dictionary_lookup.is_some())
            .field("has_spell_check", &self.spell_check.is_some())
            .field("has_spotlight_provider", &self.spotlight_provider.is_some())
            .field("bookmark_sources", &self.bookmark_sources)
            .finish_non_exhaustive()
    }
}

impl KernelConfig {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
            ..Self::default()
        }
    }

    /// Production configuration enabling real parameterized OS action execution.
    pub fn interactive(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
            execute_os_actions: true,
            ..Self::default()
        }
    }

    pub fn with_dictionary_lookup(mut self, lookup: DictionaryLookupFn) -> Self {
        self.dictionary_lookup = Some(lookup);
        self
    }

    pub fn with_spell_check(mut self, checker: SpellCheckFn) -> Self {
        self.spell_check = Some(checker);
        self
    }

    pub fn with_spotlight_provider(mut self, provider: Arc<dyn SpotlightProvider>) -> Self {
        self.spotlight_provider = Some(provider);
        self
    }

    pub fn with_bookmark_sources(mut self, sources: Vec<PathBuf>) -> Self {
        self.bookmark_sources = Some(sources);
        self
    }

    pub fn with_running_apps_provider(mut self, provider: Arc<dyn RunningAppsProvider>) -> Self {
        self.running_apps_provider = Some(provider);
        self
    }

    pub fn with_volumes_provider(mut self, provider: Arc<dyn VolumesProvider>) -> Self {
        self.volumes_provider = Some(provider);
        self
    }
}

impl Default for KernelConfig {
    fn default() -> Self {
        let mut blob_key = [0_u8; 32];
        if getrandom::fill(&mut blob_key).is_err() {
            blob_key.copy_from_slice(b"sparkflow-m1-test-key-32-bytes!!");
        }
        Self {
            data_dir: PathBuf::from(".sparkflow"),
            blob_key,
            app_roots: default_app_roots(),
            app_max_entries: 4_096,
            app_max_depth: 3,
            file_max_entries: 4_096,
            file_roots: Vec::new(),
            file_scan_depth: 3,
            clipboard_ttl: Duration::from_secs(86_400),
            max_clipboard_entries: 1_024,
            file_buffer_ttl: Duration::from_secs(900),
            dark_mode: false,
            seal_key: None,
            execute_os_actions: false,
            dictionary_lookup: None,
            spell_check: None,
            spotlight_provider: None,
            bookmark_sources: None,
            running_apps_provider: None,
            volumes_provider: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum KernelError {
    #[error("database: {0}")]
    Database(#[from] sparkflow_core_index::DatabaseError),
    #[error("kernel I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("blob store: {0}")]
    Blob(#[from] sparkflow_core_index::BlobError),
    #[error("audit: {0}")]
    Audit(#[from] sparkflow_core_audit::AuditError),
    #[error("clipboard: {0}")]
    Clipboard(#[from] crate::clipboard::ClipboardError),
    #[error("file: {0}")]
    File(#[from] crate::files::FileError),
    #[error("action: {0}")]
    Action(#[from] crate::executor::ActionError),
    #[error("UI snapshot failed validation: {0}")]
    Snapshot(String),
    #[error("kernel state lock poisoned")]
    Poisoned,
    #[error("stale intent sequence {sequence}, latest {latest}")]
    StaleIntent { sequence: u64, latest: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelEvent {
    Accepted { sequence: u64, action: String },
    Stale { sequence: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionChoice {
    AllowOnce,
    SessionTtl,
    ScopedTrust,
    Reject,
}
