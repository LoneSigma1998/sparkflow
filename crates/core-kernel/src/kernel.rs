//! In-process hot-path kernel.  The shell only reads the immutable UI snapshot
//! and sends intents.  SQLite, filesystem discovery, and clipboard persistence
//! stay behind bounded worker or database APIs.

use crate::kernel_helpers::{
    authorization_request, parse_key, permission_choice, snapshot_for, unix_seconds,
};
use crate::{
    apps_and_system::{AppScanner, app_search_items, default_app_roots, system_search_items},
    calculator::Calculator,
    clipboard::ClipboardVault,
    files::{FileBuffer, FileManager},
    snippets::{Snippet, SnippetStore},
    universal_actions::ActionCatalog,
    web_search::WebSearch,
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, Policy,
    ResourceScope, Signature, TrustBinding,
};
use sparkflow_core_index::{BlobStore, DatabaseSet};
use sparkflow_core_search::{SearchEngine, SearchItem};
use sparkflow_ui_protocol::{
    ChipTone, Component, IntentSequencer, KeyboardMode, KeyboardReducer, KeyboardState, Notice,
    NoticeTone, PrimitiveCommon, SemanticNode, ThemeTokens, UiIntent, UiIntentKind, UiLimits,
    UiStateSnapshot, validate_snapshot,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use thiserror::Error;

#[derive(Clone, Debug)]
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
}

impl KernelConfig {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
            ..Self::default()
        }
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

struct MutableState {
    sequencer: IntentSequencer,
    reducer: KeyboardReducer,
    pending: Option<AuthorizationRequest>,
    current_items: Vec<SearchItem>,
    active_grants: HashMap<String, String>,
}

pub struct SparkflowKernel {
    config: KernelConfig,
    state: Arc<ArcSwap<UiStateSnapshot>>,
    mutable: Arc<Mutex<MutableState>>,
    pub(crate) database: Arc<DatabaseSet>,
    pub(crate) audit: Arc<AuditLog>,
    pub(crate) blobs: Arc<BlobStore>,
    pub(crate) capabilities: Mutex<CapabilityBroker>,
    pub(crate) search: Arc<SearchEngine>,
    pub(crate) files: Arc<FileManager>,
    pub(crate) clipboard: ClipboardVault,
    pub(crate) snippets: Mutex<SnippetStore>,
    pub(crate) web_search: Mutex<WebSearch>,
    pub(crate) actions: Mutex<ActionCatalog>,
    calculator: Calculator,
    theme: ThemeTokens,
}

impl std::fmt::Debug for SparkflowKernel {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SparkflowKernel")
            .field("data_dir", &self.config.data_dir)
            .finish_non_exhaustive()
    }
}

impl SparkflowKernel {
    pub fn open(config: KernelConfig) -> Result<Self, KernelError> {
        std::fs::create_dir_all(&config.data_dir)?;
        let database = Arc::new(DatabaseSet::open(&config.data_dir)?);
        let audit_path = database.database_path(sparkflow_core_index::DatabaseKind::Audit);
        let audit = Arc::new(match &config.seal_key {
            Some(key) => AuditLog::with_hmac_seal(audit_path, key)?,
            None => AuditLog::open(audit_path)?,
        });
        let blobs = Arc::new(BlobStore::new(
            config.data_dir.join("blobs"),
            config.blob_key,
        )?);
        let initial_items = system_search_items();
        let search = Arc::new(SearchEngine::new(initial_items.clone(), 256));
        let files = Arc::new(FileManager::new(
            Arc::clone(&database),
            64,
            config.file_max_entries,
        ));
        let clipboard = ClipboardVault::new(
            Arc::clone(&database),
            Arc::clone(&blobs),
            Arc::clone(&audit),
            config.clipboard_ttl,
            config.max_clipboard_entries,
        )?;
        let mut capabilities = CapabilityBroker::new(
            Signature {
                signer: "sparkflow-core".into(),
                algorithm: "builtin".into(),
                value: "builtin".into(),
            },
            Policy {
                version: "1".into(),
                allow_pure: true,
                allow_reversible: true,
                sensitive_capabilities: Vec::new(),
            },
        );
        capabilities.register_capability(Capability {
            name: "system.command".into(),
            parameters: serde_json::json!({}),
        });
        capabilities.register_capability(Capability {
            name: "workflow.execute".into(),
            parameters: serde_json::json!({}),
        });
        let theme = if config.dark_mode {
            crate::ui::dark_theme()
        } else {
            ThemeTokens::default()
        };
        let keyboard = KeyboardState::new(KeyboardMode::List, 1, 0);
        let initial = snapshot_for(0, keyboard.clone(), &theme, "", &initial_items);
        validate_snapshot(&initial, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        let kernel = Self {
            config: config.clone(),
            state: Arc::new(ArcSwap::from_pointee(initial)),
            mutable: Arc::new(Mutex::new(MutableState {
                sequencer: IntentSequencer::new(),
                reducer: KeyboardReducer::new(keyboard),
                pending: None,
                current_items: initial_items,
                active_grants: HashMap::new(),
            })),
            database,
            audit,
            blobs,
            capabilities: Mutex::new(capabilities),
            search: Arc::clone(&search),
            files: Arc::clone(&files),
            clipboard,
            snippets: Mutex::new(SnippetStore::default()),
            web_search: Mutex::new(WebSearch::default()),
            actions: Mutex::new(crate::universal_actions::built_in_actions()),
            calculator: Calculator,
            theme,
        };
        let scanner = AppScanner {
            roots: config.app_roots,
            max_depth: config.app_max_depth,
            max_entries: config.app_max_entries,
        };
        let search_for_scan = Arc::clone(&search);
        let state_for_scan = Arc::clone(&kernel.state);
        let mutable_for_scan = Arc::clone(&kernel.mutable);
        let theme_for_scan = kernel.theme.clone();
        let _ = thread::Builder::new()
            .name("sparkflow-app-discovery".into())
            .spawn(move || {
                let mut items = system_search_items();
                items.extend(app_search_items(&scanner.scan()));
                search_for_scan.publish(items.clone());
                if let Ok(mut mutable) = mutable_for_scan.lock()
                    && mutable.sequencer.latest_sequence() == 0
                {
                    mutable.current_items = items.clone();
                    mutable.reducer = KeyboardReducer::new(KeyboardState::new(
                        KeyboardMode::List,
                        items.len().max(1),
                        0,
                    ));
                    let snapshot = snapshot_for(
                        0,
                        mutable.reducer.state().clone(),
                        &theme_for_scan,
                        "",
                        &mutable.current_items,
                    );
                    if validate_snapshot(&snapshot, &UiLimits::default()).is_ok() {
                        state_for_scan.store(Arc::new(snapshot));
                    }
                }
            });
        if !config.file_roots.is_empty() {
            let files = Arc::clone(&files);
            let roots = config.file_roots.clone();
            let depth = config.file_scan_depth;
            let search_for_files = Arc::clone(&search);
            let _ = thread::Builder::new()
                .name("sparkflow-file-index".into())
                .spawn(move || {
                    if let Ok(entries) = files.scan(&roots, depth) {
                        search_for_files.cache_file_candidates(
                            "recent",
                            crate::files::file_search_items(&entries),
                        );
                    }
                });
        }
        Ok(kernel)
    }

    pub fn snapshot(&self) -> Arc<UiStateSnapshot> {
        self.state.load_full()
    }

    pub fn theme(&self) -> ThemeTokens {
        self.theme.clone()
    }

    pub fn search_engine(&self) -> Arc<SearchEngine> {
        Arc::clone(&self.search)
    }

    pub fn databases(&self) -> Arc<DatabaseSet> {
        Arc::clone(&self.database)
    }

    pub fn audit_log(&self) -> Arc<AuditLog> {
        Arc::clone(&self.audit)
    }

    pub fn blob_store(&self) -> Arc<BlobStore> {
        Arc::clone(&self.blobs)
    }

    pub fn files(&self) -> Arc<FileManager> {
        Arc::clone(&self.files)
    }

    pub fn clipboard(&self) -> &ClipboardVault {
        &self.clipboard
    }

    pub fn snippets(&self) -> Result<SnippetStore, KernelError> {
        self.snippets
            .lock()
            .map(|value| value.clone())
            .map_err(|_| KernelError::Poisoned)
    }

    pub fn add_snippet(&self, snippet: Snippet) -> Result<(), KernelError> {
        self.snippets
            .lock()
            .map(|mut value| value.add(snippet))
            .map_err(|_| KernelError::Poisoned)
    }

    pub fn web_search(&self) -> Result<WebSearch, KernelError> {
        self.web_search
            .lock()
            .map(|value| value.clone())
            .map_err(|_| KernelError::Poisoned)
    }

    pub fn configure_web_search(
        &self,
        sources: Vec<crate::web_search::WebSearchSource>,
    ) -> Result<(), KernelError> {
        self.web_search
            .lock()
            .map(|mut value| value.configure(sources))
            .map_err(|_| KernelError::Poisoned)
    }

    pub fn actions(&self) -> Result<ActionCatalog, KernelError> {
        self.actions
            .lock()
            .map(|value| value.clone())
            .map_err(|_| KernelError::Poisoned)
    }

    pub fn calculator(&self) -> Calculator {
        self.calculator
    }

    pub fn open_file_buffer(&self, paths: &[PathBuf]) -> Result<FileBuffer, KernelError> {
        let buffer = self
            .files
            .open_buffer(paths, self.config.file_buffer_ttl)
            .map_err(KernelError::File)?;
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let sequence = mutable.sequencer.latest_sequence().saturating_add(1);
        let _ = mutable
            .sequencer
            .accept(&UiIntent::new(sequence, UiIntentKind::Dismiss));
        let mut snapshot = (*self.snapshot()).clone();
        for path in buffer.paths.iter() {
            let label = path.to_string_lossy().into_owned();
            let id = format!("buffer-{}", label);
            if snapshot.root.children.iter().any(|child| child.id == id) {
                continue;
            }
            snapshot.root.children.push(SemanticNode::new(
                id.clone(),
                "只读文件缓冲区",
                Component::Chip(sparkflow_ui_protocol::Chip {
                    common: PrimitiveCommon::new(id, "只读文件缓冲区"),
                    text: label,
                    tone: ChipTone::Accent,
                    removable: false,
                }),
            ));
        }
        snapshot.sequence = sequence;
        validate_snapshot(&snapshot, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        self.state.store(Arc::new(snapshot));
        drop(mutable);
        Ok(buffer)
    }

    pub fn set_focus_status(
        &self,
        status: crate::universal_actions::FocusStatus,
    ) -> Result<KernelEvent, KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let sequence = mutable.sequencer.latest_sequence().saturating_add(1);
        let _ = mutable
            .sequencer
            .accept(&UiIntent::new(sequence, UiIntentKind::Dismiss));
        let query = mutable.reducer.state().search_query.clone();
        let mut next = snapshot_for(
            sequence,
            mutable.reducer.state().clone(),
            &self.theme,
            &query,
            &mutable.current_items,
        );
        if let Some(body) = crate::universal_actions::focus_notice(status) {
            next.root.children.push(SemanticNode::new(
                "focus-notice",
                "焦点恢复降级",
                Component::Notice(Notice {
                    common: PrimitiveCommon::new("focus-notice", "焦点恢复降级"),
                    title: status.as_str().into(),
                    body,
                    tone: NoticeTone::Warning,
                }),
            ));
        }
        self.publish(next, sequence, "focus_status".into())
    }

    pub fn dispatch(&self, intent: UiIntent) -> Result<KernelEvent, KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let latest = mutable.sequencer.latest_sequence();
        if !mutable.sequencer.accept(&intent) {
            return Err(KernelError::StaleIntent {
                sequence: intent.sequence,
                latest,
            });
        }
        let sequence = intent.sequence;
        let action = match &intent.kind {
            UiIntentKind::SearchChanged { query } => {
                let mut results = self.search.query(query, 24).results;
                if let Some(candidates) = self.search.cached_file_candidates("recent") {
                    let query_lower = query.trim().to_ascii_lowercase();
                    let mut seen = results
                        .iter()
                        .map(|result| result.item.id.clone())
                        .collect::<std::collections::HashSet<_>>();
                    for item in candidates.iter() {
                        let matches = query_lower.is_empty()
                            || item.title.to_ascii_lowercase().contains(&query_lower)
                            || item.content.to_ascii_lowercase().contains(&query_lower);
                        if matches && seen.insert(item.id.clone()) && results.len() < 24 {
                            results.push(sparkflow_core_search::SearchResult {
                                item: item.clone(),
                                score: 0.0,
                                source: sparkflow_core_search::ResultSource::Core,
                            });
                        }
                    }
                }
                if results.is_empty()
                    && let Ok(web) = self.web_search.lock()
                {
                    results.extend(
                        crate::web_search::web_search_items(&web.search(query, false))
                            .into_iter()
                            .map(|item| sparkflow_core_search::SearchResult {
                                item,
                                score: 0.0,
                                source: sparkflow_core_search::ResultSource::Core,
                            }),
                    );
                }
                mutable.current_items = results.into_iter().map(|row| row.item).collect();
                mutable.reducer = KeyboardReducer::new(
                    KeyboardState::new(KeyboardMode::List, mutable.current_items.len().max(1), 0)
                        .with_search_query(query),
                );
                "search_changed".to_owned()
            }
            UiIntentKind::KeyPress { key } => {
                let keyboard_action = mutable.reducer.dispatch(parse_key(key));
                match keyboard_action {
                    sparkflow_ui_protocol::KeyboardAction::Execute => {
                        let id = mutable
                            .current_items
                            .get(mutable.reducer.state().selected_index)
                            .map(|item| item.id.clone())
                            .unwrap_or_default();
                        self.execute_locked(&mut mutable, sequence, &id)?
                    }
                    sparkflow_ui_protocol::KeyboardAction::Confirm { decision_index } => self
                        .complete_permission_locked(
                            &mut mutable,
                            sequence,
                            permission_choice(decision_index),
                        )?,
                    sparkflow_ui_protocol::KeyboardAction::Reject { .. } => self
                        .complete_permission_locked(
                            &mut mutable,
                            sequence,
                            PermissionChoice::Reject,
                        )?,
                    _ => format!("{keyboard_action:?}"),
                }
            }
            UiIntentKind::PermissionDecision { allowed } => self.complete_permission_locked(
                &mut mutable,
                sequence,
                if *allowed {
                    PermissionChoice::AllowOnce
                } else {
                    PermissionChoice::Reject
                },
            )?,
            UiIntentKind::Execute { workflow_id } => {
                self.execute_locked(&mut mutable, sequence, workflow_id)?
            }
            UiIntentKind::Select { index } => {
                let mut keyboard = mutable.reducer.state().clone();
                keyboard.selected_index = (*index).min(keyboard.item_count.saturating_sub(1));
                mutable.reducer = KeyboardReducer::new(keyboard);
                "select".into()
            }
            UiIntentKind::Dismiss => {
                mutable.pending = None;
                mutable.reducer = KeyboardReducer::new(KeyboardState::new(
                    KeyboardMode::List,
                    mutable.current_items.len().max(1),
                    0,
                ));
                "dismiss".into()
            }
            UiIntentKind::OpenPopover { .. } => "open_popover".into(),
            UiIntentKind::OpenStudio { .. } => "open_studio".into(),
            UiIntentKind::CancelExecution { execution_id } => {
                self.audit.append_value(
                    "kernel.cancel",
                    serde_json::json!({ "execution_id": execution_id }),
                )?;
                "cancel".into()
            }
        };
        let query = mutable.reducer.state().search_query.clone();
        let next = if mutable.pending.is_some()
            && mutable.reducer.state().mode == KeyboardMode::PermissionConfirm
        {
            crate::ui::confirmation_snapshot(
                sequence,
                mutable.reducer.state().clone(),
                &self.theme,
                mutable.pending.as_ref(),
            )
        } else {
            snapshot_for(
                sequence,
                mutable.reducer.state().clone(),
                &self.theme,
                &query,
                &mutable.current_items,
            )
        };
        self.publish(next, sequence, action)
    }

    fn execute_locked(
        &self,
        mutable: &mut MutableState,
        _sequence: u64,
        workflow_id: &str,
    ) -> Result<String, KernelError> {
        let request = authorization_request(workflow_id);
        let grant_id = mutable
            .active_grants
            .get(workflow_id)
            .cloned()
            .unwrap_or_else(|| format!("active:{workflow_id}"));
        let decision = self
            .capabilities
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .authorize(&grant_id, &request, unix_seconds());
        match decision {
            AuthorizationDecision::Allowed => {
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({ "workflow_id": workflow_id }),
                )?;
                Ok(format!("execute:{workflow_id}"))
            }
            AuthorizationDecision::RequiresConfirmation { .. } => {
                let query = mutable.reducer.state().search_query.clone();
                mutable.pending = Some(request);
                mutable.reducer = KeyboardReducer::new(
                    KeyboardState::permission_confirm(4).with_search_query(query),
                );
                Ok(format!("confirm:{workflow_id}"))
            }
            AuthorizationDecision::Denied(reason) => Err(KernelError::Snapshot(format!(
                "capability denied: {reason:?}"
            ))),
        }
    }

    fn complete_permission_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        choice: PermissionChoice,
    ) -> Result<String, KernelError> {
        let Some(request) = mutable.pending.take() else {
            return Err(KernelError::Snapshot(
                "no pending permission request".into(),
            ));
        };
        let action = request.resource.clone();
        if matches!(choice, PermissionChoice::Reject) {
            let _broker_decision = self
                .capabilities
                .lock()
                .map_err(|_| KernelError::Poisoned)?
                .authorize(
                    &format!("rejected:{sequence}:{}", request.resource),
                    &request,
                    unix_seconds(),
                );
            self.audit.append_value(
                "capability.rejected",
                serde_json::json!({ "action": action }),
            )?;
        } else {
            let binding = request
                .grant_binding()
                .map_err(|error| KernelError::Snapshot(format!("invalid grant: {error:?}")))?;
            let grant_id = format!("confirm-{sequence}-{}", request.resource);
            let mut broker = self
                .capabilities
                .lock()
                .map_err(|_| KernelError::Poisoned)?;
            match choice {
                PermissionChoice::AllowOnce => {
                    broker.grant_allow_once_bound(grant_id.clone(), binding)
                }
                PermissionChoice::SessionTtl => broker.grant_session_ttl_bound(
                    grant_id.clone(),
                    unix_seconds().saturating_add(900),
                    unix_seconds(),
                    binding,
                ),
                PermissionChoice::ScopedTrust => {
                    let trust = TrustBinding {
                        workflow_hash: request.workflow_hash.clone(),
                        dependency_lock_hash: request.dependency_lock_hash.clone(),
                        signer: request.signer.clone(),
                        capability: request.capability.clone(),
                        scope: ResourceScope::exact([request.resource.clone()]).map_err(
                            |error| KernelError::Snapshot(format!("invalid scope: {error:?}")),
                        )?,
                        policy_version: request.policy_version.clone(),
                    };
                    broker.grant_scoped_trust(grant_id.clone(), trust)
                }
                PermissionChoice::Reject => Ok(()),
            }
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
            if !matches!(
                broker.authorize(&grant_id, &request, unix_seconds()),
                AuthorizationDecision::Allowed
            ) {
                return Err(KernelError::Snapshot(
                    "capability authorization failed".into(),
                ));
            }
            if !matches!(choice, PermissionChoice::AllowOnce) {
                mutable
                    .active_grants
                    .insert(request.resource.clone(), grant_id);
            }
            self.audit.append_value(
                "capability.allowed",
                serde_json::json!({ "action": action, "choice": format!("{choice:?}") }),
            )?;
            self.audit.append_value(
                "kernel.execute",
                serde_json::json!({ "workflow_id": request.resource }),
            )?;
        }
        let query = mutable.reducer.state().search_query.clone();
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(KeyboardMode::List, mutable.current_items.len().max(1), 0)
                .with_search_query(query),
        );
        Ok(format!("permission:{choice:?}"))
    }

    /// Completes the four-button confirmation flow exposed in the right panel.
    pub fn confirm_pending(
        &self,
        sequence: u64,
        choice: PermissionChoice,
    ) -> Result<KernelEvent, KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let latest = mutable.sequencer.latest_sequence();
        if sequence <= latest {
            return Err(KernelError::StaleIntent { sequence, latest });
        }
        let _ = mutable
            .sequencer
            .accept(&UiIntent::new(sequence, UiIntentKind::Dismiss));
        let action = self.complete_permission_locked(&mut mutable, sequence, choice)?;
        let query = mutable.reducer.state().search_query.clone();
        let next = snapshot_for(
            sequence,
            mutable.reducer.state().clone(),
            &self.theme,
            &query,
            &mutable.current_items,
        );
        self.publish(next, sequence, action)
    }

    fn publish(
        &self,
        snapshot: UiStateSnapshot,
        sequence: u64,
        action: String,
    ) -> Result<KernelEvent, KernelError> {
        validate_snapshot(&snapshot, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        self.state.store(Arc::new(snapshot));
        Ok(KernelEvent::Accepted { sequence, action })
    }
}
