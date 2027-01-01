//! In-process hot-path kernel.  The shell only reads the immutable UI snapshot
//! and sends intents.  SQLite, filesystem discovery, and clipboard persistence
//! stay behind bounded worker or database APIs.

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
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, EffectClass, Policy,
    ResourceScope, Signature, TrustBinding,
};
use sparkflow_core_index::{BlobStore, DatabaseSet};
use sparkflow_core_search::{SearchEngine, SearchItem};
use sparkflow_ui_protocol::{
    ChipTone, Component, IntentSequencer, Key, KeyboardMode, KeyboardReducer, KeyboardState, List,
    ListItem, Metric, Notice, NoticeTone, PrimitiveCommon, SemanticNode, ThemeTokens,
    UiCapabilities, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
}

pub struct SparkflowKernel {
    config: KernelConfig,
    state: ArcSwap<UiStateSnapshot>,
    mutable: Mutex<MutableState>,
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
        let search = Arc::new(SearchEngine::new(system_search_items(), 256));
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
        let theme = if config.dark_mode {
            crate::ui::dark_theme()
        } else {
            ThemeTokens::default()
        };
        let keyboard = KeyboardState::new(KeyboardMode::List, 1, 0);
        let initial = snapshot_for(0, keyboard.clone(), &theme, "", &[]);
        validate_snapshot(&initial, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        let kernel = Self {
            config: config.clone(),
            state: ArcSwap::from_pointee(initial),
            mutable: Mutex::new(MutableState {
                sequencer: IntentSequencer::new(),
                reducer: KeyboardReducer::new(keyboard),
                pending: None,
            }),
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
        let _ = thread::Builder::new()
            .name("sparkflow-app-discovery".into())
            .spawn(move || {
                let mut items = system_search_items();
                items.extend(app_search_items(&scanner.scan()));
                search_for_scan.publish(items);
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
        let mut snapshot = (*self.snapshot()).clone();
        for path in buffer.paths.iter() {
            let label = path.to_string_lossy().into_owned();
            snapshot.root.children.push(SemanticNode::new(
                format!("buffer-{}", label),
                "只读文件缓冲区",
                Component::Chip(sparkflow_ui_protocol::Chip {
                    common: PrimitiveCommon::new(format!("buffer-{}", label), "只读文件缓冲区"),
                    text: label,
                    tone: ChipTone::Accent,
                    removable: false,
                }),
            ));
        }
        validate_snapshot(&snapshot, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        self.state.store(Arc::new(snapshot));
        Ok(buffer)
    }

    pub fn set_focus_status(
        &self,
        status: crate::universal_actions::FocusStatus,
    ) -> Result<KernelEvent, KernelError> {
        let mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let mut next = snapshot_for(
            self.snapshot().sequence,
            mutable.reducer.state().clone(),
            &self.theme,
            "",
            &[],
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
        drop(mutable);
        self.publish(next, self.snapshot().sequence, "focus_status".into())
    }

    pub fn dispatch(&self, intent: UiIntent) -> Result<KernelEvent, KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        if !mutable.sequencer.accept(&intent) {
            return Ok(KernelEvent::Stale {
                sequence: intent.sequence,
            });
        }
        let previous = self.state.load_full();
        let action: String;
        match &intent.kind {
            UiIntentKind::SearchChanged { query } => {
                mutable.reducer =
                    KeyboardReducer::new(mutable.reducer.state().clone().with_search_query(query));
                action = "search_changed".into();
                let mut results = self.search.query(query, 24).results;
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
                let mut next_keyboard = mutable.reducer.state().clone();
                next_keyboard.item_count = results.len().max(1);
                next_keyboard.selected_index = next_keyboard
                    .selected_index
                    .min(next_keyboard.item_count - 1);
                mutable.reducer = KeyboardReducer::new(next_keyboard);
                let next = snapshot_for(
                    intent.sequence,
                    mutable.reducer.state().clone(),
                    &self.theme,
                    query,
                    &results
                        .iter()
                        .map(|row| row.item.clone())
                        .collect::<Vec<_>>(),
                );
                return self.publish(next, intent.sequence, action);
            }
            UiIntentKind::KeyPress { key } => {
                let key = parse_key(key);
                let keyboard_action = mutable.reducer.dispatch(key);
                action = format!("{keyboard_action:?}");
            }
            UiIntentKind::PermissionDecision { allowed } => {
                action = if *allowed { "allow_once" } else { "reject" }.into();
                if let Some(request) = mutable.pending.take()
                    && *allowed
                {
                    let binding = request.grant_binding().map_err(|error| {
                        KernelError::Snapshot(format!("invalid grant: {error:?}"))
                    })?;
                    let mut broker = self
                        .capabilities
                        .lock()
                        .map_err(|_| KernelError::Poisoned)?;
                    broker
                        .grant_allow_once_bound(format!("intent-{}", intent.sequence), binding)
                        .map_err(|error| KernelError::Snapshot(error.to_string()))?;
                    let decision = broker.authorize(
                        &format!("intent-{}", intent.sequence),
                        &request,
                        unix_seconds(),
                    );
                    if !matches!(decision, AuthorizationDecision::Allowed) {
                        return Err(KernelError::Snapshot(
                            "capability authorization failed".into(),
                        ));
                    }
                }
                self.audit.append_value(
                    "capability.decision",
                    serde_json::json!({ "allowed": allowed }),
                )?;
                mutable.reducer = KeyboardReducer::new(KeyboardState::new(
                    KeyboardMode::List,
                    previous.keyboard.item_count,
                    previous.keyboard.selected_index,
                ));
            }
            UiIntentKind::Execute { workflow_id } => {
                action = format!("execute:{workflow_id}");
                if workflow_id.contains("empty_trash") || workflow_id.contains("quit_application") {
                    mutable.reducer = KeyboardReducer::new(KeyboardState::permission_confirm(4));
                    mutable.pending = Some(AuthorizationRequest {
                        capability: Capability {
                            name: "system.command".into(),
                            parameters: serde_json::json!({}),
                        },
                        resource: workflow_id.clone(),
                        effect: EffectClass::Irreversible,
                        sensitive: false,
                        batch: false,
                        cross_boundary_write: false,
                        workflow_hash: "builtin:m1".into(),
                        dependency_lock_hash: "builtin:m1".into(),
                        signer: "sparkflow-core".into(),
                        policy_version: "1".into(),
                    });
                }
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({ "workflow_id": workflow_id }),
                )?;
            }
            UiIntentKind::Select { index } => {
                let mut keyboard = mutable.reducer.state().clone();
                keyboard.selected_index = (*index).min(keyboard.item_count.saturating_sub(1));
                mutable.reducer = KeyboardReducer::new(keyboard);
                action = "select".into();
            }
            UiIntentKind::Dismiss => {
                mutable.reducer =
                    KeyboardReducer::new(KeyboardState::new(KeyboardMode::List, 1, 0));
                action = "dismiss".into();
            }
            UiIntentKind::OpenPopover { .. } => {
                action = "open_popover".into();
            }
            UiIntentKind::OpenStudio { .. } => {
                action = "open_studio".into();
            }
            UiIntentKind::CancelExecution { execution_id } => {
                self.audit.append_value(
                    "kernel.cancel",
                    serde_json::json!({ "execution_id": execution_id }),
                )?;
                action = "cancel".into();
            }
        }
        let next = if matches!(intent.kind, UiIntentKind::Execute { .. })
            && mutable.reducer.state().mode == KeyboardMode::PermissionConfirm
        {
            crate::ui::confirmation_snapshot(
                intent.sequence,
                mutable.reducer.state().clone(),
                &self.theme,
            )
        } else {
            let query = mutable.reducer.state().search_query.clone();
            snapshot_for(
                intent.sequence,
                mutable.reducer.state().clone(),
                &self.theme,
                &query,
                &[],
            )
        };
        self.publish(next, intent.sequence, action)
    }

    /// Completes the four-button confirmation flow exposed in the right panel.
    pub fn confirm_pending(
        &self,
        sequence: u64,
        choice: PermissionChoice,
    ) -> Result<KernelEvent, KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let Some(request) = mutable.pending.take() else {
            return Err(KernelError::Snapshot(
                "no pending permission request".into(),
            ));
        };
        let action = request.resource.clone();
        if !matches!(choice, PermissionChoice::Reject) {
            let binding = request
                .grant_binding()
                .map_err(|error| KernelError::Snapshot(format!("invalid grant: {error:?}")))?;
            let grant_id = format!("confirm-{sequence}");
            let mut broker = self
                .capabilities
                .lock()
                .map_err(|_| KernelError::Poisoned)?;
            match choice {
                PermissionChoice::AllowOnce => broker
                    .grant_allow_once_bound(grant_id.clone(), binding)
                    .map_err(|error| KernelError::Snapshot(error.to_string()))?,
                PermissionChoice::SessionTtl => broker
                    .grant_session_ttl_bound(
                        grant_id.clone(),
                        unix_seconds().saturating_add(900),
                        unix_seconds(),
                        binding,
                    )
                    .map_err(|error| KernelError::Snapshot(error.to_string()))?,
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
                    broker
                        .grant_scoped_trust(grant_id.clone(), trust)
                        .map_err(|error| KernelError::Snapshot(error.to_string()))?;
                }
                PermissionChoice::Reject => {}
            }
            if !matches!(
                broker.authorize(&grant_id, &request, unix_seconds()),
                AuthorizationDecision::Allowed
            ) {
                return Err(KernelError::Snapshot(
                    "capability authorization failed".into(),
                ));
            }
        }
        self.audit.append_value(
            if matches!(choice, PermissionChoice::Reject) {
                "capability.rejected"
            } else {
                "capability.allowed"
            },
            serde_json::json!({ "action": action, "choice": format!("{choice:?}") }),
        )?;
        mutable.reducer = KeyboardReducer::new(KeyboardState::new(KeyboardMode::List, 1, 0));
        let next = snapshot_for(
            sequence,
            mutable.reducer.state().clone(),
            &self.theme,
            "",
            &[],
        );
        drop(mutable);
        self.publish(next, sequence, "permission_decision".into())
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

fn parse_key(value: &str) -> Key {
    match value.to_ascii_lowercase().as_str() {
        "up" | "arrowup" => Key::Up,
        "down" | "arrowdown" => Key::Down,
        "enter" => Key::Enter,
        "right" | "arrowright" => Key::Right,
        "escape" | "esc" => Key::Escape,
        "tab" => Key::Tab,
        "shiftenter" | "shift+enter" => Key::ShiftEnter,
        other => Key::Other(other.to_owned()),
    }
}

fn snapshot_for(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    query: &str,
    items: &[SearchItem],
) -> UiStateSnapshot {
    let rows = items
        .iter()
        .map(|item| {
            SemanticNode::new(
                item.id.clone(),
                item.title.clone(),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(item.id.clone(), item.title.clone()),
                    title: item.title.clone(),
                    subtitle: Some(item.content.clone()),
                    status: Some(item.source.clone()),
                }),
            )
        })
        .collect::<Vec<_>>();
    let list = SemanticNode::new(
        "results",
        "搜索结果",
        Component::List(List {
            common: PrimitiveCommon::new("results", "搜索结果"),
            items: items.iter().map(|item| item.title.clone()).collect(),
            selected_index: keyboard.selected_index,
            empty_label: "没有结果".into(),
        }),
    )
    .with_children(rows);
    let search = SemanticNode::new(
        "query",
        "搜索输入",
        Component::SearchField(sparkflow_ui_protocol::SearchField {
            common: PrimitiveCommon::new("query", "搜索输入"),
            placeholder: "搜索应用、文件或动作".into(),
            query: query.into(),
            shortcut: Some("⌘K".into()),
        }),
    );
    let mut children = vec![search, list];
    if let Ok(result) = Calculator.evaluate(query) {
        children.push(SemanticNode::new(
            "metric",
            "计算结果",
            Component::Metric(Metric {
                common: PrimitiveCommon::new("metric", "计算结果"),
                label: "结果".into(),
                value: result.display,
                unit: result.unit,
                trend: None,
            }),
        ));
    }
    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence,
        keyboard: keyboard.clone(),
        capabilities: UiCapabilities {
            theme: theme.clone(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "Sparkflow",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Sparkflow"),
                items: vec!["Sparkflow".into()],
                selected_index: 0,
                empty_label: "".into(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
