//! In-process hot-path kernel.  The shell only reads the immutable UI snapshot
//! and sends intents.  SQLite, filesystem discovery, and clipboard persistence
//! stay behind bounded worker or database APIs.

use crate::executor::{
    ActionExecutor, ActionKind, ExecutionOutcome, NoopExecutor, OsActionExecutor,
};
use crate::files::is_path_navigation_query;
use crate::kernel_config::BoundedActiveGrants;
pub use crate::kernel_config::{
    KernelConfig, KernelError, KernelEvent, MAX_ACTIVE_GRANTS, PermissionChoice,
};
use crate::kernel_helpers::{
    BUILTIN_POLICY_VERSION, BUILTIN_SIGNER, authorization_request, build_action_request,
    build_trust_binding, find_system_command, is_allowed_builtin_capability, parse_key,
    parse_quick_select_index, permission_choice, should_record_frecency, snapshot_for,
    unix_seconds, validate_authorization_request,
};
use crate::search_modes::{
    FrecencyTable, PrewarmedSearch, evaluate_search, load_keyword_latches, persist_keyword_latch,
    should_record_keyword_latch, strip_mode_prefix, studio_search_item,
};
use crate::universal_actions::{ContextualAction, contextual_actions_for_item};
use crate::{
    apps_and_system::{AppScanner, SystemCommand, app_search_items, system_search_items},
    bookmarks::BookmarkIndex,
    calculator::Calculator,
    clipboard::ClipboardVault,
    dictionary::{DictionaryCache, SpellCheckFn, parse_dictionary_query},
    dynamic_commands::{
        NoopRunningAppsProvider, NoopVolumesProvider, OsRunningAppsProvider, OsVolumesProvider,
        RunningAppsProvider, VolumesProvider, parse_dynamic_app_query, parse_eject_query,
    },
    file_buffer::{FileBuffer as StagedFileBuffer, parse_file_buffer_hotkey},
    files::{FileBuffer, FileManager},
    query_history::{HistoryNavigation, QueryHistory},
    snippets::{Snippet, SnippetStore, load_persisted_snippets},
    spotlight::{
        NoopSpotlightProvider, OsSpotlightProvider, SpotlightEngine, SpotlightProvider,
        parse_spotlight_query,
    },
    system_settings::system_settings_search_items,
    universal_actions::ActionCatalog,
    web_search::WebSearch,
};
use arc_swap::ArcSwap;
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, CapabilityBroker, DenialReason, Policy, Signature,
};
use sparkflow_core_index::{BlobStore, DatabaseSet};
use sparkflow_core_search::{SearchEngine, SearchItem};
use sparkflow_ui_protocol::{
    IntentSequencer, KeyboardAction, KeyboardMode, KeyboardReducer, KeyboardState, ThemeTokens,
    UiIntent, UiIntentKind, UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

pub(crate) struct PendingExecution {
    pub(crate) workflow_id: String,
    pub(crate) request: AuthorizationRequest,
    pub(crate) return_selected_index: usize,
    pub(crate) display_title: Option<String>,
    pub(crate) external: Option<crate::external_workflow::PendingExternalWorkflow>,
    pub(crate) batch_paths: Option<Vec<PathBuf>>,
}

pub(crate) struct PopoverSession {
    pub(crate) target: SearchItem,
    pub(crate) all_actions: Vec<ContextualAction>,
    pub(crate) filtered_actions: Vec<ContextualAction>,
    pub(crate) filter_query: String,
    pub(crate) return_query: String,
    pub(crate) return_selected_index: usize,
    pub(crate) batch_paths: Option<Vec<PathBuf>>,
}

pub(crate) struct MutableState {
    pub(crate) sequencer: IntentSequencer,
    pub(crate) reducer: KeyboardReducer,
    pub(crate) pending: Option<PendingExecution>,
    pub(crate) popover: Option<PopoverSession>,
    pub(crate) file_buffer: StagedFileBuffer,
    pub(crate) smart_clipboard: crate::smart_clipboard::SmartClipboardSession,
    pub(crate) query_history: QueryHistory,
    pub(crate) last_browsed_dir: Option<PathBuf>,
    pub(crate) current_items: Vec<SearchItem>,
    pub(crate) active_grants: BoundedActiveGrants,
    pub(crate) active_external_grants: crate::external_workflow::BoundedExternalGrants,
    pub(crate) approved_external: Option<crate::external_workflow::ApprovedExternalExecution>,
    pub(crate) frecency: FrecencyTable,
    pub(crate) last_outcome: Option<ExecutionOutcome>,
}

pub struct SparkflowKernel {
    config: KernelConfig,
    pub(crate) state: Arc<ArcSwap<UiStateSnapshot>>,
    pub(crate) mutable: Arc<Mutex<MutableState>>,
    pub(crate) executor: Arc<dyn ActionExecutor>,
    pub(crate) database: Arc<DatabaseSet>,
    pub(crate) audit: Arc<AuditLog>,
    pub(crate) blobs: Arc<BlobStore>,
    pub(crate) capabilities: Mutex<CapabilityBroker>,
    pub(crate) external_brokers: Mutex<crate::external_workflow::ExternalBrokerPool>,
    pub(crate) search: Arc<SearchEngine>,
    pub(crate) files: Arc<FileManager>,
    pub(crate) clipboard: ClipboardVault,
    pub(crate) pending_paste_text: Mutex<Option<String>>,
    pub(crate) snippets: Mutex<SnippetStore>,
    pub(crate) web_search: Mutex<WebSearch>,
    pub(crate) actions: Mutex<ActionCatalog>,
    spotlight: SpotlightEngine,
    bookmarks: BookmarkIndex,
    dictionary: DictionaryCache,
    spell_check: Option<SpellCheckFn>,
    running_apps: Arc<dyn RunningAppsProvider>,
    volumes: Arc<dyn VolumesProvider>,
    latest_sequence: AtomicU64,
    in_popover_mode: AtomicBool,
    calculator: Calculator,
    pub(crate) theme: ThemeTokens,
}

impl std::fmt::Debug for SparkflowKernel {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SparkflowKernel")
            .field("data_dir", &self.config.data_dir)
            .field("execute_os_actions", &self.config.execute_os_actions)
            .finish_non_exhaustive()
    }
}

impl SparkflowKernel {
    pub fn open(config: KernelConfig) -> Result<Self, KernelError> {
        let executor: Arc<dyn ActionExecutor> = if config.execute_os_actions {
            Arc::new(OsActionExecutor::new())
        } else {
            Arc::new(NoopExecutor)
        };
        Self::open_with_executor(config, executor)
    }

    pub fn open_with_executor(
        config: KernelConfig,
        executor: Arc<dyn ActionExecutor>,
    ) -> Result<Self, KernelError> {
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
        let frecency = FrecencyTable::load(&database);
        let mut initial_items = system_search_items();
        initial_items.extend(system_settings_search_items());
        initial_items.push(studio_search_item());
        frecency.apply_to_items(&mut initial_items);
        let search = Arc::new(SearchEngine::new(initial_items.clone(), 256));
        search.load_latch_entries(load_keyword_latches(&database));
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
        let capabilities = CapabilityBroker::new(
            Signature {
                signer: BUILTIN_SIGNER.into(),
                algorithm: "builtin".into(),
                value: "builtin".into(),
            },
            Policy {
                version: BUILTIN_POLICY_VERSION.into(),
                allow_pure: true,
                allow_reversible: true,
                sensitive_capabilities: Vec::new(),
            },
        );
        let theme = if config.dark_mode {
            crate::ui::dark_theme()
        } else {
            ThemeTokens::default()
        };
        let keyboard = KeyboardState::new(KeyboardMode::List, initial_items.len().max(1), 0);
        let initial = snapshot_for(0, keyboard.clone(), &theme, "", &initial_items, None, &[]);
        validate_snapshot(&initial, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        let spotlight_provider: Arc<dyn SpotlightProvider> =
            if let Some(provider) = config.spotlight_provider.clone() {
                provider
            } else if config.execute_os_actions {
                Arc::new(OsSpotlightProvider)
            } else {
                Arc::new(NoopSpotlightProvider)
            };
        let bookmark_sources = match config.bookmark_sources.clone() {
            Some(sources) => sources,
            None if config.execute_os_actions && !cfg!(test) => {
                crate::bookmarks::default_bookmark_sources()
            }
            None => Vec::new(),
        };
        let bookmarks = BookmarkIndex::new(bookmark_sources);
        if config.execute_os_actions && bookmarks.has_sources() {
            let _ = bookmarks.warm_background();
        }
        let dictionary = DictionaryCache::new(config.dictionary_lookup.clone());
        let spell_check = config.spell_check.clone();
        let running_apps: Arc<dyn RunningAppsProvider> =
            if let Some(provider) = config.running_apps_provider.clone() {
                provider
            } else if config.execute_os_actions {
                Arc::new(OsRunningAppsProvider)
            } else {
                Arc::new(NoopRunningAppsProvider)
            };
        let volumes: Arc<dyn VolumesProvider> =
            if let Some(provider) = config.volumes_provider.clone() {
                provider
            } else if config.execute_os_actions {
                Arc::new(OsVolumesProvider)
            } else {
                Arc::new(NoopVolumesProvider)
            };
        let initial_snippets = SnippetStore::new(load_persisted_snippets(&database));
        let kernel = Self {
            config: config.clone(),
            state: Arc::new(ArcSwap::from_pointee(initial)),
            mutable: Arc::new(Mutex::new(MutableState {
                sequencer: IntentSequencer::new(),
                reducer: KeyboardReducer::new(keyboard),
                pending: None,
                popover: None,
                file_buffer: StagedFileBuffer::new(),
                smart_clipboard: crate::smart_clipboard::SmartClipboardSession::default(),
                query_history: QueryHistory::new(),
                last_browsed_dir: None,
                current_items: initial_items,
                active_grants: BoundedActiveGrants::default(),
                active_external_grants: crate::external_workflow::BoundedExternalGrants::default(),
                approved_external: None,
                frecency,
                last_outcome: None,
            })),
            executor,
            database,
            audit,
            blobs,
            capabilities: Mutex::new(capabilities),
            external_brokers: Mutex::new(crate::external_workflow::ExternalBrokerPool::default()),
            search: Arc::clone(&search),
            files: Arc::clone(&files),
            clipboard,
            pending_paste_text: Mutex::new(None),
            snippets: Mutex::new(initial_snippets),
            web_search: Mutex::new(WebSearch::default()),
            actions: Mutex::new(crate::universal_actions::built_in_actions()),
            spotlight: SpotlightEngine::new(spotlight_provider),
            bookmarks,
            dictionary,
            spell_check,
            running_apps,
            volumes,
            latest_sequence: AtomicU64::new(0),
            in_popover_mode: AtomicBool::new(false),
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
                items.extend(system_settings_search_items());
                items.push(studio_search_item());
                items.extend(app_search_items(&scanner.scan()));
                if let Ok(mut mutable) = mutable_for_scan.lock() {
                    mutable.frecency.apply_to_items(&mut items);
                    search_for_scan.publish(items.clone());
                    if mutable.sequencer.latest_sequence() == 0 {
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
                            mutable.file_buffer.chip_label().as_deref(),
                            mutable.file_buffer.list(),
                        );
                        if validate_snapshot(&snapshot, &UiLimits::default()).is_ok() {
                            state_for_scan.store(Arc::new(snapshot));
                        }
                    }
                } else {
                    search_for_scan.publish(items);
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

    pub fn last_outcome(&self) -> Option<ExecutionOutcome> {
        self.mutable
            .lock()
            .ok()
            .and_then(|guard| guard.last_outcome.clone())
    }

    pub fn theme(&self) -> ThemeTokens {
        self.theme.clone()
    }

    pub fn search_engine(&self) -> Arc<SearchEngine> {
        Arc::clone(&self.search)
    }

    /// Returns the active Keyword Latching entry for `keyword`, if any.
    pub fn keyword_latch(&self, keyword: &str) -> Option<sparkflow_core_search::LatchEntry> {
        self.search.latch_for(keyword)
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
        self.sync_latest_sequence(mutable.sequencer.latest_sequence());
        let mut snapshot = (*self.snapshot()).clone();
        crate::ui::attach_file_buffer_chips(&mut snapshot, &buffer.paths);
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
        self.sync_latest_sequence(mutable.sequencer.latest_sequence());
        let query = mutable.reducer.state().search_query.clone();
        let mut next = snapshot_for(
            sequence,
            mutable.reducer.state().clone(),
            &self.theme,
            &query,
            &mutable.current_items,
            mutable.file_buffer.chip_label().as_deref(),
            mutable.file_buffer.list(),
        );
        crate::ui::attach_focus_notice(&mut next, status);
        self.publish(next, sequence, "focus_status".into())
    }

    pub(crate) fn sync_latest_sequence(&self, seq: u64) {
        self.latest_sequence.store(seq, Ordering::Release);
    }

    pub fn dispatch(&self, intent: UiIntent) -> Result<KernelEvent, KernelError> {
        // Pre-warm potentially slow cold-path providers (dictionary, Spotlight,
        // bookmarks, running apps, volumes) completely OUTSIDE `mutable.lock()`
        // so hot-path readers/intents never block on disk or subprocess IO (`CARBON-P0-4`).
        let prewarmed = if let UiIntentKind::SearchChanged { query } = &intent.kind
            && intent.sequence > self.latest_sequence.load(Ordering::Acquire)
            && !self.in_popover_mode.load(Ordering::Acquire)
        {
            Some(self.prewarm_cold_search_unlocked(query))
        } else {
            None
        };

        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let latest = mutable.sequencer.latest_sequence();
        if !mutable.sequencer.accept(&intent) {
            return Err(KernelError::StaleIntent {
                sequence: intent.sequence,
                latest,
            });
        }
        self.latest_sequence
            .store(mutable.sequencer.latest_sequence(), Ordering::Release);
        let sequence = intent.sequence;
        mutable.last_outcome = None;
        self.clear_pending_paste_text();
        let action = match &intent.kind {
            UiIntentKind::SearchChanged { query } => {
                if mutable.reducer.state().mode == KeyboardMode::PopoverForm
                    && mutable.popover.is_some()
                {
                    self.apply_popover_filter_locked(&mut mutable, query)
                } else {
                    mutable.query_history.reset_cursor();
                    self.apply_search_locked_with_prewarm(&mut mutable, query, prewarmed)?;
                    "search_changed".to_owned()
                }
            }
            UiIntentKind::KeyPress { key } => {
                self.handle_key_press_locked(&mut mutable, sequence, key)?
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
                if keyboard.mode == KeyboardMode::PopoverForm {
                    keyboard.field_index = (*index).min(keyboard.field_count.saturating_sub(1));
                } else {
                    keyboard.selected_index = (*index).min(keyboard.item_count.saturating_sub(1));
                }
                mutable.reducer = KeyboardReducer::new(keyboard);
                "select".into()
            }
            UiIntentKind::Dismiss => {
                mutable.pending = None;
                mutable.popover = None;
                mutable.approved_external = None;
                mutable.smart_clipboard.exit();
                mutable.query_history.reset_cursor();
                mutable.reducer = KeyboardReducer::new(KeyboardState::new(
                    KeyboardMode::List,
                    mutable.current_items.len().max(1),
                    0,
                ));
                mutable.last_outcome = Some(ExecutionOutcome {
                    executed: false,
                    should_hide_panel: true,
                    open_studio: false,
                    paste_to_frontmost: false,
                    message: "已关闭面板".into(),
                });
                "dismiss".into()
            }
            UiIntentKind::OpenPopover { .. } => self.open_popover_locked(&mut mutable),
            UiIntentKind::OpenStudio { .. } => {
                self.execute_locked(&mut mutable, sequence, "studio:open")?
            }
            UiIntentKind::CancelExecution { execution_id } => {
                self.audit.append_value(
                    "kernel.cancel",
                    serde_json::json!({ "execution_id": execution_id }),
                )?;
                "cancel".into()
            }
        };
        let next = self.build_snapshot_locked(&mutable, sequence);
        self.in_popover_mode.store(
            mutable.reducer.state().mode == KeyboardMode::PopoverForm && mutable.popover.is_some(),
            Ordering::Release,
        );
        self.publish(next, sequence, action)
    }

    fn prewarm_cold_search_unlocked(&self, query: &str) -> PrewarmedSearch {
        let mut prewarmed = PrewarmedSearch::default();
        let trimmed = query.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('>')
            || is_path_navigation_query(trimmed)
            || crate::smart_clipboard::extract_smart_clipboard_query(trimmed).is_some()
        {
            return prewarmed;
        }
        if let Some(file_query) = parse_spotlight_query(trimmed) {
            prewarmed.spotlight_items = Some(
                self.spotlight
                    .search_items(file_query.mode, file_query.term),
            );
        } else if let Some(word) = parse_dictionary_query(trimmed) {
            prewarmed.dictionary_items = Some(self.dictionary.mode_items(word));
        } else if let Some(keyword) = strip_mode_prefix(trimmed, "bm") {
            prewarmed.bookmark_items = Some(self.bookmarks.search_items(keyword));
        } else if parse_dynamic_app_query(query).is_some() {
            prewarmed.running_apps = Some(self.running_apps.running_apps());
        } else if parse_eject_query(query).is_some() {
            prewarmed.volumes = Some(self.volumes.mounted_volumes());
        }
        prewarmed
    }

    pub(crate) fn apply_search_locked(
        &self,
        mutable: &mut MutableState,
        query: &str,
    ) -> Result<(), KernelError> {
        self.apply_search_locked_with_prewarm(mutable, query, None)
    }

    fn apply_search_locked_with_prewarm(
        &self,
        mutable: &mut MutableState,
        query: &str,
        prewarmed: Option<PrewarmedSearch>,
    ) -> Result<(), KernelError> {
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        let web = self
            .web_search
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        mutable.popover = None;
        mutable.pending = None;
        mutable.approved_external = None;
        let trimmed = query.trim();
        if let Some(keyword) = crate::smart_clipboard::extract_smart_clipboard_query(trimmed) {
            mutable
                .smart_clipboard
                .enter_from_query(query, keyword, &self.clipboard, &snippets);
            mutable.current_items = mutable.smart_clipboard.search_items();
        } else if mutable.smart_clipboard.is_active() && mutable.smart_clipboard.triggered_by_hotkey
        {
            mutable
                .smart_clipboard
                .enter_from_query(query, trimmed, &self.clipboard, &snippets);
            mutable.current_items = mutable.smart_clipboard.search_items();
        } else {
            mutable.smart_clipboard.exit();
            if is_path_navigation_query(trimmed)
                && let Some(browse) = crate::files::browse_directory_query(trimmed, 1)
                && !browse.directory.as_os_str().is_empty()
                && browse.directory.is_dir()
            {
                mutable.last_browsed_dir = Some(browse.directory);
            }
            mutable.current_items = evaluate_search(
                query,
                &self.search,
                &self.clipboard,
                &snippets,
                &web,
                self.calculator,
                &self.spotlight,
                &self.dictionary,
                self.spell_check.as_ref(),
                &self.bookmarks,
                self.running_apps.as_ref(),
                self.volumes.as_ref(),
                mutable.last_browsed_dir.as_deref(),
                prewarmed,
            );
        }
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(KeyboardMode::List, mutable.current_items.len().max(1), 0)
                .with_search_query(query),
        );
        Ok(())
    }

    fn handle_key_press_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        key: &str,
    ) -> Result<String, KernelError> {
        if crate::smart_clipboard::is_open_smart_clipboard_hotkey(key) {
            return self.open_smart_clipboard_hotkey_locked(mutable);
        }

        if mutable.smart_clipboard.is_active() && mutable.reducer.state().mode == KeyboardMode::List
        {
            return self.handle_smart_clipboard_key_locked(mutable, sequence, key);
        }

        if mutable.reducer.state().mode == KeyboardMode::List
            && let Some(index) = parse_quick_select_index(key)
        {
            if index >= mutable.current_items.len() {
                return Ok("quick_select_noop".into());
            }
            let mut keyboard = mutable.reducer.state().clone();
            keyboard.selected_index = index;
            mutable.reducer = KeyboardReducer::new(keyboard);
            return self.execute_selected_list_item_locked(mutable, sequence);
        }

        let current_mode = mutable.reducer.state().mode;
        if current_mode == KeyboardMode::List
            && let Some(hotkey) = parse_file_buffer_hotkey(key)
        {
            return self.handle_file_buffer_hotkey_locked(mutable, hotkey);
        }
        if current_mode == KeyboardMode::List
            && let Some(action) = self.try_handle_list_shortcut_locked(mutable, key)?
        {
            return Ok(action);
        }

        let parsed = parse_key(key);

        if current_mode == KeyboardMode::PopoverForm
            && matches!(parsed, sparkflow_ui_protocol::Key::Other(_))
            && let Some(action) = self.try_handle_popover_typing_key_locked(mutable, key)
        {
            return Ok(action);
        }

        // In List mode, handle Alfred Query History (`↑` on empty box / while browsing,
        // `↓` forward until empty), Tab (directory completion vs Universal Actions), and Right.
        if current_mode == KeyboardMode::List {
            if parsed == sparkflow_ui_protocol::Key::Up
                && (mutable.query_history.is_browsing()
                    || (mutable.reducer.state().search_query.trim().is_empty()
                        && mutable.reducer.state().selected_index == 0))
                && let Some(recalled) = mutable.query_history.navigate_up()
            {
                self.apply_search_locked(mutable, &recalled)?;
                return Ok(format!("history_up:{recalled}"));
            }
            if parsed == sparkflow_ui_protocol::Key::Down && mutable.query_history.is_browsing() {
                match mutable.query_history.navigate_down() {
                    HistoryNavigation::Recalled(recalled) => {
                        self.apply_search_locked(mutable, &recalled)?;
                        return Ok(format!("history_down:{recalled}"));
                    }
                    HistoryNavigation::Cleared => {
                        self.apply_search_locked(mutable, "")?;
                        return Ok("history_cleared".into());
                    }
                    HistoryNavigation::Inactive => {}
                }
            }
            if parsed == sparkflow_ui_protocol::Key::Tab {
                if self.try_complete_directory_locked(mutable)? {
                    return Ok("complete_path".into());
                }
                return Ok(self.open_popover_locked(mutable));
            }
            if parsed == sparkflow_ui_protocol::Key::Right {
                return Ok(self.open_popover_locked(mutable));
            }
        }

        let keyboard_action = mutable.reducer.dispatch(parsed);
        match keyboard_action {
            KeyboardAction::Execute => self.execute_selected_list_item_locked(mutable, sequence),
            KeyboardAction::OpenStudio => self.execute_locked(mutable, sequence, "studio:open"),
            KeyboardAction::SubmitForm => self.submit_popover_locked(mutable, sequence),
            KeyboardAction::Close => {
                if current_mode == KeyboardMode::PopoverForm {
                    if let Some(session) = mutable.popover.take() {
                        mutable.reducer = KeyboardReducer::new(
                            KeyboardState::new(
                                KeyboardMode::List,
                                mutable.current_items.len().max(1),
                                session.return_selected_index,
                            )
                            .with_search_query(session.return_query),
                        );
                    }
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "已返回搜索结果列表"));
                    Ok("close_popover".into())
                } else {
                    mutable.last_outcome = Some(ExecutionOutcome {
                        executed: false,
                        should_hide_panel: true,
                        open_studio: false,
                        paste_to_frontmost: false,
                        message: "已隐藏面板".into(),
                    });
                    Ok("close".into())
                }
            }
            KeyboardAction::ClearSearch => {
                mutable.query_history.reset_cursor();
                self.apply_search_locked(mutable, "")?;
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "已清空搜索词"));
                Ok("clear_search".into())
            }
            KeyboardAction::Confirm { decision_index } => self.complete_permission_locked(
                mutable,
                sequence,
                permission_choice(decision_index),
            ),
            KeyboardAction::Reject { .. } => {
                self.complete_permission_locked(mutable, sequence, PermissionChoice::Reject)
            }
            other => Ok(format!("{other:?}")),
        }
    }

    fn execute_selected_list_item_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
    ) -> Result<String, KernelError> {
        let selected_index = mutable.reducer.state().selected_index;
        let Some(item) = mutable.current_items.get(selected_index).cloned() else {
            return Ok("execute:empty".into());
        };
        let query = mutable.reducer.state().search_query.clone();
        mutable.query_history.record(&query);
        if is_path_navigation_query(&query)
            && let Some(path) = item.id.strip_prefix("file:")
            && (item.source == "directory" || Path::new(path).is_dir())
        {
            let next_query = crate::kernel_helpers::format_directory_query(path);
            self.apply_search_locked(mutable, &next_query)?;
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                true,
                format!("已进入目录 {next_query}"),
            ));
            return Ok(format!("navigate:{next_query}"));
        }
        self.execute_locked(mutable, sequence, &item.id)
    }

    fn try_complete_directory_locked(
        &self,
        mutable: &mut MutableState,
    ) -> Result<bool, KernelError> {
        let query = mutable.reducer.state().search_query.clone();
        if !is_path_navigation_query(&query) {
            return Ok(false);
        }
        let selected_index = mutable.reducer.state().selected_index;
        let Some(item) = mutable.current_items.get(selected_index).cloned() else {
            return Ok(false);
        };
        let Some(path) = item.id.strip_prefix("file:") else {
            return Ok(false);
        };
        if item.source != "directory" && !Path::new(path).is_dir() {
            return Ok(false);
        }
        let completed = crate::kernel_helpers::format_directory_query(path);
        self.apply_search_locked(mutable, &completed)?;
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            false,
            format!("已补全目录路径 {completed}"),
        ));
        Ok(true)
    }

    pub(crate) fn open_popover_locked(&self, mutable: &mut MutableState) -> String {
        mutable.query_history.reset_cursor();
        let selected_index = mutable.reducer.state().selected_index;
        let Some(target) = mutable.current_items.get(selected_index).cloned() else {
            return "open_popover_empty".into();
        };
        let actions = contextual_actions_for_item(&target);
        if actions.is_empty() {
            return "open_popover_empty".into();
        }
        let query = mutable.reducer.state().search_query.clone();
        let count = actions.len();
        mutable.popover = Some(PopoverSession {
            target,
            all_actions: actions.clone(),
            filtered_actions: actions,
            filter_query: String::new(),
            return_query: query,
            return_selected_index: selected_index,
            batch_paths: None,
        });
        mutable.reducer = KeyboardReducer::new(KeyboardState::popover_form(count));
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            false,
            "已打开 Universal Actions",
        ));
        "open_popover".into()
    }

    fn submit_popover_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
    ) -> Result<String, KernelError> {
        let Some(session) = mutable.popover.take() else {
            return Ok("popover_empty".into());
        };
        if session.filtered_actions.is_empty() {
            mutable.popover = Some(session);
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "没有匹配的通用动作"));
            return Ok("popover_no_match".into());
        }
        let action_index = mutable
            .reducer
            .state()
            .field_index
            .min(session.filtered_actions.len().saturating_sub(1));
        let chosen = session.filtered_actions[action_index].clone();
        mutable.query_history.record(&session.return_query);
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(
                KeyboardMode::List,
                mutable.current_items.len().max(1),
                session.return_selected_index,
            )
            .with_search_query(session.return_query),
        );
        if chosen.workflow_id.starts_with("file_buffer:") {
            return self.execute_file_buffer_action_locked(
                mutable,
                &chosen.workflow_id,
                session.batch_paths,
                session.return_selected_index,
            );
        }
        if let Some(path) = chosen.workflow_id.strip_prefix("file:buffer:") {
            let path_buf = PathBuf::from(path);
            let _buffer = self
                .files
                .open_buffer(std::slice::from_ref(&path_buf), self.config.file_buffer_ttl)?;
            self.audit
                .append_value("kernel.file_buffer", serde_json::json!({ "path": path }))?;
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                true,
                format!("已加入只读文件缓冲区 {path}"),
            ));
            return Ok(format!("file_buffer:{path}"));
        }
        self.execute_locked(mutable, sequence, &chosen.workflow_id)
    }

    pub(crate) fn execute_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        workflow_id: &str,
    ) -> Result<String, KernelError> {
        let return_selected_index = mutable.reducer.state().selected_index;
        self.execute_locked_with_context(
            mutable,
            sequence,
            workflow_id,
            return_selected_index,
            None,
        )
    }

    pub(crate) fn execute_locked_with_context(
        &self,
        mutable: &mut MutableState,
        _sequence: u64,
        workflow_id: &str,
        return_selected_index: usize,
        display_title: Option<String>,
    ) -> Result<String, KernelError> {
        if let Some(action) = self.try_handle_smart_clipboard_action_locked(mutable, workflow_id)? {
            return Ok(action);
        }
        let current_query = mutable.reducer.state().search_query.clone();
        mutable.query_history.record(&current_query);
        if workflow_id == "terminal:invalid" {
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                false,
                "终端命令未通过安全校验，已拒绝执行",
            ));
            return Ok("noop:terminal:invalid".into());
        }
        if workflow_id.starts_with("file_buffer:") {
            return self.execute_file_buffer_action_locked(
                mutable,
                workflow_id,
                None,
                return_selected_index,
            );
        }
        if let Some(path) = workflow_id.strip_prefix("dir:previous:") {
            if path == "none" || path.trim().is_empty() {
                mutable.last_outcome =
                    Some(ExecutionOutcome::keep_open(false, "暂无上次浏览目录记录"));
                return Ok("noop:dir:previous:none".into());
            }
            let next_query = crate::kernel_helpers::format_directory_query(path);
            self.apply_search_locked(mutable, &next_query)?;
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                true,
                format!("已回到上次浏览目录 {next_query}"),
            ));
            return Ok(format!("navigate:previous:{next_query}"));
        }
        if workflow_id == "dynamic:empty"
            || (workflow_id.starts_with("spell:") && !workflow_id.starts_with("spell:copy:"))
            || (workflow_id.starts_with("dict:") && !workflow_id.starts_with("dict:copy:"))
        {
            let msg = mutable
                .current_items
                .iter()
                .find(|item| item.id == workflow_id)
                .map(|item| item.content.clone())
                .unwrap_or_else(|| "当前项无可执行操作".into());
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
            return Ok(format!("noop:{workflow_id}"));
        }
        if let Some(cmd) = find_system_command(workflow_id) {
            match cmd {
                SystemCommand::OpenClipboardHistory => {
                    self.apply_search_locked(mutable, "cb ")?;
                    self.audit.append_value(
                        "kernel.execute",
                        serde_json::json!({ "workflow_id": cmd.id() }),
                    )?;
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(true, "已切换到剪贴板历史"));
                    return Ok(format!("execute:{}", cmd.id()));
                }
                SystemCommand::OpenSnippets => {
                    self.apply_search_locked(mutable, "sn ")?;
                    self.audit.append_value(
                        "kernel.execute",
                        serde_json::json!({ "workflow_id": cmd.id() }),
                    )?;
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(true, "已切换到 Snippets"));
                    return Ok(format!("execute:{}", cmd.id()));
                }
                _ => {}
            }
        }

        let request = authorization_request(workflow_id)?;
        let decision =
            self.authorize_with_expired_eviction_locked(mutable, workflow_id, &request)?;
        match decision {
            AuthorizationDecision::Allowed => {
                self.run_authorized_action_locked(
                    mutable,
                    workflow_id,
                    return_selected_index,
                    display_title.as_deref(),
                )?;
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({ "workflow_id": request.resource }),
                )?;
                Ok(format!("execute:{}", request.resource))
            }
            AuthorizationDecision::RequiresConfirmation { .. } => {
                let query = mutable.reducer.state().search_query.clone();
                let confirm_target = request.resource.clone();
                mutable.pending = Some(PendingExecution {
                    workflow_id: workflow_id.to_owned(),
                    request,
                    return_selected_index,
                    display_title,
                    external: None,
                    batch_paths: None,
                });
                mutable.reducer = KeyboardReducer::new(
                    KeyboardState::permission_confirm(4).with_search_query(query),
                );
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    format!("需要确认高风险动作 {confirm_target}"),
                ));
                Ok(format!("confirm:{confirm_target}"))
            }
            AuthorizationDecision::Denied(reason) => Err(KernelError::Snapshot(format!(
                "capability denied: {reason:?}"
            ))),
        }
    }

    pub(crate) fn authorize_with_expired_eviction_locked(
        &self,
        mutable: &mut MutableState,
        workflow_id: &str,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationDecision, KernelError> {
        let grant_id = mutable
            .active_grants
            .get(&request.resource)
            .or_else(|| mutable.active_grants.get(workflow_id))
            .cloned()
            .unwrap_or_else(|| format!("active:{}", request.resource));
        let decision = self.authorize_with_broker(&grant_id, request)?;
        if matches!(
            decision,
            AuthorizationDecision::Denied(DenialReason::ExpiredGrant)
        ) {
            mutable.active_grants.remove(&request.resource);
            mutable.active_grants.remove(workflow_id);
            let fresh_grant_id = format!("active:{}", request.resource);
            return self.authorize_with_broker(&fresh_grant_id, request);
        }
        Ok(decision)
    }

    fn authorize_with_broker(
        &self,
        grant_id: &str,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationDecision, KernelError> {
        validate_authorization_request(request)?;
        let mut broker = self
            .capabilities
            .lock()
            .map_err(|_| KernelError::Poisoned)?;
        if request.signer == BUILTIN_SIGNER
            && is_allowed_builtin_capability(&request.capability.name)
        {
            broker.register_capability(request.capability.clone());
        }
        Ok(broker.authorize(grant_id, request, unix_seconds()))
    }

    fn run_authorized_action_locked(
        &self,
        mutable: &mut MutableState,
        workflow_id: &str,
        return_selected_index: usize,
        display_title: Option<&str>,
    ) -> Result<(), KernelError> {
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        let action_request = build_action_request(
            workflow_id,
            &mutable.current_items,
            &self.clipboard,
            &snippets,
        )?;
        if let ActionKind::DeleteClipboardRecord { record_id } = &action_request.kind {
            return self.complete_smart_clipboard_delete_locked(
                mutable,
                record_id,
                return_selected_index,
                display_title,
                &snippets,
            );
        }
        if let ActionKind::ClearClipboard { scope } = &action_request.kind {
            return self.complete_clipboard_clear_locked(mutable, scope);
        }
        let outcome = self.executor.execute(&action_request)?;
        if workflow_id.starts_with("clipboard:")
            && !workflow_id.starts_with("clipboard:destroy:")
            && let ActionKind::CopyText { text, .. } = &action_request.kind
        {
            self.set_pending_paste_text(text.clone());
        }
        mutable.last_outcome = Some(outcome);
        self.record_frecency_locked(mutable, workflow_id);
        Ok(())
    }

    fn record_frecency_locked(&self, mutable: &mut MutableState, workflow_id: &str) {
        if !should_record_frecency(workflow_id) {
            return;
        }
        let query = mutable.reducer.state().search_query.clone();
        let entry = mutable.frecency.record(&self.database, workflow_id);
        if should_record_keyword_latch(&query, workflow_id)
            && let Some(latch) =
                self.search
                    .record_keyword_selection(&query, workflow_id, entry.last_used_unix_ms)
        {
            persist_keyword_latch(&self.database, &query, &latch);
        }
        let mut items = self.search.snapshot().items.to_vec();
        mutable.frecency.apply_to_items(&mut items);
        self.search.publish(items);
    }

    fn complete_permission_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        choice: PermissionChoice,
    ) -> Result<String, KernelError> {
        let Some(pending) = mutable.pending.take() else {
            return Err(KernelError::Snapshot(
                "no pending permission request".into(),
            ));
        };
        let PendingExecution {
            workflow_id,
            request,
            return_selected_index,
            display_title,
            external,
            batch_paths,
        } = pending;
        if let Some(ext) = external {
            self.complete_external_permission_locked(
                mutable,
                sequence,
                choice,
                workflow_id,
                request,
                ext,
            )?;
        } else {
            let action = request.resource.clone();
            if matches!(choice, PermissionChoice::Reject) {
                let _broker_decision = self.authorize_with_broker(
                    &format!("rejected:{sequence}:{}", request.resource),
                    &request,
                )?;
                self.audit.append_value(
                    "capability.rejected",
                    serde_json::json!({ "action": action }),
                )?;
                if workflow_id.starts_with("clipboard:destroy:")
                    && mutable.smart_clipboard.is_active()
                {
                    mutable.smart_clipboard.notice =
                        Some(crate::smart_clipboard::SmartClipboardNotice {
                            title: "已取消删除".into(),
                            body: "剪贴板条目与加密数据保持不变".into(),
                            is_warning: false,
                        });
                }
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    format!("已拒绝动作 {action}"),
                ));
            } else {
                let trust = build_trust_binding(&request)?;
                let binding = trust
                    .grant_binding()
                    .map_err(|error| KernelError::Snapshot(format!("{error:?}")))?;
                let grant_id = format!("confirm-{sequence}-{}", request.resource);
                {
                    let mut broker = self
                        .capabilities
                        .lock()
                        .map_err(|_| KernelError::Poisoned)?;
                    if request.signer == BUILTIN_SIGNER
                        && is_allowed_builtin_capability(&request.capability.name)
                    {
                        broker.register_capability(request.capability.clone());
                    }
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
                }
                if !matches!(choice, PermissionChoice::AllowOnce) {
                    mutable
                        .active_grants
                        .insert(request.resource.clone(), grant_id);
                }
                if let Some(paths) = batch_paths {
                    let _ = self.run_authorized_file_buffer_action_locked(
                        mutable,
                        &workflow_id,
                        &paths,
                    )?;
                } else {
                    self.run_authorized_action_locked(
                        mutable,
                        &workflow_id,
                        return_selected_index,
                        display_title.as_deref(),
                    )?;
                }
                self.audit.append_value(
                    "capability.allowed",
                    serde_json::json!({
                        "action": action,
                        "choice": format!("{choice:?}"),
                        "workflow_hash": request.workflow_hash,
                        "dependency_lock_hash": request.dependency_lock_hash,
                    }),
                )?;
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({ "workflow_id": request.resource }),
                )?;
            }
        }
        let query = mutable.reducer.state().search_query.clone();
        let next_index = if mutable.current_items.is_empty() {
            0
        } else {
            return_selected_index.min(mutable.current_items.len() - 1)
        };
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(
                KeyboardMode::List,
                mutable.current_items.len().max(1),
                next_index,
            )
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
        self.sync_latest_sequence(mutable.sequencer.latest_sequence());
        self.latest_sequence
            .store(mutable.sequencer.latest_sequence(), Ordering::Release);
        let action = self.complete_permission_locked(&mut mutable, sequence, choice)?;
        let next = self.build_snapshot_locked(&mutable, sequence);
        self.in_popover_mode.store(
            mutable.reducer.state().mode == KeyboardMode::PopoverForm && mutable.popover.is_some(),
            Ordering::Release,
        );
        self.publish(next, sequence, action)
    }

    pub(crate) fn build_snapshot_locked(
        &self,
        mutable: &MutableState,
        sequence: u64,
    ) -> UiStateSnapshot {
        let keyboard = mutable.reducer.state().clone();
        let query = keyboard.search_query.clone();
        if let Some(pending) = mutable.pending.as_ref()
            && keyboard.mode == KeyboardMode::PermissionConfirm
        {
            return crate::ui::confirmation_snapshot(
                sequence,
                keyboard,
                &self.theme,
                Some(&pending.request),
            );
        }
        let buffer_chip = mutable.file_buffer.chip_label();
        let buffer_paths = mutable.file_buffer.list();
        if let Some(popover) = mutable.popover.as_ref()
            && keyboard.mode == KeyboardMode::PopoverForm
        {
            return crate::ui::popover_snapshot(
                sequence,
                keyboard,
                &self.theme,
                &popover.filter_query,
                &popover.target,
                &popover.filtered_actions,
                buffer_chip.as_deref(),
                buffer_paths,
            );
        }
        if mutable.smart_clipboard.is_active() {
            return crate::smart_clipboard_ui::build_smart_clipboard_snapshot(
                sequence,
                keyboard,
                &self.theme,
                &mutable.smart_clipboard,
            );
        }
        snapshot_for(
            sequence,
            keyboard,
            &self.theme,
            &query,
            &mutable.current_items,
            buffer_chip.as_deref(),
            buffer_paths,
        )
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
