//! Sparkflow M1 hot-path microkernel and built-in daily-driver capabilities.

#![forbid(unsafe_code)]

use sparkflow_core_ir as _;
use sparkflow_core_protocol as _;

mod app_localization;
mod apps_and_system;
mod bookmarks;
mod calculator;
mod clipboard;
mod dictionary;
mod dynamic_commands;
mod executor;
mod executor_reaper;
mod executor_validation;
mod executor_win_root;
mod external_workflow;
pub mod file_buffer;
mod files;
mod kernel;
mod kernel_config;
mod kernel_file_buffer;
mod kernel_helpers;
mod placeholders;
mod query_history;
mod search_modes;
mod smart_clipboard;
mod smart_clipboard_kernel;
mod smart_clipboard_semantic;
mod smart_clipboard_time;
mod smart_clipboard_ui;
mod snippets;
mod spotlight;
mod system_settings;
mod ui;
mod universal_actions;
mod web_search;

#[cfg(test)]
mod tests_alfred_parity;
#[cfg(test)]
mod tests_audit_fixes;
#[cfg(test)]
mod tests_audit_r3;
#[cfg(test)]
mod tests_m6;
#[cfg(test)]
mod tests_round6_hardening;
#[cfg(test)]
mod tests_round7_hardening;
#[cfg(test)]
mod tests_round7_wave14a;
#[cfg(test)]
mod tests_smart_clipboard;
#[cfg(test)]
mod tests_smart_clipboard_ui;
#[cfg(test)]
mod tests_wave2b_alfred_parity;
#[cfg(test)]
mod tests_wave3b_alfred_parity;
#[cfg(test)]
mod tests_wave4b_security_perf;

pub use app_localization::{
    BundleLocalization, MAX_LOCALIZATION_FILE_BYTES, decode_strings_bytes, parse_dot_strings_name,
    parse_info_plist_name, parse_strings_or_plist_name, parse_xml_plist_name,
    read_bundle_localized_name, resolve_bundle_localization,
};
pub use apps_and_system::{
    AppEntry, AppScanner, CommandResult, EffectLevel, SystemCommand, app_search_items,
    default_app_roots, describe_command, scan_app_bundles,
};
pub use bookmarks::{
    BOOKMARK_CACHE_TTL, BookmarkEntry, BookmarkIndex, MAX_BOOKMARK_FILE_BYTES,
    MAX_TOTAL_BOOKMARK_BYTES, default_bookmark_sources, default_bookmark_sources_for_home,
    is_safe_bookmark_url, parse_chromium_bookmarks_json, read_bookmark_file,
};
pub use calculator::{
    CalculationResult, Calculator, CalculatorError, evaluate, evaluate_expression,
    format_grouped_number, strip_thousands_separators,
};
pub use clipboard::{
    ClipboardError, ClipboardOutcome, ClipboardRecord, ClipboardVault, clipboard_entry_from_core,
};
pub use dictionary::{
    DictionaryLookupFn, MAX_DICTIONARY_CACHE_ENTRIES, MAX_DICTIONARY_WORD_BYTES, SpellCheckFn,
    dictionary_mode_items, parse_dictionary_query, parse_spell_query, spell_mode_items,
};
pub use dynamic_commands::{
    CachedRunningAppsProvider, CachedVolumesProvider, DynamicAppMode, MAX_APP_NAME_BYTES,
    MAX_DYNAMIC_ITEMS, MountedVolume, NoopRunningAppsProvider, NoopVolumesProvider,
    OsRunningAppsProvider, OsVolumesProvider, RUNNING_APPS_CACHE_TTL, RunningApp,
    RunningAppsProvider, StaticRunningAppsProvider, StaticVolumesProvider, VOLUMES_CACHE_TTL,
    VolumesProvider, clipboard_clear_mode_items, dynamic_app_mode_items, dynamic_eject_mode_items,
    is_protected_volume, parse_clipboard_clear_query, parse_dynamic_app_query, parse_eject_query,
    validate_app_process_name, validate_eject_volume_path,
};
pub use executor::{
    ActionError, ActionExecutor, ActionKind, ActionRequest, CommandSpec, DEFAULT_SYNC_TIMEOUT,
    ExecutionEffect, ExecutionOutcome, LaunchMode, MAX_TERMINAL_COMMAND_BYTES, NoopExecutor,
    OsActionExecutor, RecordedAction, RecordingExecutor, TargetPlatform, build_command_spec,
    build_command_spec_for_platform, execute_command_spec, immutable_windows_system_root,
    set_verified_windows_system_root, trusted_windows_system_exe, try_trusted_windows_system_exe,
    validate_bookmark_url, validate_https_url, validate_path, validate_system_settings_url,
    validate_terminal_command, validate_windows_system_executable, verified_windows_system_root,
};
pub use external_workflow::{
    ApprovedExternalExecution, ExternalAuthorization, ExternalWorkflowTrust,
};
pub use file_buffer::{
    MAX_FILE_BUFFER_ITEMS, MultiFileBuffer, extract_item_file_path, normalize_local_path,
};
pub use files::{
    DirectoryBrowseResult, DirectoryEntry, FileBuffer, FileEntry, FileError, FileManager,
    MAX_DIR_BROWSE_ITEMS, browse_directory_query, directory_search_items, file_search_items,
    is_path_navigation_query, normalize_path_navigation_query, parent_directory_query,
};
pub use kernel::{
    KernelConfig, KernelError, KernelEvent, MAX_ACTIVE_GRANTS, PermissionChoice, SparkflowKernel,
};
pub use kernel_helpers::{WorkflowTrustMetadata, sanitize_audit_workflow_id};
pub use placeholders::{
    MAX_PLACEHOLDER_EVALS, MAX_PLACEHOLDER_EXPANSION_BYTES, MAX_SNIPPET_RECURSION_DEPTH,
    PlaceholderContext, PlaceholderExpansion, expand_template,
};
pub use query_history::{
    HistoryNavigation, MAX_QUERY_HISTORY_ENTRIES, MAX_QUERY_HISTORY_ITEM_BYTES, QueryHistory,
    should_record_query,
};
pub use smart_clipboard::{
    ClipboardCapture, ClipboardDateFilter, ClipboardItemKind, HybridSemanticScore,
    SmartClipboardEntry, SmartClipboardFilterState, classify_clipboard_kind, hybrid_semantic_score,
    is_blocked_password_manager, redact_sensitive_text,
};
pub use snippets::{
    ExpandedSnippet, MAX_EXPANSION_BYTES, MAX_PERSISTED_SNIPPETS, Snippet, SnippetStore,
    expand_snippet, snippet_search_items, snippets_from_map,
};
pub use sparkflow_core_capability::{
    GrantApprovalSource, capability_floor_effect, is_inherently_sensitive_capability,
};
pub use spotlight::{
    FileSearchMode, FileSearchQuery, MAX_SPOTLIGHT_QUERY_BYTES, MAX_SPOTLIGHT_RESULTS,
    MAX_SPOTLIGHT_TAGS, NoopSpotlightProvider, OsSpotlightProvider, SPOTLIGHT_CACHE_TTL,
    SPOTLIGHT_TIMEOUT, SpotlightEngine, SpotlightProvider, StaticSpotlightEntry,
    StaticSpotlightProvider, build_mdfind_predicate, escape_mdfind_literal, is_spotlight_ignored,
    parse_spotlight_query, parse_spotlight_tags, rank_spotlight_paths, sanitize_spotlight_query,
};
pub use system_settings::{
    SYSTEM_SETTINGS_URL_PREFIX, SYSTEM_SETTINGS_WORKFLOW_PREFIX, SystemSettingsPane,
    all_system_settings_panes, find_system_settings_pane, resolve_system_settings_url,
    system_settings_search_items,
};
pub use universal_actions::{
    ActionCatalog, ActionOrigin, ContextualAction, FocusStatus, ResourceKind, UniversalAction,
    built_in_actions, contextual_actions_for_item, filter_contextual_actions, focus_notice,
    universal_search_items,
};
pub use web_search::{WebSearch, WebSearchItem, WebSearchSource, web_search_items};

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_core_index::ClipboardSourceFlags;
    use sparkflow_ui_protocol::{UiIntent, UiIntentKind, validate_snapshot};
    use std::{fs, thread, time::Duration};
    use tempfile::tempdir;

    #[test]
    fn kernel_snapshot_and_stale_intent_contract() {
        let directory = tempdir().expect("fixture directory");
        let kernel =
            SparkflowKernel::open(KernelConfig::new(directory.path())).expect("kernel opens");
        validate_snapshot(
            &kernel.snapshot(),
            &sparkflow_ui_protocol::UiLimits::default(),
        )
        .expect("snapshot validates");
        let event = kernel
            .dispatch(UiIntent::new(
                2,
                UiIntentKind::SearchChanged {
                    query: "sqrt(9)".into(),
                },
            ))
            .expect("fresh intent");
        assert!(matches!(event, KernelEvent::Accepted { .. }));
        assert!(matches!(
            kernel.dispatch(UiIntent::new(1, UiIntentKind::Dismiss)),
            Err(KernelError::StaleIntent { .. })
        ));
        validate_snapshot(
            &kernel.snapshot(),
            &sparkflow_ui_protocol::UiLimits::default(),
        )
        .expect("published snapshot validates");
    }

    #[test]
    fn calculator_apps_files_clipboard_snippets_web_and_actions_work() {
        assert_eq!(evaluate_expression("1 + 2 * 3").expect("calculate"), 7.0);
        let directory = tempdir().expect("fixture directory");
        let app_root = directory.path().join("Applications");
        fs::create_dir_all(app_root.join("Demo.app/Contents")).expect("app fixture");
        assert_eq!(scan_app_bundles(&[app_root], 2, 8).len(), 1);
        let kernel =
            SparkflowKernel::open(KernelConfig::new(directory.path())).expect("kernel opens");
        let file = directory.path().join("note.txt");
        fs::write(&file, "immutable").expect("file fixture");
        let buffer = kernel
            .files()
            .open_buffer(std::slice::from_ref(&file), Duration::from_secs(1))
            .expect("buffer opens");
        assert_eq!(buffer.read().expect("buffer reads"), vec!["immutable"]);
        assert!(buffer.is_expired_at(buffer.expires_at));
        let dropped = kernel
            .clipboard()
            .capture_text(
                "Password Manager",
                "password: hidden",
                ClipboardSourceFlags::default(),
            )
            .expect("filter runs");
        assert!(matches!(dropped, ClipboardOutcome::Dropped { .. }));
        let stored = kernel
            .clipboard()
            .capture_text("Finder", "ordinary text", ClipboardSourceFlags::default())
            .expect("clipboard stores");
        let ClipboardOutcome::Stored(record) = stored else {
            panic!("expected stored clipboard")
        };
        assert_eq!(
            kernel
                .clipboard()
                .paste_plain_text(&record.id)
                .expect("paste text"),
            "ordinary text"
        );
        kernel
            .clipboard()
            .destroy(&record.id)
            .expect("destroy clipboard");
        let snippet = Snippet {
            id: "hello".into(),
            keyword: ":hello".into(),
            group: "daily".into(),
            template: "Hello {date} {cursor}".into(),
        };
        assert!(
            expand_snippet(&snippet, None, None)
                .text
                .starts_with("Hello ")
        );
        assert!(
            WebSearch::default().search("gh rust", false)[0]
                .url
                .contains("github.com")
        );
        assert!(WebSearch::default().search("offline", false)[0].fallback);
        let ranked = built_in_actions().rank(ResourceKind::Url);
        assert_eq!(
            ranked.first().map(|item| item.id.as_str()),
            Some("open-url")
        );
        kernel
            .audit_log()
            .verify_chain()
            .expect("audit chain verifies");
    }

    #[test]
    fn irreversible_actions_expose_four_button_confirmation_and_audit() {
        let directory = tempdir().expect("fixture directory");
        let kernel =
            SparkflowKernel::open(KernelConfig::new(directory.path())).expect("kernel opens");
        let event = kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "system.empty_trash".into(),
                },
            ))
            .expect("execute enters confirmation");
        assert!(matches!(event, KernelEvent::Accepted { .. }));
        let snapshot = kernel.snapshot();
        validate_snapshot(&snapshot, &sparkflow_ui_protocol::UiLimits::default())
            .expect("confirmation validates");
        let json = serde_json::to_string(&*snapshot).expect("snapshot serializes");
        for label in ["AllowOnce", "SessionTTL", "ScopedTrust", "Reject"] {
            assert!(json.contains(label));
        }
        let event = kernel
            .confirm_pending(2, PermissionChoice::ScopedTrust)
            .expect("scoped trust confirms");
        assert!(matches!(event, KernelEvent::Accepted { .. }));
        kernel
            .audit_log()
            .verify_chain()
            .expect("permission audit verifies");
    }

    #[test]
    fn selection_intents_preserve_results_and_validate_every_snapshot() {
        let directory = tempdir().expect("fixture directory");
        let kernel = SparkflowKernel::open(KernelConfig::new(directory.path())).expect("opens");
        let limits = sparkflow_ui_protocol::UiLimits::default();
        kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::SearchChanged {
                    query: String::new(),
                },
            ))
            .expect("search");
        for (sequence, intent) in [
            (2, UiIntentKind::KeyPress { key: "Down".into() }),
            (3, UiIntentKind::KeyPress { key: "Down".into() }),
            (4, UiIntentKind::Select { index: 1 }),
            (5, UiIntentKind::KeyPress { key: "Up".into() }),
        ] {
            kernel
                .dispatch(UiIntent::new(sequence, intent))
                .expect("selection intent");
            let snapshot = kernel.snapshot();
            validate_snapshot(&snapshot, &limits).expect("snapshot remains valid");
            let list = snapshot
                .root
                .children
                .iter()
                .find(|node| node.id == "results")
                .expect("results list remains present");
            let sparkflow_ui_protocol::Component::List(list) = &list.component else {
                panic!("results is a list")
            };
            assert!(list.items.len() >= 3);
        }
        assert_eq!(kernel.snapshot().keyboard.selected_index, 0);
    }

    #[test]
    fn keyboard_confirmation_and_grant_reuse_are_audited() {
        let directory = tempdir().expect("fixture directory");
        let kernel = SparkflowKernel::open(KernelConfig::new(directory.path())).expect("opens");
        let limits = sparkflow_ui_protocol::UiLimits::default();
        kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "system.empty_trash".into(),
                },
            ))
            .expect("confirmation required");
        kernel
            .dispatch(UiIntent::new(
                2,
                UiIntentKind::KeyPress { key: "Tab".into() },
            ))
            .expect("tab focuses session ttl");
        validate_snapshot(&kernel.snapshot(), &limits).expect("tab snapshot validates");
        assert_eq!(kernel.snapshot().keyboard.decision_index, 1);
        kernel
            .dispatch(UiIntent::new(
                3,
                UiIntentKind::KeyPress {
                    key: "Enter".into(),
                },
            ))
            .expect("session ttl confirmation");
        validate_snapshot(&kernel.snapshot(), &limits).expect("list snapshot validates");
        let second = kernel
            .dispatch(UiIntent::new(
                4,
                UiIntentKind::Execute {
                    workflow_id: "system.empty_trash".into(),
                },
            ))
            .expect("session ttl reuses grant");
        assert!(
            matches!(second, KernelEvent::Accepted { action, .. } if action.starts_with("execute:"))
        );
        let records = kernel
            .audit_log()
            .query(&sparkflow_core_audit::AuditQuery::with_event_type(
                "kernel.execute",
            ))
            .expect("audit query");
        assert_eq!(records.len(), 2);
        kernel
            .audit_log()
            .verify_chain()
            .expect("audit chain remains valid");
    }

    #[test]
    fn permission_decision_without_pending_and_replay_fail_closed() {
        let directory = tempdir().expect("fixture directory");
        let kernel = SparkflowKernel::open(KernelConfig::new(directory.path())).expect("opens");
        assert!(matches!(
            kernel.dispatch(UiIntent::new(
                1,
                UiIntentKind::PermissionDecision { allowed: true },
            )),
            Err(KernelError::Snapshot(message)) if message.contains("no pending")
        ));
        kernel
            .dispatch(UiIntent::new(
                2,
                UiIntentKind::Execute {
                    workflow_id: "system.empty_trash".into(),
                },
            ))
            .expect("confirmation required");
        kernel
            .confirm_pending(3, PermissionChoice::AllowOnce)
            .expect("first confirmation");
        assert!(matches!(
            kernel.confirm_pending(3, PermissionChoice::AllowOnce),
            Err(KernelError::StaleIntent { .. })
        ));
    }

    #[test]
    fn app_discovery_updates_the_sequence_zero_first_snapshot() {
        let directory = tempdir().expect("fixture directory");
        let app_root = directory.path().join("Applications");
        let app_path = app_root.join("Fixture.app");
        fs::create_dir_all(app_path.join("Contents")).expect("app fixture");
        let mut config = KernelConfig::new(directory.path());
        config.app_roots = vec![app_root];
        let kernel = SparkflowKernel::open(config).expect("opens");
        let app_id = format!("app:{}", app_path.display());
        let encoded_app_id = serde_json::to_string(&app_id).expect("app id serializes");
        for _ in 0..200 {
            let snapshot = kernel.snapshot();
            if serde_json::to_string(&*snapshot)
                .map(|value| value.contains(&encoded_app_id))
                .unwrap_or(false)
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let serialized = serde_json::to_string(&*kernel.snapshot()).expect("snapshot serializes");
        assert!(
            serialized.contains(&encoded_app_id),
            "background app discovery should publish sequence-zero items"
        );
        assert_eq!(kernel.snapshot().sequence, 0);
    }

    #[test]
    fn file_buffer_and_clipboard_blob_limits_fail_closed() {
        let directory = tempdir().expect("fixture directory");
        let mut config = KernelConfig::new(directory.path());
        config.max_clipboard_entries = 1;
        let kernel = SparkflowKernel::open(config).expect("opens");
        let oversized = directory.path().join("oversized.txt");
        fs::write(&oversized, vec![b'x'; 1_048_577]).expect("large fixture");
        assert!(
            kernel
                .files()
                .open_buffer(std::slice::from_ref(&oversized), Duration::from_secs(60))
                .is_err()
        );
        let first = kernel
            .clipboard()
            .capture_media(
                "Finder",
                "image/png",
                b"original-one",
                Some(b"thumb-one"),
                None,
                ClipboardSourceFlags::default(),
            )
            .expect("first media");
        let ClipboardOutcome::Stored(first) = first else {
            panic!("first media should be stored")
        };
        kernel
            .clipboard()
            .capture_media(
                "Finder",
                "image/png",
                b"original-two",
                Some(b"thumb-two"),
                None,
                ClipboardSourceFlags::default(),
            )
            .expect("second media");
        assert!(kernel.clipboard().paste_plain_text(&first.id).is_err());
        assert!(
            kernel
                .blob_store()
                .get(&sparkflow_core_index::BlobRef {
                    id: format!("{}-thumb", first.id),
                    kind: sparkflow_core_index::BlobKind::Thumbnail,
                    expires_at: Some(first.expires_at),
                })
                .is_err()
        );
    }
}
