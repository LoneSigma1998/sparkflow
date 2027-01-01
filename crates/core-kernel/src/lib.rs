//! Sparkflow M1 hot-path microkernel and built-in daily-driver capabilities.

#![forbid(unsafe_code)]

use sparkflow_core_ir as _;
use sparkflow_core_protocol as _;

mod apps_and_system;
mod calculator;
mod clipboard;
mod files;
mod kernel;
mod snippets;
mod ui;
mod universal_actions;
mod web_search;

pub use apps_and_system::{
    AppEntry, AppScanner, CommandResult, EffectLevel, SystemCommand, app_search_items,
    default_app_roots, describe_command, scan_app_bundles,
};
pub use calculator::{
    CalculationResult, Calculator, CalculatorError, evaluate, evaluate_expression,
};
pub use clipboard::{
    ClipboardError, ClipboardOutcome, ClipboardRecord, ClipboardVault, clipboard_entry_from_core,
};
pub use files::{FileBuffer, FileEntry, FileError, FileManager, file_search_items};
pub use kernel::{KernelConfig, KernelError, KernelEvent, PermissionChoice, SparkflowKernel};
pub use snippets::{
    ExpandedSnippet, Snippet, SnippetStore, expand_snippet, snippet_search_items, snippets_from_map,
};
pub use universal_actions::{
    ActionCatalog, ActionOrigin, FocusStatus, ResourceKind, UniversalAction, built_in_actions,
    focus_notice, universal_search_items,
};
pub use web_search::{WebSearch, WebSearchItem, WebSearchSource, web_search_items};

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_core_index::ClipboardSourceFlags;
    use sparkflow_ui_protocol::{UiIntent, UiIntentKind, validate_snapshot};
    use std::{fs, time::Duration};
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
            Ok(KernelEvent::Stale { .. })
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
}
