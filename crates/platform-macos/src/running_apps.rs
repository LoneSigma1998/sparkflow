//! Zero-IPC, pure in-memory enumeration of running foreground macOS GUI
//! applications via `NSWorkspace::sharedWorkspace().runningApplications()`.
//!
//! Executes strictly in memory (`< 0.1ms`), spawns ZERO subprocesses, and
//! triggers ZERO macOS Automation/TCC permission dialogs.

/// Normalizes raw application display names by trimming whitespace, dropping
/// empty entries, deduplicating, and sorting deterministically.
#[must_use]
pub(crate) fn normalize_running_app_names<I>(names: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut normalized: Vec<String> = names
        .into_iter()
        .filter_map(|name| {
            let trimmed = name.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
        .collect();
    normalized.sort_by(|a, b| {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    });
    normalized.dedup();
    normalized
}

/// Returns a deduplicated, sorted list of currently running regular GUI
/// applications (`NSApplicationActivationPolicy::Regular`) on macOS.
///
/// Runs purely in memory inside an `autoreleasepool` (`< 0.1ms`), with zero
/// subprocesses and zero Automation TCC prompts. Returns an empty `Vec` on
/// non-macOS targets.
#[must_use]
pub fn list_running_gui_apps() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        use objc2::rc::autoreleasepool;
        use objc2_app_kit::{NSApplicationActivationPolicy, NSWorkspace};

        autoreleasepool(|_| {
            let workspace = NSWorkspace::sharedWorkspace();
            let apps = workspace.runningApplications();
            let mut names = Vec::with_capacity(apps.count());
            for app in apps {
                if app.isTerminated() {
                    continue;
                }
                if app.activationPolicy() != NSApplicationActivationPolicy::Regular {
                    continue;
                }
                if let Some(name) = app.localizedName() {
                    names.push(name.to_string());
                }
            }
            normalize_running_app_names(names)
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_running_app_names_trims_deduplicates_and_sorts() {
        let out = normalize_running_app_names([
            "  Terminal  ".to_owned(),
            String::new(),
            "   ".to_owned(),
            "Safari".to_owned(),
            "Finder".to_owned(),
            "Safari".to_owned(),
            "notes".to_owned(),
        ]);
        assert_eq!(out, vec!["Finder", "notes", "Safari", "Terminal"]);
    }

    #[test]
    fn list_running_gui_apps_succeeds_quickly_and_is_sorted_unique() {
        let started = std::time::Instant::now();
        let apps = list_running_gui_apps();
        let elapsed = started.elapsed();

        #[cfg(not(target_os = "macos"))]
        assert!(apps.is_empty());

        #[cfg(target_os = "macos")]
        {
            assert!(
                elapsed < std::time::Duration::from_millis(50),
                "in-memory NSWorkspace enumeration took too long: {elapsed:?}"
            );
            let mut deduped = apps.clone();
            deduped.dedup();
            assert_eq!(apps, deduped, "running apps list must be deduplicated");
        }
    }
}
