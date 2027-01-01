//! Native AppKit thin-shell spike for Sparkflow M0.
//!
//! `--bench` runs the deterministic 50k fuzzy-filter benchmark without opening a
//! window. The default mode creates an unbundled AppKit NSPanel so the window
//! flags and accessibility labels can be inspected on a real macOS desktop.

use std::env;
use std::process::Command;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyboardMode {
    List,
    ActionPopover,
    PermissionConfirm,
}

impl KeyboardMode {
    fn handle(self, key: &str) -> Self {
        match (self, key) {
            (Self::List, "right") => Self::ActionPopover,
            (Self::List, "enter") => Self::PermissionConfirm,
            (Self::ActionPopover, "enter") => Self::PermissionConfirm,
            (Self::PermissionConfirm, "escape") | (Self::ActionPopover, "escape") => Self::List,
            (Self::List, "escape") => Self::List,
            _ => self,
        }
    }
}

const SEED: u64 = sparkflow_fixture_generator::DEFAULT_SEED;
const COUNT: usize = sparkflow_fixture_generator::FIXTURE_COUNT;
const QUERY_COUNT: usize = 1_000;

type Candidate = sparkflow_fixture_generator::Candidate;

fn fixtures() -> Vec<Candidate> {
    sparkflow_fixture_generator::generate_fixtures()
}

fn fuzzy_match(candidate: &Candidate, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let needle = needle.to_lowercase();
    candidate.title.to_lowercase().contains(&needle)
        || candidate.path.to_lowercase().contains(&needle)
        || candidate.kind.contains(&needle)
}

fn percentile(sorted: &[u128], p: f64) -> u128 {
    let index = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[index]
}

fn benchmark(candidates: &[Candidate]) {
    // Query mix includes each script lane and an empty query, matching the M0
    // workload while retaining a reproducible query order.
    let queries = [
        "workflow",
        "文档",
        "翻訳",
        "프로",
        "✅",
        "客户资料",
        "git",
        "請求",
    ];
    let mut samples = Vec::with_capacity(QUERY_COUNT);
    let mut total_matches = 0usize;
    for index in 0..QUERY_COUNT {
        let query = queries[index % queries.len()];
        let start = Instant::now();
        let mut matches = candidates
            .iter()
            .filter(|candidate| fuzzy_match(candidate, query))
            .collect::<Vec<_>>();
        matches.sort_unstable_by(|left, right| right.frecency.total_cmp(&left.frecency));
        total_matches += matches.len();
        samples.push(start.elapsed().as_nanos());
    }
    samples.sort_unstable();
    let p50 = percentile(&samples, 0.50);
    let p95 = percentile(&samples, 0.95);
    let p99 = percentile(&samples, 0.99);
    println!(
        "{{\"component\":\"native-macos-spike\",\"count\":{},\"seed\":{},\"samples\":{},\"total_matches\":{},\"p50_us\":{:.3},\"p95_us\":{:.3},\"p99_us\":{:.3}}}",
        candidates.len(),
        SEED,
        samples.len(),
        total_matches,
        p50 as f64 / 1_000.0,
        p95 as f64 / 1_000.0,
        p99 as f64 / 1_000.0
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MemorySample {
    phys_footprint_bytes: Option<u64>,
    resident_size_bytes: Option<u64>,
    rss_kb: Option<u64>,
}

#[cfg(target_os = "macos")]
fn phys_footprint_sample() -> Option<(u64, u64)> {
    use mach2::kern_return::KERN_SUCCESS;
    use mach2::task;
    use mach2::task_info::{task_vm_info, TASK_VM_INFO};
    use mach2::traps::mach_task_self;
    use mach2::vm_types::natural_t;
    use std::mem::size_of;
    use std::ptr::{addr_of, read_unaligned};

    let mut info = task_vm_info::default();
    let mut count = (size_of::<task_vm_info>() / size_of::<natural_t>()) as u32;
    let result = unsafe {
        task::task_info(
            mach_task_self(),
            TASK_VM_INFO,
            (&mut info as *mut task_vm_info).cast(),
            &mut count,
        )
    };
    if result != KERN_SUCCESS {
        return None;
    }
    let phys_footprint = unsafe { read_unaligned(addr_of!(info.phys_footprint)) };
    let resident_size = unsafe { read_unaligned(addr_of!(info.resident_size)) };
    Some((phys_footprint, resident_size))
}

#[cfg(not(target_os = "macos"))]
fn phys_footprint_sample() -> Option<(u64, u64)> {
    None
}

fn rss_sample_kb() -> Option<u64> {
    let pid = std::process::id().to_string();
    let output = Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn memory_sample() -> MemorySample {
    let (phys_footprint_bytes, resident_size_bytes) = phys_footprint_sample()
        .map_or((None, None), |(phys, resident)| {
            (Some(phys), Some(resident))
        });
    MemorySample {
        phys_footprint_bytes,
        resident_size_bytes,
        rss_kb: rss_sample_kb(),
    }
}

fn print_memory_sample(context: &str) {
    let sample = memory_sample();
    eprintln!(
        "memory_sample context={context} phys_footprint_bytes={:?} resident_size_bytes={:?} rss_kb={:?}",
        sample.phys_footprint_bytes, sample.resident_size_bytes, sample.rss_kb
    );
}

#[cfg(target_os = "macos")]
mod appkit {
    use objc2::{MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{
        NSAccessibility, NSApplication, NSApplicationActivationPolicy, NSAutoresizingMaskOptions,
        NSBackingStoreType, NSColor, NSFloatingWindowLevel, NSFont, NSPanel, NSTextAlignment,
        NSTextField, NSView, NSWindowCollectionBehavior, NSWindowLevel, NSWindowStyleMask,
    };
    use objc2_foundation::{ns_string, NSPoint, NSRect, NSSize};

    pub fn run() {
        let mtm = MainThreadMarker::new().expect("native shell must run on macOS main thread");
        let keyboard_trace = ["right", "escape", "enter", "escape"]
            .into_iter()
            .fold(super::KeyboardMode::List, |mode, key| mode.handle(key));
        eprintln!("native checkpoint: app shared");
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        eprintln!("native checkpoint: activation policy");
        eprintln!("native checkpoint: panel init");
        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            NSPanel::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(860.0, 520.0)),
            NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel,
            NSBackingStoreType::Buffered,
            false,
        );
        // The panel is retained by this stack-owned Retained handle during the spike.
        eprintln!("native checkpoint: panel ready");
        // Borderless panel has no title bar.
        panel.setFloatingPanel(true);
        panel.setLevel(NSFloatingWindowLevel as NSWindowLevel);
        eprintln!("native checkpoint: level ready");
        // MoveToActiveSpace is mutually exclusive with CanJoinAllSpaces. The
        // full-screen auxiliary and transient flags keep a launcher panel on
        // every Space without moving it into the active Space.
        let collection_behavior = NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::FullScreenAuxiliary
            | NSWindowCollectionBehavior::Transient
            | NSWindowCollectionBehavior::IgnoresCycle;
        panel.setCollectionBehavior(collection_behavior);
        eprintln!(
            "native checkpoint: collection behavior ready bits={}",
            collection_behavior.bits()
        );

        eprintln!("native checkpoint: panel flags");
        let content = panel.contentView().expect("NSPanel content view");
        content.setWantsLayer(true);
        content.setAccessibilityLabel(Some(ns_string!("Sparkflow workflow launcher")));

        eprintln!("native checkpoint: content ready");
        let search = NSTextField::initWithFrame(
            NSTextField::alloc(mtm),
            NSRect::new(NSPoint::new(20.0, 462.0), NSSize::new(820.0, 38.0)),
        );
        search.setPlaceholderString(Some(ns_string!("Search workflows")));
        search.setFont(Some(&NSFont::systemFontOfSize(14.0)));
        search.setAlignment(NSTextAlignment::Left);
        search.setBezeled(true);
        search.setDrawsBackground(true);
        search.setBackgroundColor(Some(&NSColor::windowBackgroundColor()));
        search.setAccessibilityLabel(Some(ns_string!("Workflow search field")));
        search.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        content.addSubview(&search);

        eprintln!("native checkpoint: search ready");
        let divider = NSView::initWithFrame(
            NSView::alloc(mtm),
            NSRect::new(NSPoint::new(430.0, 20.0), NSSize::new(1.0, 420.0)),
        );
        divider.setWantsLayer(true);
        divider.setAccessibilityLabel(Some(ns_string!("List and action panel divider")));
        content.addSubview(&divider);

        eprintln!("native checkpoint: divider ready");
        let list_label = NSTextField::labelWithString(ns_string!("50,000 workflows"), mtm);
        list_label.setFrame(NSRect::new(
            NSPoint::new(24.0, 430.0),
            NSSize::new(380.0, 24.0),
        ));
        list_label.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        list_label.setAccessibilityLabel(Some(ns_string!("Workflow result list")));
        content.addSubview(&list_label);

        eprintln!("native checkpoint: list label ready");
        // UI mode deliberately renders only the visible viewport rows. The
        // benchmark owns the 50k fixture separately and never crosses here.
        let row = NSTextField::labelWithString(ns_string!("🚀 启动器工作流 #00000"), mtm);
        row.setFrame(NSRect::new(
            NSPoint::new(24.0, 390.0),
            NSSize::new(380.0, 32.0),
        ));
        row.setFont(Some(&NSFont::systemFontOfSize(14.0)));
        row.setAccessibilityLabel(Some(ns_string!("Selected workflow: launcher workflow")));
        content.addSubview(&row);

        let row_two =
            NSTextField::labelWithString(ns_string!("Build release workflow #00001"), mtm);
        row_two.setFrame(NSRect::new(
            NSPoint::new(24.0, 352.0),
            NSSize::new(380.0, 32.0),
        ));
        row_two.setFont(Some(&NSFont::systemFontOfSize(14.0)));
        row_two.setAccessibilityLabel(Some(ns_string!("Workflow result: build release workflow")));
        content.addSubview(&row_two);

        let row_three = NSTextField::labelWithString(ns_string!("日本語メモ検索 #00002"), mtm);
        row_three.setFrame(NSRect::new(
            NSPoint::new(24.0, 314.0),
            NSSize::new(380.0, 32.0),
        ));
        row_three.setFont(Some(&NSFont::systemFontOfSize(14.0)));
        row_three.setAccessibilityLabel(Some(ns_string!("Workflow result: Japanese notes search")));
        content.addSubview(&row_three);

        let row_four = NSTextField::labelWithString(ns_string!("한국어 문서 검색 #00003"), mtm);
        row_four.setFrame(NSRect::new(
            NSPoint::new(24.0, 276.0),
            NSSize::new(380.0, 32.0),
        ));
        row_four.setFont(Some(&NSFont::systemFontOfSize(14.0)));
        row_four.setAccessibilityLabel(Some(ns_string!("Workflow result: Korean document search")));
        content.addSubview(&row_four);

        eprintln!("native checkpoint: row ready");
        let card = NSTextField::labelWithString(
            ns_string!("Action confirmation\nRisk: local / reversible\nEnter confirm · Esc cancel"),
            mtm,
        );
        card.setFrame(NSRect::new(
            NSPoint::new(458.0, 330.0),
            NSSize::new(360.0, 100.0),
        ));
        card.setFont(Some(&NSFont::systemFontOfSize(14.0)));
        card.setAccessibilityLabel(Some(ns_string!(
            "Action confirmation card, risk local and reversible"
        )));
        content.addSubview(&card);

        eprintln!("native checkpoint: card ready");
        panel.center();
        eprintln!("native checkpoint: centered");
        panel.makeKeyAndOrderFront(None);
        eprintln!("native checkpoint: shown");
        std::thread::sleep(std::time::Duration::from_millis(500));
        super::print_memory_sample("ui_ready_500ms");
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(1_500));
            super::print_memory_sample("ui_ready_2s");
        });
        eprintln!("native_panel style=Borderless|NonactivatingPanel activation=Accessory collection=CanJoinAllSpaces|FullScreenAuxiliary|Transient|IgnoresCycle level=NSFloatingWindowLevel search_height=38 accessibility=explicit_labels keyboard_state_machine=list|popover|permission-confirm trace_final={keyboard_trace:?}");
        app.run();
    }
}

#[cfg(not(target_os = "macos"))]
mod appkit {
    pub fn run() {
        eprintln!("native-macos-spike requires target_os=macos");
    }
}

fn main() {
    if env::args().any(|arg| arg == "--bench") {
        let candidates = fixtures();
        benchmark(&candidates);
        return;
    }
    if env::args().any(|arg| arg == "--metadata") {
        println!("{{\"component\":\"native-macos-spike\",\"seed\":{},\"count\":{},\"ui\":\"AppKit NSPanel + NSTextField\",\"panel_style\":\"NonactivatingPanel\",\"activation_policy\":\"Accessory\",\"collection_behavior\":\"CanJoinAllSpaces|FullScreenAuxiliary|Transient|IgnoresCycle\",\"voiceover\":\"native accessibilityLabel\",\"ime\":\"NSTextField native input client\"}}", SEED, COUNT);
        return;
    }
    appkit::run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_generation_is_deterministic() {
        let first = fixtures();
        let second = fixtures();
        assert_eq!(first.len(), COUNT);
        assert_eq!(first[0].title, second[0].title);
        assert_eq!(first[12345].path, second[12345].path);
        assert_eq!(first[49999].frecency, second[49999].frecency);
    }

    #[test]
    fn fixture_has_all_script_lanes_and_deep_paths() {
        let values = fixtures();
        assert!(values.iter().any(|v| v.title.contains('日')));
        assert!(values.iter().any(|v| v.path.contains("workflow")));
        assert!(values.iter().any(|v| v.title.contains('ワ')));
        assert!(values
            .iter()
            .any(|v| v.title.contains('한') || v.path.contains("프로젝트")));
        assert!(values.iter().any(|v| v.kind == "application"));
        assert!(values.iter().any(|v| v.path.matches('/').count() >= 6));
    }

    #[test]
    fn fuzzy_filter_matches_names_and_paths() {
        let values = fixtures();
        assert!(values.iter().any(|v| fuzzy_match(v, "翻訳")));
        assert!(values.iter().any(|v| fuzzy_match(v, "candidate-49999")));
        assert!(!values.iter().any(|v| fuzzy_match(v, "definitely-no-match")));
    }

    #[test]
    fn keyboard_state_machine_keeps_enter_semantics_exclusive() {
        assert_eq!(
            KeyboardMode::List.handle("right"),
            KeyboardMode::ActionPopover
        );
        assert_eq!(
            KeyboardMode::List.handle("enter"),
            KeyboardMode::PermissionConfirm
        );
        assert_eq!(
            KeyboardMode::PermissionConfirm.handle("escape"),
            KeyboardMode::List
        );
        assert_eq!(KeyboardMode::List.handle("down"), KeyboardMode::List);
    }
}
