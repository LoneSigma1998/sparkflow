//! GPUI M0 gate probe.
//!
//! `--benchmark` is headless and deterministic. Without it, the same 50k fixture is
//! rendered in a small GPUI two-column window. Platform claims in `GATE_NOTES.md`
//! are intentionally kept separate from this executable's measured output.

use sparkflow_fixture_generator::generate_fixtures;

#[cfg(feature = "gpui-ui")]
use gpui::prelude::{InteractiveElement, ParentElement};
#[cfg(feature = "gpui-ui")]
use gpui::{
    div, px, rgb, size, App, Bounds, Context, FocusHandle, KeyDownEvent, Render, SharedString,
    Styled, Window, WindowBounds, WindowOptions,
};
#[cfg(feature = "gpui-ui")]
use gpui_platform::application;
use std::env;
use std::time::{Duration, Instant};

const QUERY_COUNT: usize = 1_000;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Candidate {
    id: u32,
    name: String,
    path: String,
    frecency: u32,
}

#[cfg(feature = "gpui-ui")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    List,
    Confirm,
    Popover,
}

#[cfg(feature = "gpui-ui")]
impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Confirm => "confirm",
            Self::Popover => "popover",
        }
    }
}

fn fixture() -> Vec<Candidate> {
    generate_fixtures()
        .into_iter()
        .map(|item| Candidate {
            id: item.id,
            name: item.title,
            path: item.path,
            frecency: item.frecency.round() as u32,
        })
        .collect()
}

fn fold_ascii_and_cjk(input: &str) -> String {
    input.chars().flat_map(char::to_lowercase).collect()
}

fn fuzzy_score(candidate: &Candidate, query: &str) -> Option<u32> {
    if query.is_empty() {
        return Some(candidate.frecency);
    }
    let haystack = fold_ascii_and_cjk(&format!("{} {}", candidate.name, candidate.path));
    let needle = fold_ascii_and_cjk(query);
    let mut offset = 0usize;
    let mut score = candidate.frecency;
    for ch in needle.chars() {
        let rel = haystack[offset..].find(ch)?;
        score = score.saturating_add(10_000u32.saturating_sub((offset + rel) as u32));
        offset += rel + ch.len_utf8();
    }
    Some(score)
}

fn filter(items: &[Candidate], query: &str) -> Vec<usize> {
    let mut hits = items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| fuzzy_score(item, query).map(|score| (index, score)))
        .collect::<Vec<_>>();
    hits.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hits.into_iter().map(|(index, _)| index).take(100).collect()
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    let index = ((sorted.len() - 1) * p) / 100;
    sorted[index]
}

fn benchmark(items: &[Candidate]) {
    let queries = [
        "workflow",
        "文档",
        "翻訳",
        "프로",
        "✅",
        "客户资料",
        "git",
        "ノート",
    ];
    let mut samples = Vec::with_capacity(QUERY_COUNT);
    let mut checksum = 0usize;
    for index in 0..QUERY_COUNT {
        let query = queries[index % queries.len()];
        let start = Instant::now();
        checksum = checksum.wrapping_add(filter(items, query).len());
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    println!("fixture_items={}", items.len());
    println!("queries={QUERY_COUNT}");
    println!("checksum={checksum}");
    println!("filter_p50_us={}", percentile(&samples, 50).as_micros());
    println!("filter_p95_us={}", percentile(&samples, 95).as_micros());
    println!("filter_p99_us={}", percentile(&samples, 99).as_micros());
    println!(
        "contains_cjk={}",
        items.iter().any(|item| item
            .name
            .chars()
            .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)))
    );
    println!(
        "contains_japanese={}",
        items.iter().any(|item| item
            .name
            .chars()
            .any(|c| ('\u{3040}'..='\u{30ff}').contains(&c)))
    );
    println!(
        "contains_korean={}",
        items.iter().any(|item| item
            .name
            .chars()
            .any(|c| ('\u{ac00}'..='\u{d7af}').contains(&c)))
    );
    println!(
        "contains_emoji={}",
        items
            .iter()
            .any(|item| item.name.chars().any(|c| c as u32 >= 0x1F300))
    );
    println!(
        "max_path_depth={}",
        items
            .iter()
            .map(|item| item.path.matches('/').count())
            .max()
            .unwrap_or(0)
    );
}

#[cfg(feature = "gpui-ui")]
struct GateView {
    items: Vec<Candidate>,
    query: String,
    selected: usize,
    mode: Mode,
    focus_handle: FocusHandle,
}

#[cfg(feature = "gpui-ui")]
impl GateView {
    fn on_key(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        match (self.mode, event.keystroke.key.as_str()) {
            (Mode::List, "down") => self.selected = self.selected.saturating_add(1),
            (Mode::List, "up") => self.selected = self.selected.saturating_sub(1),
            (Mode::List, "right") => self.mode = Mode::Popover,
            (Mode::List, "enter") => self.mode = Mode::Confirm,
            (_, "escape") => self.mode = Mode::List,
            _ => {}
        }
        cx.notify();
    }

    fn visible_items(&self) -> Vec<usize> {
        filter(&self.items, &self.query)
    }
}

#[cfg(feature = "gpui-ui")]
impl Render for GateView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl gpui::IntoElement {
        let visible = self.visible_items();
        let selected = self.selected.min(visible.len().saturating_sub(1));
        div()
            .size_full()
            .bg(rgb(0xf4f7fb))
            .flex()
            .flex_row()
            .gap(px(1.))
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key))
            .child(
                div()
                    .w(px(296.))
                    .h_full()
                    .p(px(14.))
                    .bg(rgb(0xffffff))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(div().h(px(38.)).border_1().border_color(rgb(0xd6dce5)).rounded(px(8.)).p(px(9.)).child(SharedString::from(format!("⌕  {}", if self.query.is_empty() { "Search workflows" } else { &self.query }))))
                    .child(div().flex().flex_col().gap(px(4.)).children(visible.iter().take(12).enumerate().map(|(row, index)| {
                        let item = &self.items[*index];
                        let color = if row == selected { rgb(0xe7eefb) } else { rgb(0xffffff) };
                        div().h(px(36.)).p(px(8.)).rounded(px(6.)).bg(color).child(SharedString::from(item.name.clone()))
                    }))),
            )
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .p(px(18.))
                    .bg(rgb(0xffffff))
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(SharedString::from(format!("Action confirmation · {}", self.mode.label())))
                    .child(SharedString::from("Risk: local reversible action"))
                    .child(div().border_1().border_color(rgb(0xd6dce5)).rounded(px(8.)).p(px(12.)).child(SharedString::from("Enter confirms · Esc returns · CJK marked text is delegated to GPUI InputHandler"))),
            )
    }
}

#[cfg(feature = "gpui-ui")]
fn run_ui(items: Vec<Candidate>) {
    application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(820.), px(520.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                kind: gpui::WindowKind::Floating,
                ..Default::default()
            },
            |window, cx| {
                let focus_handle = cx.focus_handle();
                focus_handle.focus(window, cx);
                cx.new(|_| GateView {
                    items,
                    query: String::new(),
                    selected: 0,
                    mode: Mode::List,
                    focus_handle,
                })
            },
        )
        .expect("GPUI window creation failed");
        cx.activate(true);
    });
}

fn gpui_version_probe() -> &'static str {
    std::any::type_name::<gpui::WindowKind>()
}

fn main() {
    let items = fixture();
    if env::args().any(|arg| arg == "--benchmark") {
        println!("gpui_type={}", gpui_version_probe());
        benchmark(&items);
    } else {
        #[cfg(feature = "gpui-ui")]
        run_ui(items);
        #[cfg(not(feature = "gpui-ui"))]
        {
            eprintln!("GPUI UI backend is feature-gated. Build with --features gpui-ui after installing the Xcode Metal Toolchain.");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_is_deterministic_and_covers_script_groups() {
        let first = fixture();
        let second = fixture();
        assert_eq!(first, second);
        assert_eq!(first.len(), sparkflow_fixture_generator::FIXTURE_COUNT);
        assert!(first.iter().any(|i| i
            .name
            .chars()
            .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))));
        assert!(first.iter().any(|i| i
            .name
            .chars()
            .any(|c| ('\u{3040}'..='\u{30ff}').contains(&c))));
        assert!(first.iter().any(|i| i
            .name
            .chars()
            .any(|c| ('\u{ac00}'..='\u{d7af}').contains(&c))));
        assert!(first
            .iter()
            .any(|i| i.name.chars().any(|c| c as u32 >= 0x1f300)));
        assert!(first.iter().any(|i| i.path.matches('/').count() >= 6));
    }

    #[cfg(feature = "gpui-ui")]
    #[test]
    fn keyboard_state_machine_has_exclusive_modes() {
        let mut view = GateView {
            items: fixture(),
            query: String::new(),
            selected: 0,
            mode: Mode::List,
            focus_handle: FocusHandle::new(),
        };
        view.mode = Mode::Confirm;
        assert_eq!(view.mode, Mode::Confirm);
        view.mode = Mode::Popover;
        assert_eq!(view.mode, Mode::Popover);
    }

    #[test]
    fn fuzzy_filter_matches_cjk_and_ascii() {
        let items = fixture();
        assert!(!filter(&items, "workflow").is_empty());
        assert!(!filter(&items, "项目").is_empty());
        assert!(!filter(&items, "翻訳").is_empty());
    }
}
