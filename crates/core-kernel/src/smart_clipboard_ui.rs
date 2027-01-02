//! Semantic UI snapshot builder for Smart Clipboard interactive mode.
//! Pure in-memory rendering with zero SQLite or filesystem I/O for sub-millisecond `↑`/`↓` switching.

use crate::smart_clipboard::{
    ClipboardDateFilter, ClipboardItemKind, SmartClipboardEntry, SmartClipboardSession,
    days_in_month, first_weekday_of_month, truncate_utf8,
};
use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, Component, KeyboardHintPrimitive,
    KeyboardState, List, ListItem, MediaPreview, Metric, Notice, NoticeTone, PrimitiveCommon,
    Resource, ResourceList, RiskLevel, SearchField, SemanticNode, ThemeTokens, UiCapabilities,
    UiStateSnapshot,
};

pub(crate) const SMART_CLIPBOARD_PLACEHOLDER: &str = "搜索剪贴板历史…";
const MAX_CODE_PREVIEW_BYTES: usize = 4_096;

pub(crate) fn build_smart_clipboard_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    session: &SmartClipboardSession,
) -> UiStateSnapshot {
    let entries = &session.entries;
    let selected_index = keyboard.selected_index.min(entries.len().saturating_sub(1));
    let rows = entries
        .iter()
        .map(|entry| {
            let label = non_empty_label(&entry.title, "剪贴板条目");
            let status = format!("{} · {}", entry.kind.label(), entry.source_app);
            SemanticNode::new(
                entry.id.clone(),
                label.clone(),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(entry.id.clone(), label),
                    title: entry.title.clone(),
                    subtitle: Some(truncate_utf8(&entry.preview_text, 200)),
                    status: Some(status),
                }),
            )
        })
        .collect::<Vec<_>>();

    let list = SemanticNode::new(
        "results",
        "Smart Clipboard 列表",
        Component::List(List {
            common: PrimitiveCommon::new("results", "Smart Clipboard 列表"),
            items: entries.iter().map(|entry| entry.title.clone()).collect(),
            selected_index,
            empty_label: "没有匹配的剪贴板条目".into(),
        }),
    )
    .with_children(rows);

    let search = SemanticNode::new(
        "query",
        "Smart Clipboard 搜索",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "Smart Clipboard 搜索"),
            placeholder: SMART_CLIPBOARD_PLACEHOLDER.into(),
            query: keyboard.search_query.clone(),
            shortcut: Some("⌘⇧V".into()),
        }),
    );

    let mut children = vec![search];

    // Default State: 3 low-distraction semantic control buttons right after SearchField.
    children.extend(build_control_buttons(session));

    // Progressive Disclosure: only render the 5 category Chips when `⌘F` / `Ctrl+F` opened the filter bar.
    if session.filter_bar_visible {
        for kind in ClipboardItemKind::ALL_KINDS {
            let id = format!("sc-filter-{}", kind.id_suffix());
            let tone = if session.category == kind {
                ChipTone::Accent
            } else {
                ChipTone::Neutral
            };
            children.push(SemanticNode::new(
                id.clone(),
                format!("分类筛选 {}", kind.label()),
                Component::Chip(Chip {
                    common: PrimitiveCommon::new(id, format!("分类筛选 {}", kind.label())),
                    text: kind.label().into(),
                    tone,
                    removable: false,
                }),
            ));
        }
    }

    // Active Date Filter Chip (`⌘D` / `⌥←` / `⌥→` / `⌥↑` / `⌥↓` / calendar day).
    if let Some(date_label) = session
        .date_filter
        .chip_label_with_tz(session.refreshed_at_secs, &session.timezone)
    {
        children.push(SemanticNode::new(
            "sc-date-chip",
            date_label.clone(),
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-date-chip", date_label.clone()),
                text: date_label,
                tone: ChipTone::Accent,
                removable: true,
            }),
        ));
    }

    // Active Semantic Mode Chip (`⌘K` or `?` prefix).
    if session.is_semantic_active() {
        let text = "语义搜索 · 本地脱敏";
        children.push(SemanticNode::new(
            "sc-semantic-chip",
            text,
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-semantic-chip", text),
                text: text.into(),
                tone: ChipTone::Accent,
                removable: true,
            }),
        ));
    }

    // Progressive Disclosure: On-Demand Month Calendar + quick date presets (0 nodes when collapsed!).
    if session.calendar_visible {
        children.push(build_month_calendar_node(session));
    }

    if let Some(notice) = session.notice.as_ref() {
        children.push(SemanticNode::new(
            "sc-notice",
            notice.title.clone(),
            Component::Notice(Notice {
                common: PrimitiveCommon::new("sc-notice", notice.title.clone()),
                title: notice.title.clone(),
                body: notice.body.clone(),
                tone: if notice.is_warning {
                    NoticeTone::Warning
                } else {
                    NoticeTone::Success
                },
            }),
        ));
    }

    children.push(list);

    let selected = session.preview_entry(selected_index);
    children.extend(detail_nodes_for_entry(selected, session.refreshed_at_secs));

    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence,
        keyboard,
        capabilities: UiCapabilities {
            theme: theme.clone(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "Smart Clipboard",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Smart Clipboard"),
                items: vec!["Smart Clipboard".into()],
                selected_index: 0,
                empty_label: "".into(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

fn build_control_buttons(session: &SmartClipboardSession) -> Vec<SemanticNode> {
    let filter_active = session.filter_bar_visible || session.category != ClipboardItemKind::All;
    let date_active = session.calendar_visible || session.date_filter != ClipboardDateFilter::Off;
    let semantic_active = session.is_semantic_active();

    let make_btn = |id: &str, label: &str, tooltip: &str, action: &str, active: bool| {
        SemanticNode::new(
            id,
            tooltip,
            Component::Button(Button {
                common: PrimitiveCommon::new(id, tooltip).with_description(tooltip),
                label: label.into(),
                action: action.into(),
                kind: if active {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                },
                disabled: false,
            }),
        )
    };

    vec![
        make_btn(
            "sc-btn-filter",
            "筛选",
            "按分类筛选 (⌘F)",
            "sc:toggle:filter",
            filter_active,
        ),
        make_btn(
            "sc-btn-date",
            "日期",
            "日期与月历筛选 (⌘D)",
            "sc:toggle:date",
            date_active,
        ),
        make_btn(
            "sc-btn-semantic",
            "语义",
            "本地脱敏语义搜索 (⌘K / ?)",
            "sc:toggle:semantic",
            semantic_active,
        ),
    ]
}

fn build_month_calendar_node(session: &SmartClipboardSession) -> SemanticNode {
    let (today_year, today_month, today_day) = session.local_today_ymd();
    let (year, month) = if session.calendar_year > 0 && (1..=12).contains(&session.calendar_month) {
        (session.calendar_year, session.calendar_month)
    } else {
        (today_year, today_month)
    };
    let month_label = format!("{year:04}年{month:02}月");
    let selected_day = session.selected_calendar_day();
    let focused_day = session.calendar_focused_day;
    let days_with_entries = session.days_with_entries_in_month(year, month);
    let total_days = days_in_month(year, month);
    let first_weekday = first_weekday_of_month(year, month);

    let mut cal_children = Vec::with_capacity(9 + usize::from(first_weekday) + total_days as usize);

    // Quick date presets.
    let presets = [
        (
            "sc-date-preset-today",
            "今天",
            "sc:date:preset:today",
            matches!(
                session.date_filter,
                ClipboardDateFilter::Today | ClipboardDateFilter::DayOffset(0)
            ),
        ),
        (
            "sc-date-preset-last3d",
            "最近3天",
            "sc:date:preset:last3d",
            matches!(session.date_filter, ClipboardDateFilter::Last3Days),
        ),
        (
            "sc-date-preset-last7d",
            "最近7天",
            "sc:date:preset:last7d",
            matches!(session.date_filter, ClipboardDateFilter::Last7Days),
        ),
        (
            "sc-date-preset-month",
            "本月",
            "sc:date:preset:month",
            matches!(session.date_filter, ClipboardDateFilter::ThisMonth),
        ),
        (
            "sc-date-preset-all",
            "全部日期",
            "sc:date:preset:all",
            matches!(session.date_filter, ClipboardDateFilter::Off),
        ),
    ];
    for (id, label, action, active) in presets {
        let desc = format!("快捷日期筛选：{label}");
        cal_children.push(SemanticNode::new(
            id,
            desc.clone(),
            Component::Button(Button {
                common: PrimitiveCommon::new(id, desc.clone()).with_description(desc),
                label: label.into(),
                action: action.into(),
                kind: if active {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                },
                disabled: false,
            }),
        ));
    }

    // Month header: prev-month button, month label chip, next-month button.
    cal_children.push(SemanticNode::new(
        "sc-cal-prev",
        "上个月",
        Component::Button(Button {
            common: PrimitiveCommon::new("sc-cal-prev", "上个月").with_description("切换至上个月"),
            label: "◀".into(),
            action: "sc:cal:prev-month".into(),
            kind: ButtonKind::Secondary,
            disabled: false,
        }),
    ));
    cal_children.push(SemanticNode::new(
        "sc-cal-month",
        format!("当前月份 {month_label}"),
        Component::Chip(Chip {
            common: PrimitiveCommon::new("sc-cal-month", format!("当前月份 {month_label}")),
            text: month_label.clone(),
            tone: ChipTone::Neutral,
            removable: false,
        }),
    ));
    cal_children.push(SemanticNode::new(
        "sc-cal-next",
        "下个月",
        Component::Button(Button {
            common: PrimitiveCommon::new("sc-cal-next", "下个月").with_description("切换至下个月"),
            label: "▶".into(),
            action: "sc:cal:next-month".into(),
            kind: ButtonKind::Secondary,
            disabled: false,
        }),
    ));

    // Weekday column header metadata (Sunday=0 .. Saturday=6) so shells and a11y know the
    // exact first-of-month column offset (`first_weekday`).
    let weekday_meta = format!("first_weekday={first_weekday};week_start=sunday");
    cal_children.push(SemanticNode::new(
        "sc-cal-weekdays",
        "星期表头 日 一 二 三 四 五 六",
        Component::Chip(Chip {
            common: PrimitiveCommon::new("sc-cal-weekdays", "星期表头 日 一 二 三 四 五 六")
                .with_description(weekday_meta),
            text: "日 一 二 三 四 五 六".into(),
            tone: ChipTone::Neutral,
            removable: false,
        }),
    ));

    // Leading disabled blank cells (0..first_weekday) so day 1 aligns with its real weekday
    // column in any 7-column calendar grid (Sunday=0 .. Saturday=6).
    for pad_idx in 0..first_weekday {
        let id = format!("sc-cal-day-pad-{pad_idx}");
        let a11y = format!("空白日期占位 {}", pad_idx + 1);
        cal_children.push(SemanticNode::new(
            id.clone(),
            a11y.clone(),
            Component::Button(Button {
                common: PrimitiveCommon::new(id, a11y),
                label: String::new(),
                action: "sc:cal:noop".into(),
                kind: ButtonKind::Secondary,
                disabled: true,
            }),
        ));
    }

    // Valid day buttons 1..=days_in_month(year, month).
    for day in 1..=total_days {
        let iso = format!("{year:04}-{month:02}-{day:02}");
        let id = format!("sc-cal-day-{iso}");
        let action = format!("sc:cal:day:{iso}");
        let is_today = year == today_year && month == today_month && day == today_day;
        let is_selected = selected_day == Some((year, month, day));
        let is_focused = selected_day.is_none() && focused_day == Some((year, month, day));
        let has_entries = days_with_entries.contains(&day);

        let mut tags = Vec::new();
        if is_today {
            tags.push("今天");
        }
        if is_selected {
            tags.push("已选中");
        } else if is_focused {
            tags.push("已聚焦");
        }
        if has_entries {
            tags.push("有记录");
        }
        let a11y = if tags.is_empty() {
            iso.clone()
        } else {
            format!("{iso} ({})", tags.join(" · "))
        };
        let label = if has_entries {
            format!("{day}•")
        } else {
            format!("{day}")
        };
        cal_children.push(SemanticNode::new(
            id.clone(),
            a11y.clone(),
            Component::Button(Button {
                common: PrimitiveCommon::new(id, a11y.clone()).with_description(a11y),
                label,
                action,
                kind: if is_selected || is_focused {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                },
                disabled: false,
            }),
        ));
    }

    SemanticNode::new(
        "sc-calendar",
        format!("月历筛选 {month_label}"),
        Component::ActionCard(ActionCard {
            common: PrimitiveCommon::new("sc-calendar", format!("月历筛选 {month_label}"))
                .with_description(format!(
                    "first_weekday={first_weekday};按 ⌥←/→/↑/↓ 步进，Enter 确认，Esc 收起"
                )),
            title: month_label,
            summary: "快捷日期预设与月历筛选（⌥←/→/↑/↓ 步进，Enter 确认，Esc 收起）".into(),
            risk: RiskLevel::None,
        }),
    )
    .with_children(cal_children)
}

fn detail_nodes_for_entry(entry: Option<&SmartClipboardEntry>, now_secs: u64) -> Vec<SemanticNode> {
    let Some(entry) = entry else {
        return vec![SemanticNode::new(
            "detail-card",
            "Smart Clipboard 预览",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "Smart Clipboard 预览"),
                title: "暂无匹配条目".into(),
                summary: "按 ⌘⌫ 重置筛选条件，或按 ⌘F / ⌘D / ⌘K 调整分类、日期与语义搜索".into(),
                risk: RiskLevel::None,
            }),
        )];
    };

    let relative_time = format_relative_time(entry.created_at, now_secs);

    match entry.kind {
        ClipboardItemKind::Image | ClipboardItemKind::Video => {
            let is_video = entry.kind == ClipboardItemKind::Video;
            let media_source = entry
                .media_path
                .as_deref()
                .map(format_file_uri)
                .unwrap_or_else(|| {
                    format!(
                        "asset://clipboard/{}",
                        entry.record_id.as_deref().unwrap_or("preview")
                    )
                });
            let preview_mime = protocol_safe_preview_mime(&entry.content_type);
            let caption = format!(
                "{} · {} ({}) · ⌘P QuickLook 预览",
                if is_video {
                    "视频预览"
                } else {
                    "图片预览"
                },
                entry.title,
                entry.content_type
            );
            let (width, height) = if is_video { (640, 360) } else { (480, 320) };
            let path_display = entry
                .media_path
                .clone()
                .unwrap_or_else(|| media_source.clone());
            let size_label = format_byte_size(entry.file_size_bytes);

            vec![
                SemanticNode::new(
                    "detail-card",
                    "多媒体剪贴板预览",
                    Component::ActionCard(ActionCard {
                        common: PrimitiveCommon::new("detail-card", "多媒体剪贴板预览"),
                        title: entry.title.clone(),
                        summary: format!(
                            "来源：{} · {} · Enter 粘贴 · ⇧⌘C 仅复制 · ⌘P QuickLook · ⌦ 删除",
                            entry.source_app, relative_time
                        ),
                        risk: RiskLevel::None,
                    }),
                ),
                SemanticNode::new(
                    "detail-media",
                    caption.clone(),
                    Component::MediaPreview(MediaPreview {
                        common: PrimitiveCommon::new("detail-media", caption.clone())
                            .with_description(caption.clone()),
                        source: media_source,
                        alt_text: caption,
                        width,
                        height,
                        mime_type: preview_mime.into(),
                    }),
                ),
                SemanticNode::new(
                    "detail-resources",
                    "文件元信息",
                    Component::ResourceList(ResourceList {
                        common: PrimitiveCommon::new("detail-resources", "文件元信息"),
                        resources: vec![
                            Resource {
                                name: non_empty_label(&entry.title, "媒体文件"),
                                kind: entry.content_type.clone(),
                                scope: truncate_utf8(&path_display, 512),
                                sensitive: false,
                            },
                            Resource {
                                name: entry.source_app.clone(),
                                kind: size_label,
                                scope: relative_time,
                                sensitive: false,
                            },
                        ],
                    }),
                ),
                SemanticNode::new(
                    "detail-quicklook-hint",
                    "QuickLook 预览提示",
                    Component::KeyboardHint(KeyboardHintPrimitive {
                        common: PrimitiveCommon::new("detail-quicklook-hint", "QuickLook 预览提示"),
                        key: "⌘P".into(),
                        label: "QuickLook 预览".into(),
                    }),
                ),
            ]
        }
        ClipboardItemKind::All | ClipboardItemKind::Text | ClipboardItemKind::Snippet => {
            let language = detect_code_language(&entry.preview_text);
            let card_title = match entry.kind {
                ClipboardItemKind::Snippet => format!("Snippet · {}", entry.title),
                _ if language != "text" => format!("代码剪贴板 · {language}"),
                _ => "文字剪贴板".into(),
            };
            vec![
                SemanticNode::new(
                    "detail-card",
                    "文本剪贴板预览",
                    Component::ActionCard(ActionCard {
                        common: PrimitiveCommon::new("detail-card", "文本剪贴板预览"),
                        title: card_title,
                        summary: format!(
                            "来源：{} · {} · Enter 粘贴 · ⇧⌘C 仅复制 · ⌦ 删除",
                            entry.source_app, relative_time
                        ),
                        risk: RiskLevel::None,
                    }),
                ),
                SemanticNode::new(
                    "detail-code",
                    "剪贴板内容预览",
                    Component::CodeBlock(CodeBlock {
                        common: PrimitiveCommon::new("detail-code", "剪贴板内容预览"),
                        language: language.into(),
                        code: truncate_utf8(&entry.preview_text, MAX_CODE_PREVIEW_BYTES),
                        line_numbers: entry.line_count > 1,
                    }),
                ),
                SemanticNode::new(
                    "detail-metric",
                    "字符与行数统计",
                    Component::Metric(Metric {
                        common: PrimitiveCommon::new("detail-metric", "字符与行数统计"),
                        label: "字符数 / 行数".into(),
                        value: format!("{} 字符 · {} 行", entry.char_count, entry.line_count),
                        unit: Some(format_byte_size(entry.file_size_bytes)),
                        trend: None,
                    }),
                ),
                SemanticNode::new(
                    "detail-resources",
                    "来源应用与时间",
                    Component::ResourceList(ResourceList {
                        common: PrimitiveCommon::new("detail-resources", "来源应用与时间"),
                        resources: vec![Resource {
                            name: non_empty_label(&entry.source_app, "Clipboard"),
                            kind: entry.kind.label().into(),
                            scope: format!("{relative_time} · {}", entry.content_type),
                            sensitive: false,
                        }],
                    }),
                ),
            ]
        }
    }
}

fn protocol_safe_preview_mime(content_type: &str) -> &'static str {
    match content_type.to_ascii_lowercase().as_str() {
        "image/png" => "image/png",
        "image/jpeg" | "image/jpg" => "image/jpeg",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        // `ui-protocol` MediaPreview validator enforces raster thumbnail MIME types;
        // HEIC/video entries render a poster/thumbnail frame as `image/png` while keeping
        // the true media MIME in `ResourceList` and `alt_text`.
        _ => "image/png",
    }
}

fn format_file_uri(path: &str) -> String {
    if path.starts_with("file:") || path.starts_with("asset:") || path.starts_with("data:image/") {
        return path.to_owned();
    }
    let normalized = path.replace('\\', "/");
    if normalized.starts_with('/') {
        format!("file://{normalized}")
    } else {
        format!("file:///{normalized}")
    }
}

fn detect_code_language(text: &str) -> &'static str {
    let trimmed = text.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return "json";
    }
    if (trimmed.contains("fn ") && (trimmed.contains("->") || trimmed.contains('{')))
        || trimmed.contains("pub struct ")
        || trimmed.contains("impl ")
    {
        return "rust";
    }
    if trimmed.starts_with("#!/bin/")
        || trimmed.starts_with("cargo ")
        || trimmed.starts_with("git ")
        || trimmed.starts_with("docker ")
    {
        return "bash";
    }
    if trimmed.starts_with("SELECT ") || trimmed.starts_with("INSERT ") {
        return "sql";
    }
    if trimmed.contains("def ") && trimmed.contains(':') {
        return "python";
    }
    if trimmed.contains("function ") || trimmed.contains("const ") && trimmed.contains("=>") {
        return "typescript";
    }
    "text"
}

fn format_relative_time(created_at: u64, now_secs: u64) -> String {
    if created_at == 0 {
        return "内置模板".into();
    }
    let delta = now_secs.saturating_sub(created_at);
    if delta < 60 {
        "刚刚".into()
    } else if delta < 3_600 {
        format!("{} 分钟前", delta / 60)
    } else if delta < 86_400 {
        format!("{} 小时前", delta / 3_600)
    } else {
        format!("{} 天前", delta / 86_400)
    }
}

fn format_byte_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn non_empty_label(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}
