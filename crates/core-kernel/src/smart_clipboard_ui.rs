//! Semantic UI snapshot builder for Smart Clipboard interactive mode.
//! Pure in-memory rendering with zero SQLite or filesystem I/O for sub-millisecond `↑`/`↓` switching.

use crate::smart_clipboard::{
    ClipboardItemKind, SmartClipboardEntry, SmartClipboardSession, truncate_utf8,
};
use sparkflow_ui_protocol::{
    ActionCard, Chip, ChipTone, CodeBlock, Component, KeyboardHintPrimitive, KeyboardState, List,
    ListItem, MediaPreview, Metric, Notice, NoticeTone, PrimitiveCommon, Resource, ResourceList,
    RiskLevel, SearchField, SemanticNode, ThemeTokens, UiCapabilities, UiStateSnapshot,
};

const SMART_CLIPBOARD_PLACEHOLDER: &str = "搜索剪贴板历史（⌘F 分类 · ⌘D 日期 · ⌘K 语义 · ⌘⌫ 重置）";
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

    // Active Date Filter Chip (`⌘D` / `⌥←` / `⌥→`).
    if let Some(date_label) = session
        .date_filter
        .chip_label(session.refreshed_at_secs, session.tz_offset_secs)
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

    let selected = entries.get(selected_index).or_else(|| entries.first());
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
