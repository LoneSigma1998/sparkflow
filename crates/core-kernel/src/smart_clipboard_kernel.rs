//! Kernel integration methods for Smart Clipboard interactive session & live capture ingestion.

use crate::{
    clipboard::ClipboardOutcome,
    executor::{ActionKind, ActionRequest, ExecutionEffect, ExecutionOutcome, validate_path},
    kernel::{KernelError, MutableState, SparkflowKernel},
    kernel_helpers::{
        parse_key, parse_quick_select_index, sanitize_audit_workflow_id, sha256_bytes,
    },
    smart_clipboard::{
        ClipboardCapture, ClipboardDateFilter, ClipboardItemKind, SmartClipboardEntry,
        SmartClipboardFilterState, SmartClipboardNotice, ingest_capture_into_vault, now_unix_secs,
        parse_iso_calendar_day, single_line_excerpt,
    },
    smart_clipboard_semantic::{SmartClipboardShortcut, parse_smart_clipboard_shortcut},
    smart_clipboard_time::LocalTimezone,
    snippets::SnippetStore,
};
use sparkflow_ui_protocol::{
    Key, KeyboardMode, KeyboardReducer, KeyboardState, UiLimits, validate_snapshot,
};
use std::{sync::Arc, time::SystemTime};

/// Resolves a safe local file path for QuickLook from a media or file-path clipboard entry.
pub(crate) fn quicklook_path_for_entry(entry: &SmartClipboardEntry) -> Option<String> {
    if let Some(path) = entry.media_path.as_deref()
        && validate_path(path, false).is_ok()
    {
        return Some(path.to_owned());
    }
    let trimmed = entry.copy_payload.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(trimmed);
    let candidate = unquoted.strip_prefix("file://").unwrap_or(unquoted);
    if candidate.starts_with("http://") || candidate.starts_with("https://") {
        return None;
    }
    let looks_like_path = candidate.starts_with('/')
        || candidate.starts_with("~/")
        || (candidate.len() >= 3
            && candidate.as_bytes()[0].is_ascii_alphabetic()
            && candidate.as_bytes()[1] == b':'
            && matches!(candidate.as_bytes()[2], b'\\' | b'/'));
    if looks_like_path && validate_path(candidate, false).is_ok() {
        Some(candidate.to_owned())
    } else {
        None
    }
}

impl SparkflowKernel {
    /// Ingests a live system clipboard capture event pushed by platform listeners (e.g. macOS
    /// `NSPasteboard`), drops sensitive/password-manager/concealed/transient entries fail-closed,
    /// persists safe entries into `ClipboardVault`, and refreshes the active view immediately.
    pub fn ingest_clipboard_capture(
        &self,
        capture: ClipboardCapture,
    ) -> Result<ClipboardOutcome, KernelError> {
        self.ingest_clipboard_capture_at(capture, SystemTime::now())
    }

    /// Timestamp-parameterized variant of [`Self::ingest_clipboard_capture`] for deterministic
    /// date-range testing and backfill ingestion.
    pub fn ingest_clipboard_capture_at(
        &self,
        capture: ClipboardCapture,
        now: SystemTime,
    ) -> Result<ClipboardOutcome, KernelError> {
        let outcome = ingest_capture_into_vault(&self.clipboard, &capture, now)?;
        if matches!(outcome, ClipboardOutcome::Stored(_)) {
            self.refresh_active_smart_clipboard_snapshot()?;
        }
        Ok(outcome)
    }

    /// Returns whether Smart Clipboard interactive mode is currently active.
    pub fn is_smart_clipboard_active(&self) -> bool {
        self.mutable
            .lock()
            .map(|guard| guard.smart_clipboard.is_active())
            .unwrap_or(false)
    }

    /// Returns the active Smart Clipboard filter state, or `None` when inactive.
    pub fn smart_clipboard_state(&self) -> Option<SmartClipboardFilterState> {
        self.mutable
            .lock()
            .ok()
            .filter(|guard| guard.smart_clipboard.is_active())
            .map(|guard| guard.smart_clipboard.filter_state())
    }

    /// Returns and clears the one-shot paste text populated ONLY when a clipboard
    /// or snippet item was actually committed (R6-P1-11).
    pub fn take_pending_paste_text(&self) -> Option<String> {
        self.pending_paste_text
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    /// Number of clipboard blob/record text reads performed through `ClipboardVault` (R6-P1-11).
    pub fn clipboard_blob_read_count(&self) -> u64 {
        self.clipboard.blob_read_count()
    }

    pub(crate) fn set_pending_paste_text(&self, text: String) {
        if let Ok(mut guard) = self.pending_paste_text.lock() {
            *guard = Some(text);
        }
    }

    pub(crate) fn clear_pending_paste_text(&self) {
        if let Ok(mut guard) = self.pending_paste_text.lock() {
            *guard = None;
        }
    }

    /// Configures a fixed local UTC offset in seconds used for local calendar date-range bounds.
    pub fn set_smart_clipboard_tz_offset_secs(&self, offset_secs: i64) -> Result<(), KernelError> {
        self.set_smart_clipboard_timezone(LocalTimezone::FixedOffset(offset_secs))
    }

    pub(crate) fn set_smart_clipboard_timezone(
        &self,
        timezone: LocalTimezone,
    ) -> Result<(), KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        mutable.smart_clipboard.timezone = timezone;
        if mutable.smart_clipboard.is_active() {
            let snippets = self
                .snippets
                .lock()
                .map_err(|_| KernelError::Poisoned)?
                .clone();
            mutable.smart_clipboard.refresh(&self.clipboard, &snippets);
            mutable.current_items = mutable.smart_clipboard.search_items();
            let sequence = mutable.sequencer.latest_sequence();
            let snapshot = self.build_snapshot_locked(&mutable, sequence);
            validate_snapshot(&snapshot, &UiLimits::default())
                .map_err(|error| KernelError::Snapshot(error.to_string()))?;
            self.state.store(Arc::new(snapshot));
        }
        Ok(())
    }

    fn refresh_active_smart_clipboard_snapshot(&self) -> Result<(), KernelError> {
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        if !mutable.smart_clipboard.is_active() {
            return Ok(());
        }
        let prev_selected = mutable.reducer.state().selected_index;
        let query = mutable.reducer.state().search_query.clone();
        mutable.smart_clipboard.refresh(&self.clipboard, &snippets);
        mutable.current_items = mutable.smart_clipboard.search_items();
        let next_selected = if mutable.current_items.is_empty() {
            0
        } else {
            prev_selected.min(mutable.current_items.len() - 1)
        };
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(
                KeyboardMode::List,
                mutable.current_items.len().max(1),
                next_selected,
            )
            .with_search_query(query),
        );
        let sequence = mutable.sequencer.latest_sequence();
        let snapshot = self.build_snapshot_locked(&mutable, sequence);
        validate_snapshot(&snapshot, &UiLimits::default())
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
        self.state.store(Arc::new(snapshot));
        Ok(())
    }

    pub(crate) fn open_smart_clipboard_hotkey_locked(
        &self,
        mutable: &mut MutableState,
    ) -> Result<String, KernelError> {
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        mutable.popover = None;
        mutable.pending = None;
        mutable
            .smart_clipboard
            .enter_from_hotkey(&self.clipboard, &snippets);
        mutable.current_items = mutable.smart_clipboard.search_items();
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(KeyboardMode::List, mutable.current_items.len().max(1), 0)
                .with_search_query(""),
        );
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(true, "已打开 Smart Clipboard"));
        Ok("smart_clipboard:open".into())
    }

    pub(crate) fn handle_smart_clipboard_key_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        key: &str,
    ) -> Result<String, KernelError> {
        if let Some(shortcut) =
            parse_smart_clipboard_shortcut(key, mutable.smart_clipboard.filter_bar_visible)
        {
            return self.apply_smart_clipboard_shortcut_locked(mutable, sequence, shortcut);
        }

        if !mutable.smart_clipboard.filter_bar_visible
            && let Some(index) = parse_quick_select_index(key)
        {
            if index >= mutable.smart_clipboard.entries.len() {
                return Ok("quick_select_noop".into());
            }
            let mut keyboard = mutable.reducer.state().clone();
            keyboard.selected_index = index;
            mutable.reducer = KeyboardReducer::new(keyboard);
            return self.paste_selected_smart_clipboard_locked(mutable);
        }

        let parsed = parse_key(key);
        match parsed {
            Key::Up | Key::Down => {
                // Zero-process, zero-IO sub-millisecond selection switch on cached in-memory rows.
                mutable.smart_clipboard.notice = None;
                let action = mutable.reducer.dispatch(parsed);
                Ok(format!("{action:?}"))
            }
            Key::Enter => {
                if mutable.smart_clipboard.calendar_visible {
                    let Some((year, month, day)) =
                        mutable.smart_clipboard.valid_visible_focused_day()
                    else {
                        mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                            title: "无法选择日期".into(),
                            body: "当前展示月份没有可选择的有效日期，请先切换到有效月份或日期"
                                .into(),
                            is_warning: true,
                        });
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            false,
                            "当前展示月份没有可选择的有效日期",
                        ));
                        return Ok("smart_clipboard:cal_day_invalid".into());
                    };
                    let snippets = self
                        .snippets
                        .lock()
                        .map_err(|_| KernelError::Poisoned)?
                        .clone();
                    mutable.smart_clipboard.date_filter =
                        ClipboardDateFilter::CustomDay { year, month, day };
                    mutable.smart_clipboard.calendar_year = year;
                    mutable.smart_clipboard.calendar_month = month;
                    mutable.smart_clipboard.calendar_focused_day = Some((year, month, day));
                    mutable.smart_clipboard.calendar_visible = false;
                    mutable.smart_clipboard.notice = None;
                    self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        format!("已筛选日期：{year:04}-{month:02}-{day:02}"),
                    ));
                    Ok(format!(
                        "smart_clipboard:cal_day:{year:04}-{month:02}-{day:02}"
                    ))
                } else {
                    self.paste_selected_smart_clipboard_locked(mutable)
                }
            }
            Key::Right | Key::Tab => Ok(self.open_popover_locked(mutable)),
            Key::ShiftEnter => self.execute_locked(mutable, sequence, "studio:open"),
            Key::Escape => {
                // Two-stage progressive Esc: collapse open calendar / filter bar BEFORE
                // clearing search query or closing the panel.
                if mutable.smart_clipboard.calendar_visible
                    || mutable.smart_clipboard.filter_bar_visible
                {
                    let closed_calendar = mutable.smart_clipboard.calendar_visible;
                    mutable.smart_clipboard.calendar_visible = false;
                    mutable.smart_clipboard.filter_bar_visible = false;
                    mutable.smart_clipboard.notice = None;
                    let (action_id, msg) = if closed_calendar {
                        ("smart_clipboard:close_calendar", "已收起日期月历")
                    } else {
                        ("smart_clipboard:close_filter_bar", "已收起分类筛选栏")
                    };
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
                    return Ok(action_id.into());
                }
                let has_query = !mutable.reducer.state().search_query.is_empty()
                    || !mutable.smart_clipboard.keyword.is_empty();
                if has_query {
                    let snippets = self
                        .snippets
                        .lock()
                        .map_err(|_| KernelError::Poisoned)?
                        .clone();
                    mutable.smart_clipboard.raw_query.clear();
                    mutable.smart_clipboard.keyword.clear();
                    mutable.smart_clipboard.semantic_query_prefix = false;
                    mutable.smart_clipboard.notice = None;
                    mutable.smart_clipboard.refresh(&self.clipboard, &snippets);
                    mutable.current_items = mutable.smart_clipboard.search_items();
                    mutable.reducer = KeyboardReducer::new(
                        KeyboardState::new(
                            KeyboardMode::List,
                            mutable.current_items.len().max(1),
                            0,
                        )
                        .with_search_query(""),
                    );
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "已清空剪贴板搜索词"));
                    Ok("smart_clipboard:clear_search".into())
                } else {
                    mutable.smart_clipboard.exit();
                    mutable.last_outcome = Some(ExecutionOutcome {
                        executed: false,
                        should_hide_panel: true,
                        open_studio: false,
                        paste_to_frontmost: false,
                        message: "已关闭 Smart Clipboard".into(),
                    });
                    Ok("close".into())
                }
            }
            other => {
                let action = mutable.reducer.dispatch(other);
                Ok(format!("{action:?}"))
            }
        }
    }

    fn apply_smart_clipboard_shortcut_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        shortcut: SmartClipboardShortcut,
    ) -> Result<String, KernelError> {
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        match shortcut {
            SmartClipboardShortcut::ToggleFilterBar => {
                mutable.smart_clipboard.filter_bar_visible =
                    !mutable.smart_clipboard.filter_bar_visible;
                mutable.smart_clipboard.notice = None;
                let msg = if mutable.smart_clipboard.filter_bar_visible {
                    "已展开分类筛选栏"
                } else {
                    "已收起分类筛选栏"
                };
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
                Ok("smart_clipboard:toggle_filter_bar".into())
            }
            SmartClipboardShortcut::SelectCategory(kind) => {
                mutable.smart_clipboard.category = kind;
                mutable.smart_clipboard.filter_bar_visible = true;
                mutable.smart_clipboard.notice = None;
                self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    format!("已切换分类：{}", kind.label()),
                ));
                Ok(format!("smart_clipboard:category:{}", kind.id_suffix()))
            }
            SmartClipboardShortcut::ToggleDateCalendar => {
                Ok(self.toggle_date_calendar_locked(mutable))
            }
            SmartClipboardShortcut::StepDateDays(delta) => {
                if mutable.smart_clipboard.calendar_visible {
                    let (year, month, day) = mutable.smart_clipboard.step_calendar_focus(delta);
                    if mutable.smart_clipboard.date_filter != ClipboardDateFilter::Off {
                        mutable.smart_clipboard.date_filter =
                            ClipboardDateFilter::CustomDay { year, month, day };
                        self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                    }
                    mutable.smart_clipboard.notice = None;
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "已步进月历日期"));
                    return Ok(format!("smart_clipboard:step_date:{delta}"));
                }
                let now = if mutable.smart_clipboard.refreshed_at_secs > 0 {
                    mutable.smart_clipboard.refreshed_at_secs
                } else {
                    now_unix_secs()
                };
                let tz = mutable.smart_clipboard.timezone.clone();
                mutable.smart_clipboard.date_filter = mutable
                    .smart_clipboard
                    .date_filter
                    .step_days_at_tz(delta, now, &tz);
                mutable.smart_clipboard.sync_calendar_to_active_date();
                mutable.smart_clipboard.notice = None;
                self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "已步进日期范围"));
                Ok(format!("smart_clipboard:step_date:{delta}"))
            }
            SmartClipboardShortcut::ToggleSemantic => {
                mutable.smart_clipboard.semantic_enabled =
                    !mutable.smart_clipboard.semantic_enabled;
                mutable.smart_clipboard.notice = None;
                self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                let msg = if mutable.smart_clipboard.is_semantic_active() {
                    "已开启本地脱敏语义搜索"
                } else {
                    "已关闭本地语义搜索"
                };
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
                Ok("smart_clipboard:toggle_semantic".into())
            }
            SmartClipboardShortcut::CopyKeepOpen => {
                let selected_index = mutable.reducer.state().selected_index;
                let Some(entry) = mutable.smart_clipboard.entries.get(selected_index).cloned()
                else {
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "无可选剪贴板条目"));
                    return Ok("smart_clipboard:copy_empty".into());
                };
                let Some(payload) = self.resolve_live_entry_payload_locked(
                    mutable,
                    &entry,
                    &snippets,
                    selected_index,
                ) else {
                    return Ok("smart_clipboard:copy_expired".into());
                };
                let request = ActionRequest {
                    workflow_id: entry.id.clone(),
                    kind: ActionKind::CopyText {
                        text: payload,
                        label: "剪贴板条目".into(),
                    },
                    effect: ExecutionEffect::Pure,
                };
                let _ = self.executor.execute(&request)?;
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({
                        "workflow_id": entry.id,
                        "mode": "smart_clipboard.copy_keep_open"
                    }),
                )?;
                mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                    title: "已复制到剪贴板".into(),
                    body: single_line_excerpt(&entry.title, 60),
                    is_warning: false,
                });
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(true, "已复制到剪贴板"));
                Ok("smart_clipboard:copy_keep_open".into())
            }
            SmartClipboardShortcut::SaveAsSnippet => {
                self.save_selected_clipboard_as_snippet_locked(mutable)
            }
            SmartClipboardShortcut::QuickLook => {
                let selected_index = mutable.reducer.state().selected_index;
                let Some(entry) = mutable.smart_clipboard.entries.get(selected_index).cloned()
                else {
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "无可选预览条目"));
                    return Ok("smart_clipboard:quicklook_empty".into());
                };
                let Some(path) = quicklook_path_for_entry(&entry) else {
                    mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                        title: "无法 QuickLook".into(),
                        body: "当前条目无本地文件路径".into(),
                        is_warning: true,
                    });
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "当前条目无本地文件路径"));
                    return Ok("smart_clipboard:quicklook_unavailable".into());
                };
                let redacted_wf = sanitize_audit_workflow_id(&format!("quicklook:{path}"));
                let target_sha256 = sha256_bytes(path.as_bytes());
                let target_len = path.len();
                let request = ActionRequest {
                    workflow_id: redacted_wf.clone(),
                    kind: ActionKind::QuickLook { path: path.clone() },
                    effect: ExecutionEffect::Pure,
                };
                let outcome = self.executor.execute(&request)?;
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({
                        "workflow_id": redacted_wf,
                        "target_sha256": target_sha256,
                        "target_len": target_len,
                        "mode": "smart_clipboard.quicklook"
                    }),
                )?;
                mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                    title: "QuickLook 预览".into(),
                    body: entry.title,
                    is_warning: false,
                });
                mutable.last_outcome = Some(ExecutionOutcome {
                    should_hide_panel: false,
                    paste_to_frontmost: false,
                    ..outcome
                });
                Ok(format!("smart_clipboard:{redacted_wf}"))
            }
            SmartClipboardShortcut::DeleteSelected => {
                let prev_index = mutable.reducer.state().selected_index;
                let Some(entry) = mutable.smart_clipboard.entries.get(prev_index).cloned() else {
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "无可删除条目"));
                    return Ok("smart_clipboard:delete_empty".into());
                };
                let Some(record_id) = entry.record_id.as_deref() else {
                    mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                        title: "无法物理删除".into(),
                        body: "仅支持删除剪贴板历史条目".into(),
                        is_warning: true,
                    });
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        "仅支持删除剪贴板历史条目",
                    ));
                    return Ok("smart_clipboard:delete_non_clipboard".into());
                };
                let workflow_id = format!("clipboard:destroy:{record_id}");
                self.execute_locked_with_context(
                    mutable,
                    sequence,
                    &workflow_id,
                    prev_index,
                    Some(entry.title),
                )
            }
            SmartClipboardShortcut::ResetAllFilters => {
                mutable
                    .smart_clipboard
                    .reset_filters(&self.clipboard, &snippets);
                mutable.current_items = mutable.smart_clipboard.search_items();
                mutable.reducer = KeyboardReducer::new(
                    KeyboardState::new(KeyboardMode::List, mutable.current_items.len().max(1), 0)
                        .with_search_query(""),
                );
                mutable.last_outcome =
                    Some(ExecutionOutcome::keep_open(false, "已重置全部筛选条件"));
                Ok("smart_clipboard:reset".into())
            }
        }
    }

    fn toggle_date_calendar_locked(&self, mutable: &mut MutableState) -> String {
        mutable.smart_clipboard.calendar_visible = !mutable.smart_clipboard.calendar_visible;
        if mutable.smart_clipboard.calendar_visible {
            mutable.smart_clipboard.ensure_calendar_initialized();
            if let Some(sel) = mutable.smart_clipboard.selected_calendar_day()
                && sel.0 == mutable.smart_clipboard.calendar_year
                && sel.1 == mutable.smart_clipboard.calendar_month
            {
                mutable.smart_clipboard.calendar_focused_day = Some(sel);
            } else {
                mutable
                    .smart_clipboard
                    .sync_calendar_focus_to_visible_month();
            }
        }
        mutable.smart_clipboard.notice = None;
        let msg = if mutable.smart_clipboard.calendar_visible {
            "已展开日期与月历筛选"
        } else {
            "已收起日期与月历筛选"
        };
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
        "smart_clipboard:toggle_calendar".into()
    }

    /// Resolves the live, TTL-verified, blob-readable payload for a Smart Clipboard entry
    /// at commit/copy/snippet-expansion time (`P1-12`). Never falls back to stale preview cache.
    fn resolve_live_entry_payload_locked(
        &self,
        mutable: &mut MutableState,
        entry: &SmartClipboardEntry,
        snippets: &SnippetStore,
        preferred_index: usize,
    ) -> Option<String> {
        if let Some(record_id) = entry.record_id.as_deref() {
            match self.clipboard.paste_plain_text(record_id) {
                Ok(payload) => return Some(payload),
                Err(_) => {
                    mutable.smart_clipboard.invalidate_record(record_id);
                    self.sync_smart_clipboard_list_locked(mutable, snippets, preferred_index);
                    mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                        title: "剪贴板条目已过期或不可用".into(),
                        body: "该条目的加密缓存已过期、被删除或无法读取，已从列表移除".into(),
                        is_warning: true,
                    });
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        "剪贴板条目已过期或不可用，已拒绝复制/粘贴",
                    ));
                    self.clear_pending_paste_text();
                    return None;
                }
            }
        }
        if entry.kind == ClipboardItemKind::Snippet {
            let snippet_id = entry.id.strip_prefix("snippet:").unwrap_or_default();
            let Some(snippet) = snippets.all().iter().find(|item| item.id == snippet_id) else {
                self.sync_smart_clipboard_list_locked(mutable, snippets, preferred_index);
                mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                    title: "Snippet 不可用".into(),
                    body: "未找到对应的 Snippet 定义".into(),
                    is_warning: true,
                });
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "Snippet 不可用"));
                self.clear_pending_paste_text();
                return None;
            };
            if snippet.template.contains("{clipboard") {
                let live_history = self.clipboard.recent_plain_texts(16);
                if live_history.is_empty() {
                    mutable.smart_clipboard.invalidate_all_clipboard_cache();
                    self.sync_smart_clipboard_list_locked(mutable, snippets, preferred_index);
                    mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                        title: "剪贴板内容已过期或不可用".into(),
                        body: "无法展开包含 {clipboard} 的片段：最新剪贴板记录已过期或不可读取"
                            .into(),
                        is_warning: true,
                    });
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        "剪贴板内容已过期或不可用，已拒绝展开片段",
                    ));
                    self.clear_pending_paste_text();
                    return None;
                }
                return snippets
                    .expand_with_history(snippet_id, &live_history, None)
                    .map(|expanded| expanded.text);
            }
            return snippets
                .expand_with_history(snippet_id, &[], None)
                .map(|expanded| expanded.text);
        }
        Some(entry.copy_payload.clone())
    }

    fn paste_selected_smart_clipboard_locked(
        &self,
        mutable: &mut MutableState,
    ) -> Result<String, KernelError> {
        let selected_index = mutable.reducer.state().selected_index;
        let Some(entry) = mutable.smart_clipboard.entries.get(selected_index).cloned() else {
            return Ok("execute:empty".into());
        };
        self.commit_smart_clipboard_entry_locked(mutable, &entry)
    }

    fn commit_smart_clipboard_entry_locked(
        &self,
        mutable: &mut MutableState,
        entry: &SmartClipboardEntry,
    ) -> Result<String, KernelError> {
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        let selected_index = mutable.reducer.state().selected_index;
        let label = match entry.kind {
            ClipboardItemKind::Snippet => "Snippet",
            _ => "剪贴板条目",
        };
        // R6-P1-11 & P1-12: verify live TTL, pin status, and real blob readability at commit
        // time with zero fallback to stale preview cache (and zero reads during ↑/↓ navigation).
        let Some(payload) =
            self.resolve_live_entry_payload_locked(mutable, entry, &snippets, selected_index)
        else {
            return Ok("smart_clipboard:expired".into());
        };
        let request = ActionRequest {
            workflow_id: entry.id.clone(),
            kind: ActionKind::CopyText {
                text: payload.clone(),
                label: label.into(),
            },
            effect: ExecutionEffect::Pure,
        };
        let _ = self.executor.execute(&request)?;
        self.set_pending_paste_text(payload);
        self.audit.append_value(
            "kernel.execute",
            serde_json::json!({
                "workflow_id": entry.id,
                "mode": "smart_clipboard.paste"
            }),
        )?;
        mutable.last_outcome = Some(ExecutionOutcome::hidden_and_paste(format!(
            "已粘贴{}到前序应用",
            entry.title
        )));
        Ok(format!("execute:{}", entry.id))
    }

    pub(crate) fn complete_smart_clipboard_delete_locked(
        &self,
        mutable: &mut MutableState,
        record_id: &str,
        preferred_index: usize,
        display_title: Option<&str>,
        snippets: &SnippetStore,
    ) -> Result<(), KernelError> {
        self.clipboard.destroy(record_id)?;
        mutable.smart_clipboard.invalidate_record(record_id);
        self.audit.append_value(
            "smart_clipboard.delete",
            serde_json::json!({
                "record_id": record_id,
                "resource_scope": format!("clipboard://record/{record_id}"),
            }),
        )?;
        if mutable.smart_clipboard.is_active() {
            let label = display_title.unwrap_or(record_id);
            mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                title: "已删除剪贴板条目".into(),
                body: single_line_excerpt(label, 60),
                is_warning: false,
            });
            self.sync_smart_clipboard_list_locked(mutable, snippets, preferred_index);
        }
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            true,
            format!("已删除剪贴板条目 {record_id}"),
        ));
        Ok(())
    }

    pub(crate) fn try_handle_smart_clipboard_action_locked(
        &self,
        mutable: &mut MutableState,
        workflow_id: &str,
    ) -> Result<Option<String>, KernelError> {
        if crate::smart_clipboard::is_open_smart_clipboard_hotkey(workflow_id) {
            return self.open_smart_clipboard_hotkey_locked(mutable).map(Some);
        }
        if !mutable.smart_clipboard.is_active() {
            return Ok(None);
        }
        if workflow_id.starts_with("clipboard:") && !workflow_id.starts_with("clipboard:destroy:") {
            let record_id = workflow_id.strip_prefix("clipboard:").unwrap_or_default();
            if let Some(entry) = mutable
                .smart_clipboard
                .entries
                .iter()
                .find(|item| item.id == workflow_id)
                .cloned()
            {
                return self
                    .commit_smart_clipboard_entry_locked(mutable, &entry)
                    .map(Some);
            }
            let Ok(payload) = self.clipboard.paste_plain_text(record_id) else {
                let snippets = self
                    .snippets
                    .lock()
                    .map_err(|_| KernelError::Poisoned)?
                    .clone();
                let selected_index = mutable.reducer.state().selected_index;
                mutable.smart_clipboard.invalidate_record(record_id);
                self.sync_smart_clipboard_list_locked(mutable, &snippets, selected_index);
                mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                    title: "剪贴板条目已过期或不可用".into(),
                    body: "该条目的加密缓存已过期、被删除或无法读取，已从列表移除".into(),
                    is_warning: true,
                });
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    "剪贴板条目已过期或不可用，已拒绝复制/粘贴",
                ));
                self.clear_pending_paste_text();
                return Ok(Some("smart_clipboard:expired".into()));
            };
            let request = ActionRequest {
                workflow_id: workflow_id.to_owned(),
                kind: ActionKind::CopyText {
                    text: payload.clone(),
                    label: "剪贴板条目".into(),
                },
                effect: ExecutionEffect::Pure,
            };
            let _ = self.executor.execute(&request)?;
            self.set_pending_paste_text(payload.clone());
            self.audit.append_value(
                "kernel.execute",
                serde_json::json!({
                    "workflow_id": workflow_id,
                    "mode": "smart_clipboard.paste"
                }),
            )?;
            mutable.last_outcome = Some(ExecutionOutcome::hidden_and_paste(format!(
                "已粘贴{}到前序应用",
                single_line_excerpt(&payload, 48)
            )));
            return Ok(Some(format!("execute:{workflow_id}")));
        }
        if workflow_id.starts_with("snippet:")
            && let Some(entry) = mutable
                .smart_clipboard
                .entries
                .iter()
                .find(|item| item.id == workflow_id)
                .cloned()
        {
            return self
                .commit_smart_clipboard_entry_locked(mutable, &entry)
                .map(Some);
        }
        if !workflow_id.starts_with("sc:") {
            return Ok(None);
        }
        let snippets = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        match workflow_id {
            "sc:toggle:filter" => {
                mutable.smart_clipboard.filter_bar_visible =
                    !mutable.smart_clipboard.filter_bar_visible;
                mutable.smart_clipboard.notice = None;
                let msg = if mutable.smart_clipboard.filter_bar_visible {
                    "已展开分类筛选栏"
                } else {
                    "已收起分类筛选栏"
                };
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
                Ok(Some("smart_clipboard:toggle_filter_bar".into()))
            }
            "sc:toggle:date" => Ok(Some(self.toggle_date_calendar_locked(mutable))),
            "sc:cal:noop" => {
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, ""));
                Ok(Some("smart_clipboard:cal_noop".into()))
            }
            "sc:toggle:semantic" => {
                mutable.smart_clipboard.semantic_enabled =
                    !mutable.smart_clipboard.semantic_enabled;
                mutable.smart_clipboard.notice = None;
                self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                let msg = if mutable.smart_clipboard.is_semantic_active() {
                    "已开启本地脱敏语义搜索"
                } else {
                    "已关闭本地语义搜索"
                };
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, msg));
                Ok(Some("smart_clipboard:toggle_semantic".into()))
            }
            "sc:cal:prev-month" | "sc:cal:prev" => {
                mutable.smart_clipboard.calendar_visible = true;
                mutable.smart_clipboard.step_calendar_month(-1);
                mutable.smart_clipboard.notice = None;
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "已切换至上个月"));
                Ok(Some("smart_clipboard:cal_prev_month".into()))
            }
            "sc:cal:next-month" | "sc:cal:next" => {
                mutable.smart_clipboard.calendar_visible = true;
                mutable.smart_clipboard.step_calendar_month(1);
                mutable.smart_clipboard.notice = None;
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "已切换至下个月"));
                Ok(Some("smart_clipboard:cal_next_month".into()))
            }
            other => {
                if let Some(preset) = other.strip_prefix("sc:date:preset:") {
                    let filter = match preset {
                        "today" => ClipboardDateFilter::Today,
                        "last3d" => ClipboardDateFilter::Last3Days,
                        "last7d" => ClipboardDateFilter::Last7Days,
                        "month" => ClipboardDateFilter::ThisMonth,
                        "all" => ClipboardDateFilter::Off,
                        _ => {
                            return Err(KernelError::Snapshot(format!(
                                "unknown smart clipboard date preset: {preset}"
                            )));
                        }
                    };
                    mutable.smart_clipboard.date_filter = filter;
                    mutable.smart_clipboard.sync_calendar_to_active_date();
                    mutable.smart_clipboard.notice = None;
                    self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "已应用日期预设筛选"));
                    return Ok(Some(format!("smart_clipboard:date_preset:{preset}")));
                }
                if let Some(iso_day) = other.strip_prefix("sc:cal:day:") {
                    let Some((year, month, day)) = parse_iso_calendar_day(iso_day) else {
                        return Err(KernelError::Snapshot(format!(
                            "invalid smart clipboard calendar date: {iso_day}"
                        )));
                    };
                    mutable.smart_clipboard.date_filter =
                        ClipboardDateFilter::CustomDay { year, month, day };
                    mutable.smart_clipboard.calendar_year = year;
                    mutable.smart_clipboard.calendar_month = month;
                    mutable.smart_clipboard.calendar_focused_day = Some((year, month, day));
                    mutable.smart_clipboard.notice = None;
                    self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        format!("已筛选日期：{year:04}-{month:02}-{day:02}"),
                    ));
                    return Ok(Some(format!(
                        "smart_clipboard:cal_day:{year:04}-{month:02}-{day:02}"
                    )));
                }
                Ok(None)
            }
        }
    }

    fn save_selected_clipboard_as_snippet_locked(
        &self,
        mutable: &mut MutableState,
    ) -> Result<String, KernelError> {
        let selected_index = mutable.reducer.state().selected_index;
        let Some(entry) = mutable.smart_clipboard.entries.get(selected_index).cloned() else {
            mutable.last_outcome =
                Some(ExecutionOutcome::keep_open(false, "无可选剪贴板条目可转存"));
            return Ok("smart_clipboard:save_snippet_empty".into());
        };
        if entry.kind == ClipboardItemKind::Snippet || entry.record_id.is_none() {
            mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                title: "无法转存为 Snippet".into(),
                body: "当前选中项已是 Snippet 或非文本剪贴板条目".into(),
                is_warning: true,
            });
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                false,
                "当前选中项不是可转存的剪贴板文本",
            ));
            return Ok("smart_clipboard:save_snippet_non_clipboard".into());
        }
        let snippets_snapshot = self
            .snippets
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .clone();
        let Some(payload) = self.resolve_live_entry_payload_locked(
            mutable,
            &entry,
            &snippets_snapshot,
            selected_index,
        ) else {
            return Ok("smart_clipboard:save_snippet_expired".into());
        };
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                title: "无法转存空白文本".into(),
                body: "剪贴板条目内容为空".into(),
                is_warning: true,
            });
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "剪贴板条目内容为空"));
            return Ok("smart_clipboard:save_snippet_blank".into());
        }
        let record_id = entry.record_id.as_deref().unwrap_or("clip");
        let short_id: String = record_id
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric())
            .take(8)
            .collect();
        let snippet_id = format!(
            "clip-{}",
            if short_id.is_empty() {
                "item"
            } else {
                &short_id
            }
        );
        // Never slice plaintext clipboard content into the snippet keyword or audit log (`CARBON-P1-10`).
        let keyword = format!(":{snippet_id}");
        let snippet = crate::snippets::Snippet {
            id: snippet_id.clone(),
            keyword: keyword.clone(),
            group: "clipboard".into(),
            template: payload,
        };
        let updated_snippets = {
            let mut guard = self.snippets.lock().map_err(|_| KernelError::Poisoned)?;
            if !guard.can_accept(&snippet_id) {
                mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
                    title: "Snippet 存储已满".into(),
                    body: format!(
                        "已达到持久化上限（{} 条），请先清理旧片段后再转存",
                        crate::snippets::MAX_PERSISTED_SNIPPETS
                    ),
                    is_warning: true,
                });
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    "Snippet 数量已达上限，已拒绝写入",
                ));
                return Ok("smart_clipboard:save_snippet_full".into());
            }
            crate::snippets::persist_snippet(&self.database, &snippet);
            guard.add(snippet);
            guard.clone()
        };
        let _ = self.audit.append_value(
            "smart_clipboard.save_snippet",
            serde_json::json!({
                "snippet_id": snippet_id,
                "keyword_sha256": sha256_bytes(keyword.as_bytes()),
            }),
        );
        self.sync_smart_clipboard_list_locked(mutable, &updated_snippets, selected_index);
        mutable.smart_clipboard.notice = Some(SmartClipboardNotice {
            title: "已转存为持久化 Snippet".into(),
            body: format!("关键词 {keyword} · 可通过 sn 检索并复用"),
            is_warning: false,
        });
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            true,
            format!("已将剪贴板条目保存为 Snippet ({keyword})"),
        ));
        Ok(format!("smart_clipboard:save_snippet:{snippet_id}"))
    }

    fn sync_smart_clipboard_list_locked(
        &self,
        mutable: &mut MutableState,
        snippets: &SnippetStore,
        preferred_index: usize,
    ) {
        let query = mutable.reducer.state().search_query.clone();
        mutable.smart_clipboard.refresh(&self.clipboard, snippets);
        mutable.current_items = mutable.smart_clipboard.search_items();
        let next_index = if mutable.current_items.is_empty() {
            0
        } else {
            preferred_index.min(mutable.current_items.len() - 1)
        };
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::new(
                KeyboardMode::List,
                mutable.current_items.len().max(1),
                next_index,
            )
            .with_search_query(query),
        );
    }
}
