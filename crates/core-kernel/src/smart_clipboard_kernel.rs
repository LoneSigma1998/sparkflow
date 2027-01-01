//! Kernel integration methods for Smart Clipboard interactive session & live capture ingestion.

use crate::{
    clipboard::ClipboardOutcome,
    executor::{ActionKind, ActionRequest, ExecutionEffect, ExecutionOutcome, validate_path},
    kernel::{KernelError, MutableState, SparkflowKernel},
    kernel_helpers::{parse_key, parse_quick_select_index},
    smart_clipboard::{
        ClipboardCapture, ClipboardItemKind, SmartClipboardEntry, SmartClipboardFilterState,
        SmartClipboardNotice, ingest_capture_into_vault, single_line_excerpt,
    },
    smart_clipboard_semantic::{SmartClipboardShortcut, parse_smart_clipboard_shortcut},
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

    /// Configures the local UTC offset in seconds used for local calendar date-range bounds.
    pub fn set_smart_clipboard_tz_offset_secs(&self, offset_secs: i64) -> Result<(), KernelError> {
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        mutable.smart_clipboard.tz_offset_secs = offset_secs;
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
            Key::Enter => self.paste_selected_smart_clipboard_locked(mutable),
            Key::Right | Key::Tab => Ok(self.open_popover_locked(mutable)),
            Key::ShiftEnter => self.execute_locked(mutable, sequence, "studio:open"),
            Key::Escape => {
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
                mutable.smart_clipboard.notice = None;
                self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    format!("已切换分类：{}", kind.label()),
                ));
                Ok(format!("smart_clipboard:category:{}", kind.id_suffix()))
            }
            SmartClipboardShortcut::CycleDateFilter => {
                mutable.smart_clipboard.date_filter =
                    mutable.smart_clipboard.date_filter.cycle_next();
                mutable.smart_clipboard.notice = None;
                self.sync_smart_clipboard_list_locked(mutable, &snippets, 0);
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "已切换日期筛选"));
                Ok("smart_clipboard:cycle_date".into())
            }
            SmartClipboardShortcut::StepDateDays(delta) => {
                mutable.smart_clipboard.date_filter =
                    mutable.smart_clipboard.date_filter.step_days(delta);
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
                let request = ActionRequest {
                    workflow_id: entry.id.clone(),
                    kind: ActionKind::CopyText {
                        text: entry.copy_payload.clone(),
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
                let request = ActionRequest {
                    workflow_id: format!("quicklook:{path}"),
                    kind: ActionKind::QuickLook { path: path.clone() },
                    effect: ExecutionEffect::Pure,
                };
                let outcome = self.executor.execute(&request)?;
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({
                        "workflow_id": request.workflow_id,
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
                Ok(format!("smart_clipboard:quicklook:{path}"))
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

    fn paste_selected_smart_clipboard_locked(
        &self,
        mutable: &mut MutableState,
    ) -> Result<String, KernelError> {
        let selected_index = mutable.reducer.state().selected_index;
        let Some(entry) = mutable.smart_clipboard.entries.get(selected_index).cloned() else {
            return Ok("execute:empty".into());
        };
        let label = match entry.kind {
            ClipboardItemKind::Snippet => "Snippet",
            _ => "剪贴板条目",
        };
        let request = ActionRequest {
            workflow_id: entry.id.clone(),
            kind: ActionKind::CopyText {
                text: entry.copy_payload,
                label: label.into(),
            },
            effect: ExecutionEffect::Pure,
        };
        let _ = self.executor.execute(&request)?;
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
