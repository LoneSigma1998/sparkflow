//! `SparkflowKernel` methods for Alfred multi-file File Buffer (`⌥↑`/`⌥↓`/`⌥⌫`/`⌥→`),
//! batch Universal Actions (with `PermissionConfirm` for batch trash), and
//! type-to-filter inside `KeyboardMode::PopoverForm`.

use crate::{
    executor::{ActionKind, ActionRequest, ExecutionEffect, ExecutionOutcome},
    file_buffer::{FileBufferHotkey, extract_item_file_path},
    kernel::{KernelError, MutableState, PendingExecution, PopoverSession, SparkflowKernel},
    kernel_helpers::file_buffer_trash_authorization_request,
    universal_actions::filter_contextual_actions,
};
use sparkflow_core_capability::AuthorizationDecision;
use sparkflow_ui_protocol::{KeyboardReducer, KeyboardState};
use std::path::PathBuf;

impl SparkflowKernel {
    /// Returns a snapshot of the paths currently staged in the session File Buffer.
    pub fn file_buffer_paths(&self) -> Vec<PathBuf> {
        self.mutable
            .lock()
            .map(|guard| guard.file_buffer.list().to_vec())
            .unwrap_or_default()
    }

    /// Configures whether batch File Buffer execution automatically clears staged items.
    pub fn set_file_buffer_clear_after_action(&self, clear: bool) {
        if let Ok(mut guard) = self.mutable.lock() {
            guard.file_buffer.set_clear_after_action(clear);
        }
    }

    /// Handles `⌥↑` / `⌥↓` / `⌥←` / `⌥→` / `⌥⌫` in List mode.
    pub(crate) fn handle_file_buffer_hotkey_locked(
        &self,
        mutable: &mut MutableState,
        hotkey: FileBufferHotkey,
    ) -> Result<String, KernelError> {
        match hotkey {
            FileBufferHotkey::Toggle => {
                let selected_index = mutable.reducer.state().selected_index;
                let Some(item) = mutable.current_items.get(selected_index) else {
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "当前无可暂存的选中文件"));
                    return Ok("file_buffer:add_empty".into());
                };
                let Some(path) = extract_item_file_path(item) else {
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        "当前选中项不是本地文件，无法加入 File Buffer",
                    ));
                    return Ok("file_buffer:add_non_file".into());
                };
                match mutable.file_buffer.toggle(path) {
                    Ok(true) => {
                        let count = mutable.file_buffer.len();
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            true,
                            format!("已加入 File Buffer · 共 {count} 项"),
                        ));
                        Ok(format!("file_buffer:add:{count}"))
                    }
                    Ok(false) => {
                        let count = mutable.file_buffer.len();
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            true,
                            format!("已从 File Buffer 移出 · 剩余 {count} 项"),
                        ));
                        Ok(format!("file_buffer:remove:{count}"))
                    }
                    Err(reason) => {
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            false,
                            format!("操作失败: {reason}"),
                        ));
                        Ok("file_buffer:add_rejected".into())
                    }
                }
            }
            FileBufferHotkey::AddAndAdvance => {
                let selected_index = mutable.reducer.state().selected_index;
                let Some(item) = mutable.current_items.get(selected_index) else {
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "当前无可添加的选中文件"));
                    return Ok("file_buffer:add_empty".into());
                };
                let Some(path) = extract_item_file_path(item) else {
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        false,
                        "当前选中项不是本地文件，无法加入 File Buffer",
                    ));
                    return Ok("file_buffer:add_non_file".into());
                };
                let add_res = mutable.file_buffer.add(path);
                let item_count = mutable.current_items.len();
                if item_count > 0 && selected_index + 1 < item_count {
                    let mut next_keyboard = mutable.reducer.state().clone();
                    next_keyboard.selected_index = selected_index + 1;
                    mutable.reducer = KeyboardReducer::new(next_keyboard);
                }
                match add_res {
                    Ok(true) => {
                        let count = mutable.file_buffer.len();
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            true,
                            format!("已加入 File Buffer 并下移 · 共 {count} 项"),
                        ));
                        Ok(format!("file_buffer:add_advance:{count}"))
                    }
                    Ok(false) => {
                        let count = mutable.file_buffer.len();
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            false,
                            format!("该文件已在 File Buffer 中，已下移 · 共 {count} 项"),
                        ));
                        Ok(format!("file_buffer:duplicate_advance:{count}"))
                    }
                    Err(reason) => {
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            false,
                            format!("添加失败: {reason}"),
                        ));
                        Ok("file_buffer:add_rejected".into())
                    }
                }
            }
            FileBufferHotkey::RemoveLast => {
                if let Some(removed) = mutable.file_buffer.remove_last() {
                    let count = mutable.file_buffer.len();
                    mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                        true,
                        format!("已移出 {} · 剩余 {count} 项", removed.display()),
                    ));
                    Ok(format!("file_buffer:remove_last:{count}"))
                } else {
                    mutable.last_outcome =
                        Some(ExecutionOutcome::keep_open(false, "File Buffer 已为空"));
                    Ok("file_buffer:remove_empty".into())
                }
            }
            FileBufferHotkey::Clear => {
                let cleared = mutable.file_buffer.clear();
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    cleared > 0,
                    if cleared > 0 {
                        format!("已清空 File Buffer（共移除 {cleared} 项）")
                    } else {
                        "File Buffer 已为空".into()
                    },
                ));
                Ok(format!("file_buffer:clear:{cleared}"))
            }
            FileBufferHotkey::BatchActions => Ok(self.open_file_buffer_popover_locked(mutable)),
        }
    }

    pub(crate) fn open_file_buffer_popover_locked(&self, mutable: &mut MutableState) -> String {
        if mutable.file_buffer.is_empty() {
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                false,
                "File Buffer 为空，请先按 ⌥↑ 添加文件",
            ));
            return "file_buffer:popover_empty".into();
        }
        let target = mutable.file_buffer.summary_item();
        let actions = mutable.file_buffer.batch_actions();
        let batch_paths = mutable.file_buffer.list().to_vec();
        let return_selected_index = mutable.reducer.state().selected_index;
        let return_query = mutable.reducer.state().search_query.clone();
        let count = actions.len();
        mutable.popover = Some(PopoverSession {
            target,
            all_actions: actions.clone(),
            filtered_actions: actions,
            filter_query: String::new(),
            return_query,
            return_selected_index,
            batch_paths: Some(batch_paths),
        });
        mutable.reducer = KeyboardReducer::new(KeyboardState::popover_form(count));
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            false,
            format!(
                "已打开 File Buffer 批量动作（{} 项）",
                mutable.file_buffer.len()
            ),
        ));
        "open_file_buffer_popover".into()
    }

    /// Updates the live type-to-filter query while in `KeyboardMode::PopoverForm`.
    pub(crate) fn apply_popover_filter_locked(
        &self,
        mutable: &mut MutableState,
        filter_query: &str,
    ) -> String {
        let Some(session) = mutable.popover.as_mut() else {
            return "popover_filter_noop".into();
        };
        session.filter_query = filter_query.to_owned();
        session.filtered_actions = filter_contextual_actions(&session.all_actions, filter_query);
        let count = session.filtered_actions.len();
        mutable.reducer = KeyboardReducer::new(
            KeyboardState::popover_form(count.max(1)).with_search_query(filter_query),
        );
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            false,
            format!("动作筛选：{count} 项匹配"),
        ));
        format!("popover_filter:{count}")
    }

    /// Handles character typing and Backspace inside `KeyboardMode::PopoverForm`.
    /// Returns `Some(action)` if consumed as filter editing.
    pub(crate) fn try_handle_popover_typing_key_locked(
        &self,
        mutable: &mut MutableState,
        key: &str,
    ) -> Option<String> {
        let lower = key.to_ascii_lowercase();
        if matches!(lower.as_str(), "backspace" | "delete") {
            let mut next = mutable.popover.as_ref()?.filter_query.clone();
            next.pop();
            return Some(self.apply_popover_filter_locked(mutable, &next));
        }
        let mut chars = key.chars();
        if let (Some(ch), None) = (chars.next(), chars.next())
            && !ch.is_control()
        {
            let mut next = mutable.popover.as_ref()?.filter_query.clone();
            if next.len() < 128 {
                next.push(ch);
            }
            return Some(self.apply_popover_filter_locked(mutable, &next));
        }
        None
    }

    /// Executes a `file_buffer:*` batch action. `file_buffer:trash` is strictly
    /// irreversible + batch and always requires 4-button `PermissionConfirm`.
    pub(crate) fn execute_file_buffer_action_locked(
        &self,
        mutable: &mut MutableState,
        workflow_id: &str,
        explicit_paths: Option<Vec<PathBuf>>,
        return_selected_index: usize,
    ) -> Result<String, KernelError> {
        let paths = explicit_paths.unwrap_or_else(|| mutable.file_buffer.list().to_vec());
        if paths.is_empty() {
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                false,
                "File Buffer 为空，无可执行项",
            ));
            return Ok("file_buffer:empty".into());
        }

        match workflow_id {
            "file_buffer:open" => {
                for path in &paths {
                    let req = ActionRequest {
                        workflow_id: format!("file:open:{}", path.display()),
                        kind: ActionKind::OpenFile {
                            path: path.to_string_lossy().into_owned(),
                        },
                        effect: ExecutionEffect::Reversible,
                    };
                    self.executor.execute(&req)?;
                }
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({
                        "workflow_id": "file_buffer:open",
                        "count": paths.len(),
                    }),
                )?;
                if mutable.file_buffer.clear_after_action() {
                    mutable.file_buffer.clear();
                }
                mutable.last_outcome = Some(ExecutionOutcome::hidden(format!(
                    "已批量打开 {} 个文件",
                    paths.len()
                )));
                Ok(format!("execute:file_buffer:open:{}", paths.len()))
            }
            "file_buffer:reveal" => {
                for path in &paths {
                    let req = ActionRequest {
                        workflow_id: format!("file:reveal:{}", path.display()),
                        kind: ActionKind::RevealFile {
                            path: path.to_string_lossy().into_owned(),
                        },
                        effect: ExecutionEffect::Reversible,
                    };
                    self.executor.execute(&req)?;
                }
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({
                        "workflow_id": "file_buffer:reveal",
                        "count": paths.len(),
                    }),
                )?;
                if mutable.file_buffer.clear_after_action() {
                    mutable.file_buffer.clear();
                }
                mutable.last_outcome = Some(ExecutionOutcome::hidden(format!(
                    "已在访达中显示 {} 个文件",
                    paths.len()
                )));
                Ok(format!("execute:file_buffer:reveal:{}", paths.len()))
            }
            "file_buffer:copy_paths" => {
                let joined = paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("\n");
                let req = ActionRequest {
                    workflow_id: "file_buffer:copy_paths".into(),
                    kind: ActionKind::CopyText {
                        text: joined,
                        label: format!("File Buffer {} 个路径", paths.len()),
                    },
                    effect: ExecutionEffect::Pure,
                };
                let outcome = self.executor.execute(&req)?;
                self.audit.append_value(
                    "kernel.execute",
                    serde_json::json!({
                        "workflow_id": "file_buffer:copy_paths",
                        "count": paths.len(),
                    }),
                )?;
                if mutable.file_buffer.clear_after_action() {
                    mutable.file_buffer.clear();
                }
                mutable.last_outcome = Some(outcome);
                Ok(format!("execute:file_buffer:copy_paths:{}", paths.len()))
            }
            "file_buffer:trash" => {
                let request = file_buffer_trash_authorization_request(&paths)?;
                let grant_id = mutable
                    .active_grants
                    .get(&request.resource)
                    .cloned()
                    .unwrap_or_else(|| format!("active:{}", request.resource));
                let decision = self.authorize_with_broker_pub(&grant_id, &request)?;
                match decision {
                    AuthorizationDecision::Allowed => {
                        self.run_authorized_batch_trash_locked(mutable, &paths)?;
                        self.audit.append_value(
                            "kernel.execute",
                            serde_json::json!({
                                "workflow_id": request.resource,
                                "count": paths.len(),
                            }),
                        )?;
                        Ok(format!("execute:{}", request.resource))
                    }
                    AuthorizationDecision::RequiresConfirmation { .. } => {
                        let query = mutable.reducer.state().search_query.clone();
                        let confirm_target = request.resource.clone();
                        mutable.pending = Some(PendingExecution {
                            workflow_id: "file_buffer:trash".into(),
                            request,
                            return_selected_index,
                            display_title: Some(format!("批量移到废纸篓 ({} 项)", paths.len())),
                            external: None,
                            batch_paths: Some(paths),
                        });
                        mutable.reducer = KeyboardReducer::new(
                            KeyboardState::permission_confirm(4).with_search_query(query),
                        );
                        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                            false,
                            format!("需要确认批量移到废纸篓 {confirm_target}"),
                        ));
                        Ok(format!("confirm:{confirm_target}"))
                    }
                    AuthorizationDecision::Denied(reason) => Err(KernelError::Snapshot(format!(
                        "capability denied: {reason:?}"
                    ))),
                }
            }
            _ => Err(KernelError::Snapshot(format!(
                "unknown file_buffer action: {workflow_id}"
            ))),
        }
    }

    /// Executes an already-authorized batch trash after 4-button confirmation.
    pub(crate) fn run_authorized_batch_trash_locked(
        &self,
        mutable: &mut MutableState,
        paths: &[PathBuf],
    ) -> Result<(), KernelError> {
        for path in paths {
            let req = ActionRequest {
                workflow_id: format!("file:trash:{}", path.display()),
                kind: ActionKind::TrashFile {
                    path: path.to_string_lossy().into_owned(),
                },
                effect: ExecutionEffect::Irreversible,
            };
            self.executor.execute(&req)?;
        }
        if mutable.file_buffer.clear_after_action() {
            mutable.file_buffer.clear();
        } else {
            mutable.file_buffer.remove_paths(paths);
        }
        mutable.last_outcome = Some(ExecutionOutcome::hidden(format!(
            "已批量移到废纸篓 {} 个文件",
            paths.len()
        )));
        Ok(())
    }

    /// Handles List-mode ergonomic shortcuts:
    /// - `⌥⌘/` (`alt+cmd+/`) jumps straight back to the last browsed directory
    /// - `Backspace` on a trailing-slash directory query jumps up one full parent segment
    /// - `⌘C` (`cmd+c`) on a calculator item copies the stripped raw numeric value keep-open
    pub(crate) fn try_handle_list_shortcut_locked(
        &self,
        mutable: &mut MutableState,
        key: &str,
    ) -> Result<Option<String>, KernelError> {
        let lower = key.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "alt+cmd+/"
                | "cmd+alt+/"
                | "option+cmd+/"
                | "cmd+option+/"
                | "opt+cmd+/"
                | "cmd+opt+/"
                | "alt+command+/"
                | "command+alt+/"
                | "alt+cmd+slash"
                | "cmd+alt+slash"
                | "⌥⌘/"
                | "⌘⌥/"
        ) {
            if let Some(dir) = mutable.last_browsed_dir.clone() {
                let next_query =
                    crate::kernel_helpers::format_directory_query(&dir.to_string_lossy());
                self.apply_search_locked(mutable, &next_query)?;
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    true,
                    format!("已回到上次浏览目录 {next_query}"),
                ));
                return Ok(Some(format!("navigate:previous:{next_query}")));
            }
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(false, "暂无上次浏览目录记录"));
            return Ok(Some("navigate:previous:none".into()));
        }

        if matches!(lower.as_str(), "backspace" | "⌫") {
            let query = mutable.reducer.state().search_query.clone();
            if let Some(parent_query) = crate::files::parent_directory_query(&query) {
                self.apply_search_locked(mutable, &parent_query)?;
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    format!("已退回父目录 {parent_query}"),
                ));
                return Ok(Some(format!("navigate_parent:{parent_query}")));
            }
        }

        if matches!(
            lower.as_str(),
            "cmd+c" | "command+c" | "super+c" | "meta+c" | "ctrl+c" | "control+c" | "⌘c"
        ) {
            let selected_index = mutable.reducer.state().selected_index;
            if let Some(item) = mutable.current_items.get(selected_index)
                && let Some(raw_val) = item.id.strip_prefix("calc:")
            {
                let stripped = crate::calculator::strip_thousands_separators(raw_val);
                let req = ActionRequest {
                    workflow_id: "calc:<redacted>".into(),
                    kind: ActionKind::CopyText {
                        text: stripped.clone(),
                        label: "计算结果".into(),
                    },
                    effect: ExecutionEffect::Pure,
                };
                self.executor.execute(&req)?;
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    true,
                    format!("已复制纯数值 {stripped}"),
                ));
                return Ok(Some("calc:copy_keep_open".into()));
            }
        }

        Ok(None)
    }

    /// Executes `clipboard:clear:{5m|15m|all}` and destroys all matching blobs.
    pub(crate) fn complete_clipboard_clear_locked(
        &self,
        mutable: &mut MutableState,
        scope: &str,
    ) -> Result<(), KernelError> {
        let (cleared, label) = match scope {
            "5m" => (
                self.clipboard
                    .clear_recent(std::time::Duration::from_secs(5 * 60))?,
                "最近 5 分钟",
            ),
            "15m" => (
                self.clipboard
                    .clear_recent(std::time::Duration::from_secs(15 * 60))?,
                "最近 15 分钟",
            ),
            "all" => (self.clipboard.clear_all()?, "全部"),
            other => {
                return Err(KernelError::Snapshot(format!(
                    "unknown clipboard clear scope: {other}"
                )));
            }
        };
        mutable.smart_clipboard.invalidate_all_clipboard_cache();
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            true,
            format!("已清空{label}剪贴板历史（共清理 {cleared} 条并销毁加密 Blob）"),
        ));
        Ok(())
    }
}
