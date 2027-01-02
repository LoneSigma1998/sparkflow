//! Semantic UI snapshot builders for the hot-path kernel.

use crate::{
    apps_and_system::{EffectLevel, SystemCommand},
    calculator::Calculator,
    universal_actions::ContextualAction,
};
use sparkflow_core_capability::AuthorizationRequest;
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    ActionCard, Button, ButtonKind, Chip, ChipTone, CodeBlock, Component, KeyboardState, List,
    ListItem, Metric, Notice, NoticeTone, PrimitiveCommon, Resource, ResourceList, RiskBadge,
    RiskLevel, SearchField, SemanticNode, ThemeTokens, UiCapabilities, UiStateSnapshot,
};
use std::path::{Path, PathBuf};

pub(crate) const SEARCH_PLACEHOLDER: &str = "搜索应用、文件、命令或工作流";
const MAX_CODE_PREVIEW_BYTES: usize = 4_096;

pub(crate) fn list_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    query: &str,
    items: &[SearchItem],
    file_buffer_chip: Option<&str>,
    file_buffer_paths: &[PathBuf],
) -> UiStateSnapshot {
    let rows = items
        .iter()
        .map(|item| {
            let subtitle = clean_list_subtitle(item);
            let status = clean_item_status(&item.source);
            SemanticNode::new(
                item.id.clone(),
                non_empty_label(&item.title, "结果项"),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(
                        item.id.clone(),
                        non_empty_label(&item.title, "结果项"),
                    ),
                    title: item.title.clone(),
                    subtitle: Some(truncate_utf8(&subtitle, 240)),
                    status: Some(status),
                }),
            )
        })
        .collect::<Vec<_>>();
    let list = SemanticNode::new(
        "results",
        "搜索结果",
        Component::List(List {
            common: PrimitiveCommon::new("results", "搜索结果"),
            items: items.iter().map(|item| item.title.clone()).collect(),
            selected_index: keyboard.selected_index.min(items.len().saturating_sub(1)),
            empty_label: "没有匹配结果".into(),
        }),
    )
    .with_children(rows);
    let search = SemanticNode::new(
        "query",
        "搜索输入",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "搜索输入"),
            placeholder: SEARCH_PLACEHOLDER.into(),
            query: query.into(),
            shortcut: Some("⌘K".into()),
        }),
    );
    let mut children = vec![search];
    if let Some(chip_text) = file_buffer_chip {
        children.push(file_buffer_status_chip(chip_text, file_buffer_paths));
    }
    children.push(list);
    let selected = items.get(keyboard.selected_index).or_else(|| items.first());
    let calc_eval = if selected.is_some_and(|item| item.id.starts_with("calc:")) {
        Calculator.evaluate(query).ok()
    } else {
        None
    };
    if let Some(ref result) = calc_eval {
        let (metric_value, metric_unit) = format_calculator_metric(result);
        children.push(SemanticNode::new(
            "metric",
            "计算器",
            Component::Metric(Metric {
                common: PrimitiveCommon::new("metric", "计算器"),
                label: "计算器".into(),
                value: metric_value,
                unit: metric_unit,
                trend: None,
            }),
        ));
    }
    children.extend(detail_nodes_for_item(query, selected, calc_eval.as_ref()));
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
            "Sparkflow",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Sparkflow"),
                items: vec!["Sparkflow".into()],
                selected_index: 0,
                empty_label: "".into(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn popover_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    filter_query: &str,
    target: &SearchItem,
    actions: &[ContextualAction],
    file_buffer_chip: Option<&str>,
    file_buffer_paths: &[PathBuf],
) -> UiStateSnapshot {
    let selected_index = keyboard.field_index.min(actions.len().saturating_sub(1));
    let rows = actions
        .iter()
        .map(|action| {
            let status = if action.requires_confirmation {
                "需确认"
            } else {
                "通用动作"
            };
            SemanticNode::new(
                format!("ua:{}", action.id),
                non_empty_label(&action.title, "动作"),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(
                        format!("ua:{}", action.id),
                        non_empty_label(&action.title, "动作"),
                    ),
                    title: action.title.clone(),
                    subtitle: Some(truncate_utf8(&action.subtitle, 200)),
                    status: Some(status.into()),
                }),
            )
        })
        .collect::<Vec<_>>();
    let list = SemanticNode::new(
        "results",
        "通用动作列表",
        Component::List(List {
            common: PrimitiveCommon::new("results", "通用动作列表"),
            items: actions.iter().map(|action| action.title.clone()).collect(),
            selected_index,
            empty_label: "无可用动作".into(),
        }),
    )
    .with_children(rows);
    let search = SemanticNode::new(
        "query",
        "过滤通用动作",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "过滤通用动作"),
            placeholder: "输入关键词过滤动作 · ↑/↓ 选择 · Enter 执行 · Esc 返回".into(),
            query: filter_query.into(),
            shortcut: Some("Esc".into()),
        }),
    );
    let active_action = actions.get(selected_index);
    let (risk, badge_text) = match active_action {
        Some(action) if action.requires_confirmation => (RiskLevel::Critical, "需确认"),
        _ => (RiskLevel::None, "通用动作"),
    };
    let card_title = active_action
        .map(|action| action.title.clone())
        .unwrap_or_else(|| target.title.clone());
    let card_summary = active_action
        .map(|action| action.subtitle.clone())
        .unwrap_or_else(|| "↑/↓ 选择 · Enter 执行 · Esc 返回".into());
    let code = clean_target_preview(target);
    let mut children = vec![search];
    if let Some(chip_text) = file_buffer_chip {
        children.push(file_buffer_status_chip(chip_text, file_buffer_paths));
    }
    children.extend([
        list,
        SemanticNode::new(
            "detail-card",
            "动作预览",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "动作预览"),
                title: card_title,
                summary: card_summary,
                risk,
            }),
        ),
        SemanticNode::new(
            "detail-risk",
            "风险等级",
            Component::RiskBadge(RiskBadge {
                common: PrimitiveCommon::new("detail-risk", "风险等级"),
                level: risk,
                text: badge_text.into(),
            }),
        ),
        SemanticNode::new(
            "detail-resources",
            "目标对象",
            Component::ResourceList(ResourceList {
                common: PrimitiveCommon::new("detail-resources", "目标对象"),
                resources: vec![Resource {
                    name: non_empty_label(&target.title, "目标"),
                    kind: target.source.clone(),
                    scope: "目标对象".into(),
                    sensitive: risk == RiskLevel::Critical,
                }],
            }),
        ),
        SemanticNode::new(
            "detail-code",
            "目标内容",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("detail-code", "目标内容"),
                language: "text".into(),
                code: truncate_utf8(&code, MAX_CODE_PREVIEW_BYTES),
                line_numbers: false,
            }),
        ),
    ]);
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
            "Universal Actions",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Universal Actions"),
                items: vec!["Universal Actions".into()],
                selected_index: 0,
                empty_label: "".into(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

fn detail_nodes_for_item(
    query: &str,
    item: Option<&SearchItem>,
    calc_eval: Option<&crate::calculator::CalculationResult>,
) -> Vec<SemanticNode> {
    let Some(item) = item else {
        return vec![SemanticNode::new(
            "detail-card",
            "上下文预览",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "上下文预览"),
                title: "准备就绪".into(),
                summary: "搜索应用、文件与命令；/ 或 ~ 浏览目录，' 搜文件，define 查词典".into(),
                risk: RiskLevel::None,
            }),
        )];
    };

    if let Some(value) = item.id.strip_prefix("calc:") {
        let equation = format_calculator_equation(query, value, calc_eval);
        return vec![
            SemanticNode::new(
                "detail-card",
                "计算说明",
                Component::ActionCard(ActionCard {
                    common: PrimitiveCommon::new("detail-card", "计算说明"),
                    title: "本地离线计算".into(),
                    summary: "高精度解析 · 零网络依赖".into(),
                    risk: RiskLevel::None,
                }),
            ),
            SemanticNode::new(
                "detail-risk",
                "状态标识",
                Component::RiskBadge(RiskBadge {
                    common: PrimitiveCommon::new("detail-risk", "状态标识"),
                    level: RiskLevel::None,
                    text: "纯计算".into(),
                }),
            ),
            SemanticNode::new(
                "detail-resources",
                "快捷操作",
                Component::ResourceList(ResourceList {
                    common: PrimitiveCommon::new("detail-resources", "快捷操作"),
                    resources: vec![
                        Resource {
                            name: "按 Enter 复制结果".into(),
                            kind: "clipboard".into(),
                            scope: "剪贴板".into(),
                            sensitive: false,
                        },
                        Resource {
                            name: "按 ⌘L 全屏查看".into(),
                            kind: "largetype".into(),
                            scope: "大字显示".into(),
                            sensitive: false,
                        },
                    ],
                }),
            ),
            SemanticNode::new(
                "detail-code",
                "表达式",
                Component::CodeBlock(CodeBlock {
                    common: PrimitiveCommon::new("detail-code", "表达式"),
                    language: "text".into(),
                    code: truncate_utf8(&equation, MAX_CODE_PREVIEW_BYTES),
                    line_numbers: false,
                }),
            ),
        ];
    }

    let (card_title, summary, risk, badge_text, resources, code_lang, code_body) =
        if let Some(name) = item.id.strip_prefix("app:forcequit:") {
            (
                item.title.clone(),
                "不可逆强杀进程，按 Enter 后需四按钮确认".to_owned(),
                RiskLevel::Critical,
                "需确认".to_owned(),
                vec![Resource {
                    name: name.to_owned(),
                    kind: "running_app".into(),
                    scope: "强制退出".into(),
                    sensitive: true,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if let Some(name) = item
            .id
            .strip_prefix("app:quit:")
            .or_else(|| item.id.strip_prefix("app:hide:"))
        {
            let is_quit = item.id.starts_with("app:quit:");
            (
                item.title.clone(),
                if is_quit {
                    "Enter 安全退出应用".to_owned()
                } else {
                    "Enter 隐藏应用窗口".to_owned()
                },
                RiskLevel::Low,
                if is_quit {
                    "退出应用"
                } else {
                    "隐藏应用"
                }
                .to_owned(),
                vec![Resource {
                    name: name.to_owned(),
                    kind: "running_app".into(),
                    scope: "运行中应用".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if let Some(path) = item.id.strip_prefix("volume:eject:") {
            (
                item.title.clone(),
                "Enter 安全推出外接磁盘卷".to_owned(),
                RiskLevel::Low,
                "外接卷".to_owned(),
                vec![Resource {
                    name: path.to_owned(),
                    kind: "volume".into(),
                    scope: "挂载点".into(),
                    sensitive: false,
                }],
                "path".to_owned(),
                path.to_owned(),
            )
        } else if item.id.starts_with("clipboard:clear:") {
            let is_all = item.id == "clipboard:clear:all";
            (
                item.title.clone(),
                if is_all {
                    "不可逆清空全部剪贴板历史，按 Enter 后需四按钮确认".to_owned()
                } else {
                    "不可逆批量清理未置顶剪贴板记录及加密 Blob，按 Enter 后需四按钮确认".to_owned()
                },
                RiskLevel::Critical,
                "需确认".to_owned(),
                vec![Resource {
                    name: if is_all {
                        "全部剪贴板条目及加密 Blob".into()
                    } else {
                        format!("{}（保护置顶条目）", item.title)
                    },
                    kind: "clipboard".into(),
                    scope: "安全策略".into(),
                    sensitive: true,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if let Some(path) = item.id.strip_prefix("app:") {
            let is_pref = path.to_ascii_lowercase().ends_with(".prefpane");
            (
                item.title.clone(),
                "Enter 启动 · → 通用动作".to_owned(),
                RiskLevel::None,
                if is_pref {
                    "系统设置"
                } else {
                    "本地应用"
                }
                .to_owned(),
                vec![Resource {
                    name: parent_directory_label(path),
                    kind: "application".into(),
                    scope: "位置".into(),
                    sensitive: false,
                }],
                "path".to_owned(),
                path.to_owned(),
            )
        } else if let Some(path) = item
            .id
            .strip_prefix("file:reveal:")
            .or_else(|| item.id.strip_prefix("file:open:"))
            .or_else(|| item.id.strip_prefix("file:"))
        {
            let is_reveal = item.id.starts_with("file:reveal:");
            // Pure in-memory directory & file-size projection: zero disk IO during selection_move!
            let is_dir = item.source == "directory" || path.ends_with('/') || path.ends_with('\\');
            let (badge, summary, info_label) = if is_reveal {
                (
                    "访达定位",
                    "Enter 在访达显示 · → 通用动作",
                    projected_file_size_or_dir(&item.source, is_dir),
                )
            } else if is_dir {
                (
                    "目录",
                    "Enter 进入 · Tab 补全 · → 动作",
                    "文件夹".to_owned(),
                )
            } else {
                (
                    "本地文件",
                    "Enter 打开 · → 动作 · ⌥↑ 暂存",
                    projected_file_size_or_dir(&item.source, false),
                )
            };
            (
                item.title.clone(),
                summary.to_owned(),
                RiskLevel::None,
                badge.to_owned(),
                vec![Resource {
                    name: format!("{} · {info_label}", parent_directory_label(path)),
                    kind: if is_dir { "directory" } else { "file" }.into(),
                    scope: "位置".into(),
                    sensitive: false,
                }],
                "path".to_owned(),
                path.to_owned(),
            )
        } else if let Some(word) = item.id.strip_prefix("dict:copy:") {
            (
                word.to_owned(),
                "Enter 复制完整释义 · → 更多动作".to_owned(),
                RiskLevel::None,
                "原生词典".to_owned(),
                vec![Resource {
                    name: "按 Enter 复制释义".into(),
                    kind: "clipboard".into(),
                    scope: "剪贴板".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if item.id.starts_with("dict:") {
            (
                item.title.clone(),
                "离线词典状态".to_owned(),
                RiskLevel::None,
                "原生词典".to_owned(),
                vec![Resource {
                    name: "本地离线查询".into(),
                    kind: "dictionary".into(),
                    scope: "词典".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if item.id.starts_with("clipboard:") {
            let source_app = item.source.strip_prefix("clipboard:").unwrap_or("剪贴板");
            (
                "剪贴板历史".to_owned(),
                "Enter 复制纯文本".to_owned(),
                RiskLevel::None,
                "剪贴板".to_owned(),
                vec![Resource {
                    name: source_app.to_owned(),
                    kind: "clipboard".into(),
                    scope: "来源".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if item.id.starts_with("snippet:") {
            let group = item.source.strip_prefix("snippet:").unwrap_or("默认");
            (
                item.title.clone(),
                "动态展开模板 · Enter 复制".to_owned(),
                RiskLevel::None,
                "文本模板".to_owned(),
                vec![Resource {
                    name: group.to_owned(),
                    kind: "snippet".into(),
                    scope: "分组".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if let Some(ext_id) = item.id.strip_prefix("settings:") {
            let deep_link = format!("x-apple.systempreferences:{ext_id}");
            (
                item.title.clone(),
                "Enter 打开系统设置面板 · → 通用动作".to_owned(),
                RiskLevel::None,
                "系统设置".to_owned(),
                vec![Resource {
                    name: ext_id.to_owned(),
                    kind: "system_settings".into(),
                    scope: "设置面板".into(),
                    sensitive: false,
                }],
                "url".to_owned(),
                deep_link,
            )
        } else if let Some(url) = item.id.strip_prefix("bookmark:") {
            let browser = item
                .source
                .strip_prefix("bookmark:")
                .filter(|label| !label.is_empty())
                .unwrap_or("浏览器书签");
            (
                item.title.clone(),
                "Enter 在默认浏览器打开 · → 打开或复制链接".to_owned(),
                RiskLevel::Low,
                "浏览器书签".to_owned(),
                vec![Resource {
                    name: url_host_label(url),
                    kind: "bookmark".into(),
                    scope: browser.to_owned(),
                    sensitive: false,
                }],
                "url".to_owned(),
                url.to_owned(),
            )
        } else if let Some(cmd) = item.id.strip_prefix("terminal:run:") {
            (
                "终端快执命令".to_owned(),
                "高风险终端命令，按 Enter 后需四按钮确认".to_owned(),
                RiskLevel::Critical,
                "需确认".to_owned(),
                vec![Resource {
                    name: "需四按钮授权后参数化交由系统终端执行".into(),
                    kind: "terminal_command".into(),
                    scope: "安全策略".into(),
                    sensitive: true,
                }],
                "shell".to_owned(),
                cmd.to_owned(),
            )
        } else if item.id == "terminal:invalid" {
            (
                item.title.clone(),
                "安全校验未通过，禁止执行".to_owned(),
                RiskLevel::High,
                "已拒绝".to_owned(),
                vec![Resource {
                    name: "上限 512 字节且禁止 NUL/控制字符".into(),
                    kind: "terminal_command".into(),
                    scope: "安全策略".into(),
                    sensitive: true,
                }],
                "text".to_owned(),
                item.content.clone(),
            )
        } else if let Some(url) = item.id.strip_prefix("web:") {
            let resolved = if url.starts_with("https://") || url.starts_with("http://") {
                url
            } else {
                item.content.as_str()
            };
            (
                item.title.clone(),
                "Enter 在默认浏览器打开".to_owned(),
                RiskLevel::Low,
                "外部链接".to_owned(),
                vec![Resource {
                    name: url_host_label(resolved),
                    kind: "web_url".into(),
                    scope: "浏览器".into(),
                    sensitive: false,
                }],
                "url".to_owned(),
                resolved.to_owned(),
            )
        } else if item.id == "studio:open" {
            (
                "Sparkflow Studio".to_owned(),
                "工作流编辑器与权限管理".to_owned(),
                RiskLevel::None,
                "按需启动".to_owned(),
                vec![Resource {
                    name: "独立冷路径进程，关闭即释放内存".into(),
                    kind: "studio".into(),
                    scope: "运行方式".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                "按 Enter 启动工作流编辑器".to_owned(),
            )
        } else if let Some(command) = find_system_command(&item.id) {
            let (risk, badge, summary, policy_note) = match command.effect() {
                EffectLevel::Irreversible => (
                    RiskLevel::Critical,
                    "需确认",
                    "高风险系统操作，执行前需四按钮确认",
                    "需四按钮授权并写入审计链",
                ),
                EffectLevel::Reversible => (
                    RiskLevel::Low,
                    "低风险",
                    "原生系统命令，按 Enter 执行",
                    "参数化原生执行，无 Shell 注入",
                ),
                EffectLevel::Compensable => (
                    RiskLevel::Medium,
                    "中风险",
                    "需授权校验的系统命令",
                    "受权限代理校验后执行",
                ),
                EffectLevel::Pure => (
                    RiskLevel::None,
                    "只读",
                    "面板内只读切换，无外部副作用",
                    "不产生系统级副作用",
                ),
            };
            (
                command.title().to_owned(),
                summary.to_owned(),
                risk,
                badge.to_owned(),
                vec![Resource {
                    name: policy_note.to_owned(),
                    kind: "system_command".into(),
                    scope: "安全策略".into(),
                    sensitive: risk == RiskLevel::Critical,
                }],
                "text".to_owned(),
                format!("系统命令 · {}", command.title()),
            )
        } else {
            let badge = human_source_badge(&item.source);
            let preview = if item.content.is_empty() {
                item.title.clone()
            } else {
                item.content.clone()
            };
            (
                item.title.clone(),
                "Enter 执行 · → 通用动作".to_owned(),
                RiskLevel::None,
                badge,
                vec![Resource {
                    name: "按 Enter 执行当前条目".into(),
                    kind: item.source.clone(),
                    scope: "操作".into(),
                    sensitive: false,
                }],
                "text".to_owned(),
                preview,
            )
        };

    vec![
        SemanticNode::new(
            "detail-card",
            "选中项详情",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "选中项详情"),
                title: card_title,
                summary,
                risk,
            }),
        ),
        SemanticNode::new(
            "detail-risk",
            "风险等级",
            Component::RiskBadge(RiskBadge {
                common: PrimitiveCommon::new("detail-risk", "风险等级"),
                level: risk,
                text: badge_text,
            }),
        ),
        SemanticNode::new(
            "detail-resources",
            "关联资源",
            Component::ResourceList(ResourceList {
                common: PrimitiveCommon::new("detail-resources", "关联资源"),
                resources,
            }),
        ),
        SemanticNode::new(
            "detail-code",
            "内容预览",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("detail-code", "内容预览"),
                language: code_lang,
                code: truncate_utf8(&code_body, MAX_CODE_PREVIEW_BYTES),
                line_numbers: false,
            }),
        ),
    ]
}

fn format_calculator_metric(
    result: &crate::calculator::CalculationResult,
) -> (String, Option<String>) {
    if let Some(unit) = result.unit.as_deref() {
        if matches!(unit, "hex" | "bin" | "oct" | "dec") {
            let secondary = exact_u64_for_metric(result.value).map(|n| match unit {
                "hex" => format_radix_pair("DEC", &format_grouped_u64(n), n, false, true),
                "bin" => format_radix_pair("DEC", &format_grouped_u64(n), n, true, false),
                "oct" => format_radix_pair("DEC", &format_grouped_u64(n), n, true, false),
                _ => format_radix_pair("HEX", &format!("0x{n:X}"), n, false, true),
            });
            return (result.display.clone(), secondary);
        }
        return (
            format_grouped_decimal(&result.display),
            Some(format!("单位：{unit} · 离线换算")),
        );
    }

    if let Some((dec_part, _)) = result.display.split_once(" (") {
        let secondary = exact_u64_for_metric(result.value).map(format_hex_bin_subtitle);
        return (format_grouped_decimal(dec_part), secondary);
    }

    let formatted = format_grouped_decimal(&result.display);
    let secondary = exact_u64_for_metric(result.value).map(format_hex_bin_subtitle);
    (formatted, secondary)
}

fn format_radix_pair(
    first_label: &str,
    first_val: &str,
    n: u64,
    include_hex: bool,
    include_bin: bool,
) -> String {
    if include_hex {
        format!("{first_label} {first_val} · HEX 0x{n:X}")
    } else if include_bin && n <= 0xFFFF {
        format!("{first_label} {first_val} · BIN 0b{n:b}")
    } else {
        format!("{first_label} {first_val}")
    }
}

fn format_hex_bin_subtitle(n: u64) -> String {
    if n <= 0xFFFF {
        format!("HEX 0x{n:X} · BIN 0b{n:b}")
    } else {
        format!("HEX 0x{n:X}")
    }
}

fn exact_u64_for_metric(value: f64) -> Option<u64> {
    const MAX_SAFE: f64 = 9_007_199_254_740_992.0;
    if value.is_finite() && (0.0..=MAX_SAFE).contains(&value) && value.fract().abs() < f64::EPSILON
    {
        Some(value.round() as u64)
    } else {
        None
    }
}

fn format_grouped_u64(n: u64) -> String {
    format_grouped_digits(&n.to_string())
}

fn format_grouped_decimal(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(['e', 'E', ' ']) {
        return trimmed.to_owned();
    }
    let (sign, rest) = match trimmed.strip_prefix('-') {
        Some(after) => ("-", after),
        None => ("", trimmed),
    };
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    if int_part.len() < 4 || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.to_owned();
    }
    let grouped = format_grouped_digits(int_part);
    match frac_part {
        Some(frac) => format!("{sign}{grouped}.{frac}"),
        None => format!("{sign}{grouped}"),
    }
}

fn format_grouped_digits(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    let len = digits.len();
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_calculator_equation(
    query: &str,
    raw_value: &str,
    calc_eval: Option<&crate::calculator::CalculationResult>,
) -> String {
    let expr = query.trim();
    let answer = match calc_eval {
        Some(res) => match res.unit.as_deref() {
            Some(unit) if !matches!(unit, "hex" | "bin" | "oct" | "dec") => {
                format!("{} {unit}", res.formatted_display())
            }
            _ => {
                let grouped = res.formatted_display();
                if let Some((dec, _)) = grouped.split_once(" (") {
                    dec.to_owned()
                } else {
                    grouped
                }
            }
        },
        None => format_grouped_decimal(raw_value),
    };
    if expr.is_empty() || expr == answer {
        answer
    } else {
        format!("{expr} = {answer}")
    }
}

/// Formats a clean human-readable `ListItem.subtitle` without exposing raw
/// pinyin/alias search index tokens (`SearchItem.content` retains full aliases
/// for matching, while the UI only renders the clean path or Chinese summary).
fn clean_list_subtitle(item: &SearchItem) -> String {
    if let Some(path) = item.id.strip_prefix("app:")
        && !item.id.starts_with("app:quit:")
        && !item.id.starts_with("app:forcequit:")
        && !item.id.starts_with("app:hide:")
    {
        return path.to_owned();
    }
    if item.id.starts_with("settings:") {
        return "系统设置 · 按 Enter 打开对应设置面板".to_owned();
    }
    if let Some(command) = find_system_command(&item.id) {
        return command.subtitle().to_owned();
    }
    item.content.clone()
}

/// Strips projected byte-size metadata (`"files:<bytes>"` -> `"files"`) before
/// exposing `ListItem.status` to UI shells.
fn clean_item_status(source: &str) -> String {
    if source.starts_with("files:") {
        "files".to_owned()
    } else {
        source.to_owned()
    }
}

fn parent_directory_label(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(|parent| parent.to_str())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "/".to_owned())
}

/// Pure in-memory file size / directory label projected from `SearchItem.source`
/// (zero `std::fs::metadata` or `Path::is_dir` calls on the UI/selection hot path).
fn projected_file_size_or_dir(source: &str, is_dir: bool) -> String {
    if is_dir {
        return "文件夹".into();
    }
    if let Some(size_str) = source.strip_prefix("files:")
        && let Ok(bytes) = size_str.parse::<u64>()
    {
        return format_byte_size(bytes);
    }
    "文件".into()
}

fn url_host_label(url: &str) -> String {
    url.split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url)
        .split(['/', '?', '#'])
        .next()
        .filter(|host| !host.is_empty())
        .unwrap_or("默认浏览器")
        .to_owned()
}

fn human_source_badge(source: &str) -> String {
    let lower = source.to_ascii_lowercase();
    if lower.contains("plugin") {
        "扩展插件".into()
    } else if lower.contains("workflow") {
        "工作流".into()
    } else if lower.contains("file") || lower.contains("spotlight") {
        "本地文件".into()
    } else if lower.contains("app") {
        "本地应用".into()
    } else {
        "本地条目".into()
    }
}

fn clean_target_preview(target: &SearchItem) -> String {
    if let Some(path) = target
        .id
        .strip_prefix("file:reveal:")
        .or_else(|| target.id.strip_prefix("file:open:"))
        .or_else(|| target.id.strip_prefix("file:"))
        .or_else(|| target.id.strip_prefix("app:"))
    {
        return path.to_owned();
    }
    if let Some(url) = target.id.strip_prefix("bookmark:") {
        return url.to_owned();
    }
    if let Some(ext_id) = target.id.strip_prefix("settings:") {
        return format!("x-apple.systempreferences:{ext_id}");
    }
    if let Some(cmd) = target.id.strip_prefix("terminal:run:") {
        return cmd.to_owned();
    }
    if let Some(url) = target.id.strip_prefix("web:") {
        if url.starts_with("https://") || url.starts_with("http://") {
            return url.to_owned();
        }
        return target.content.clone();
    }
    if !target.content.trim().is_empty() {
        return target.content.clone();
    }
    target.title.clone()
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

fn find_system_command(workflow_id: &str) -> Option<SystemCommand> {
    let normalized = workflow_id
        .strip_prefix("system.")
        .or_else(|| workflow_id.strip_prefix("system:"))?;
    SystemCommand::all().into_iter().find(|command| {
        command
            .id()
            .strip_prefix("system.")
            .is_some_and(|suffix| suffix == normalized)
    })
}

fn non_empty_label(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

pub(crate) fn confirmation_snapshot(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    request: Option<&AuthorizationRequest>,
) -> UiStateSnapshot {
    let common = |id: &str, label: &str| PrimitiveCommon::new(id, label);
    let title = request
        .map(|value| value.capability.name.clone())
        .unwrap_or_else(|| "确认高风险动作".into());
    let resource = request
        .map(|value| value.resource.clone())
        .unwrap_or_else(|| "unassigned".into());
    let resource_kind = request
        .map(|value| match value.capability.name.as_str() {
            "clipboard.destroy" => "clipboard_record",
            "file.trash" => "file",
            "system.command" => "system_command",
            "terminal.run" => "terminal_command",
            _ => "workflow",
        })
        .unwrap_or("workflow");
    let card = SemanticNode::new(
        "permission-card",
        "需要确认的高风险动作",
        Component::ActionCard(ActionCard {
            common: common("permission-card", "需要确认的高风险动作"),
            title: title.clone(),
            summary: format!("动作 {resource} 需要明确授权，并将记录到审计日志"),
            risk: RiskLevel::Critical,
        }),
    );
    let risk = SemanticNode::new(
        "risk",
        "不可逆风险",
        Component::RiskBadge(RiskBadge {
            common: common("risk", "不可逆风险"),
            level: RiskLevel::Critical,
            text: "不可逆".into(),
        }),
    );
    let buttons = ["AllowOnce", "SessionTTL", "ScopedTrust", "Reject"]
        .into_iter()
        .enumerate()
        .map(|(index, label)| {
            SemanticNode::new(
                format!("decision-{index}"),
                label,
                Component::Button(Button {
                    common: common(&format!("decision-{index}"), label),
                    label: label.into(),
                    action: format!("permission:{label}"),
                    kind: if label == "Reject" {
                        ButtonKind::Destructive
                    } else if index == keyboard.decision_index {
                        ButtonKind::Primary
                    } else {
                        ButtonKind::Secondary
                    },
                    disabled: false,
                }),
            )
        })
        .collect();
    let code = SemanticNode::new(
        "command",
        "待执行动作",
        Component::CodeBlock(CodeBlock {
            common: common("command", "待执行动作"),
            language: "text".into(),
            code: resource.clone(),
            line_numbers: false,
        }),
    );
    let resources = SemanticNode::new(
        "resources",
        "影响资源",
        Component::ResourceList(ResourceList {
            common: common("resources", "影响资源"),
            resources: vec![Resource {
                name: title,
                kind: resource_kind.into(),
                scope: resource,
                sensitive: request.map(|value| value.sensitive).unwrap_or(false),
            }],
        }),
    );
    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence,
        keyboard: keyboard.clone(),
        capabilities: UiCapabilities {
            theme: theme.clone(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "权限确认",
            Component::ActionCard(ActionCard {
                common: common("root", "权限确认"),
                title: "权限确认".into(),
                summary: "请选择一个授权范围".into(),
                risk: RiskLevel::Critical,
            }),
        )
        .with_children(vec![
            card,
            risk,
            code,
            resources,
            SemanticNode::new(
                "buttons",
                "授权按钮",
                Component::List(List {
                    common: common("buttons", "授权按钮"),
                    items: vec![
                        "AllowOnce".into(),
                        "SessionTTL".into(),
                        "ScopedTrust".into(),
                        "Reject".into(),
                    ],
                    selected_index: keyboard.decision_index,
                    empty_label: "".into(),
                }),
            )
            .with_children(buttons),
        ]),
        execution: None,
    }
}

fn file_buffer_status_chip(label: &str, paths: &[PathBuf]) -> SemanticNode {
    let item_chips = paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let full_path = path.to_string_lossy().into_owned();
            let base_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or(&full_path);
            let node_id = format!("file-buffer-item-{index}");
            SemanticNode::new(
                node_id.clone(),
                non_empty_label(base_name, "暂存文件"),
                Component::Chip(Chip {
                    common: PrimitiveCommon::new(node_id, non_empty_label(base_name, "暂存文件")),
                    text: full_path,
                    tone: ChipTone::Neutral,
                    removable: true,
                }),
            )
        })
        .collect::<Vec<_>>();
    SemanticNode::new(
        "file-buffer-chip",
        label,
        Component::Chip(Chip {
            common: PrimitiveCommon::new("file-buffer-chip", label),
            text: label.to_owned(),
            tone: ChipTone::Accent,
            removable: true,
        }),
    )
    .with_children(item_chips)
}

pub(crate) fn attach_file_buffer_chips(snapshot: &mut UiStateSnapshot, paths: &[PathBuf]) {
    for path in paths {
        let label = path.to_string_lossy().into_owned();
        let id = format!("buffer-{label}");
        if snapshot.root.children.iter().any(|child| child.id == id) {
            continue;
        }
        snapshot.root.children.push(SemanticNode::new(
            id.clone(),
            "只读文件缓冲区",
            Component::Chip(Chip {
                common: PrimitiveCommon::new(id, "只读文件缓冲区"),
                text: label,
                tone: ChipTone::Accent,
                removable: false,
            }),
        ));
    }
}

pub(crate) fn attach_focus_notice(
    snapshot: &mut UiStateSnapshot,
    status: crate::universal_actions::FocusStatus,
) {
    if let Some(body) = crate::universal_actions::focus_notice(status) {
        snapshot.root.children.push(SemanticNode::new(
            "focus-notice",
            "焦点恢复降级",
            Component::Notice(Notice {
                common: PrimitiveCommon::new("focus-notice", "焦点恢复降级"),
                title: status.as_str().into(),
                body,
                tone: NoticeTone::Warning,
            }),
        ));
    }
}

pub(crate) fn dark_theme() -> ThemeTokens {
    let mut theme = ThemeTokens::default();
    theme.colors.surface.value = "#111827".into();
    theme.colors.surface_subtle.value = "#1F2937".into();
    theme.colors.text.value = "#F9FAFB".into();
    theme.colors.text_muted.value = "#D1D5DB".into();
    theme.colors.border.value = "#374151".into();
    theme
}
