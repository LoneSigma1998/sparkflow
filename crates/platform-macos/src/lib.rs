//! Sparkflow macOS Plain Surface platform primitives.
//!
//! Geometry, viewport scrolling, icon path/cache logic, shortcut arbitration,
//! theme parsing, clipboard sensitivity classification, chip/media layout
//! validation, resident options, and metrics are pure Rust and remain testable
//! on non-macOS hosts. The AppKit + Carbon HIToolbox shell is enabled only
//! when this crate is built for macOS.

pub mod asset_loader;
pub mod buffer_strip;
pub mod calendar_grid;
pub mod clipboard_monitor;
#[cfg(any(target_os = "macos", test))]
mod clipboard_reaper;
pub mod diag_trace;
pub mod dictionary_macos;
pub mod icons;
pub mod ime_guard;
pub mod key_routing;
pub mod large_type;
pub mod layout;
pub mod metrics;
pub mod modifier_preview;
pub mod paste_delivery;
pub mod presentation;
pub mod preview;
pub mod preview_decode;
pub mod quicklook;
pub mod running_apps;
pub mod session_state;
pub mod shortcuts;
pub mod smart_controls;
pub mod theme;
pub mod types;

pub use asset_loader::{
    AssetKey, AssetLookup, ByteBoundedPreviewCache, FILE_ICON_RASTER_PX, LoadedAsset,
    MAX_ASSET_IMAGE_BYTES, MAX_CACHED_ICON_BYTES, MAX_CACHED_ICONS, MAX_CACHED_PREVIEW_BYTES,
    MAX_CACHED_PREVIEWS, MAX_CALLBACKS_PER_KEY, MAX_FILE_ICON_BYTES, MAX_IMAGE_DIMENSION_PX,
    MAX_IMAGE_TOTAL_PIXELS, MAX_PENDING_ASSETS, MAX_PREVIEW_THUMBNAIL_PX, MacAssetLoader,
    RedrawCallback,
};
pub use buffer_strip::{
    BUFFER_ICON_SIZE, BUFFER_SLOT_WIDTH, BUFFER_STRIP_HEIGHT, BufferOverflowBadge,
    BufferSlotPlacement, BufferStripItem, BufferStripLayout, buffer_strip_height_for_items,
    extract_file_buffer_items, is_file_buffer_chip_id, layout_buffer_strip,
    resolve_buffer_slot_click,
};
#[cfg(target_os = "macos")]
pub use clipboard_monitor::ClipboardMonitor;
pub use clipboard_monitor::{
    DEFAULT_CLIPBOARD_POLL_INTERVAL_SECS, EMPTY_TYPES_RETRY_DELAY_MS, MAX_CLIPBOARD_TEXT_BYTES,
    MAX_EMPTY_TYPES_RETRY_TICKS, NativeClipboardEvent, PasteDeliveryOutcome,
    REMOTE_CLIPBOARD_PASTEBOARD_TYPE, build_clipboard_event, is_password_manager_bundle,
    is_remote_clipboard_file_list, is_sensitive_pasteboard_types, paste_to_previous_app,
    paste_to_previous_app_detailed, read_pasteboard_types_with_retry,
};
pub use dictionary_macos::{
    MAX_DICTIONARY_CACHE_ENTRIES, MAX_DICTIONARY_RESULT_BYTES, MAX_DICTIONARY_WORD_BYTES,
    lookup_system_dictionary,
};
pub use icons::{
    BoundedIconCache, ICON_CACHE_CAPACITY, IconDescriptor, extract_candidate_path,
    extract_existing_path, fallback_symbol, resolve_icon_descriptor,
};
pub use ime_guard::{
    IME_RESIGN_RECHECK_DELAY_MS, ResignKeyAction, WorkspaceActivationDecision, classify_resign_key,
    classify_workspace_activation, is_ime_bundle_id, is_quicklook_bundle_id,
    should_hide_after_ime_recheck,
};
pub use large_type::{
    CORNER_RADIUS as LARGE_TYPE_CORNER_RADIUS, LARGE_TYPE_WINDOW_LEVEL, LargeTypeKeyAction,
    LargeTypeLayout, MAX_FONT_SIZE, MAX_LARGE_TYPE_CHARS, MIN_FONT_SIZE,
    classify_large_type_key_event, compute_large_type_layout, extract_large_type_raw_expression,
    extract_large_type_text, format_large_type_display_text,
};
pub use layout::{
    DEFAULT_VISIBLE_ROWS, PanelLayout, ScreenPoint, ScreenRect, ViewportWindow, WindowGeometry,
    panel_origin_for_screen, select_screen_for_cursor,
};
pub use metrics::{
    MemorySample, RenderMetrics, measure_render, sample_memory, sample_phys_footprint_bytes,
};
pub use modifier_preview::{
    MOD_FOOTER_CMD_CLIPBOARD_SNIPPETS, MOD_MASK_CMD, MOD_MASK_CTRL, MOD_MASK_FN, MOD_MASK_NONE,
    MOD_MASK_OPT, MOD_MASK_SHIFT, MOD_SUBTITLE_ALT_CALC_PASTE, MOD_SUBTITLE_ALT_FINDER_SEARCH,
    MOD_SUBTITLE_CMD_REVEAL, MOD_SUBTITLE_CTRL_WEB_SEARCH, ModifierPreviewState,
    is_clipboard_or_snippets_snapshot, is_local_path_item, mask_to_modifiers, modifiers_to_mask,
    resolve_held_modifier_footer, resolve_held_modifier_subtitle,
};
pub use paste_delivery::is_accessibility_trusted;
#[cfg(target_os = "macos")]
pub use paste_delivery::paste_to_previous_app_async;
pub use presentation::{
    COMPACT_BAR_HEIGHT, COMPACT_BRAND_MARK_SIZE, COMPACT_CORNER_RADIUS, COMPACT_FOOTER_HEIGHT,
    COMPACT_LIST_HEADER_HEIGHT, COMPACT_LIST_VERTICAL_PADDING, COMPACT_MAX_VISIBLE_ROWS,
    COMPACT_ROW_HEIGHT, COMPACT_SEARCH_WELL_HEIGHT, COMPACT_SEARCH_WELL_MARGIN,
    COMPACT_SEPARATOR_HEIGHT, COMPACT_WIDTH, MIN_GLASS_ALPHA_U8, PANEL_WINDOW_LEVEL,
    PanelDimensions, PanelPresentationMode, anchor_top_y_for_screen, anchored_panel_frame,
    anchored_panel_frame_with_buffer, classify_presentation_mode, compute_scrollbar_thumb,
    dimensions_for_mode, effective_search_query, ensure_hit_test_alpha, is_calculator_primary_row,
    should_exempt_resign_key, snapshot_result_count,
};
pub use preview::{
    ChipBarLayout, ChipPlacement, DetailCodeBoxLayout, HexColorSwatch, MAX_MEDIA_PREVIEW_BYTES,
    MediaPreviewSyntax, MediaPreviewTarget, classify_media_preview_syntax, layout_chip_bar,
    layout_detail_code_box, parse_hex_color_swatch, validate_local_image_source,
    validate_local_image_source_with_limit,
};
pub use quicklook::{
    QuickLookPathError, QuickLookStateMachine, QuickLookTransition, ShiftQuickLookTapDetector,
    extract_quicklook_target_path, validate_quicklook_path, validate_quicklook_path_syntax,
};
pub use running_apps::list_running_gui_apps;
pub use session_state::{
    CANONICAL_OPEN_SMART_CLIPBOARD_KEY, SearchSyncGuard, SharedSequence,
    format_verbose_startup_line, is_verbose_enabled, open_smart_clipboard_intent,
};
pub use shortcuts::{
    CursorState, HotkeySpec, KeyAction, KeyModifiers, QuickSelectResolution, classify_escape,
    classify_key_event, collect_snapshot_item_ids, enter_chord_key, extract_copy_text,
    format_hotkey_display, list_row_shortcut_badge, parse_hotkey, quick_select_digit_from_key,
    resolve_viewport_quick_select, snapshot_has_smart_clipboard_filter_bar,
};
pub use smart_controls::{
    ButtonDispatchOutcome, ButtonTarget, ButtonTargetRegistry, CALENDAR_WEEKDAY_HEADERS,
    CalendarButtonPlacement, CalendarCardLayout, ControlRect, PermissionDecisionTarget,
    RIGHT_HEADER_BADGE_GAP, RISK_BADGE_HORIZONTAL_PADDING, RISK_BADGE_MAX_WIDTH,
    RISK_BADGE_MIN_WIDTH, SEARCH_ROW_ACTIVE_ALPHA, SEARCH_ROW_CONTROL_IDS, SEARCH_ROW_CONTROL_SIZE,
    SEARCH_ROW_INACTIVE_ALPHA, SearchControlKind, SearchRowControlSpec, SearchRowLayout,
    WeekdayHeaderPlacement, code_block_duplicates_primary_metric, collect_auxiliary_buttons,
    collect_confirm_buttons, collect_left_rail_chips, compute_badge_width, dispatch_button_target,
    extract_search_row_controls, find_calendar_node, format_auxiliary_entry, gregorian_weekday,
    is_permission_decision_button, layout_calendar_card, layout_confirm_buttons,
    layout_right_header, layout_search_row, looks_like_path_text, snapshot_has_dismissible_overlay,
};
pub use theme::{
    PlainSurfaceTheme, RgbColor, ThemeMode, detect_system_dark_mode, resolve_theme,
    resolve_theme_with_system,
};
pub use types::{
    ClipboardEventSink, DecisionSink, IntentSink, OpenStudioCallback, PanelRefreshHandle,
    RefreshCallback, RenderMode, ResidentOptions, ScreenshotResult, ShouldHideHook, SnapshotSource,
};

#[cfg(target_os = "macos")]
pub mod appkit;
#[cfg(target_os = "macos")]
mod appkit_e2e;
#[cfg(target_os = "macos")]
mod appkit_list;
#[cfg(target_os = "macos")]
mod compact_list;
#[cfg(target_os = "macos")]
mod controls;
#[cfg(target_os = "macos")]
mod events;
#[cfg(target_os = "macos")]
mod hotkey;
#[cfg(target_os = "macos")]
mod render_helpers;
#[cfg(target_os = "macos")]
mod smart_controls_macos;

#[cfg(target_os = "macos")]
pub use appkit::{
    export_adaptive_screenshot, measure_panel, run_panel, run_panel_with_sink,
    run_panel_with_source, run_panel_with_theme, run_resident_panel,
};

/// Non-macOS compatibility stub for [`run_resident_panel`].
#[cfg(not(target_os = "macos"))]
pub fn run_resident_panel(
    _snapshot: &sparkflow_ui_protocol::UiStateSnapshot,
    _mode: RenderMode,
    _source: SnapshotSource,
    _sink: IntentSink,
    _decisions: Option<DecisionSink>,
    _options: ResidentOptions,
) -> Result<(), String> {
    Err("resident macOS panel is only supported on macOS".to_owned())
}
