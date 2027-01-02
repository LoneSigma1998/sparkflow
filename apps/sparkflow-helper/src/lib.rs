//! Isolated privileged helper for global input and cross-application actions.
//!
//! The modules in this crate are intentionally usable by both the signed
//! helper binary and the supervising bar process. OS-specific work is kept
//! behind traits so protocol and policy tests remain deterministic on CI.

pub mod cli;
pub mod control;
pub mod focus_and_selection;
pub mod hotkey;
pub mod ipc;
pub mod macos;
pub mod snippet_expander;
pub mod supervisor;

pub use cli::{
    DEFAULT_SESSION_TOKEN_ENV, HelperCliAction, HelperCliOptions, MAX_CLI_HOTKEYS, helper_usage,
    helper_version,
};
pub use control::{ControlError, HelperControlPlane, serve_connection};
pub use focus_and_selection::{
    AccessibilityPermission, BackendRestoreResult, FocusBackend, FocusController, FocusError,
    FocusRestoreStatus, FocusSnapshot, MacOsAccessibilityBridge, MacOsFocusBackend,
    MockFocusBackend, SelectionSnapshot, WindowMetadata,
};
pub use hotkey::{
    Hotkey, HotkeyError, HotkeyEvent, HotkeyLease, HotkeyLeaseRegistry, HotkeyOwner, HotkeyScope,
    MAX_HOTKEY_LEASES, MacOsHotkeyBackend, MockOsBackend, MockOsHotkeyBackend, OsHotkeyBackend,
};
pub use ipc::{
    AuthenticatedConnection, DEFAULT_MAX_FRAME_BYTES, IpcConfig, IpcError, IpcListener, IpcStream,
    accept_authenticated, connect, read_frame, write_frame,
};
pub use macos::{
    CarbonHotkeyBackend, MacOsSecureInputDetector, MacOsSnippetInjector, MacOsSystemFocusBridge,
    MacOsTccReport, MockSnippetInjector, SnippetDeliveryPlan, SnippetInjectError, SnippetInjector,
    accessibility_permission, chunk_utf16_for_cgevent, inspect_macos_tcc_status,
    plan_snippet_delivery, read_clipboard_text,
};
pub use snippet_expander::{
    MAX_BUFFER_CHARS, MAX_EXPANSION_BYTES, MAX_SNIPPETS_FILE_BYTES, PlaceholderContext,
    SecureInputDetector, SecureInputGuard, SnippetError, SnippetExpander, SnippetExpansion,
    expand_placeholders, expand_placeholders_detailed,
};
pub use supervisor::{
    FnConnector, HealthStatus, ReconnectCancellation, ReconnectPolicy, SupervisorClient,
    SupervisorConnector, SupervisorError, SupervisorTransport,
};

/// Errors emitted while starting the standalone helper binary.
#[derive(Debug, thiserror::Error)]
pub enum HelperStartupError {
    #[error("socket path is not configured (pass --socket <path> or set SPARKFLOW_HELPER_SOCKET)")]
    MissingSocketPath,
    #[error("session token env var `{0}` is not set")]
    MissingSessionToken(String),
    #[error("session token setup failed: {0}")]
    Token(#[from] sparkflow_core_protocol::TokenError),
    #[error("helper IPC setup failed: {0}")]
    Ipc(#[from] IpcError),
    #[error("helper control plane failed: {0}")]
    Control(#[from] ControlError),
    #[error("snippet configuration failed: {0}")]
    Snippets(#[from] SnippetError),
}

/// Single deterministic check entry inside [`SelfTestReport`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelfTestCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub metrics: serde_json::Value,
}

/// Structured JSON report emitted by `sparkflow-helper --self-test`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelfTestReport {
    pub schema_version: u32,
    pub binary: String,
    pub version: String,
    pub passed: bool,
    pub tcc: MacOsTccReport,
    pub snippets_loaded: usize,
    pub checks: Vec<SelfTestCheck>,
}

/// Runs deterministic offline verification of Secure Input guards, snippet expansion
/// placeholders, backspace counting, cursor offset back-stepping, and macOS TCC status.
#[must_use]
pub fn run_self_test(options: &HelperCliOptions) -> SelfTestReport {
    let mut checks = Vec::new();
    let tcc = inspect_macos_tcc_status();

    // 1. Secure Input guard: blocks buffering, clears mid-trigger, and blocks injector.
    let secure_check = {
        let guard = SecureInputGuard::new(false);
        let mut expander = SnippetExpander::with_guard(guard.clone());
        let mut ok = expander.register(":secret", "DO_NOT_EXPAND").is_ok();
        ok &= expander.feed_key_detailed(':').is_none();
        ok &= expander.feed_key_detailed('s').is_none();
        guard.pause();
        let blocked_mid = expander.feed_key_detailed('e').is_none();
        let cleared_buffer = expander.buffer_contents().is_empty();
        let mut injector = MockSnippetInjector::new(true);
        let synthetic = SnippetExpansion {
            trigger: ":secret".into(),
            text: "DO_NOT_EXPAND".into(),
            backspace_count: 7,
            cursor_offset: 13,
            cursor_back_steps: 0,
        };
        let inject_blocked = injector.inject(&synthetic, &guard)
            == Err(SnippetInjectError::SecureInputActive)
            && injector.delivered.is_empty();
        ok &= blocked_mid && cleared_buffer && inject_blocked;
        SelfTestCheck {
            name: "secure_input_guard".into(),
            passed: ok,
            detail: if ok {
                "Secure Input pauses capture, clears buffer, and blocks injection".into()
            } else {
                "Secure Input guard failed to block capture or injection".into()
            },
            metrics: serde_json::json!({
                "blocked_mid_trigger": blocked_mid,
                "buffer_cleared": cleared_buffer,
                "injection_blocked": inject_blocked,
            }),
        }
    };
    checks.push(secure_check);

    // 2. Placeholder expansion: {date}, {time}, {clipboard}, {cursor}, literal unknown.
    let placeholder_check = {
        let ctx = PlaceholderContext {
            date: "2027-01-02".into(),
            time: "09:30:00".into(),
            clipboard: "https://example.invalid".into(),
            cursor: String::new(),
        };
        let mut expander = SnippetExpander::new();
        expander.set_context(ctx);
        let registered = expander
            .register(
                ":meta",
                "[{date} {time}] {clipboard} -> {cursor} ({unknown})",
            )
            .is_ok();
        let mut result = None;
        for ch in ":meta".chars() {
            result = expander.feed_key_detailed(ch);
        }
        let expected_text = "[2027-01-02 09:30:00] https://example.invalid ->  ({unknown})";
        let ok = registered
            && result.as_ref().is_some_and(|exp| {
                exp.text == expected_text
                    && exp.backspace_count == 5
                    && exp.cursor_offset == 49
                    && exp.cursor_back_steps == 12
            });
        SelfTestCheck {
            name: "placeholder_expansion".into(),
            passed: ok,
            detail: if ok {
                "Expanded {date}, {time}, {clipboard}, {cursor} while preserving unknown tokens"
                    .into()
            } else {
                format!("unexpected placeholder expansion result: {result:?}")
            },
            metrics: serde_json::json!({
                "expected_text": expected_text,
                "actual_text": result.as_ref().map(|r| r.text.as_str()),
                "cursor_offset": result.as_ref().map(|r| r.cursor_offset),
                "cursor_back_steps": result.as_ref().map(|r| r.cursor_back_steps),
            }),
        }
    };
    checks.push(placeholder_check);

    // 3. Backspace count & cursor offset for ASCII + CJK + multiline + injector plan.
    let cursor_and_backspace_check = {
        let guard = SecureInputGuard::new(false);
        let mut expander = SnippetExpander::with_guard(guard.clone());
        expander.set_context(PlaceholderContext {
            date: "2027-01-02".into(),
            time: "12:00:00".into(),
            clipboard: String::new(),
            cursor: String::new(),
        });
        let reg_ascii = expander
            .register(":sig", "Best,\n{cursor}\n-- {date}")
            .is_ok();
        let reg_cjk = expander.register("；邮箱", "hello@{cursor}.dev").is_ok();
        let reg_plain = expander.register(":ok", "LGTM").is_ok();

        let mut ascii_exp = None;
        for ch in ":sig".chars() {
            ascii_exp = expander.feed_key_detailed(ch);
        }
        let mut cjk_exp = None;
        for ch in "；邮箱".chars() {
            cjk_exp = expander.feed_key_detailed(ch);
        }
        let mut plain_exp = None;
        for ch in ":ok".chars() {
            plain_exp = expander.feed_key_detailed(ch);
        }

        let mut injector = MockSnippetInjector::new(true);
        let ascii_plan = ascii_exp
            .as_ref()
            .and_then(|exp| injector.inject(exp, &guard).ok());

        let ascii_ok = ascii_exp.as_ref().is_some_and(|exp| {
            exp.backspace_count == 4
                && exp.text == "Best,\n\n-- 2027-01-02"
                && exp.cursor_offset == 6
                && exp.cursor_back_steps == 14
        }) && ascii_plan
            .as_ref()
            .is_some_and(|plan| plan.backspace_count == 4 && plan.cursor_back_steps == 14);
        let cjk_ok = cjk_exp.as_ref().is_some_and(|exp| {
            exp.backspace_count == 3
                && exp.text == "hello@.dev"
                && exp.cursor_offset == 6
                && exp.cursor_back_steps == 4
        });
        let plain_ok = plain_exp.as_ref().is_some_and(|exp| {
            exp.backspace_count == 3 && exp.cursor_offset == 4 && exp.cursor_back_steps == 0
        });
        let ok = reg_ascii && reg_cjk && reg_plain && ascii_ok && cjk_ok && plain_ok;
        SelfTestCheck {
            name: "backspace_and_cursor_offset".into(),
            passed: ok,
            detail: if ok {
                "Verified exact backspace counts and cursor back-steps for ASCII, CJK, and multiline snippets".into()
            } else {
                "Backspace count or cursor offset mismatch".into()
            },
            metrics: serde_json::json!({
                "ascii_backspace": ascii_exp.as_ref().map(|e| e.backspace_count),
                "ascii_cursor_back_steps": ascii_exp.as_ref().map(|e| e.cursor_back_steps),
                "cjk_backspace": cjk_exp.as_ref().map(|e| e.backspace_count),
                "cjk_cursor_back_steps": cjk_exp.as_ref().map(|e| e.cursor_back_steps),
                "plain_cursor_back_steps": plain_exp.as_ref().map(|e| e.cursor_back_steps),
            }),
        }
    };
    checks.push(cursor_and_backspace_check);

    // 4. Snippets file / data-dir loading verification.
    let mut snippets_loaded = 0usize;
    let load_check = {
        let mut loader = SnippetExpander::new();
        let mut load_err: Option<String> = None;
        let mut source = "builtin_sample".to_owned();
        if let Some(dir) = options.data_dir.as_deref() {
            source = format!("data_dir:{}", dir.display());
            match loader.load_from_data_dir(dir) {
                Ok(n) => snippets_loaded += n,
                Err(err) => load_err = Some(err.to_string()),
            }
        }
        if let Some(file) = options.snippets_file.as_deref() {
            source = format!("file:{}", file.display());
            match loader.load_from_file(file) {
                Ok(n) => snippets_loaded += n,
                Err(err) => load_err = Some(err.to_string()),
            }
        }
        if options.data_dir.is_none() && options.snippets_file.is_none() {
            let sample = r#"{"snippets":[{"id":"sig","keyword":":sig","group":"default","template":"Best,\n{cursor}"}]}"#;
            match loader.load_from_json_str(sample) {
                Ok(n) => snippets_loaded = n,
                Err(err) => load_err = Some(err.to_string()),
            }
        }
        let ok = load_err.is_none();
        SelfTestCheck {
            name: "snippets_config_load".into(),
            passed: ok,
            detail: match load_err {
                None => format!("Loaded {snippets_loaded} snippet(s) from {source}"),
                Some(err) => format!("Failed to load snippets from {source}: {err}"),
            },
            metrics: serde_json::json!({
                "source": source,
                "loaded_count": snippets_loaded,
            }),
        }
    };
    checks.push(load_check);

    // 5. macOS TCC & Secure Input native probe check.
    let tcc_passed = !options.require_accessibility || tcc.accessibility_trusted;
    checks.push(SelfTestCheck {
        name: "macos_tcc_probe".into(),
        passed: tcc_passed,
        detail: tcc.note.clone(),
        metrics: serde_json::json!({
            "platform": tcc.platform,
            "accessibility_trusted": tcc.accessibility_trusted,
            "accessibility_permission": tcc.accessibility_permission,
            "secure_input_enabled": tcc.secure_input_enabled,
            "event_tap_available": tcc.event_tap_available,
            "require_accessibility": options.require_accessibility,
        }),
    });

    let passed = checks.iter().all(|check| check.passed);
    SelfTestReport {
        schema_version: 1,
        binary: "sparkflow-helper".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        passed,
        tcc,
        snippets_loaded,
        checks,
    }
}

/// Starts the helper listener using default environment configuration.
pub fn run() -> Result<(), HelperStartupError> {
    run_with_options(&HelperCliOptions::default())
}

/// Starts the helper listener for one authenticated local client using parsed CLI options.
///
/// Invalid probes are discarded and the listener keeps accepting until a valid
/// session is served and closed by its peer.
pub fn run_with_options(options: &HelperCliOptions) -> Result<(), HelperStartupError> {
    let socket = options
        .socket
        .clone()
        .or_else(|| std::env::var_os("SPARKFLOW_HELPER_SOCKET").map(std::path::PathBuf::from))
        .ok_or(HelperStartupError::MissingSocketPath)?;
    let token = std::env::var(&options.session_token_env)
        .map_err(|_| HelperStartupError::MissingSessionToken(options.session_token_env.clone()))?;
    let validator = std::sync::Arc::new(sparkflow_core_protocol::SessionToken::from_hex(&token)?);
    let mut ipc_config = IpcConfig::default();
    if let Some(max_frame_bytes) = options.max_frame_bytes {
        ipc_config.max_frame_bytes = max_frame_bytes;
        ipc_config.capabilities.max_message_bytes =
            u32::try_from(max_frame_bytes).unwrap_or(u32::MAX);
    }
    let listener = IpcListener::bind(socket, ipc_config)?;
    let focus = MacOsFocusBackend::new(MacOsSystemFocusBridge);
    let mut service = HelperControlPlane::new(focus);
    service.set_secure_input_detector(Box::new(MacOsSecureInputDetector::new()));
    if let Some(data_dir) = options.data_dir.as_deref() {
        service.load_snippets_from_data_dir(data_dir)?;
    }
    if let Some(snippets_file) = options.snippets_file.as_deref() {
        service.load_snippets_file(snippets_file)?;
    }
    for hotkey in &options.hotkeys {
        if let Err(error) = service.register_hotkey(HotkeyScope::Global, hotkey.clone(), "cli") {
            eprintln!(
                "sparkflow-helper warning: startup hotkey `{hotkey}` not registered: {error}"
            );
        }
    }
    loop {
        match accept_authenticated(&listener, &validator) {
            Ok(mut connection) => {
                serve_connection(&mut connection, &mut service)?;
                return Ok(());
            }
            Err(
                IpcError::Authentication(_)
                | IpcError::HandshakeRejected(_)
                | IpcError::UnsupportedVersion { .. }
                | IpcError::Decode(_)
                | IpcError::TruncatedLength
                | IpcError::TruncatedFrame { .. },
            ) => continue,
            Err(IpcError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        }
    }
}
