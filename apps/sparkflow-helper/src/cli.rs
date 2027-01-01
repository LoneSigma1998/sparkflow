//! Command-line argument parsing and help/version metadata for `sparkflow-helper`.

use crate::hotkey::Hotkey;
use crate::ipc::DEFAULT_MAX_FRAME_BYTES;
use std::path::PathBuf;

/// Default environment variable carrying the one-time 64-hex-character session token.
pub const DEFAULT_SESSION_TOKEN_ENV: &str = "SPARKFLOW_HELPER_SESSION_TOKEN";
/// Maximum number of startup global hotkeys accepted on the command line.
pub const MAX_CLI_HOTKEYS: usize = 16;

/// Parsed CLI action for the standalone `sparkflow-helper` process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperCliAction {
    Help,
    Version,
    Run(HelperCliOptions),
}

/// Runtime options accepted by `sparkflow-helper`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperCliOptions {
    /// Local Unix socket (or reserved Windows named pipe) path; overrides `SPARKFLOW_HELPER_SOCKET`.
    pub socket: Option<PathBuf>,
    /// Optional global hotkeys to pre-register at startup (validated via [`Hotkey::parse`]).
    pub hotkeys: Vec<Hotkey>,
    /// Name of the environment variable storing the one-time session token.
    pub session_token_env: String,
    /// Optional maximum IPC frame size override (bounded by `1..=DEFAULT_MAX_FRAME_BYTES`).
    pub max_frame_bytes: Option<usize>,
}

impl Default for HelperCliOptions {
    fn default() -> Self {
        Self {
            socket: None,
            hotkeys: Vec::new(),
            session_token_env: DEFAULT_SESSION_TOKEN_ENV.to_owned(),
            max_frame_bytes: None,
        }
    }
}

impl HelperCliOptions {
    /// Returns the first configured startup hotkey, if any.
    #[must_use]
    pub fn primary_hotkey(&self) -> Option<&Hotkey> {
        self.hotkeys.first()
    }

    /// Parses CLI arguments (excluding `argv[0]`) without pulling in an external parser crate.
    pub fn parse<I, S>(args: I) -> Result<HelperCliAction, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut options = Self::default();
        let mut iter = args.into_iter().map(Into::into);
        while let Some(arg) = iter.next() {
            if arg == "--help" || arg == "-h" {
                return Ok(HelperCliAction::Help);
            }
            if arg == "--version" || arg == "-V" {
                return Ok(HelperCliAction::Version);
            }
            if arg == "--socket" {
                let value = iter
                    .next()
                    .ok_or_else(|| "--socket requires a socket path".to_owned())?;
                set_socket(&mut options, &value)?;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--socket=") {
                set_socket(&mut options, value)?;
                continue;
            }
            if arg == "--hotkey" {
                let value = iter
                    .next()
                    .ok_or_else(|| "--hotkey requires a key chord (e.g. opt+space)".to_owned())?;
                add_hotkey(&mut options, &value)?;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--hotkey=") {
                add_hotkey(&mut options, value)?;
                continue;
            }
            if arg == "--session-token-env" {
                let value = iter
                    .next()
                    .ok_or_else(|| "--session-token-env requires an env var name".to_owned())?;
                set_session_token_env(&mut options, &value)?;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--session-token-env=") {
                set_session_token_env(&mut options, value)?;
                continue;
            }
            if arg == "--max-frame-bytes" {
                let value = iter
                    .next()
                    .ok_or_else(|| "--max-frame-bytes requires a byte count".to_owned())?;
                set_max_frame_bytes(&mut options, &value)?;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--max-frame-bytes=") {
                set_max_frame_bytes(&mut options, value)?;
                continue;
            }
            return Err(format!(
                "unknown option `{arg}` (run with --help to see supported options)"
            ));
        }
        Ok(HelperCliAction::Run(options))
    }
}

fn set_socket(options: &mut HelperCliOptions, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("--socket path cannot be empty or contain null bytes".to_owned());
    }
    options.socket = Some(PathBuf::from(trimmed));
    Ok(())
}

fn add_hotkey(options: &mut HelperCliOptions, raw: &str) -> Result<(), String> {
    let parsed =
        Hotkey::parse(raw).map_err(|error| format!("invalid --hotkey `{raw}`: {error}"))?;
    if options.hotkeys.contains(&parsed) {
        return Ok(());
    }
    if options.hotkeys.len() >= MAX_CLI_HOTKEYS {
        return Err(format!(
            "too many --hotkey options (maximum {MAX_CLI_HOTKEYS})"
        ));
    }
    options.hotkeys.push(parsed);
    Ok(())
}

fn set_session_token_env(options: &mut HelperCliOptions, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('=')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(format!("invalid --session-token-env name `{raw}`"));
    }
    options.session_token_env = trimmed.to_owned();
    Ok(())
}

fn set_max_frame_bytes(options: &mut HelperCliOptions, raw: &str) -> Result<(), String> {
    let value = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --max-frame-bytes value `{raw}`"))?;
    if value == 0 || value > DEFAULT_MAX_FRAME_BYTES {
        return Err(format!(
            "--max-frame-bytes must be between 1 and {DEFAULT_MAX_FRAME_BYTES}"
        ));
    }
    options.max_frame_bytes = Some(value);
    Ok(())
}

/// Returns human-readable CLI usage text printed for `--help` / `-h`.
#[must_use]
pub fn helper_usage() -> &'static str {
    "\
sparkflow-helper — Isolated privileged helper for global hotkeys, focus restore, and snippets

USAGE:
    sparkflow-helper [OPTIONS]

OPTIONS:
    -h, --help                     Print help information and exit
    -V, --version                  Print version information and exit
        --socket <PATH>            Local IPC socket path (overrides SPARKFLOW_HELPER_SOCKET)
        --hotkey <COMBO>           Pre-register a global hotkey chord (e.g. opt+space, cmd+shift+p)
        --session-token-env <VAR>  Env var holding one-time session token (default: SPARKFLOW_HELPER_SESSION_TOKEN)
        --max-frame-bytes <BYTES>  Maximum IPC frame size in bytes (1..=4194304)

ENVIRONMENT:
    SPARKFLOW_HELPER_SOCKET         Path to private mode-0700 Unix socket (or named pipe)
    SPARKFLOW_HELPER_SESSION_TOKEN  64-hex-char one-time session token (never passed on argv)"
}

/// Returns the formatted binary version string printed for `--version` / `-V`.
#[must_use]
pub fn helper_version() -> String {
    format!("sparkflow-helper {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_help_and_version_flags() {
        assert_eq!(
            HelperCliOptions::parse(["--help"]),
            Ok(HelperCliAction::Help)
        );
        assert_eq!(HelperCliOptions::parse(["-h"]), Ok(HelperCliAction::Help));
        assert_eq!(
            HelperCliOptions::parse(["--version"]),
            Ok(HelperCliAction::Version)
        );
        assert_eq!(
            HelperCliOptions::parse(["-V"]),
            Ok(HelperCliAction::Version)
        );
        assert!(helper_usage().contains("--socket <PATH>"));
        assert!(helper_usage().contains("--hotkey <COMBO>"));
        assert!(helper_version().starts_with("sparkflow-helper "));
    }

    #[test]
    fn parses_socket_hotkey_and_frame_options_in_both_forms() {
        let action = HelperCliOptions::parse([
            "--socket",
            "/tmp/sparkflow/helper.sock",
            "--hotkey",
            "option+space",
            "--hotkey=command+shift+p",
            "--hotkey=opt+space",
            "--session-token-env=CUSTOM_TOKEN_VAR",
            "--max-frame-bytes",
            "65536",
        ])
        .expect("valid options");
        let HelperCliAction::Run(options) = action else {
            panic!("expected Run action");
        };
        assert_eq!(
            options.socket,
            Some(PathBuf::from("/tmp/sparkflow/helper.sock"))
        );
        assert_eq!(
            options.hotkeys,
            vec![
                Hotkey::parse("opt+space").expect("opt+space"),
                Hotkey::parse("cmd+shift+p").expect("cmd+shift+p"),
            ]
        );
        assert_eq!(
            options.primary_hotkey().map(ToString::to_string),
            Some("opt+SPACE".to_owned())
        );
        assert_eq!(options.session_token_env, "CUSTOM_TOKEN_VAR");
        assert_eq!(options.max_frame_bytes, Some(65_536));
    }

    #[test]
    fn rejects_invalid_flags_missing_values_and_malformed_hotkeys() {
        for bad in [
            vec!["--unknown"],
            vec!["--socket"],
            vec!["--socket="],
            vec!["--hotkey"],
            vec!["--hotkey", "P"],
            vec!["--hotkey=cmd+"],
            vec!["--session-token-env", "BAD=NAME"],
            vec!["--max-frame-bytes", "0"],
            vec!["--max-frame-bytes", "not-a-number"],
            vec!["--max-frame-bytes=999999999"],
        ] {
            assert!(
                HelperCliOptions::parse(bad.clone()).is_err(),
                "expected error for args: {bad:?}"
            );
        }
    }
}
