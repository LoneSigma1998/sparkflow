use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(windows, test))]
use std::io;
#[cfg(any(windows, test))]
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScriptRuntimeError {
    #[error("failed to resolve verified controlled PATH: {0}")]
    ControlledPathUnavailable(String),
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WindowsRootMetadata {
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_reparse_point: bool,
}

#[cfg(any(windows, test))]
pub(crate) fn resolve_windows_controlled_path_with<F, M>(
    query_root: F,
    inspect_dir: M,
) -> Result<String, ScriptRuntimeError>
where
    F: FnOnce() -> Option<PathBuf>,
    M: FnOnce(&Path) -> io::Result<WindowsRootMetadata>,
{
    let candidate = query_root().ok_or_else(|| {
        ScriptRuntimeError::ControlledPathUnavailable(
            "GetSystemWindowsDirectoryW failed to return a valid directory".into(),
        )
    })?;
    let meta = inspect_dir(&candidate).map_err(|error| {
        ScriptRuntimeError::ControlledPathUnavailable(format!(
            "unable to inspect system root `{}`: {error}",
            candidate.display()
        ))
    })?;
    if meta.is_symlink || !meta.is_dir || meta.is_reparse_point {
        return Err(ScriptRuntimeError::ControlledPathUnavailable(format!(
            "system root `{}` is not a real non-reparse directory",
            candidate.display()
        )));
    }
    let root = candidate.to_str().ok_or_else(|| {
        ScriptRuntimeError::ControlledPathUnavailable("system root path is not valid UTF-8".into())
    })?;
    let trimmed = root.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(ScriptRuntimeError::ControlledPathUnavailable(
            "system root path is empty or contains control characters".into(),
        ));
    }
    Ok(format!(r"{trimmed}\System32;{trimmed}"))
}

#[cfg(windows)]
fn query_windows_system_root() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut buf = vec![0u16; 260];
    // SAFETY: `buf` is valid writable UTF-16 storage of length `buf.len()`.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    let final_len = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: resized `buf` fits the exact length reported by Win32.
        let len2 = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        len2 as usize
    } else {
        len as usize
    };
    Some(PathBuf::from(OsString::from_wide(&buf[..final_len])))
}

#[cfg(windows)]
fn inspect_windows_root(candidate: &Path) -> io::Result<WindowsRootMetadata> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let meta = std::fs::symlink_metadata(candidate)?;
    Ok(WindowsRootMetadata {
        is_dir: meta.is_dir(),
        is_symlink: meta.file_type().is_symlink(),
        is_reparse_point: (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
    })
}

/// Resolves the platform-verified controlled `PATH` for child scripts.
///
/// On Windows this queries `GetSystemWindowsDirectoryW` and validates that the
/// returned root is a real non-reparse directory, failing closed with an
/// auditable error instead of falling back to a hardcoded `C:\Windows` path.
pub fn try_default_controlled_path() -> Result<String, ScriptRuntimeError> {
    #[cfg(windows)]
    {
        resolve_windows_controlled_path_with(query_windows_system_root, inspect_windows_root)
    }
    #[cfg(target_os = "macos")]
    {
        Ok(String::from(
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        ))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Ok(String::from("/usr/bin:/bin:/usr/local/bin"))
    }
}

/// Backwards-compatible accessor for the verified controlled `PATH`.
///
/// Never synthesizes an unverified hardcoded `C:\Windows` fallback: if
/// resolution fails on Windows, returns an empty string so callers such as
/// `ScriptProcessRunner` fail closed via [`try_default_controlled_path`].
pub fn default_controlled_path() -> String {
    try_default_controlled_path().unwrap_or_default()
}

/// Returns `true` iff `key` is an explicitly allowed Sparkflow plugin runtime
/// contract environment variable.
///
/// Allows only:
/// - Exact contract keys: `SPARKFLOW_PLUGIN_ID`, `SPARKFLOW_QUERY`,
///   `SPARKFLOW_VARIABLES_JSON`, `SPARKFLOW_MODIFIER`, `SPARKFLOW_GRANT_ID`
/// - Validated plugin variable keys: `SPARKFLOW_VAR_<SUFFIX>` where `<SUFFIX>`
///   is non-empty and consists strictly of ASCII alphanumeric characters or `_`.
///
/// Strictly rejects host/internal secrets (`SPARKFLOW_WASM_HOST_*`,
/// `SPARKFLOW_SCRIPT_HOST_*`, `SPARKFLOW_CONTROL_PLANE_*`,
/// `SPARKFLOW_SESSION_TOKEN`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`,
/// and any non-allowlisted `*_SECRET`/`*_TOKEN`/`*_API_KEY`/`*_PASSWORD`/`*_PRIVATE_KEY`).
pub fn is_allowed_plugin_runtime_env_key(key: &str) -> bool {
    matches!(
        key,
        "SPARKFLOW_PLUGIN_ID"
            | "SPARKFLOW_QUERY"
            | "SPARKFLOW_VARIABLES_JSON"
            | "SPARKFLOW_MODIFIER"
            | "SPARKFLOW_GRANT_ID"
    ) || key.strip_prefix("SPARKFLOW_VAR_").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// Collects the subset of keys in `env` permitted by
/// [`is_allowed_plugin_runtime_env_key`].
pub fn allowed_plugin_runtime_env_keys(env: &BTreeMap<String, String>) -> BTreeSet<String> {
    env.keys()
        .filter(|key| is_allowed_plugin_runtime_env_key(key))
        .cloned()
        .collect()
}

#[cfg(test)]
pub(crate) fn sanitized_environment(
    controlled_path: &str,
    explicit: &BTreeMap<String, String>,
    allowed_sensitive: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    sanitized_environment_with_sandbox(controlled_path, explicit, allowed_sensitive, false)
}

pub(crate) fn sanitized_environment_with_sandbox(
    controlled_path: &str,
    explicit: &BTreeMap<String, String>,
    allowed_sensitive: &BTreeSet<String>,
    read_only_sandbox: bool,
) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    result.insert(String::from("PATH"), controlled_path.to_owned());
    for (key, value) in explicit {
        if !key.eq_ignore_ascii_case("PATH")
            && (!is_sensitive_env(key) || allowed_sensitive.contains(key))
        {
            if read_only_sandbox
                && (key.eq_ignore_ascii_case("TMPDIR")
                    || key.eq_ignore_ascii_case("TEMP")
                    || key.eq_ignore_ascii_case("TMP"))
            {
                continue;
            }
            result.insert(key.clone(), value.clone());
        }
    }
    if read_only_sandbox {
        result.insert(String::from("PYTHONDONTWRITEBYTECODE"), String::from("1"));
        #[cfg(unix)]
        {
            result.insert(
                String::from("TMPDIR"),
                String::from("/nonexistent/sparkflow-ro-tmp"),
            );
        }
        #[cfg(windows)]
        {
            result.insert(
                String::from("TEMP"),
                String::from(r"\\.\NUL\sparkflow-ro-tmp"),
            );
            result.insert(
                String::from("TMP"),
                String::from(r"\\.\NUL\sparkflow-ro-tmp"),
            );
        }
    }
    result
}

pub(crate) fn is_sensitive_env(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    key.starts_with("SPARKFLOW_")
        || key.starts_with("AWS_")
        || key.starts_with("OPENAI_")
        || key.starts_with("ANTHROPIC_")
        || key.starts_with("GEMINI_")
        || key.contains("_SECRET")
        || key.contains("_TOKEN")
        || key.contains("_API_KEY")
        || key.contains("_PASSWORD")
        || key.contains("_PRIVATE_KEY")
        || key.ends_with("SECRET")
        || key.ends_with("TOKEN")
        || key.ends_with("PASSWORD")
        || key.ends_with("PRIVATE_KEY")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_controlled_path_ignores_poisoned_system_root_and_is_well_formed() {
        let before = try_default_controlled_path().expect("controlled path");
        assert!(!before.is_empty());
        assert_eq!(default_controlled_path(), before);

        let prev = std::env::var_os("SystemRoot");
        // SAFETY: unit test verifies `try_default_controlled_path` never reads ambient
        // `SystemRoot`; restored immediately before assertions.
        unsafe {
            std::env::set_var("SystemRoot", r"C:\PoisonedSystemRoot");
        }
        let after = try_default_controlled_path().expect("controlled path after env mutation");
        // SAFETY: restore prior `SystemRoot` environment value.
        unsafe {
            match prev {
                Some(val) => std::env::set_var("SystemRoot", val),
                None => std::env::remove_var("SystemRoot"),
            }
        }

        assert_eq!(after, before);
        assert!(
            !after.contains("PoisonedSystemRoot"),
            "try_default_controlled_path must ignore poisoned SystemRoot: {after}"
        );

        #[cfg(windows)]
        {
            let parts: Vec<&str> = after.split(';').collect();
            assert_eq!(parts.len(), 2, "expected <root>\\System32;<root>: {after}");
            assert_eq!(parts[0], format!(r"{}\System32", parts[1]));
        }
        #[cfg(target_os = "macos")]
        assert_eq!(after, "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin");
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(after, "/usr/bin:/bin:/usr/local/bin");
    }

    #[test]
    fn windows_system_root_failures_fail_closed_without_c_windows_fallback() {
        // 1. Win32 API returns failure (len == 0 / None).
        let err = resolve_windows_controlled_path_with(
            || None,
            |_| {
                Ok(WindowsRootMetadata {
                    is_dir: true,
                    is_symlink: false,
                    is_reparse_point: false,
                })
            },
        )
        .expect_err("API failure must fail closed");
        assert!(matches!(
            err,
            ScriptRuntimeError::ControlledPathUnavailable(_)
        ));
        assert!(!err.to_string().contains(r"C:\Windows"));

        // 2. Reparse point / junction directory fails closed.
        let err = resolve_windows_controlled_path_with(
            || Some(PathBuf::from(r"D:\Windows")),
            |_| {
                Ok(WindowsRootMetadata {
                    is_dir: true,
                    is_symlink: false,
                    is_reparse_point: true,
                })
            },
        )
        .expect_err("reparse point must fail closed");
        assert!(err.to_string().contains("non-reparse"));

        // 3. Symlink fails closed.
        let err = resolve_windows_controlled_path_with(
            || Some(PathBuf::from(r"D:\Windows")),
            |_| {
                Ok(WindowsRootMetadata {
                    is_dir: true,
                    is_symlink: true,
                    is_reparse_point: false,
                })
            },
        )
        .expect_err("symlink must fail closed");
        assert!(matches!(
            err,
            ScriptRuntimeError::ControlledPathUnavailable(_)
        ));

        // 4. Non-directory or inaccessible directory fails closed.
        assert!(
            resolve_windows_controlled_path_with(
                || Some(PathBuf::from(r"D:\Windows")),
                |_| Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
            )
            .is_err()
        );
        assert!(
            resolve_windows_controlled_path_with(
                || Some(PathBuf::from(r"D:\Windows")),
                |_| Ok(WindowsRootMetadata {
                    is_dir: false,
                    is_symlink: false,
                    is_reparse_point: false,
                }),
            )
            .is_err()
        );

        // 5. Valid non-reparse directory succeeds with exact root.
        let ok = resolve_windows_controlled_path_with(
            || Some(PathBuf::from(r"D:\WinOS\")),
            |_| {
                Ok(WindowsRootMetadata {
                    is_dir: true,
                    is_symlink: false,
                    is_reparse_point: false,
                })
            },
        )
        .expect("verified Windows root should succeed");
        assert_eq!(ok, r"D:\WinOS\System32;D:\WinOS");
    }

    #[test]
    fn plugin_runtime_env_allowlist_permits_contract_keys_and_blocks_secrets() {
        for allowed in [
            "SPARKFLOW_PLUGIN_ID",
            "SPARKFLOW_QUERY",
            "SPARKFLOW_VARIABLES_JSON",
            "SPARKFLOW_MODIFIER",
            "SPARKFLOW_GRANT_ID",
            "SPARKFLOW_VAR_API_TOKEN",
            "SPARKFLOW_VAR_MY_SECRET",
            "SPARKFLOW_VAR_DB_PASSWORD",
            "SPARKFLOW_VAR_tier_1",
        ] {
            assert!(
                is_allowed_plugin_runtime_env_key(allowed),
                "expected allowlisted key: {allowed}"
            );
        }

        for blocked in [
            "SPARKFLOW_VAR_",
            "SPARKFLOW_VAR_BAD-KEY",
            "SPARKFLOW_VAR_BAD KEY",
            "SPARKFLOW_VAR_BAD=1",
            "sparkflow_var_lower",
            "sparkflow_plugin_id",
            "SPARKFLOW_SCRIPT_HOST_TOKEN",
            "SPARKFLOW_SCRIPT_HOST_DIR",
            "SPARKFLOW_WASM_HOST_TOKEN",
            "SPARKFLOW_CONTROL_PLANE_TOKEN",
            "SPARKFLOW_SESSION_TOKEN",
            "SPARKFLOW_SECRET",
            "AWS_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "APP_TOKEN",
            "DB_PASSWORD",
            "SSH_PRIVATE_KEY",
            "PATH",
        ] {
            assert!(
                !is_allowed_plugin_runtime_env_key(blocked),
                "expected blocked key: {blocked}"
            );
        }

        let mut explicit = BTreeMap::new();
        explicit.insert("SPARKFLOW_PLUGIN_ID".into(), "git-quick-status".into());
        explicit.insert("SPARKFLOW_QUERY".into(), "status".into());
        explicit.insert(
            "SPARKFLOW_VARIABLES_JSON".into(),
            "{\"env\":\"dev\"}".into(),
        );
        explicit.insert("SPARKFLOW_MODIFIER".into(), "cmd".into());
        explicit.insert("SPARKFLOW_GRANT_ID".into(), "grant-1".into());
        explicit.insert("SPARKFLOW_VAR_API_TOKEN".into(), "var-tok".into());
        explicit.insert("SPARKFLOW_SCRIPT_HOST_TOKEN".into(), "host-tok".into());
        explicit.insert("SPARKFLOW_SESSION_TOKEN".into(), "sess-tok".into());
        explicit.insert("AWS_SECRET_ACCESS_KEY".into(), "aws-sec".into());
        explicit.insert("OPENAI_API_KEY".into(), "sk-test".into());
        explicit.insert("PATH".into(), "/evil/bin".into());

        let allowed = allowed_plugin_runtime_env_keys(&explicit);
        let sanitized = sanitized_environment("/usr/bin:/bin", &explicit, &allowed);
        assert_eq!(
            sanitized.get("PATH").map(String::as_str),
            Some("/usr/bin:/bin")
        );
        assert_eq!(
            sanitized.get("SPARKFLOW_PLUGIN_ID").map(String::as_str),
            Some("git-quick-status")
        );
        assert_eq!(
            sanitized.get("SPARKFLOW_QUERY").map(String::as_str),
            Some("status")
        );
        assert_eq!(
            sanitized
                .get("SPARKFLOW_VARIABLES_JSON")
                .map(String::as_str),
            Some("{\"env\":\"dev\"}")
        );
        assert_eq!(
            sanitized.get("SPARKFLOW_MODIFIER").map(String::as_str),
            Some("cmd")
        );
        assert_eq!(
            sanitized.get("SPARKFLOW_GRANT_ID").map(String::as_str),
            Some("grant-1")
        );
        assert_eq!(
            sanitized.get("SPARKFLOW_VAR_API_TOKEN").map(String::as_str),
            Some("var-tok")
        );
        assert!(!sanitized.contains_key("SPARKFLOW_SCRIPT_HOST_TOKEN"));
        assert!(!sanitized.contains_key("SPARKFLOW_SESSION_TOKEN"));
        assert!(!sanitized.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!sanitized.contains_key("OPENAI_API_KEY"));
    }

    #[test]
    fn case_insensitive_path_variants_are_stripped_and_cannot_override_controlled_path() {
        let mut explicit = BTreeMap::new();
        explicit.insert("PATH".into(), "/evil/upper".into());
        explicit.insert("Path".into(), r"C:\Evil\Mixed".into());
        explicit.insert("path".into(), "/evil/lower".into());
        explicit.insert("pAtH".into(), "/evil/weird".into());
        explicit.insert("SAFE_KEY".into(), "ok".into());

        let allowed = BTreeSet::new();
        let sanitized =
            sanitized_environment_with_sandbox("/controlled/bin", &explicit, &allowed, true);
        assert_eq!(
            sanitized.get("PATH").map(String::as_str),
            Some("/controlled/bin")
        );
        for forbidden in ["Path", "path", "pAtH"] {
            assert!(
                !sanitized.contains_key(forbidden),
                "case variant `{forbidden}` must be stripped from sanitized env"
            );
        }
        assert_eq!(sanitized.get("SAFE_KEY").map(String::as_str), Some("ok"));
    }
}
