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

pub(crate) fn sanitized_environment(
    controlled_path: &str,
    explicit: &BTreeMap<String, String>,
    allowed_sensitive: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    result.insert(String::from("PATH"), controlled_path.to_owned());
    for (key, value) in explicit {
        if key != "PATH" && (!is_sensitive_env(key) || allowed_sensitive.contains(key)) {
            result.insert(key.clone(), value.clone());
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
}
