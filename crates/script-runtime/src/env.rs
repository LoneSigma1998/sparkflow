use std::collections::{BTreeMap, BTreeSet};

#[cfg(windows)]
fn resolve_windows_system_root() -> String {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::PathBuf;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FALLBACK: &str = r"C:\Windows";

    let mut buf = vec![0u16; 260];
    // SAFETY: `buf` is valid writable UTF-16 storage of length `buf.len()`.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return String::from(FALLBACK);
    }
    let final_len = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: resized `buf` fits the exact length reported by Win32.
        let len2 = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return String::from(FALLBACK);
        }
        len2 as usize
    } else {
        len as usize
    };
    let candidate = PathBuf::from(OsString::from_wide(&buf[..final_len]));
    let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
        return String::from(FALLBACK);
    };
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return String::from(FALLBACK);
    }
    let Some(root) = candidate.to_str() else {
        return String::from(FALLBACK);
    };
    let trimmed = root.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        String::from(FALLBACK)
    } else {
        trimmed.to_owned()
    }
}

pub fn default_controlled_path() -> String {
    #[cfg(windows)]
    {
        let root = resolve_windows_system_root();
        format!(r"{root}\System32;{root}")
    }
    #[cfg(target_os = "macos")]
    {
        String::from("/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        String::from("/usr/bin:/bin:/usr/local/bin")
    }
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
    use super::default_controlled_path;

    #[test]
    fn default_controlled_path_ignores_poisoned_system_root_and_is_well_formed() {
        let before = default_controlled_path();
        assert!(!before.is_empty());

        let prev = std::env::var_os("SystemRoot");
        // SAFETY: unit test verifies `default_controlled_path` never reads ambient
        // `SystemRoot`; restored immediately before assertions.
        unsafe {
            std::env::set_var("SystemRoot", r"C:\PoisonedSystemRoot");
        }
        let after = default_controlled_path();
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
            "default_controlled_path must ignore poisoned SystemRoot: {after}"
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
}
