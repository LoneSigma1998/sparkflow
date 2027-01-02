//! Immutable Windows system root discovery and handle-based system executable
//! validation (R5-P1-8).
//!
//! Never consults mutable process/user environment variables (`SystemRoot`,
//! `SYSTEMROOT`, or `WINDIR`). On Windows, probes fixed immutable OS drive
//! roots (`C:\Windows`, then `D:\Windows`..`Z:\Windows`, `A:\Windows`,
//! `B:\Windows`) using reparse-point-aware handle inspection of core OS
//! binaries (`System32\ntoskrnl.exe` and `System32\kernel32.dll`).

use crate::executor::ActionError;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = r"C:\Windows";

/// Returns the immutable OS Windows system root directory without ever reading
/// `SystemRoot`, `SYSTEMROOT`, or `WINDIR` environment variables.
pub fn immutable_windows_system_root() -> PathBuf {
    #[cfg(windows)]
    {
        windows_root::immutable_windows_system_root()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT)
    }
}

/// Resolves an absolute Windows system executable path anchored strictly under
/// [`immutable_windows_system_root`] (ignoring `SystemRoot`/`WINDIR` env vars).
pub fn trusted_windows_system_exe(rel_subpath: &str) -> String {
    let root = immutable_windows_system_root();
    let root_lossy = root.to_string_lossy();
    let trimmed_root = root_lossy.trim_end_matches(['\\', '/']);
    let clean_subpath = rel_subpath
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\");
    format!("{trimmed_root}\\{clean_subpath}")
}

pub(crate) fn is_windows_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let is_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let is_unc = path.starts_with(r"\\") && path.len() > 2;
    is_drive || is_unc
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_under_windows_system_root(program: &str, system_root: &str) -> bool {
    let norm_root = format!(
        "{}\\",
        system_root
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_ascii_lowercase()
    );
    let norm_prog = program.replace('/', "\\").to_ascii_lowercase();
    norm_prog.starts_with(&norm_root)
}

/// Validates that a resolved Windows system executable path is absolute, has no
/// `..` parent traversal, has no symlinked or Windows reparse-point ancestor
/// directories, and opens cleanly as a non-symlink/non-reparse regular file via
/// handle-based `fstat` (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows, `O_NOFOLLOW`
/// on Unix).
pub fn validate_windows_system_executable(path: &Path) -> Result<(), ActionError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing relative or empty system executable path: {}",
            path.display()
        )));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing system executable path with parent traversal: {}",
            path.display()
        )));
    }

    #[cfg(windows)]
    {
        use std::path::Prefix;
        let is_local_disk = matches!(
            path.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        );
        if !is_local_disk {
            return Err(ActionError::ExecutionFailed(format!(
                "refusing non-local-disk system executable path: {}",
                path.display()
            )));
        }
    }

    let Some(parent) = path.parent() else {
        return Err(ActionError::ExecutionFailed(format!(
            "system executable path has no parent directory: {}",
            path.display()
        )));
    };
    validate_ancestor_chain(parent, path)?;
    validate_target_executable_handle(path)
}

fn validate_ancestor_chain(parent: &Path, target: &Path) -> Result<(), ActionError> {
    let mut ancestor = PathBuf::new();
    for component in parent.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                ancestor.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ActionError::ExecutionFailed(format!(
                    "refusing system executable path with parent traversal: {}",
                    target.display()
                )));
            }
            Component::Normal(part) => {
                ancestor.push(part);
                validate_ancestor_directory(&ancestor, target)?;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_ancestor_directory(ancestor: &Path, target: &Path) -> Result<(), ActionError> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let meta = fs::symlink_metadata(ancestor).map_err(|err| {
        ActionError::ExecutionFailed(format!(
            "cannot inspect ancestor directory {} for {}: {err}",
            ancestor.display(),
            target.display()
        ))
    })?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing system executable {} with symlinked or reparse ancestor directory {}",
            target.display(),
            ancestor.display()
        )));
    }
    if !meta.is_dir() {
        return Err(ActionError::ExecutionFailed(format!(
            "ancestor {} for system executable {} is not a directory",
            ancestor.display(),
            target.display()
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn validate_ancestor_directory(ancestor: &Path, target: &Path) -> Result<(), ActionError> {
    let meta = fs::symlink_metadata(ancestor).map_err(|err| {
        ActionError::ExecutionFailed(format!(
            "cannot inspect ancestor directory {} for {}: {err}",
            ancestor.display(),
            target.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        if is_macos_immutable_root_alias(ancestor) {
            return Ok(());
        }
        return Err(ActionError::ExecutionFailed(format!(
            "refusing system executable {} with symlinked ancestor directory {}",
            target.display(),
            ancestor.display()
        )));
    }
    if !meta.is_dir() {
        return Err(ActionError::ExecutionFailed(format!(
            "ancestor {} for system executable {} is not a directory",
            ancestor.display(),
            target.display()
        )));
    }
    Ok(())
}

/// On macOS, `/var -> private/var`, `/tmp -> private/tmp`, and `/etc -> private/etc`
/// are immutable read-only SSV system aliases. Allow only those exact verified aliases
/// while rejecting every other symlinked ancestor directory.
#[cfg(target_os = "macos")]
fn is_macos_immutable_root_alias(ancestor: &Path) -> bool {
    let expected_target = if ancestor == Path::new("/var") {
        Path::new("private/var")
    } else if ancestor == Path::new("/tmp") {
        Path::new("private/tmp")
    } else if ancestor == Path::new("/etc") {
        Path::new("private/etc")
    } else {
        return false;
    };
    fs::read_link(ancestor)
        .map(|link_target| link_target == expected_target)
        .unwrap_or(false)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn is_macos_immutable_root_alias(_ancestor: &Path) -> bool {
    false
}

#[cfg(windows)]
fn validate_target_executable_handle(path: &Path) -> Result<(), ActionError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|err| {
            ActionError::ExecutionFailed(format!(
                "cannot open system executable {}: {err}",
                path.display()
            ))
        })?;
    let meta = file.metadata().map_err(|err| {
        ActionError::ExecutionFailed(format!(
            "cannot inspect opened system executable {}: {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing to execute symlinked/reparse system executable: {}",
            path.display()
        )));
    }
    if !meta.is_file() || meta.len() == 0 {
        return Err(ActionError::ExecutionFailed(format!(
            "system executable is not a non-empty regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_target_executable_handle(path: &Path) -> Result<(), ActionError> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_nofollow())
        .open(path)
        .map_err(|err| {
            if is_unix_symlink_open_error(&err)
                || fs::symlink_metadata(path)
                    .map(|meta| meta.file_type().is_symlink())
                    .unwrap_or(false)
            {
                ActionError::ExecutionFailed(format!(
                    "refusing to execute symlinked system executable: {}",
                    path.display()
                ))
            } else {
                ActionError::ExecutionFailed(format!(
                    "cannot open system executable {}: {err}",
                    path.display()
                ))
            }
        })?;
    let meta = file.metadata().map_err(|err| {
        ActionError::ExecutionFailed(format!(
            "cannot inspect opened system executable {}: {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing to execute symlinked system executable: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(ActionError::ExecutionFailed(format!(
            "system executable is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn validate_target_executable_handle(path: &Path) -> Result<(), ActionError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        ActionError::ExecutionFailed(format!(
            "cannot inspect system executable {}: {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing to execute symlinked system executable: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(ActionError::ExecutionFailed(format!(
            "system executable is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0x20000
    }
}

#[cfg(unix)]
fn is_unix_symlink_open_error(err: &std::io::Error) -> bool {
    match err.raw_os_error() {
        Some(40) if cfg!(target_os = "linux") => true,
        Some(62)
            if cfg!(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            )) =>
        {
            true
        }
        Some(31) if cfg!(target_os = "freebsd") => true,
        _ => false,
    }
}

#[cfg(windows)]
mod windows_root {
    use super::DEFAULT_WINDOWS_SYSTEM_ROOT;
    use std::{
        fs,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        sync::OnceLock,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const WINDOWS_PROBE_DRIVES: [char; 26] = [
        'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T',
        'U', 'V', 'W', 'X', 'Y', 'Z', 'A', 'B',
    ];

    static IMMUTABLE_WINDOWS_SYSTEM_ROOT: OnceLock<PathBuf> = OnceLock::new();

    pub(super) fn immutable_windows_system_root() -> PathBuf {
        IMMUTABLE_WINDOWS_SYSTEM_ROOT
            .get_or_init(|| {
                for drive in WINDOWS_PROBE_DRIVES {
                    let candidate = PathBuf::from(format!("{drive}:\\Windows"));
                    if let Some(verified) = verify_windows_root_candidate(&candidate) {
                        return verified;
                    }
                }
                PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT)
            })
            .clone()
    }

    fn verify_windows_root_candidate(root: &Path) -> Option<PathBuf> {
        if !verify_real_directory(root) {
            return None;
        }
        let system32 = root.join("System32");
        if !verify_real_directory(&system32) {
            return None;
        }
        if !verify_windows_kernel_artifact(&system32.join("ntoskrnl.exe"))
            || !verify_windows_kernel_artifact(&system32.join("kernel32.dll"))
        {
            return None;
        }
        let canonical = fs::canonicalize(root).ok()?;
        if !verify_real_directory(&canonical) {
            return None;
        }
        Some(strip_extended_prefix(canonical))
    }

    fn verify_real_directory(path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        meta.is_dir()
            && !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }

    fn verify_windows_kernel_artifact(path: &Path) -> bool {
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        meta.is_file()
            && !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && meta.len() > 0
    }

    fn strip_extended_prefix(path: PathBuf) -> PathBuf {
        let raw = path.to_string_lossy();
        if let Some(stripped) = raw
            .strip_prefix(r"\\?\")
            .filter(|rest| !rest.starts_with(r"UNC\"))
        {
            PathBuf::from(stripped)
        } else {
            path
        }
    }
}
