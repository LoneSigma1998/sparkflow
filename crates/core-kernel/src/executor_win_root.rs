//! Immutable Windows system root discovery and handle-based system executable
//! validation (R5-P1-8 / CARBON-R6-P1-6).
//!
//! Never consults mutable process/user environment variables (`SystemRoot`,
//! `SYSTEMROOT`, or `WINDIR`). Host shells (such as `sparkflow-bar` on Windows)
//! may register the kernel-reported root once at startup via
//! [`set_verified_windows_system_root`] (from Win32 `GetSystemWindowsDirectoryW`).
//! Standalone `core-kernel` falls back to probing fixed immutable OS drive roots
//! (`C:\Windows`, then `D:\Windows`..`Z:\Windows`, `A:\Windows`, `B:\Windows`)
//! using hardened multi-artifact non-reparse inspection (`System32\ntoskrnl.exe`,
//! `System32\ntdll.dll`, `System32\kernel32.dll` PE headers + minimum sizes,
//! non-empty `WinSxS`, and kernel-locked `System32\config\SYSTEM`).

use crate::executor::ActionError;
use std::{
    fs,
    path::{Component, Path, PathBuf},
    sync::OnceLock,
};

#[cfg(not(windows))]
const NON_WINDOWS_MODELING_ROOT: &str = r"C:\Windows";
#[cfg(any(windows, test))]
const MIN_NTOSKRNL_BYTES: u64 = 1_048_576;
#[cfg(any(windows, test))]
const MIN_NTDLL_BYTES: u64 = 524_288;
#[cfg(any(windows, test))]
const MIN_KERNEL32_BYTES: u64 = 262_144;
#[cfg(any(windows, test))]
const WINDOWS_PROBE_DRIVES: [char; 26] = [
    'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U',
    'V', 'W', 'X', 'Y', 'Z', 'A', 'B',
];

static IMMUTABLE_WINDOWS_SYSTEM_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Registers a verified Windows system root (for example from Win32
/// `GetSystemWindowsDirectoryW` via `sparkflow_platform_windows::trusted_roots::system_windows_dir`)
/// once at startup before any Windows system executable path is resolved.
///
/// Rejects empty, relative, UNC, NUL-containing, or parent-traversal paths, and
/// on Windows requires the candidate directory to pass the hardened multi-artifact
/// non-reparse OS root probe before sealing the `OnceLock`.
pub fn set_verified_windows_system_root(root: PathBuf) -> Result<(), ActionError> {
    let normalized = validate_windows_system_root_path(&root)?;
    #[cfg(windows)]
    let verified = verify_windows_root_candidate(&normalized).ok_or_else(|| {
        ActionError::ExecutionFailed(format!(
            "refusing unverified Windows system root candidate: {}",
            normalized.display()
        ))
    })?;
    #[cfg(not(windows))]
    let verified = normalized;

    match IMMUTABLE_WINDOWS_SYSTEM_ROOT.set(verified.clone()) {
        Ok(()) => Ok(()),
        Err(_) => {
            let existing = IMMUTABLE_WINDOWS_SYSTEM_ROOT
                .get()
                .map(|p| p.to_string_lossy().to_ascii_lowercase());
            if existing.as_deref() == Some(verified.to_string_lossy().to_ascii_lowercase().as_str())
            {
                Ok(())
            } else {
                Err(ActionError::ExecutionFailed(
                    "immutable Windows system root already initialized to a different path".into(),
                ))
            }
        }
    }
}

/// Returns the verified immutable OS Windows system root directory without ever
/// reading `SystemRoot`, `SYSTEMROOT`, or `WINDIR` environment variables and
/// without silently falling back to an unverified hardcoded `C:\Windows` path
/// (R6-P1-7).
pub fn verified_windows_system_root() -> Result<PathBuf, ActionError> {
    if let Some(root) = IMMUTABLE_WINDOWS_SYSTEM_ROOT.get() {
        return Ok(root.clone());
    }
    #[cfg(windows)]
    {
        let verified = windows_root::probe_windows_system_root()?;
        let _ = IMMUTABLE_WINDOWS_SYSTEM_ROOT.set(verified.clone());
        Ok(IMMUTABLE_WINDOWS_SYSTEM_ROOT
            .get()
            .cloned()
            .unwrap_or(verified))
    }
    #[cfg(not(windows))]
    {
        Err(ActionError::ExecutionFailed(
            "no verified Windows system root registered; refusing unverified fallback".into(),
        ))
    }
}

/// Returns the immutable OS Windows system root directory without ever reading
/// `SystemRoot`, `SYSTEMROOT`, or `WINDIR` environment variables.
///
/// On Windows, fails closed with an empty `PathBuf` if no local Windows root
/// passed verification (never returning an unverified hardcoded `C:\Windows`).
pub fn immutable_windows_system_root() -> PathBuf {
    #[cfg(windows)]
    {
        verified_windows_system_root().unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        IMMUTABLE_WINDOWS_SYSTEM_ROOT
            .get()
            .cloned()
            .unwrap_or_else(|| PathBuf::from(NON_WINDOWS_MODELING_ROOT))
    }
}

fn validate_windows_system_root_path(root: &Path) -> Result<PathBuf, ActionError> {
    if root.as_os_str().is_empty() {
        return Err(ActionError::InvalidPath(
            "Windows system root path cannot be empty".into(),
        ));
    }
    let Some(raw_str) = root.to_str() else {
        return Err(ActionError::InvalidPath(
            "Windows system root path must be valid UTF-8".into(),
        ));
    };
    if raw_str.contains('\0') {
        return Err(ActionError::InvalidPath(
            "Windows system root path contains NUL byte".into(),
        ));
    }
    if root
        .components()
        .any(|component| matches!(component, Component::ParentDir))
        || raw_str.split(['\\', '/']).any(|segment| segment == "..")
    {
        return Err(ActionError::InvalidPath(format!(
            "refusing Windows system root path with parent traversal: {raw_str}"
        )));
    }
    let stripped = if let Some(rest) = raw_str.strip_prefix(r"\\?\") {
        if rest.to_ascii_uppercase().starts_with(r"UNC\") {
            return Err(ActionError::InvalidPath(format!(
                "refusing UNC Windows system root path: {raw_str}"
            )));
        }
        rest
    } else if raw_str.starts_with(r"\\") || raw_str.starts_with("//") {
        return Err(ActionError::InvalidPath(format!(
            "refusing UNC or network Windows system root path: {raw_str}"
        )));
    } else {
        raw_str
    };

    let bytes = stripped.as_bytes();
    let has_drive_prefix = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    if !has_drive_prefix {
        return Err(ActionError::InvalidPath(format!(
            "refusing relative or non-local-disk Windows system root path: {raw_str}"
        )));
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let tail = &stripped[3..];
    let mut clean_segments = Vec::new();
    for segment in tail.split(['\\', '/']) {
        if segment.is_empty() {
            continue;
        }
        if segment == "." {
            return Err(ActionError::InvalidPath(format!(
                "refusing Windows system root path with relative segment: {raw_str}"
            )));
        }
        clean_segments.push(segment);
    }
    if clean_segments.is_empty() {
        return Err(ActionError::InvalidPath(format!(
            "refusing bare drive root as Windows system root: {raw_str}"
        )));
    }

    Ok(PathBuf::from(format!(
        "{drive}:\\{}",
        clean_segments.join("\\")
    )))
}

fn format_windows_system_exe(root: &Path, rel_subpath: &str) -> Result<String, ActionError> {
    if rel_subpath.trim().is_empty() || rel_subpath.contains('\0') {
        return Err(ActionError::InvalidPath(
            "Windows system executable relative subpath cannot be empty or contain NUL".into(),
        ));
    }
    if rel_subpath
        .split(['\\', '/'])
        .any(|segment| segment == "..")
    {
        return Err(ActionError::InvalidPath(format!(
            "refusing Windows system executable subpath with parent traversal: {rel_subpath}"
        )));
    }
    let root_lossy = root.to_string_lossy();
    let trimmed_root = root_lossy.trim_end_matches(['\\', '/']);
    if trimmed_root.is_empty() {
        return Err(ActionError::ExecutionFailed(
            "Windows system root is empty; refusing unverified system executable".into(),
        ));
    }
    let clean_subpath = rel_subpath
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\");
    Ok(format!("{trimmed_root}\\{clean_subpath}"))
}

/// Fail-closed resolution of an absolute Windows system executable path
/// anchored strictly under [`verified_windows_system_root`].
pub fn try_trusted_windows_system_exe(rel_subpath: &str) -> Result<String, ActionError> {
    let root = verified_windows_system_root()?;
    format_windows_system_exe(&root, rel_subpath)
}

/// Resolves a Windows system executable path for command-spec construction:
/// strictly fail-closed via [`try_trusted_windows_system_exe`] on Windows, and
/// uses registered root (or synthetic modeling root) on non-Windows hosts where
/// Windows binaries cannot execute.
pub(crate) fn resolve_windows_system_exe_for_platform(
    rel_subpath: &str,
) -> Result<String, ActionError> {
    #[cfg(windows)]
    {
        try_trusted_windows_system_exe(rel_subpath)
    }
    #[cfg(not(windows))]
    {
        let root = IMMUTABLE_WINDOWS_SYSTEM_ROOT
            .get()
            .cloned()
            .unwrap_or_else(|| PathBuf::from(NON_WINDOWS_MODELING_ROOT));
        format_windows_system_exe(&root, rel_subpath)
    }
}

/// Resolves an absolute Windows system executable path anchored strictly under
/// [`immutable_windows_system_root`] (ignoring `SystemRoot`/`WINDIR` env vars).
///
/// On Windows, returns an empty string (rejected fail-closed by
/// [`validate_windows_system_executable`]) when no system root could be verified.
pub fn trusted_windows_system_exe(rel_subpath: &str) -> String {
    #[cfg(windows)]
    {
        try_trusted_windows_system_exe(rel_subpath).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        resolve_windows_system_exe_for_platform(rel_subpath).unwrap_or_default()
    }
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

/// Verifies that `root` contains a genuine, non-reparse Windows OS installation
/// layout rather than unprivileged dummy stub files on a non-OS drive.
///
/// Requires all of:
/// - non-reparse `<root>`, `<root>\System32`, `<root>\WinSxS` (non-empty), and `<root>\System32\config`
/// - non-reparse PE binaries (`MZ` + valid `PE\0\0` signature) meeting minimum real OS sizes:
///   - `System32\ntoskrnl.exe` >= 1 MiB
///   - `System32\ntdll.dll` >= 512 KiB
///   - `System32\kernel32.dll` >= 256 KiB
/// - `<root>\System32\config\SYSTEM` (on Windows, must be a non-reparse live kernel-locked
///   registry hive returning `ERROR_SHARING_VIOLATION` or `ERROR_ACCESS_DENIED` on open).
#[cfg(any(windows, test))]
pub(crate) fn verify_windows_root_candidate(root: &Path) -> Option<PathBuf> {
    if !verify_real_directory(root) {
        return None;
    }
    let system32 = root.join("System32");
    if !verify_real_directory(&system32) {
        return None;
    }
    let winsxs = root.join("WinSxS");
    if !verify_real_directory(&winsxs) || !directory_has_entries(&winsxs) {
        return None;
    }
    if !verify_pe_system_binary(&system32.join("ntoskrnl.exe"), MIN_NTOSKRNL_BYTES)
        || !verify_pe_system_binary(&system32.join("ntdll.dll"), MIN_NTDLL_BYTES)
        || !verify_pe_system_binary(&system32.join("kernel32.dll"), MIN_KERNEL32_BYTES)
    {
        return None;
    }
    let config_dir = system32.join("config");
    if !verify_real_directory(&config_dir) || !verify_windows_system_hive(&config_dir) {
        return None;
    }
    let canonical = fs::canonicalize(root).ok()?;
    if !verify_real_directory(&canonical) {
        return None;
    }
    Some(strip_extended_prefix(canonical))
}

#[cfg(any(windows, test))]
fn directory_has_entries(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .and_then(|mut entries| entries.next())
        .is_some()
}

#[cfg(any(windows, test))]
fn verify_real_directory(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.is_dir()
            && !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }
    #[cfg(not(windows))]
    {
        meta.is_dir() && !meta.file_type().is_symlink()
    }
}

#[cfg(any(windows, test))]
fn verify_pe_system_binary(path: &Path, min_bytes: u64) -> bool {
    let Ok(mut file) = open_no_reparse_readonly(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !is_regular_non_reparse_file(&meta) || meta.len() < min_bytes {
        return false;
    }
    verify_mz_pe_header(&mut file, meta.len())
}

#[cfg(any(windows, test))]
fn verify_mz_pe_header(file: &mut fs::File, file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    let mut dos_header = [0_u8; 64];
    if file.read_exact(&mut dos_header).is_err() {
        return false;
    }
    if &dos_header[0..2] != b"MZ" {
        return false;
    }
    let pe_offset = u64::from(u32::from_le_bytes([
        dos_header[60],
        dos_header[61],
        dos_header[62],
        dos_header[63],
    ]));
    if pe_offset < 64 || pe_offset.saturating_add(4) > file_len {
        return false;
    }
    if file.seek(SeekFrom::Start(pe_offset)).is_err() {
        return false;
    }
    let mut pe_sig = [0_u8; 4];
    if file.read_exact(&mut pe_sig).is_err() {
        return false;
    }
    &pe_sig == b"PE\0\0"
}

#[cfg(any(windows, test))]
fn open_no_reparse_readonly(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(unix_o_nofollow())
            .open(path)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing symlinked system artifact",
            ));
        }
        fs::File::open(path)
    }
}

#[cfg(any(windows, test))]
fn is_regular_non_reparse_file(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.is_file()
            && !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }
    #[cfg(not(windows))]
    {
        meta.is_file() && !meta.file_type().is_symlink()
    }
}

#[cfg(windows)]
fn verify_windows_system_hive(config_dir: &Path) -> bool {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    let hive = config_dir.join("SYSTEM");
    match fs::symlink_metadata(&hive) {
        Ok(meta) => {
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || meta.len() == 0
            {
                return false;
            }
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
            ) => {}
        Err(_) => return false,
    }

    // On a live Windows installation, the kernel Configuration Manager holds an
    // exclusive lock on the active SYSTEM registry hive (ERROR_SHARING_VIOLATION
    // for administrators, ERROR_ACCESS_DENIED for standard users). Opening with
    // FILE_FLAG_OPEN_REPARSE_POINT also prevents symlink redirection to the real hive.
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&hive)
    {
        Ok(_) => false,
        Err(err) => matches!(
            err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
        ),
    }
}

#[cfg(all(not(windows), test))]
fn verify_windows_system_hive(config_dir: &Path) -> bool {
    let hive = config_dir.join("SYSTEM");
    let Ok(file) = open_no_reparse_readonly(&hive) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    is_regular_non_reparse_file(&meta) && meta.len() > 0
}

#[cfg(any(windows, test))]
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

#[cfg(any(windows, test))]
pub(crate) fn probe_windows_system_root_with<F>(mut probe_fn: F) -> Result<PathBuf, ActionError>
where
    F: FnMut(&Path) -> Option<PathBuf>,
{
    for drive in WINDOWS_PROBE_DRIVES {
        let candidate = PathBuf::from(format!("{drive}:\\Windows"));
        if let Some(verified) = probe_fn(&candidate) {
            return Ok(verified);
        }
    }
    Err(ActionError::ExecutionFailed(
        "unable to verify Windows system root on any local drive; refusing unverified C:\\Windows fallback".into(),
    ))
}

#[cfg(windows)]
mod windows_root {
    use super::{probe_windows_system_root_with, verify_windows_root_candidate};
    use crate::executor::ActionError;
    use std::path::PathBuf;

    pub(super) fn probe_windows_system_root() -> Result<PathBuf, ActionError> {
        probe_windows_system_root_with(verify_windows_root_candidate)
    }
}
