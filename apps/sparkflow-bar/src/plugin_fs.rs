//! Atomic handle-based no-follow filesystem resolution and bounded reads
//! (`#![forbid(unsafe_code)]`, `R5-P1-6`).
//!
//! Guarantees:
//! - Unix: opens `root_dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
//!   then opens relative targets via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`
//!   on Linux (with `ENOSYS` fallback) or stepwise `openat(..., O_NOFOLLOW)` across
//!   every intermediate directory and leaf component, followed by handle `fstat`.
//! - Windows: opens directory and leaf handles directly with `FILE_SHARE_READ`
//!   only (omitting `FILE_SHARE_WRITE | FILE_SHARE_DELETE`) plus
//!   `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, verifies
//!   handle `fstat` (`!is_symlink()`, `(file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0`),
//!   and checks kernel-resolved handle containment via `GetFinalPathNameByHandleW`
//!   (`final_path_by_handle`) while holding every intermediate directory handle.

use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::io;
use std::io::Read;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use rustix::fs::{Mode, OFlags};

use super::PluginError;

#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn parse_safe_segments(raw: &str) -> Result<Vec<&OsStr>, PluginError> {
    let err = || PluginError::UnsafePath(raw.to_owned());
    if raw.is_empty()
        || raw.contains(['\0', '*', '?'])
        || raw.starts_with(['/', '\\'])
        || raw.as_bytes().get(1) == Some(&b':')
        || raw
            .split(['/', '\\'])
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(err());
    }
    let mut segments = Vec::new();
    for comp in Path::new(raw).components() {
        let Component::Normal(part) = comp else {
            return Err(err());
        };
        if part.is_empty() {
            return Err(err());
        }
        segments.push(part);
    }
    if segments.is_empty() {
        return Err(err());
    }
    Ok(segments)
}

fn is_regular_non_reparse_file(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && meta.is_file()
    }
    #[cfg(not(windows))]
    {
        !meta.file_type().is_symlink() && meta.is_file()
    }
}

#[cfg(unix)]
fn map_open_errno(errno: rustix::io::Errno, label: &str) -> PluginError {
    if matches!(
        errno,
        rustix::io::Errno::LOOP
            | rustix::io::Errno::NOTDIR
            | rustix::io::Errno::ISDIR
            | rustix::io::Errno::XDEV
            | rustix::io::Errno::MLINK
    ) {
        PluginError::UnsafePath(label.to_owned())
    } else {
        PluginError::Io(io::Error::from(errno))
    }
}

#[cfg(unix)]
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let trimmed = match bytes.iter().rposition(|&b| b != b'/') {
        Some(idx) => &bytes[..=idx],
        None => bytes,
    };
    PathBuf::from(OsStr::from_bytes(trimmed))
}

#[cfg(unix)]
fn open_dir_nofollow(dir: &Path, label: &str) -> Result<OwnedFd, PluginError> {
    let normalized = strip_trailing_slashes(dir);
    rustix::fs::open(
        &normalized,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| map_open_errno(errno, label))
}

#[cfg(unix)]
fn open_relative_stepwise(
    root_fd: &OwnedFd,
    segments: &[&OsStr],
    label: &str,
) -> Result<OwnedFd, PluginError> {
    let (leaf, dirs) = segments
        .split_last()
        .ok_or_else(|| PluginError::UnsafePath(label.to_owned()))?;
    let mut cur_fd: Option<OwnedFd> = None;
    for dir_seg in dirs {
        let parent = cur_fd.as_ref().unwrap_or(root_fd);
        let next = rustix::fs::openat(
            parent,
            *dir_seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| map_open_errno(errno, label))?;
        cur_fd = Some(next);
    }
    let parent = cur_fd.as_ref().unwrap_or(root_fd);
    rustix::fs::openat(
        parent,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|errno| map_open_errno(errno, label))
}

#[cfg(target_os = "linux")]
fn open_relative_from_root_fd(
    root_fd: &OwnedFd,
    segments: &[&OsStr],
    label: &str,
) -> Result<OwnedFd, PluginError> {
    let mut rel_path = PathBuf::new();
    for seg in segments {
        rel_path.push(seg);
    }
    match rustix::fs::openat2(
        root_fd,
        &rel_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::NOSYS) => open_relative_stepwise(root_fd, segments, label),
        Err(errno) => Err(map_open_errno(errno, label)),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_relative_from_root_fd(
    root_fd: &OwnedFd,
    segments: &[&OsStr],
    label: &str,
) -> Result<OwnedFd, PluginError> {
    open_relative_stepwise(root_fd, segments, label)
}

#[cfg(unix)]
fn open_relative_nofollow(root: &Path, rel: &str) -> Result<(fs::File, Vec<PathBuf>), PluginError> {
    let segments = parse_safe_segments(rel)?;
    let root_fd = open_dir_nofollow(root, rel)?;
    let fd = open_relative_from_root_fd(&root_fd, &segments, rel)?;
    let file = fs::File::from(fd);
    let meta = file.metadata()?;
    if !is_regular_non_reparse_file(&meta) {
        return Err(PluginError::UnsafePath(rel.to_owned()));
    }
    let parts = segments.into_iter().map(PathBuf::from).collect();
    Ok((file, parts))
}

#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
fn open_regular_nofollow(path: &Path, label: &str) -> Result<fs::File, PluginError> {
    let normalized = strip_trailing_slashes(path);
    let fd = rustix::fs::open(
        &normalized,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|errno| map_open_errno(errno, label))?;
    let file = fs::File::from(fd);
    let meta = file.metadata()?;
    if !is_regular_non_reparse_file(&meta) {
        return Err(PluginError::UnsafePath(label.to_owned()));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_dir_nofollow_windows(path: &Path, label: &str) -> Result<fs::File, PluginError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let dir = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !meta.is_dir()
    {
        return Err(PluginError::UnsafePath(label.to_owned()));
    }
    Ok(dir)
}

#[cfg(windows)]
fn open_regular_nofollow(path: &Path, label: &str) -> Result<fs::File, PluginError> {
    use std::os::windows::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    if !is_regular_non_reparse_file(&meta) {
        return Err(PluginError::UnsafePath(label.to_owned()));
    }
    Ok(file)
}

#[cfg(windows)]
fn match_root_prefix(plugin_dir: &Path, target_canon: PathBuf) -> PathBuf {
    use std::ffi::OsString;
    let root_str = plugin_dir.to_string_lossy();
    let needs_prefix = root_str.starts_with(r"\\?\")
        && !root_str.starts_with(r"\\?\UNC\")
        && !target_canon.to_string_lossy().starts_with(r"\\?\");
    if needs_prefix {
        let mut prefixed = OsString::from(r"\\?\");
        prefixed.push(target_canon.as_os_str());
        PathBuf::from(prefixed)
    } else {
        target_canon
    }
}

#[cfg(windows)]
fn open_relative_nofollow(root: &Path, rel: &str) -> Result<(fs::File, PathBuf), PluginError> {
    use sparkflow_platform_windows::trusted_roots::final_path_by_handle;

    let segments = parse_safe_segments(rel)?;
    let root_handle = open_dir_nofollow_windows(root, rel)?;
    let root_canon = final_path_by_handle(&root_handle)?;
    let mut dir_handles = Vec::with_capacity(segments.len());
    dir_handles.push(root_handle);
    let (&leaf, dirs) = segments
        .split_last()
        .ok_or_else(|| PluginError::UnsafePath(rel.to_owned()))?;
    let mut prev_canon = root_canon.clone();
    for &dir_seg in dirs {
        let next_path = prev_canon.join(dir_seg);
        let dir_handle = open_dir_nofollow_windows(&next_path, rel)?;
        let dir_canon = final_path_by_handle(&dir_handle)?;
        if !dir_canon.starts_with(&root_canon) || dir_canon.parent() != Some(prev_canon.as_path()) {
            return Err(PluginError::UnsafePath(rel.to_owned()));
        }
        prev_canon = dir_canon;
        dir_handles.push(dir_handle);
    }
    let leaf_path = prev_canon.join(leaf);
    let file = open_regular_nofollow(&leaf_path, rel)?;
    let target_canon = final_path_by_handle(&file)?;
    if !target_canon.starts_with(&root_canon) || target_canon.parent() != Some(prev_canon.as_path())
    {
        return Err(PluginError::UnsafePath(rel.to_owned()));
    }
    drop(dir_handles);
    Ok((file, match_root_prefix(root, target_canon)))
}

fn read_bounded_from_file(
    file: fs::File,
    label: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, PluginError> {
    let too_big = || PluginError::InvalidManifest(format!("exceeds {max_bytes}"));
    let meta = file.metadata()?;
    if !is_regular_non_reparse_file(&meta) {
        return Err(PluginError::UnsafePath(label.to_owned()));
    }
    let len = meta.len();
    if len > max_bytes as u64 {
        return Err(too_big());
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    (buf.len() <= max_bytes).then_some(buf).ok_or_else(too_big)
}

/// Resolves a relative path beneath `plugin_dir` using atomic handle-based no-follow
/// opening, rejecting symlinked roots, intermediate symlink directories, leaf symlinks,
/// and non-regular files.
#[cfg(unix)]
pub(super) fn resolve_safe_path(plugin_dir: &Path, raw: &str) -> Result<PathBuf, PluginError> {
    let err = || PluginError::UnsafePath(raw.to_owned());
    let (file, parts) = open_relative_nofollow(plugin_dir, raw)?;
    let opened_meta = file.metadata()?;
    let mut cur = plugin_dir.to_path_buf();
    for part in parts {
        cur.push(part);
    }
    let (root_canon, target_canon) = (fs::canonicalize(plugin_dir)?, fs::canonicalize(&cur)?);
    if !target_canon.starts_with(&root_canon) {
        return Err(err());
    }
    use std::os::unix::fs::MetadataExt;
    let canon_meta = fs::symlink_metadata(&target_canon)?;
    if canon_meta.file_type().is_symlink()
        || !canon_meta.is_file()
        || canon_meta.dev() != opened_meta.dev()
        || canon_meta.ino() != opened_meta.ino()
    {
        return Err(err());
    }
    Ok(target_canon)
}

/// Resolves a relative path beneath `plugin_dir` on Windows while holding
/// `FILE_SHARE_READ`-only directory handles and verifying kernel handle paths
/// via `GetFinalPathNameByHandleW` (`final_path_by_handle`).
#[cfg(windows)]
pub(super) fn resolve_safe_path(plugin_dir: &Path, raw: &str) -> Result<PathBuf, PluginError> {
    let (_file, target_canon) = open_relative_nofollow(plugin_dir, raw)?;
    Ok(target_canon)
}

/// Reads at most `max_bytes` from `path` using a single no-follow handle open + `fstat`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn read_bounded_file(
    path: &Path,
    label: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, PluginError> {
    let file = open_regular_nofollow(path, label)?;
    read_bounded_from_file(file, label, max_bytes)
}

/// Atomically opens `rel` under `root` without following any symlink (root, intermediate
/// directory, or leaf) and reads at most `max_bytes` from that exact handle.
pub(crate) fn read_bounded(
    root: &Path,
    rel: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, PluginError> {
    let (file, _) = open_relative_nofollow(root, rel)?;
    read_bounded_from_file(file, rel, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(dir: &Path, rel: &str, body: impl AsRef<[u8]>) {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, body).unwrap();
    }

    #[test]
    fn reads_nested_normal_files_and_rejects_traversal_and_oversized() {
        let tmp = tempfile::tempdir().unwrap();
        put(tmp.path(), "sub/deep/a.txt", b"nested-ok");
        assert_eq!(
            read_bounded(tmp.path(), "sub/deep/a.txt", 32).unwrap(),
            b"nested-ok"
        );
        let resolved = resolve_safe_path(tmp.path(), "sub/deep/a.txt").unwrap();
        assert!(resolved.ends_with(Path::new("sub").join("deep").join("a.txt")));

        assert!(matches!(
            read_bounded(tmp.path(), "sub/deep/a.txt", 4),
            Err(PluginError::InvalidManifest(_))
        ));
        assert!(matches!(
            read_bounded(tmp.path(), "sub", 64),
            Err(PluginError::UnsafePath(_))
        ));
        assert!(matches!(
            read_bounded_file(&tmp.path().join("sub"), "sub", 64),
            Err(PluginError::UnsafePath(_))
        ));
        for bad in [
            "",
            ".",
            "..",
            "./sub/deep/a.txt",
            "sub/./deep/a.txt",
            "sub/../a.txt",
            "/etc/passwd",
            "C:secret.txt",
            "sub//a.txt",
            "sub/",
            "sub/a\0.txt",
        ] {
            assert!(
                matches!(
                    read_bounded(tmp.path(), bad, 64),
                    Err(PluginError::UnsafePath(_))
                ),
                "expected UnsafePath for `{bad}`"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_openat_rejects_intermediate_symlink_dir_symlink_root_and_leaf_symlink() {
        let (root_tmp, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        put(outside.path(), "secret.txt", b"outside-secret");
        put(outside.path(), "nested/file.txt", b"outside-nested");

        // 1. Intermediate symlinked directory (`link_dir/file.txt` -> outside/nested/file.txt).
        std::os::unix::fs::symlink(
            outside.path().join("nested"),
            root_tmp.path().join("link_dir"),
        )
        .unwrap();
        assert!(matches!(
            read_bounded(root_tmp.path(), "link_dir/file.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));
        assert!(matches!(
            resolve_safe_path(root_tmp.path(), "link_dir/file.txt"),
            Err(PluginError::UnsafePath(_))
        ));

        // 2. Symlinked `root_dir` itself (both with and without trailing slash).
        let linked_root = root_tmp.path().join("linked_root");
        std::os::unix::fs::symlink(outside.path(), &linked_root).unwrap();
        assert!(matches!(
            read_bounded(&linked_root, "secret.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));
        let linked_root_slash = PathBuf::from(format!("{}/", linked_root.display()));
        assert!(matches!(
            read_bounded(&linked_root_slash, "secret.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));

        // 3. Leaf symlink inside a real subdirectory.
        let real_sub = root_tmp.path().join("real_sub");
        fs::create_dir_all(&real_sub).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), real_sub.join("leaf.txt"))
            .unwrap();
        assert!(matches!(
            read_bounded(root_tmp.path(), "real_sub/leaf.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));
        assert!(matches!(
            read_bounded_file(&real_sub.join("leaf.txt"), "leaf.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));
    }
}
