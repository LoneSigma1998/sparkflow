//! OS file identity binding and single-handle verification for script binaries.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::Write;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

/// Stable OS-level file identity captured from an already-opened handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileIdentity {
    Unix { dev: u64, ino: u64 },
    Windows { volume_serial: u32, file_index: u64 },
}

/// Verified regular file pinned to its open OS handle, identity, and SHA-256.
#[derive(Clone, Debug)]
pub struct VerifiedFile {
    pub path: PathBuf,
    pub identity: FileIdentity,
    pub sha256: String,
    pub size: u64,
    pub handle: Arc<File>,
}

/// Extracts OS file identity directly from an open file handle.
pub fn file_identity_from_handle(file: &File) -> io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        Ok(FileIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `file` is a valid open Win32 HANDLE and `info` is properly aligned.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Ok(FileIdentity::Windows {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        })
    }
}

/// Opens a regular file read-only without following symlinks/reparse points.
/// On Windows, sets `FILE_SHARE_READ` so writers/renamers/deleters are blocked
/// while the handle stays open.
pub fn open_nofollow_readonly(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ);
    }
    options.open(path)
}

/// Opens `path` once without following symlinks/reparse points, verifies it is
/// a regular (and optionally executable) file, captures its OS `FileIdentity`
/// and full SHA-256 digest from that exact handle, and returns the held handle.
pub fn open_verified_file(
    path: &Path,
    require_executable: bool,
    max_bytes: u64,
) -> io::Result<VerifiedFile> {
    let mut file = open_nofollow_readonly(path)?;
    validate_open_file_metadata(&file, path, require_executable, max_bytes)?;
    let identity = file_identity_from_handle(&file)?;
    let expected_len = file.metadata()?.len();
    let (sha256, total_read) = stream_sha256_file(&mut file, max_bytes)?;
    if total_read != expected_len {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "file `{}` size changed during hashing ({total_read} != {expected_len})",
                path.display()
            ),
        ));
    }
    let _ = file.seek(SeekFrom::Start(0));
    Ok(VerifiedFile {
        path: path.to_path_buf(),
        identity,
        sha256,
        size: total_read,
        handle: Arc::new(file),
    })
}

/// Re-opens `path` without following symlinks, checks that its OS file identity
/// (and optional SHA-256 digest and held handle identity) still match the
/// authorized values, and returns the freshly verified open handle.
pub fn verify_path_matches_identity(
    path: &Path,
    expected_identity: FileIdentity,
    expected_sha256: Option<&str>,
    require_executable: bool,
    max_bytes: u64,
    held_handle: Option<&File>,
) -> io::Result<File> {
    verify_path_internal(
        path,
        expected_identity,
        expected_sha256,
        require_executable,
        max_bytes,
        held_handle,
        false,
    )
    .map(|(file, _)| file)
}

/// Re-opens `path` without following symlinks, verifies its OS file identity,
/// held handle identity, and SHA-256 digest in a single streaming read pass,
/// and returns BOTH the open handle AND the exact verified bytes read from that
/// handle (eliminating any TOCTOU window between hashing and reading bytes).
pub fn verify_path_and_read_bytes(
    path: &Path,
    expected_identity: FileIdentity,
    expected_sha256: Option<&str>,
    require_executable: bool,
    max_bytes: u64,
    held_handle: Option<&File>,
) -> io::Result<(File, Vec<u8>)> {
    let (file, bytes) = verify_path_internal(
        path,
        expected_identity,
        expected_sha256,
        require_executable,
        max_bytes,
        held_handle,
        true,
    )?;
    Ok((file, bytes.unwrap_or_default()))
}

fn verify_path_internal(
    path: &Path,
    expected_identity: FileIdentity,
    expected_sha256: Option<&str>,
    require_executable: bool,
    max_bytes: u64,
    held_handle: Option<&File>,
    capture_bytes: bool,
) -> io::Result<(File, Option<Vec<u8>>)> {
    if let Some(held) = held_handle {
        let held_id = file_identity_from_handle(held)?;
        if held_id != expected_identity {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "held file handle identity for `{}` does not match expected identity",
                    path.display()
                ),
            ));
        }
    }
    let mut fresh = open_nofollow_readonly(path)?;
    validate_open_file_metadata(&fresh, path, require_executable, max_bytes)?;
    let actual_identity = file_identity_from_handle(&fresh)?;
    if actual_identity != expected_identity {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "file `{}` identity changed between verification and execution",
                path.display()
            ),
        ));
    }
    let mut captured = None;
    if expected_sha256.is_some() || capture_bytes {
        let expected_len = fresh.metadata()?.len();
        let (actual_hash, total_read, bytes) =
            stream_sha256_file_with_bytes(&mut fresh, max_bytes, capture_bytes)?;
        if total_read != expected_len {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "file `{}` size changed during verification ({total_read} != {expected_len})",
                    path.display()
                ),
            ));
        }
        if let Some(expected_hash) = expected_sha256
            && actual_hash != expected_hash
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "file `{}` digest changed between verification and execution",
                    path.display()
                ),
            ));
        }
        let _ = fresh.seek(SeekFrom::Start(0));
        captured = bytes;
    }
    Ok((fresh, captured))
}

/// Immutable read-only (`0o400`) snapshot of already-verified script bytes
/// staged inside a freshly created `0o700` private directory on Unix.
///
/// The open file handle stays alive for the lifetime of the child process and
/// both the sealed file and its private staging directory are removed on drop.
#[cfg(unix)]
#[derive(Debug)]
pub struct SealedScriptSnapshot {
    dir: PathBuf,
    path: PathBuf,
    identity: FileIdentity,
    _file: File,
}

#[cfg(unix)]
static SEALED_SNAPSHOT_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
impl SealedScriptSnapshot {
    /// Creates an immutable `0o400` snapshot containing `verified_bytes` inside
    /// a newly created `0o700` private directory owned by the current process.
    pub fn create(verified_bytes: &[u8], hint_name: Option<&Path>) -> io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        use std::os::unix::io::AsRawFd;

        let base = std::env::temp_dir();
        let pid = std::process::id();
        let ext = hint_name
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .filter(|e| {
                !e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .unwrap_or("script");

        let mut created_dir = None;
        for _ in 0..16 {
            let seq = SEALED_SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let candidate = base.join(format!("sfsr-sealed-{pid}-{seq}-{nanos:x}"));
            match fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    created_dir = Some(candidate);
                    break;
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        let dir = created_dir.ok_or_else(|| {
            io::Error::new(
                ErrorKind::AlreadyExists,
                "unable to allocate private sealed script staging directory",
            )
        })?;

        let path = dir.join(format!("verified.{ext}"));
        let create_result = (|| -> io::Result<(File, FileIdentity)> {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
            file.write_all(verified_bytes)?;
            file.flush()?;
            // Lock down permissions on the exact open fd before anyone else reads it.
            // SAFETY: `file` is a valid open regular file descriptor.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // Re-open read-only with O_NOFOLLOW so our held descriptor has no write bit.
            drop(file);
            let ro = open_nofollow_readonly(&path)?;
            let identity = file_identity_from_handle(&ro)?;
            Ok((ro, identity))
        })();

        match create_result {
            Ok((file, identity)) => Ok(Self {
                dir,
                path,
                identity,
                _file: file,
            }),
            Err(err) => {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_dir(&dir);
                Err(err)
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }
}

#[cfg(unix)]
impl Drop for SealedScriptSnapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.dir);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn is_shebang_file(file: &mut File) -> bool {
    let mut magic = [0u8; 2];
    let _ = file.seek(SeekFrom::Start(0));
    let is_shebang = file.read_exact(&mut magic).is_ok() && magic == *b"#!";
    let _ = file.seek(SeekFrom::Start(0));
    is_shebang
}

fn validate_open_file_metadata(
    file: &File,
    path: &Path,
    require_executable: bool,
    max_bytes: u64,
) -> io::Result<fs::Metadata> {
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("`{}` is not a regular non-symlink file", path.display()),
        ));
    }
    #[cfg(unix)]
    if require_executable {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o111) == 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("`{}` is not executable", path.display()),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_executable;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("`{}` is a reparse point", path.display()),
            ));
        }
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "`{}` exceeds maximum size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(meta)
}

struct StreamingSha256(Sha256);

impl StreamingSha256 {
    fn new() -> Self {
        Self(Sha256::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize_hex(self) -> String {
        let digest = self.0.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            hex.push(HEX[(byte >> 4) as usize] as char);
            hex.push(HEX[(byte & 0x0f) as usize] as char);
        }
        hex
    }
}

fn stream_sha256_file(file: &mut File, max_bytes: u64) -> io::Result<(String, u64)> {
    stream_sha256_file_with_bytes(file, max_bytes, false).map(|(hash, total, _)| (hash, total))
}

fn stream_sha256_file_with_bytes(
    file: &mut File,
    max_bytes: u64,
    capture_bytes: bool,
) -> io::Result<(String, u64, Option<Vec<u8>>)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut captured = if capture_bytes {
        let hint = file
            .metadata()
            .ok()
            .map_or(0, |m| m.len().min(max_bytes) as usize);
        Some(Vec::with_capacity(hint))
    } else {
        None
    };
    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("file grew past {max_bytes} bytes during hashing"),
            ));
        }
        hasher.update(&buf[..read]);
        if let Some(out) = captured.as_mut() {
            out.extend_from_slice(&buf[..read]);
        }
    }
    Ok((hasher.finalize_hex(), total, captured))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use tempfile::tempdir;

    #[test]
    fn streaming_sha256_matches_nist_vectors() {
        let mut empty = StreamingSha256::new();
        empty.update(b"");
        assert_eq!(
            empty.finalize_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut abc = StreamingSha256::new();
        abc.update(b"a");
        abc.update(b"bc");
        assert_eq!(
            abc.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_path_rejects_atomic_rename_and_inplace_overwrite() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("tool.sh");
        let replacement = dir.path().join("evil.sh");
        fs::write(&target, "#!/bin/sh\necho safe\n").expect("write target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).expect("chmod");

        let verified = open_verified_file(&target, true, 1024 * 1024).expect("verify");
        verify_path_matches_identity(
            &target,
            verified.identity,
            Some(&verified.sha256),
            true,
            1024 * 1024,
            Some(&verified.handle),
        )
        .expect("unchanged file must verify");

        // In-place overwrite keeps inode but mutates digest -> rejected.
        fs::write(&target, "#!/bin/sh\necho evil\n").expect("overwrite");
        assert!(
            verify_path_matches_identity(
                &target,
                verified.identity,
                Some(&verified.sha256),
                true,
                1024 * 1024,
                Some(&verified.handle),
            )
            .is_err()
        );

        // Atomic rename replaces inode even with identical bytes -> rejected.
        fs::write(&replacement, "#!/bin/sh\necho safe\n").expect("write replacement");
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::rename(&replacement, &target).expect("rename");
        assert!(
            verify_path_matches_identity(
                &target,
                verified.identity,
                Some(&verified.sha256),
                true,
                1024 * 1024,
                Some(&verified.handle),
            )
            .is_err()
        );
    }
}
