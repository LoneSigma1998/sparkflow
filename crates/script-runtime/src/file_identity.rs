//! OS file identity binding and single-handle verification for script binaries.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const INITIAL_SHA256: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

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
    if let Some(expected_hash) = expected_sha256 {
        let expected_len = fresh.metadata()?.len();
        let (actual_hash, total_read) = stream_sha256_file(&mut fresh, max_bytes)?;
        if total_read != expected_len || actual_hash != expected_hash {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "file `{}` digest changed between verification and execution",
                    path.display()
                ),
            ));
        }
        let _ = fresh.seek(SeekFrom::Start(0));
    }
    Ok(fresh)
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

struct StreamingSha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl StreamingSha256 {
    fn new() -> Self {
        Self {
            state: INITIAL_SHA256,
            buffer: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = data.len().min(64 - self.buf_len);
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let mut tail = [0u8; 128];
        tail[..self.buf_len].copy_from_slice(&self.buffer[..self.buf_len]);
        tail[self.buf_len] = 0x80;
        let bit_len = self.total_len.wrapping_mul(8);
        let tail_len = if self.buf_len < 56 { 64 } else { 128 };
        tail[tail_len - 8..tail_len].copy_from_slice(&bit_len.to_be_bytes());
        let (blocks, _) = tail.as_chunks::<64>();
        compress(&mut self.state, &blocks[0]);
        if tail_len == 128 {
            compress(&mut self.state, &blocks[1]);
        }
        let mut hex = String::with_capacity(64);
        for word in self.state {
            for byte in word.to_be_bytes() {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                hex.push(HEX[(byte >> 4) as usize] as char);
                hex.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
        hex
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[index] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn stream_sha256_file(file: &mut File, max_bytes: u64) -> io::Result<(String, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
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
    }
    Ok((hasher.finalize_hex(), total))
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
