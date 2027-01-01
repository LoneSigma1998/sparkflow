//! Safe on-demand cold-path launcher for `sparkflow-studio`.
//!
//! Strictly obeys `bar-hot-path-pure`: `sparkflow-bar` never links `sparkflow-studio`
//! as a Cargo dependency and never passes session tokens through command-line arguments.

use std::fs;
use std::io;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Environment variable consumed by `sparkflow-studio` for its one-time session token.
pub const STUDIO_TOKEN_ENV: &str = "SPARKFLOW_STUDIO_TOKEN";
const STUDIO_BINARY_NAME: &str = "sparkflow-studio";
const STUDIO_SOCKET_NAME: &str = "sparkflow-core.sock";

/// Launches `sparkflow-studio` on demand if the sibling binary exists alongside the
/// current executable.
///
/// Returns `Ok(true)` if the independent Studio process was spawned, or `Ok(false)` if
/// the sibling binary is absent (logged cleanly without panicking).
pub fn spawn_studio_on_demand(data_dir: &Path) -> io::Result<bool> {
    let Some(bin_dir) = current_exe_dir() else {
        eprintln!(
            "sparkflow-bar: unable to determine executable directory; skipping sparkflow-studio launch"
        );
        return Ok(false);
    };
    spawn_studio_from_dir(&bin_dir, data_dir)
}

/// Launches `sparkflow-studio` from an explicit binary directory.
///
/// Security invariants:
/// - Only launches a non-symlink regular file named `sparkflow-studio` (or `.exe` on Windows)
///   inside `bin_dir`.
/// - Passes the per-launch 32-byte hex session token exclusively via [`STUDIO_TOKEN_ENV`],
///   never via process `argv`.
pub fn spawn_studio_from_dir(bin_dir: &Path, data_dir: &Path) -> io::Result<bool> {
    let Some(binary) = find_sibling_studio_binary(bin_dir) else {
        eprintln!(
            "sparkflow-bar: sparkflow-studio binary not found in {}; skipping on-demand launch",
            bin_dir.display()
        );
        return Ok(false);
    };
    let token_hex = generate_session_token_hex();
    let socket_path = data_dir.join(STUDIO_SOCKET_NAME);
    let _child = Command::new(&binary)
        .arg("--socket")
        .arg(&socket_path)
        .env(STUDIO_TOKEN_ENV, token_hex)
        .env("SPARKFLOW_DATA_DIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(true)
}

fn current_exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
}

fn find_sibling_studio_binary(bin_dir: &Path) -> Option<PathBuf> {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let candidate = bin_dir.join(format!("{STUDIO_BINARY_NAME}{ext}"));
    let meta = fs::symlink_metadata(&candidate).ok()?;
    (!meta.file_type().is_symlink() && meta.is_file()).then_some(candidate)
}

fn generate_session_token_hex() -> String {
    let bytes = random_token_bytes();
    let mut hex = String::with_capacity(bytes.len() * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    hex
}

fn random_token_bytes() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    #[cfg(unix)]
    if let Ok(mut urandom) = fs::File::open("/dev/urandom")
        && urandom.read_exact(&mut bytes).is_ok()
    {
        return bytes;
    }
    fill_fallback_entropy(&mut bytes);
    bytes
}

fn fill_fallback_entropy(out: &mut [u8; 32]) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for (chunk_idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let state = RandomState::new();
        let mut hasher = state.build_hasher();
        hasher.write_u32(pid);
        hasher.write_u128(nanos);
        hasher.write_usize(chunk_idx);
        *chunk = hasher.finish().to_le_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_studio_binary_returns_ok_false_without_panicking() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let launched =
            spawn_studio_from_dir(tmp.path(), tmp.path()).expect("missing binary is graceful");
        assert!(!launched);
    }

    #[test]
    fn generated_session_token_is_64_lowercase_hex_chars() {
        let token_a = generate_session_token_hex();
        let token_b = generate_session_token_hex();
        assert_eq!(token_a.len(), 64);
        assert!(
            token_a
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_ne!(token_a, token_b);
    }

    #[cfg(unix)]
    #[test]
    fn spawns_sibling_binary_with_token_in_env_not_argv() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("captured.txt");
        let script = tmp.path().join(STUDIO_BINARY_NAME);
        let body = format!(
            "#!/bin/sh\nprintf 'ARGS=%s\\nTOKEN=%s\\nDATA=%s\\n' \"$*\" \"${{{STUDIO_TOKEN_ENV}:-}}\" \"${{SPARKFLOW_DATA_DIR:-}}\" > \"{}\"\n",
            capture.display()
        );
        fs::write(&script, body).expect("write fake studio");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");

        let data_dir = tmp.path().join("data");
        let launched = spawn_studio_from_dir(tmp.path(), &data_dir).expect("spawn fake studio");
        assert!(launched);

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !capture.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let content = fs::read_to_string(&capture).expect("captured output");
        let mut args_line = "";
        let mut token_line = "";
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("ARGS=") {
                args_line = v;
            } else if let Some(v) = line.strip_prefix("TOKEN=") {
                token_line = v;
            }
        }
        assert_eq!(token_line.len(), 64, "token should be 32-byte hex in env");
        assert!(
            !args_line.contains(token_line) && !args_line.contains("--token"),
            "session token must never appear in argv: {args_line}"
        );
        assert!(args_line.contains("--socket"));
    }
}
