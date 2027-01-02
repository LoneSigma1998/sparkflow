//! Controlled script interpreter resolution (zero ambient `PATH` lookup),
//! single-handle no-follow SHA-256 verification with file identity binding,
//! deadline-bounded non-blocking Unix domain socket connect, and ephemeral
//! private (`0o700`/`0o600`) frozen script materialization (`#![forbid(unsafe_code)]`).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;
#[cfg(unix)]
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::plugins::plugin_exec::WorkflowToml;
use crate::plugins::plugin_integrity::{MAX_SCRIPT_FILE_BYTES, sha256_hex};
use crate::plugins::{InstalledPlugin, PluginError, non_empty};

const MAX_INTERPRETER_BYTES: u64 = 128 * 1024 * 1024;
static FROZEN_NONCE: AtomicU64 = AtomicU64::new(1);

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Immutable OS-level file identity captured from the exact single no-follow handle
/// (`fstat`) used to hash a controlled script interpreter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterpreterFileIdentity {
    pub len: u64,
    pub mtime_ns: u128,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime_ns: i128,
    #[cfg(unix)]
    pub mode: u32,
    #[cfg(windows)]
    pub file_attributes: u32,
    #[cfg(windows)]
    pub creation_time_ns: u128,
    #[cfg(windows)]
    pub volume_serial_number: u32,
    #[cfg(windows)]
    pub file_index: u64,
}

impl InterpreterFileIdentity {
    fn from_file(file: &fs::File, meta: &fs::Metadata) -> Result<Self, PluginError> {
        #[cfg(unix)]
        {
            let _ = file;
            use std::os::unix::fs::MetadataExt;
            let ctime_ns = i128::from(meta.ctime())
                .saturating_mul(1_000_000_000)
                .saturating_add(i128::from(meta.ctime_nsec()));
            Ok(Self {
                len: meta.len(),
                mtime_ns: modified_nanos(meta),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_ns,
                mode: meta.mode(),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let (volume_serial_number, file_index) =
                sparkflow_platform_windows::trusted_roots::file_identity_by_handle(file)?;
            Ok(Self {
                len: meta.len(),
                mtime_ns: modified_nanos(meta),
                file_attributes: meta.file_attributes(),
                creation_time_ns: u128::from(meta.creation_time()).saturating_mul(100),
                volume_serial_number,
                file_index,
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedInterpreter {
    pub(crate) canonical_path: PathBuf,
    pub(crate) sha256: String,
    pub(crate) identity: InterpreterFileIdentity,
}

#[cfg(unix)]
fn create_nonblocking_unix_socket() -> io::Result<rustix::fd::OwnedFd> {
    #[cfg(not(target_vendor = "apple"))]
    {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
        socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .map_err(io::Error::from)
    }
    #[cfg(target_vendor = "apple")]
    {
        use rustix::io::{FdFlags, fcntl_setfd, ioctl_fionbio};
        use rustix::net::{AddressFamily, SocketType, socket, sockopt};
        let sock =
            socket(AddressFamily::UNIX, SocketType::STREAM, None).map_err(io::Error::from)?;
        fcntl_setfd(&sock, FdFlags::CLOEXEC).map_err(io::Error::from)?;
        let _ = sockopt::set_socket_nosigpipe(&sock, true);
        ioctl_fionbio(&sock, true).map_err(io::Error::from)?;
        Ok(sock)
    }
}

/// Connects to a Unix domain socket strictly within `deadline` using a non-blocking
/// socket and `rustix::event::poll` (zero blocking `UnixStream::connect` calls,
/// 100% `#![forbid(unsafe_code)]`).
#[cfg(unix)]
pub(crate) fn connect_unix_stream_with_deadline(
    path: &Path,
    deadline: Instant,
) -> io::Result<std::os::unix::net::UnixStream> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::Errno;
    use rustix::net::{SocketAddrUnix, connect, sockopt};

    let timeout_err = || io::Error::new(io::ErrorKind::TimedOut, "unix connect deadline exceeded");
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(timeout_err());
    }

    let addr = SocketAddrUnix::new(path).map_err(io::Error::from)?;
    let sock = create_nonblocking_unix_socket()?;

    loop {
        match connect(&sock, &addr) {
            Ok(()) | Err(Errno::ISCONN) => break,
            Err(Errno::INPROGRESS | Errno::ALREADY) => {
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(timeout_err());
                    }
                    let ts = Timespec::try_from(rem).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid poll timeout")
                    })?;
                    let mut fds = [PollFd::new(&sock, PollFlags::OUT)];
                    match poll(&mut fds, Some(&ts)) {
                        Ok(0) => return Err(timeout_err()),
                        Ok(_) => match sockopt::socket_error(&sock).map_err(io::Error::from)? {
                            Ok(()) => break,
                            Err(err) => return Err(io::Error::from(err)),
                        },
                        Err(Errno::INTR) => continue,
                        Err(err) => return Err(io::Error::from(err)),
                    }
                }
                break;
            }
            Err(err) if err == Errno::AGAIN || err == Errno::WOULDBLOCK => {
                // On Linux/macOS, non-blocking AF_UNIX connect returns EAGAIN/EWOULDBLOCK
                // when the listener's backlog is full without enqueueing the connection;
                // retry with bounded backoff strictly within `deadline`.
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(timeout_err());
                }
                std::thread::sleep(rem.min(Duration::from_millis(2)));
            }
            Err(Errno::INTR) => {
                if deadline.saturating_duration_since(Instant::now()).is_zero() {
                    return Err(timeout_err());
                }
            }
            Err(err) => return Err(io::Error::from(err)),
        }
    }

    let stream = std::os::unix::net::UnixStream::from(sock);
    stream.set_nonblocking(false)?;
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(timeout_err());
    }
    stream.set_read_timeout(Some(rem))?;
    stream.set_write_timeout(Some(rem))?;
    Ok(stream)
}

#[cfg(target_os = "macos")]
const MACOS_SIP_SHELL_DIRS: &[&str] = &["/bin", "/usr/bin"];

#[cfg(target_os = "macos")]
const MACOS_TRUSTED_ROOTS: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/usr/local",
    "/opt/homebrew",
    "/Library/Developer/CommandLineTools",
    "/Library/Frameworks/Python.framework",
    "/Applications/Xcode.app/Contents/Developer",
];

#[cfg(target_os = "macos")]
const MACOS_SEARCH_DIRS: &[&str] = &[
    "/opt/homebrew/bin",
    "/Library/Frameworks/Python.framework/Versions/Current/bin",
    "/usr/local/bin",
    "/Library/Developer/CommandLineTools/usr/bin",
    "/Applications/Xcode.app/Contents/Developer/usr/bin",
    "/usr/bin",
    "/bin",
];

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_TRUSTED_ROOTS: &[&str] = &[
    "/usr/local",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/lib",
];

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_SEARCH_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

/// Resolves an allowed script interpreter strictly from OS-controlled directories
/// (NEVER consulting ambient `PATH`), canonicalizes it, validates it is a regular
/// executable file under a trusted root, and freshly hashes it from a single no-follow
/// handle while capturing its OS file identity (zero mutable digest cache).
pub(crate) fn resolve_controlled_interpreter(
    interpreter: &str,
) -> Result<ResolvedInterpreter, PluginError> {
    if interpreter.is_empty()
        || interpreter != interpreter.trim()
        || interpreter.contains('\0')
        || interpreter.chars().any(char::is_control)
    {
        return Err(PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if !matches!(
        interpreter,
        "/bin/sh" | "sh" | "bash" | "python3" | "node" | "pwsh" | "cmd"
    ) {
        return Err(PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }

    let canonical_path = resolve_platform_interpreter(interpreter)?;
    let (sha256, identity) = hash_interpreter_single_handle(&canonical_path)?;
    Ok(ResolvedInterpreter {
        canonical_path,
        sha256,
        identity,
    })
}

#[cfg(unix)]
fn is_under_trusted_root(path: &Path, roots: &[&str]) -> bool {
    if roots.iter().any(|root| path.starts_with(Path::new(root))) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        // Support versioned Xcode bundles (e.g. /Applications/Xcode_16.2.app/Contents/Developer/...)
        // resolved via /Applications/Xcode.app symlink on CI and developer macOS hosts.
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix("/Applications/"))
            && let Some((bundle, tail)) = rest.split_once('/')
            && bundle.starts_with("Xcode")
            && bundle.ends_with(".app")
            && tail.starts_with("Contents/Developer/")
        {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn validate_unix_canonical_exe(candidate: &Path, roots: &[&str]) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let canonical = fs::canonicalize(candidate).ok()?;
    if !canonical.is_absolute() || !is_under_trusted_root(&canonical, roots) {
        return None;
    }
    let meta = fs::symlink_metadata(&canonical).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || (meta.permissions().mode() & 0o111) == 0
    {
        return None;
    }
    Some(canonical)
}

#[cfg(target_os = "macos")]
fn resolve_platform_interpreter(interpreter: &str) -> Result<PathBuf, PluginError> {
    if interpreter == "/bin/sh" {
        return validate_unix_canonical_exe(Path::new("/bin/sh"), MACOS_SIP_SHELL_DIRS)
            .ok_or_else(|| PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if matches!(interpreter, "sh" | "bash") {
        for dir in MACOS_SIP_SHELL_DIRS {
            let cand = Path::new(dir).join(interpreter);
            if let Some(canonical) = validate_unix_canonical_exe(&cand, MACOS_SIP_SHELL_DIRS) {
                return Ok(canonical);
            }
        }
        return Err(PluginError::DisallowedInterpreter(format!(
            "{interpreter} (not found in SIP-protected macOS directories)"
        )));
    }
    if matches!(interpreter, "python3" | "node") {
        for dir in MACOS_SEARCH_DIRS {
            let cand = Path::new(dir).join(interpreter);
            if let Some(canonical) = validate_unix_canonical_exe(&cand, MACOS_TRUSTED_ROOTS) {
                return Ok(canonical);
            }
        }
    }
    Err(PluginError::DisallowedInterpreter(format!(
        "{interpreter} (not found in controlled macOS directories)"
    )))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_platform_interpreter(interpreter: &str) -> Result<PathBuf, PluginError> {
    if interpreter == "/bin/sh" {
        return validate_unix_canonical_exe(Path::new("/bin/sh"), UNIX_TRUSTED_ROOTS)
            .ok_or_else(|| PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if matches!(interpreter, "python3" | "node" | "bash" | "sh") {
        for dir in UNIX_SEARCH_DIRS {
            let cand = Path::new(dir).join(interpreter);
            if let Some(canonical) = validate_unix_canonical_exe(&cand, UNIX_TRUSTED_ROOTS) {
                return Ok(canonical);
            }
        }
    }
    Err(PluginError::DisallowedInterpreter(format!(
        "{interpreter} (not found in controlled Unix directories)"
    )))
}

#[cfg(windows)]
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

#[cfg(windows)]
fn is_windows_apps_alias(path: &Path) -> bool {
    path.to_string_lossy()
        .to_ascii_lowercase()
        .contains(r"\windowsapps\")
}

#[cfg(windows)]
fn is_non_reparse_windows_dir(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|m| {
        !m.file_type().is_symlink()
            && m.is_dir()
            && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    })
}

#[cfg(windows)]
fn is_non_reparse_windows_dir_chain(dir: &Path) -> bool {
    let mut checked = false;
    for anc in dir.ancestors() {
        let mut comps = anc.components();
        let is_drive_root = matches!(
            (comps.next(), comps.next(), comps.next()),
            (Some(Component::Prefix(_)), Some(Component::RootDir), None)
        );
        if is_drive_root {
            break;
        }
        if !is_non_reparse_windows_dir(anc) {
            return false;
        }
        checked = true;
    }
    checked
}

#[cfg(windows)]
fn validate_windows_candidate(path: &Path) -> Option<PathBuf> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    if is_windows_apps_alias(path) {
        return None;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let fmeta = file.metadata().ok()?;
    if fmeta.file_type().is_symlink()
        || (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !fmeta.is_file()
        || fmeta.len() == 0
    {
        return None;
    }
    drop(file);
    let canonical = fs::canonicalize(path).ok()?;
    if is_windows_apps_alias(&canonical) {
        return None;
    }
    let canon_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&canonical)
        .ok()?;
    let canon_meta = canon_file.metadata().ok()?;
    if canon_meta.file_type().is_symlink()
        || (canon_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !canon_meta.is_file()
        || canon_meta.len() == 0
    {
        return None;
    }
    Some(strip_extended_prefix(canonical))
}

#[cfg(windows)]
fn trusted_program_files_roots() -> Vec<PathBuf> {
    let mut roots = sparkflow_platform_windows::trusted_roots::program_files_dirs();
    if roots.is_empty() {
        let fallback = PathBuf::from(r"C:\Program Files");
        if is_non_reparse_windows_dir(&fallback) {
            roots.push(fallback);
        }
    }
    roots
}

#[cfg(windows)]
fn trusted_windows_system_exe_path(rel: &str) -> PathBuf {
    if let Some(win_dir) = sparkflow_platform_windows::trusted_roots::system_windows_dir() {
        return win_dir.join(rel);
    }
    PathBuf::from(sparkflow_core_kernel::trusted_windows_system_exe(rel))
}

#[cfg(windows)]
fn parse_version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
}

#[cfg(windows)]
fn highest_toolcache_exe(root: &Path, sub_rel: &str) -> Option<PathBuf> {
    if !is_non_reparse_windows_dir_chain(root) {
        return None;
    }
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(root)
        .ok()?
        .take(128)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            if !is_non_reparse_windows_dir(&path) {
                return None;
            }
            let cand = path.join(sub_rel);
            if let Some(parent) = cand.parent()
                && !is_non_reparse_windows_dir_chain(parent)
            {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let ver = parse_version_key(&name);
            Some((ver, name, cand))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates
        .into_iter()
        .find_map(|(_, _, cand)| validate_windows_candidate(&cand))
}

#[cfg(windows)]
fn highest_python3_dir_exe(parent: &Path) -> Option<PathBuf> {
    if !is_non_reparse_windows_dir(parent) {
        return None;
    }
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(parent)
        .ok()?
        .take(256)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().starts_with("python3") {
                return None;
            }
            let path = entry.path();
            if !is_non_reparse_windows_dir(&path) {
                return None;
            }
            let ver = parse_version_key(&name);
            Some((ver, name, path.join("python.exe")))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates
        .into_iter()
        .find_map(|(_, _, cand)| validate_windows_candidate(&cand))
}

#[cfg(windows)]
fn resolve_platform_interpreter(interpreter: &str) -> Result<PathBuf, PluginError> {
    let not_found = || {
        PluginError::DisallowedInterpreter(format!(
            "{interpreter} (not found in controlled Windows directories)"
        ))
    };
    let pf_roots = trusted_program_files_roots();
    match interpreter {
        "cmd" => {
            let path = trusted_windows_system_exe_path(r"System32\cmd.exe");
            sparkflow_core_kernel::validate_windows_system_executable(&path)
                .map_err(|_| not_found())?;
            validate_windows_candidate(&path).ok_or_else(not_found)
        }
        "pwsh" => {
            for root in &pf_roots {
                if let Some(p) = validate_windows_candidate(&root.join(r"PowerShell\7\pwsh.exe")) {
                    return Ok(p);
                }
            }
            let path =
                trusted_windows_system_exe_path(r"System32\WindowsPowerShell\v1.0\powershell.exe");
            sparkflow_core_kernel::validate_windows_system_executable(&path)
                .map_err(|_| not_found())?;
            validate_windows_candidate(&path).ok_or_else(not_found)
        }
        "/bin/sh" | "sh" | "bash" => {
            let rels: &[&str] = if interpreter == "bash" {
                &[r"Git\bin\bash.exe", r"Git\usr\bin\bash.exe"]
            } else {
                &[
                    r"Git\bin\sh.exe",
                    r"Git\usr\bin\sh.exe",
                    r"Git\bin\bash.exe",
                    r"Git\usr\bin\bash.exe",
                ]
            };
            for root in &pf_roots {
                for rel in rels {
                    if let Some(p) = validate_windows_candidate(&root.join(rel)) {
                        return Ok(p);
                    }
                }
            }
            Err(not_found())
        }
        "python3" => {
            for root in &pf_roots {
                if let Some(p) = highest_python3_dir_exe(root) {
                    return Ok(p);
                }
            }
            let toolcache_root = Path::new(r"C:\hostedtoolcache");
            if sparkflow_platform_windows::trusted_roots::is_privileged_directory(toolcache_root)
                && let Some(p) = highest_toolcache_exe(
                    &toolcache_root.join(r"windows\Python"),
                    r"x64\python.exe",
                )
            {
                return Ok(p);
            }
            Err(not_found())
        }
        "node" => {
            for root in &pf_roots {
                if let Some(p) = validate_windows_candidate(&root.join(r"nodejs\node.exe")) {
                    return Ok(p);
                }
            }
            let toolcache_root = Path::new(r"C:\hostedtoolcache");
            if sparkflow_platform_windows::trusted_roots::is_privileged_directory(toolcache_root)
                && let Some(p) =
                    highest_toolcache_exe(&toolcache_root.join(r"windows\node"), r"x64\node.exe")
            {
                return Ok(p);
            }
            Err(not_found())
        }
        _ => Err(PluginError::DisallowedInterpreter(interpreter.to_owned())),
    }
}

fn modified_nanos(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

fn open_interpreter_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn validate_interpreter_fmeta(path: &Path, fmeta: &fs::Metadata) -> Result<(), PluginError> {
    if fmeta.file_type().is_symlink() || !fmeta.is_file() {
        return Err(PluginError::Execution(format!(
            "interpreter `{}` is not a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (fmeta.permissions().mode() & 0o111) == 0 {
            return Err(PluginError::Execution(format!(
                "interpreter `{}` is not executable",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || fmeta.len() == 0 {
            return Err(PluginError::Execution(format!(
                "interpreter `{}` is a reparse point or empty file",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Opens `canonical_path` ONCE with OS no-follow flags (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`),
/// validates handle `fstat`, captures `InterpreterFileIdentity` from that exact handle, and streams
/// the full file into SHA-256 (ZERO `PermissionDenied` fallback, ZERO skipped middle bytes).
pub(crate) fn hash_interpreter_single_handle(
    canonical_path: &Path,
) -> Result<(String, InterpreterFileIdentity), PluginError> {
    let mut file = open_interpreter_nofollow(canonical_path)?;
    let fmeta = file.metadata()?;
    validate_interpreter_fmeta(canonical_path, &fmeta)?;
    let expected_len = fmeta.len();
    if expected_len > MAX_INTERPRETER_BYTES {
        return Err(PluginError::Execution(format!(
            "interpreter `{}` exceeds {MAX_INTERPRETER_BYTES} bytes",
            canonical_path.display()
        )));
    }
    let identity = InterpreterFileIdentity::from_file(&file, &fmeta)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_read: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(PluginError::Io(err)),
        };
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_INTERPRETER_BYTES {
            return Err(PluginError::Execution(format!(
                "interpreter `{}` grew past {MAX_INTERPRETER_BYTES} bytes while hashing",
                canonical_path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    if total_read != expected_len {
        return Err(PluginError::Execution(format!(
            "interpreter `{}` length changed while hashing ({total_read} != {expected_len})",
            canonical_path.display()
        )));
    }
    let mut digest = String::with_capacity(7 + 64);
    digest.push_str("sha256:");
    for byte in hasher.finalize() {
        let _ = write!(&mut digest, "{byte:02x}");
    }
    Ok((digest, identity))
}

/// Extracts the declared interpreter from raw `workflow.toml` bytes.
pub(crate) fn extract_workflow_interpreter(raw_workflow_toml: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw_workflow_toml).ok()?;
    let wf: WorkflowToml = toml::from_str(text).ok()?;
    if let (Some(_), Some(ip)) = (
        non_empty(wf.script.as_deref()),
        non_empty(wf.interpreter.as_deref()),
    ) {
        return Some(ip.to_owned());
    }
    for node in &wf.nodes {
        if let Some(c) = &node.config
            && (node.node_type.eq_ignore_ascii_case("script")
                || (c.script.is_some() && c.interpreter.is_some()))
            && let (Some(_), Some(ip)) = (
                non_empty(c.script.as_deref()),
                non_empty(c.interpreter.as_deref()),
            )
        {
            return Some(ip.to_owned());
        }
    }
    None
}

/// Extracts the declared interpreter from raw script filter `plugin.json`/`alfred-script.json` bytes.
pub(crate) fn extract_script_manifest_interpreter(manifest_bytes: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(manifest_bytes).ok()?;
    non_empty(val.get("interpreter").and_then(serde_json::Value::as_str)).map(str::to_owned)
}

/// Validates and extracts a safe single filename preserving extension (e.g. `run.py`, `run.cmd`).
pub(crate) fn sanitize_script_filename(script_path: &Path) -> Result<String, PluginError> {
    let raw = script_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty()
        || raw.len() > 128
        || raw.contains(['/', '\\', '\0', '<', '>', ':', '"', '|', '?', '*'])
        || raw.chars().any(char::is_control)
    {
        return Err(PluginError::UnsafePath(script_path.display().to_string()));
    }
    let mut comps = Path::new(raw).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(PluginError::UnsafePath(script_path.display().to_string()));
    }
    Ok(raw.to_owned())
}

/// Ephemeral private (`0o700` dir, `0o600` file on Unix) copy of a plugin's scan-time
/// frozen script bytes, automatically deleted when dropped after child exit.
pub(crate) struct FrozenScriptFile {
    dir: PathBuf,
    script_path: PathBuf,
}

impl FrozenScriptFile {
    pub(crate) fn materialize(plugin: &InstalledPlugin) -> Result<Self, PluginError> {
        let integrity = &plugin.trust.integrity;
        let bytes = integrity
            .frozen_script_bytes
            .as_deref()
            .ok_or_else(|| PluginError::Execution("missing frozen script bytes".into()))?;
        if bytes.len() > MAX_SCRIPT_FILE_BYTES {
            return Err(PluginError::Execution(format!(
                "frozen script exceeds {MAX_SCRIPT_FILE_BYTES} bytes"
            )));
        }
        let frozen_digest = sha256_hex(bytes);
        if !integrity
            .tracked_files
            .iter()
            .any(|f| !f.normalize_lf && f.sha256_hex == frozen_digest)
        {
            return Err(PluginError::Execution(
                "frozen script digest mismatch against tracked package integrity".into(),
            ));
        }
        let filename = match integrity.script_filename.as_deref() {
            Some(name) => sanitize_script_filename(Path::new(name))?,
            None => "script".to_owned(),
        };

        let base = std::env::temp_dir();
        let mut last_err = None;
        let mut dir = None;
        for _ in 0..8 {
            let tag = format!(
                "sf-sc-{}-{}",
                std::process::id(),
                FROZEN_NONCE.fetch_add(1, Ordering::Relaxed)
            );
            let cand = base.join(tag);
            match create_private_dir(&cand) {
                Ok(()) => {
                    dir = Some(cand);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                }
                Err(e) => return Err(PluginError::Io(e)),
            }
        }
        let dir = dir.ok_or_else(|| {
            PluginError::Io(
                last_err.unwrap_or_else(|| io::Error::other("unable to create frozen script dir")),
            )
        })?;

        let script_path = dir.join(&filename);
        let write_res = write_private_file(&script_path, bytes);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&script_path);
            let _ = fs::remove_dir_all(&dir);
            return Err(PluginError::Io(err));
        }
        Ok(Self { dir, script_path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.script_path
    }
}

impl Drop for FrozenScriptFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.script_path);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn rejects_disallowed_and_relative_interpreters() {
        for bad in ["ruby", "perl", "../bin/sh", "/tmp/evil", "", " python3"] {
            assert!(
                matches!(
                    resolve_controlled_interpreter(bad),
                    Err(PluginError::DisallowedInterpreter(_))
                ),
                "expected DisallowedInterpreter for `{bad}`"
            );
        }
    }

    #[test]
    fn ambient_path_decoy_cannot_hijack_controlled_interpreter() {
        let tmp = tempfile::tempdir().expect("tmp");
        #[cfg(unix)]
        let (target_interp, decoy_name) = ("sh", "sh");
        #[cfg(windows)]
        let (target_interp, decoy_name) = ("cmd", "cmd.exe");

        let decoy = tmp.path().join(decoy_name);
        fs::write(&decoy, b"#!/bin/sh\necho HIJACKED\n").expect("write decoy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let orig_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![tmp.path().to_path_buf()];
        paths.extend(std::env::split_paths(&orig_path));
        let poisoned_path = std::env::join_paths(paths).expect("join PATH");

        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .env("PATH", poisoned_path)
            .env("SPARKFLOW_DECOY_DIR", tmp.path())
            .env("SPARKFLOW_DECOY_INTERP", target_interp)
            .args([
                "--exact",
                "plugins::plugin_integrity::plugin_interpreter::tests::ambient_path_decoy_probe_inner",
            ])
            .output()
            .expect("spawn probe");
        assert!(
            out.status.success(),
            "probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn ambient_path_decoy_probe_inner() {
        let Some(decoy_dir) = std::env::var_os("SPARKFLOW_DECOY_DIR") else {
            return;
        };
        let interp = std::env::var("SPARKFLOW_DECOY_INTERP").expect("interp");
        let decoy_dir = fs::canonicalize(PathBuf::from(decoy_dir)).expect("canon decoy dir");
        let resolved =
            resolve_controlled_interpreter(&interp).expect("controlled interpreter resolves");
        assert!(
            !resolved.canonical_path.starts_with(&decoy_dir),
            "decoy hijacked interpreter resolution: {}",
            resolved.canonical_path.display()
        );
        assert!(
            resolved.sha256.starts_with("sha256:") && resolved.sha256.len() == 71,
            "unexpected digest: {}",
            resolved.sha256
        );
    }

    #[test]
    fn frozen_script_file_enforces_private_permissions_preserves_extension_and_cleans_up() {
        use crate::plugins::PluginRegistry;
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("frozen-check");
        fs::create_dir_all(&dir).expect("mkdir");
        #[cfg(unix)]
        let (interp, file, body) = ("/bin/sh", "hello.sh", "#!/bin/sh\necho frozen\n");
        #[cfg(windows)]
        let (interp, file, body) = ("cmd", "hello.cmd", "@echo off\r\necho frozen\r\n");
        fs::write(dir.join(file), body).expect("write script");
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"frozen.unit","name":"Frozen","keyword":"fz","script":"{file}","interpreter":"{interp}"}}"#
            ),
        )
        .expect("write manifest");

        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let plugin = &reg.plugins()[0];
        assert_eq!(
            plugin.trust.integrity.frozen_script_bytes.as_deref(),
            Some(body.as_bytes())
        );
        assert_eq!(
            plugin.trust.integrity.script_filename.as_deref(),
            Some(file)
        );

        let materialized = FrozenScriptFile::materialize(plugin).expect("materialize");
        let mat_path = materialized.path().to_path_buf();
        let mat_dir = mat_path.parent().expect("parent").to_path_buf();
        assert_ne!(mat_path, dir.join(file));
        assert_eq!(mat_path.file_name().and_then(|n| n.to_str()), Some(file));
        assert_eq!(fs::read(&mat_path).expect("read frozen"), body.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&mat_dir), mode(&mat_path)), (0o700, 0o600));
        }
        drop(materialized);
        assert!(!mat_path.exists() && !mat_dir.exists());
    }

    #[test]
    fn same_size_preserved_mtime_binary_replacement_is_detected_immediately() {
        let tmp = tempfile::tempdir().expect("tmp");
        let bin = tmp.path().join("fake-interp");
        let (v1, v2) = (
            b"#!/bin/sh\necho VERSION_ONE_1111\n",
            b"#!/bin/sh\necho VERSION_TWO_2222\n",
        );
        assert_eq!(v1.len(), v2.len());
        fs::write(&bin, v1).expect("write v1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let orig_mtime = fs::metadata(&bin).unwrap().modified().unwrap();
        let (d1, id1) = hash_interpreter_single_handle(&bin).expect("hash v1");

        // Overwrite with identical-length bytes AND restore exact original mtime.
        fs::write(&bin, v2).expect("write v2");
        fs::OpenOptions::new()
            .write(true)
            .open(&bin)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();

        let meta2 = fs::metadata(&bin).expect("meta v2");
        assert_eq!(
            (meta2.len(), modified_nanos(&meta2)),
            (id1.len, id1.mtime_ns)
        );
        let (d2, _id2) = hash_interpreter_single_handle(&bin).expect("hash v2");
        assert_ne!(
            d1, d2,
            "replacing binary with same-size bytes and preserved mtime must fail digest equality"
        );

        #[cfg(unix)]
        {
            let link = tmp.path().join("symlink-interp");
            std::os::unix::fs::symlink(&bin, &link).expect("symlink");
            assert!(
                hash_interpreter_single_handle(&link).is_err(),
                "O_NOFOLLOW must reject symlinked interpreter binary"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn connect_unix_stream_with_deadline_times_out_promptly_on_expired_or_stalled_backlog() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, listen, socket};
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().expect("tmp");
        let sock_path = tmp.path().join("backlog.sock");

        // (1) Expired deadline immediately returns TimedOut without blocking.
        let listener = socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("socket");
        bind(&listener, &SocketAddrUnix::new(&sock_path).expect("addr")).expect("bind");
        listen(&listener, 1).expect("listen(1)");
        let (t0, expired) = (Instant::now(), Instant::now() - Duration::from_millis(1));
        assert_eq!(
            connect_unix_stream_with_deadline(&sock_path, expired)
                .expect_err("expired deadline must return TimedOut")
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(t0.elapsed() < Duration::from_millis(50));

        // (2) Saturate the unaccepted listen(1) backlog: non-blocking connect never hangs.
        let (mut held_clients, mut saw_bounded_reject_or_timeout) = (Vec::new(), false);
        for _ in 0..128 {
            let start = Instant::now();
            match connect_unix_stream_with_deadline(&sock_path, start + Duration::from_millis(25)) {
                Ok(stream) => held_clients.push(stream),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    assert!(start.elapsed() < Duration::from_millis(150));
                    saw_bounded_reject_or_timeout = true;
                    break;
                }
                Err(err) => panic!("unexpected connect error on full backlog: {err}"),
            }
        }
        assert!(saw_bounded_reject_or_timeout);
        let (retry_start, retry_deadline) =
            (Instant::now(), Instant::now() + Duration::from_millis(30));
        let retry_err = loop {
            match connect_unix_stream_with_deadline(&sock_path, retry_deadline) {
                Ok(stream) => held_clients.push(stream),
                Err(err) if err.kind() == io::ErrorKind::TimedOut => break err,
                Err(_) => {
                    let rem = retry_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded");
                    }
                    std::thread::sleep(rem.min(Duration::from_millis(3)));
                }
            }
        };
        assert_eq!(retry_err.kind(), io::ErrorKind::TimedOut);
        assert!(retry_start.elapsed() < Duration::from_millis(150));
        drop((held_clients, listener));

        // (3) Healthy accepting listener succeeds within deadline.
        let ok_path = tmp.path().join("ok.sock");
        let ok_listener = UnixListener::bind(&ok_path).expect("bind ok");
        let srv = std::thread::spawn(move || {
            let (mut s, _) = ok_listener.accept().expect("accept");
            s.write_all(b"pong").expect("write pong");
        });
        let mut client = connect_unix_stream_with_deadline(
            &ok_path,
            Instant::now() + Duration::from_millis(120),
        )
        .expect("connect ok");
        let mut buf = [0_u8; 4];
        client.read_exact(&mut buf).expect("read pong");
        assert_eq!(&buf, b"pong");
        srv.join().expect("join server");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_execute_only_interpreter_fails_closed_without_metadata_fallback() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tmp");
        let bin = tmp.path().join("exec-only-interp");
        fs::write(&bin, b"#!/bin/sh\necho secret\n").expect("write");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o111)).expect("chmod 0111");
        if fs::File::open(&bin).is_ok() {
            let _ = fs::set_permissions(&bin, fs::Permissions::from_mode(0o600));
            return;
        }
        let err = hash_interpreter_single_handle(&bin)
            .expect_err("unreadable 0111 interpreter must fail closed");
        let _ = fs::set_permissions(&bin, fs::Permissions::from_mode(0o600));
        assert!(
            matches!(err, PluginError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied fail-closed error, got {err:?}"
        );
    }

    #[test]
    fn streaming_sha256_detects_single_byte_mutation_in_middle_of_large_file() {
        let tmp = tempfile::tempdir().expect("tmp");
        let bin = tmp.path().join("large-interp");
        let mut payload = vec![0x5A_u8; 5 * 1024 * 1024];
        fs::write(&bin, &payload).expect("write 5 MiB");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let orig_mtime = fs::metadata(&bin).expect("meta").modified().expect("mtime");
        let (d1, id1) = hash_interpreter_single_handle(&bin).expect("hash 1");
        assert!(d1.starts_with("sha256:") && d1.len() == 71);

        // Mutate a single byte dead-center at 2.5 MiB and restore original mtime.
        payload[2_621_440] ^= 0x01;
        fs::write(&bin, &payload).expect("write mutated 5 MiB");
        fs::OpenOptions::new()
            .write(true)
            .open(&bin)
            .expect("open")
            .set_modified(orig_mtime)
            .expect("restore mtime");

        let (d2, id2) = hash_interpreter_single_handle(&bin).expect("hash 2");
        assert_eq!(id1.len, id2.len);
        assert_ne!(
            d1, d2,
            "1-byte middle mutation in 5 MiB file must change SHA-256"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sh_and_bash_resolve_strictly_to_sip_protected_paths() {
        let sh = resolve_controlled_interpreter("sh").expect("sh");
        let bin_sh = resolve_controlled_interpreter("/bin/sh").expect("/bin/sh");
        let bash = resolve_controlled_interpreter("bash").expect("bash");
        assert_eq!(sh.canonical_path, Path::new("/bin/sh"));
        assert_eq!(bin_sh.canonical_path, Path::new("/bin/sh"));
        assert_eq!(bash.canonical_path, Path::new("/bin/bash"));
    }
}
