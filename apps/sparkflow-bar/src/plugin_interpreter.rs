//! Controlled script interpreter resolution (zero ambient `PATH` lookup),
//! single-handle no-follow SHA-256 verification with file identity binding,
//! deadline-bounded non-blocking Unix domain socket connect, and ephemeral
//! private (`0o700`/`0o600`) frozen script materialization (`#![forbid(unsafe_code)]`).

use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;
#[cfg(unix)]
use std::time::{Duration, Instant};

use crate::plugins::plugin_exec::WorkflowToml;
use crate::plugins::plugin_integrity::{MAX_SCRIPT_FILE_BYTES, sha256_hex};
use crate::plugins::{InstalledPlugin, PluginError, non_empty};

const MAX_FULL_INTERP_HASH_BYTES: u64 = 4 * 1024 * 1024;
const LARGE_INTERP_PREFIX_BYTES: usize = 1024 * 1024;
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
}

impl InterpreterFileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ctime_ns = i128::from(meta.ctime())
                .saturating_mul(1_000_000_000)
                .saturating_add(i128::from(meta.ctime_nsec()));
            Self {
                len: meta.len(),
                mtime_ns: modified_nanos(meta),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_ns,
                mode: meta.mode(),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            Self {
                len: meta.len(),
                mtime_ns: modified_nanos(meta),
                file_attributes: meta.file_attributes(),
                creation_time_ns: u128::from(meta.creation_time()).saturating_mul(100),
            }
        }
    }

    fn extend_digest_payload(&self, payload: &mut Vec<u8>) {
        payload.extend_from_slice(&self.len.to_le_bytes());
        payload.extend_from_slice(&self.mtime_ns.to_le_bytes());
        #[cfg(unix)]
        {
            payload.extend_from_slice(&self.dev.to_le_bytes());
            payload.extend_from_slice(&self.ino.to_le_bytes());
            payload.extend_from_slice(&self.ctime_ns.to_le_bytes());
            payload.extend_from_slice(&self.mode.to_le_bytes());
        }
        #[cfg(windows)]
        {
            payload.extend_from_slice(&self.file_attributes.to_le_bytes());
            payload.extend_from_slice(&self.creation_time_ns.to_le_bytes());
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
            Err(Errno::INPROGRESS) => {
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
        return validate_unix_canonical_exe(Path::new("/bin/sh"), MACOS_TRUSTED_ROOTS)
            .ok_or_else(|| PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if matches!(interpreter, "python3" | "node" | "bash" | "sh") {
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
            if let Some(p) = highest_toolcache_exe(
                Path::new(r"C:\hostedtoolcache\windows\Python"),
                r"x64\python.exe",
            ) {
                return Ok(p);
            }
            for root in &pf_roots {
                if let Some(p) = highest_python3_dir_exe(root) {
                    return Ok(p);
                }
            }
            if let Some(p) = highest_python3_dir_exe(Path::new(r"C:\")) {
                return Ok(p);
            }
            Err(not_found())
        }
        "node" => {
            if let Some(p) = highest_toolcache_exe(
                Path::new(r"C:\hostedtoolcache\windows\node"),
                r"x64\node.exe",
            ) {
                return Ok(p);
            }
            for root in &pf_roots {
                if let Some(p) = validate_windows_candidate(&root.join(r"nodejs\node.exe")) {
                    return Ok(p);
                }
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
/// validates handle `fstat`, captures `InterpreterFileIdentity`, and computes the SHA-256 digest
/// strictly from that single opened handle (ZERO second `File::open`, ZERO mutable cache).
pub(crate) fn hash_interpreter_single_handle(
    canonical_path: &Path,
) -> Result<(String, InterpreterFileIdentity), PluginError> {
    match open_interpreter_nofollow(canonical_path) {
        Ok(mut file) => {
            let fmeta = file.metadata()?;
            validate_interpreter_fmeta(canonical_path, &fmeta)?;
            let identity = InterpreterFileIdentity::from_metadata(&fmeta);
            if fmeta.len() <= MAX_FULL_INTERP_HASH_BYTES {
                let mut buf = Vec::with_capacity(fmeta.len() as usize);
                (&mut file)
                    .take(MAX_FULL_INTERP_HASH_BYTES + 1)
                    .read_to_end(&mut buf)?;
                if buf.len() as u64 <= MAX_FULL_INTERP_HASH_BYTES {
                    return Ok((format!("sha256:{}", sha256_hex(&buf)), identity));
                }
                let prefix = &buf[..LARGE_INTERP_PREFIX_BYTES.min(buf.len())];
                let tail_len = LARGE_INTERP_PREFIX_BYTES as u64;
                let tail_start = fmeta.len().saturating_sub(tail_len);
                file.seek(SeekFrom::Start(tail_start))?;
                let mut tail = Vec::with_capacity(LARGE_INTERP_PREFIX_BYTES);
                (&mut file).take(tail_len).read_to_end(&mut tail)?;
                return Ok((
                    bounded_large_interp_digest(&identity, prefix, &tail),
                    identity,
                ));
            }
            let mut prefix = Vec::with_capacity(LARGE_INTERP_PREFIX_BYTES);
            (&mut file)
                .take(LARGE_INTERP_PREFIX_BYTES as u64)
                .read_to_end(&mut prefix)?;
            let tail_len = LARGE_INTERP_PREFIX_BYTES as u64;
            let tail_start = fmeta.len().saturating_sub(tail_len);
            file.seek(SeekFrom::Start(tail_start))?;
            let mut tail = Vec::with_capacity(LARGE_INTERP_PREFIX_BYTES);
            (&mut file).take(tail_len).read_to_end(&mut tail)?;
            Ok((
                bounded_large_interp_digest(&identity, &prefix, &tail),
                identity,
            ))
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let meta = fs::symlink_metadata(canonical_path)?;
            validate_interpreter_fmeta(canonical_path, &meta)?;
            let identity = InterpreterFileIdentity::from_metadata(&meta);
            let mut payload = Vec::with_capacity(160);
            payload.extend_from_slice(b"sparkflow:interp-meta:v2\0");
            payload.extend_from_slice(canonical_path.to_string_lossy().as_bytes());
            payload.push(0);
            identity.extend_digest_payload(&mut payload);
            Ok((format!("sha256:{}", sha256_hex(&payload)), identity))
        }
        Err(err) => Err(PluginError::Io(err)),
    }
}

fn bounded_large_interp_digest(
    identity: &InterpreterFileIdentity,
    prefix: &[u8],
    tail: &[u8],
) -> String {
    let mut payload = Vec::with_capacity(96 + prefix.len() + tail.len());
    payload.extend_from_slice(b"sparkflow:interp-bounded:v2\0");
    identity.extend_digest_payload(&mut payload);
    payload.extend_from_slice(&(prefix.len() as u64).to_le_bytes());
    payload.extend_from_slice(prefix);
    payload.extend_from_slice(&(tail.len() as u64).to_le_bytes());
    payload.extend_from_slice(tail);
    format!("sha256:{}", sha256_hex(&payload))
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
            let dir_mode = fs::symlink_metadata(&mat_dir)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::symlink_metadata(&mat_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "private script dir must be 0o700");
            assert_eq!(file_mode, 0o600, "private script file must be 0o600");
        }
        drop(materialized);
        assert!(
            !mat_path.exists(),
            "frozen script file must be removed on drop"
        );
        assert!(
            !mat_dir.exists(),
            "frozen script dir must be removed on drop"
        );
    }

    #[test]
    fn same_size_preserved_mtime_binary_replacement_is_detected_immediately() {
        let tmp = tempfile::tempdir().expect("tmp");
        let bin = tmp.path().join("fake-interp");
        let v1 = b"#!/bin/sh\necho VERSION_ONE_1111\n";
        let v2 = b"#!/bin/sh\necho VERSION_TWO_2222\n";
        assert_eq!(v1.len(), v2.len());
        fs::write(&bin, v1).expect("write v1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let orig_mtime = fs::metadata(&bin)
            .expect("meta v1")
            .modified()
            .expect("mtime v1");
        let (d1, id1) = hash_interpreter_single_handle(&bin).expect("hash v1");

        // Overwrite with identical-length bytes AND restore exact original mtime.
        fs::write(&bin, v2).expect("write v2");
        fs::OpenOptions::new()
            .write(true)
            .open(&bin)
            .expect("open for mtime")
            .set_modified(orig_mtime)
            .expect("restore original mtime");

        let meta2 = fs::metadata(&bin).expect("meta v2");
        assert_eq!(meta2.len(), id1.len);
        assert_eq!(modified_nanos(&meta2), id1.mtime_ns);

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
        let addr = SocketAddrUnix::new(&sock_path).expect("unix addr");
        bind(&listener, &addr).expect("bind");
        listen(&listener, 1).expect("listen(1)");

        let t0 = Instant::now();
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let err = connect_unix_stream_with_deadline(&sock_path, expired)
            .expect_err("expired deadline must return TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_millis(50));

        // (2) Saturate the unaccepted listen(1) backlog so subsequent connects hit
        // EAGAIN/EINPROGRESS (Linux -> TimedOut) or immediate ECONNREFUSED (macOS/BSD),
        // proving non-blocking connect NEVER hangs and a deadline-bounded retry returns
        // TimedOut promptly.
        let mut held_clients = Vec::new();
        let mut saw_bounded_reject_or_timeout = false;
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
                    assert!(
                        start.elapsed() < Duration::from_millis(150),
                        "backlog connect took too long: {:?}",
                        start.elapsed()
                    );
                    saw_bounded_reject_or_timeout = true;
                    break;
                }
                Err(err) => panic!("unexpected connect error on full backlog: {err}"),
            }
        }
        assert!(
            saw_bounded_reject_or_timeout,
            "expected TimedOut or ConnectionRefused on full-backlog socket (held {})",
            held_clients.len()
        );
        // Simulate caller retry loop against the saturated socket under a 30ms deadline:
        // must always terminate with TimedOut promptly on both Linux and macOS.
        let retry_start = Instant::now();
        let retry_deadline = retry_start + Duration::from_millis(30);
        let retry_err = loop {
            match connect_unix_stream_with_deadline(&sock_path, retry_deadline) {
                Ok(stream) => held_clients.push(stream),
                Err(err) if err.kind() == io::ErrorKind::TimedOut => break err,
                Err(_) => {
                    let rem = retry_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break io::Error::new(
                            io::ErrorKind::TimedOut,
                            "unix connect deadline exceeded",
                        );
                    }
                    std::thread::sleep(rem.min(Duration::from_millis(3)));
                }
            }
        };
        assert_eq!(retry_err.kind(), io::ErrorKind::TimedOut);
        assert!(
            retry_start.elapsed() < Duration::from_millis(150),
            "retry loop over stalled backlog took {:?}",
            retry_start.elapsed()
        );
        drop(held_clients);
        drop(listener);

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
}
