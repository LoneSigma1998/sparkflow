//! Controlled interpreter resolution (no ambient `PATH`), single-handle SHA-256 +
//! file-identity binding, deadline-bounded hashing & Unix connect, held open file
//! handles across spawn (`P1-6`), and private frozen scripts (`#![forbid(unsafe_code)]`).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;
use std::time::{Instant, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::plugins::plugin_exec::WorkflowToml;
use crate::plugins::plugin_integrity::{MAX_SCRIPT_FILE_BYTES, sha256_hex};
use crate::plugins::{InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, PluginError, non_empty};

const MAX_INTERPRETER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FROZEN_DIR_ATTEMPTS: usize = 4;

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

/// Validated controlled interpreter bound to its open read-only file handle
/// (`FILE_SHARE_READ` on Windows, `O_NOFOLLOW` on Unix) so the underlying binary
/// stays pinned across `Command::spawn()` (`P1-6`).
#[derive(Clone, Debug)]
pub(crate) struct ResolvedInterpreter {
    pub(crate) canonical_path: PathBuf,
    pub(crate) sha256: String,
    pub(crate) identity: InterpreterFileIdentity,
    pub(crate) held_handle: Arc<fs::File>,
}

impl ResolvedInterpreter {
    /// Re-verifies the held handle and on-disk canonical path immediately prior to
    /// `Command::spawn()` so any mid-flight swap fails closed (`P1-6`).
    pub(crate) fn verify_before_spawn(&self, deadline: Option<Instant>) -> Result<(), PluginError> {
        check_deadline(deadline)?;
        let held_meta = self.held_handle.metadata()?;
        validate_interpreter_fmeta(&self.canonical_path, &held_meta)?;
        let held_id = InterpreterFileIdentity::from_file(&self.held_handle, &held_meta)?;
        if held_id != self.identity {
            return Err(PluginError::Execution(
                "held interpreter handle identity changed before spawn".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;
            let proc_fd = PathBuf::from(format!("/proc/self/fd/{}", self.held_handle.as_raw_fd()));
            if let Ok(proc_meta) = fs::metadata(&proc_fd)
                && (proc_meta.dev() != self.identity.dev || proc_meta.ino() != self.identity.ino)
            {
                return Err(PluginError::Execution(
                    "interpreter /proc/self/fd identity mismatch before spawn".into(),
                ));
            }
        }

        #[cfg(unix)]
        {
            check_deadline(deadline)?;
            let fresh = open_interpreter_nofollow(&self.canonical_path)?;
            let fresh_meta = fresh.metadata()?;
            validate_interpreter_fmeta(&self.canonical_path, &fresh_meta)?;
            let fresh_id = InterpreterFileIdentity::from_file(&fresh, &fresh_meta)?;
            if fresh_id != self.identity {
                return Err(PluginError::Execution(
                    "interpreter on-disk identity changed before spawn".into(),
                ));
            }
        }

        #[cfg(windows)]
        {
            check_deadline(deadline)?;
            let canon =
                sparkflow_platform_windows::trusted_roots::final_path_by_handle(&self.held_handle)?;
            if !path_eq_ci(&canon, &self.canonical_path) {
                return Err(PluginError::Execution(
                    "held interpreter final path changed before spawn".into(),
                ));
            }
        }

        check_deadline(deadline)?;
        Ok(())
    }
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), PluginError> {
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(PluginError::TimedOut {
            timeout_ms: MAX_SCRIPT_TIMEOUT_MS,
        });
    }
    Ok(())
}

/// Returns `true` if `path` uses a Windows batch extension (`.bat` or `.cmd`),
/// which is unconditionally forbidden (`P0-2`).
pub(crate) fn is_forbidden_batch_script(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

/// Returns `true` if `interp` is a disallowed shell/cmd interpreter name (`P0-2`).
pub(crate) fn is_forbidden_cmd_interpreter(interp: &str) -> bool {
    let lower = interp.trim().to_ascii_lowercase();
    lower == "cmd" || lower == "cmd.exe" || lower.ends_with("\\cmd.exe") || lower.ends_with("/cmd")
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

/// Resolves an allowed interpreter strictly from OS-controlled roots and hashes it
/// from a single no-follow handle while capturing OS file identity and holding
/// the validated handle alive (`P0-2`, `P1-5`, `P1-6`).
pub(crate) fn resolve_controlled_interpreter(
    interpreter: &str,
) -> Result<ResolvedInterpreter, PluginError> {
    resolve_controlled_interpreter_with_deadline(interpreter, None)
}

/// Deadline-bounded variant of [`resolve_controlled_interpreter`]: enforces
/// `deadline` before open and on every 64 KiB read chunk while streaming SHA-256.
pub(crate) fn resolve_controlled_interpreter_with_deadline(
    interpreter: &str,
    deadline: Option<Instant>,
) -> Result<ResolvedInterpreter, PluginError> {
    check_deadline(deadline)?;
    if is_forbidden_cmd_interpreter(interpreter)
        || !matches!(
            interpreter,
            "/bin/sh" | "sh" | "/bin/bash" | "bash" | "python3" | "node" | "pwsh"
        )
    {
        return Err(PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    #[cfg(windows)]
    let (canonical_path, file) = resolve_platform_interpreter(interpreter)?;
    #[cfg(windows)]
    let (sha256, identity, held_handle) =
        hash_open_interpreter_handle_bounded(&canonical_path, file, deadline)?;
    #[cfg(not(windows))]
    let canonical_path = resolve_platform_interpreter(interpreter)?;
    #[cfg(not(windows))]
    let (sha256, identity, held_handle) =
        hash_interpreter_single_handle_bounded(&canonical_path, deadline)?;
    Ok(ResolvedInterpreter {
        canonical_path,
        sha256,
        identity,
        held_handle,
    })
}

#[cfg(unix)]
fn is_under_trusted_root(path: &Path, roots: &[&str]) -> bool {
    let under_root = roots.iter().any(|root| path.starts_with(Path::new(root)));
    #[cfg(target_os = "macos")]
    {
        if under_root {
            return true;
        }
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix("/Applications/"))
            && let Some((bundle, tail)) = rest.split_once('/')
            && bundle.starts_with("Xcode")
            && bundle.ends_with(".app")
            && tail.starts_with("Contents/Developer/")
        {
            return true;
        }
        false
    }
    #[cfg(not(target_os = "macos"))]
    {
        under_root
    }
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
    if matches!(interpreter, "/bin/sh" | "sh") {
        return validate_unix_canonical_exe(Path::new("/bin/sh"), MACOS_SIP_SHELL_DIRS).ok_or_else(
            || {
                PluginError::DisallowedInterpreter(format!(
                    "{interpreter} (not found in SIP-protected macOS directories)"
                ))
            },
        );
    }
    if matches!(interpreter, "/bin/bash" | "bash") {
        return validate_unix_canonical_exe(Path::new("/bin/bash"), MACOS_SIP_SHELL_DIRS)
            .ok_or_else(|| {
                PluginError::DisallowedInterpreter(format!(
                    "{interpreter} (not found in SIP-protected macOS directories)"
                ))
            });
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
    if interpreter == "/bin/bash" {
        return validate_unix_canonical_exe(Path::new("/bin/bash"), UNIX_TRUSTED_ROOTS)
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

#[cfg(any(windows, test))]
pub(super) fn path_eq_ci(a: &Path, b: &Path) -> bool {
    let (mut ca, mut cb) = (a.components(), b.components());
    loop {
        match (ca.next(), cb.next()) {
            (None, None) => return true,
            (Some(x), Some(y))
                if x.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy()) => {}
            _ => return false,
        }
    }
}

#[cfg(any(windows, test))]
pub(super) fn path_starts_with_ci(path: &Path, root: &Path) -> bool {
    let (mut cp, mut cr, mut any) = (path.components(), root.components(), false);
    for rc in &mut cr {
        any = true;
        let Some(pc) = cp.next() else {
            return false;
        };
        if !pc
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&rc.as_os_str().to_string_lossy())
        {
            return false;
        }
    }
    any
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
fn is_non_reparse_windows_dir_chain(
    dir: &Path,
    expected_root: &Path,
    require_privileged_owner: bool,
) -> bool {
    let mut reached_root = false;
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
        if !reached_root
            && require_privileged_owner
            && !sparkflow_platform_windows::trusted_roots::is_privileged_directory(anc)
        {
            return false;
        }
        if path_eq_ci(anc, expected_root) {
            reached_root = true;
        }
    }
    reached_root
}

#[cfg(windows)]
fn validate_windows_candidate(
    path: &Path,
    expected_root: &Path,
    require_privileged_owner: bool,
) -> Option<(PathBuf, fs::File)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_SHARE_READ: u32 = 1;
    if is_windows_apps_alias(path) {
        return None;
    }
    let parent = path.parent()?;
    if !is_non_reparse_windows_dir_chain(parent, expected_root, require_privileged_owner) {
        return None;
    }
    let norm_root = strip_extended_prefix(fs::canonicalize(expected_root).ok()?);
    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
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
    let canon = sparkflow_platform_windows::trusted_roots::final_path_by_handle(&file).ok()?;
    if is_windows_apps_alias(&canon) || !path_starts_with_ci(&canon, &norm_root) {
        return None;
    }
    if require_privileged_owner
        && !sparkflow_platform_windows::trusted_roots::is_privileged_file_handle(&file)
    {
        return None;
    }
    let canon_parent = canon.parent()?;
    if !is_non_reparse_windows_dir_chain(canon_parent, &norm_root, require_privileged_owner) {
        return None;
    }
    Some((canon, file))
}

#[cfg(windows)]
fn trusted_program_files_roots() -> Vec<PathBuf> {
    let is_trusted_pf = |dir: &Path| {
        is_non_reparse_windows_dir(dir)
            && sparkflow_platform_windows::trusted_roots::is_privileged_directory(dir)
    };
    let mut roots: Vec<PathBuf> = sparkflow_platform_windows::trusted_roots::program_files_dirs()
        .into_iter()
        .filter(|dir| is_trusted_pf(dir))
        .collect();
    if roots.is_empty() {
        let fallback = PathBuf::from(r"C:\Program Files");
        if is_trusted_pf(&fallback) {
            roots.push(fallback);
        }
    }
    roots
}

#[cfg(windows)]
fn trusted_windows_system32_dir() -> Option<PathBuf> {
    sparkflow_platform_windows::trusted_roots::system_windows_dir()
        .or_else(|| sparkflow_core_kernel::verified_windows_system_root().ok())
        .map(|w| w.join("System32"))
}

#[cfg(windows)]
fn parse_version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
}

#[cfg(windows)]
fn highest_dir_exe(
    parent: &Path,
    expected_root: &Path,
    sub_rel: &str,
    limit: usize,
    require_privileged: bool,
    mut name_filter: impl FnMut(&str) -> bool,
) -> Option<(PathBuf, fs::File)> {
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(parent)
        .ok()?
        .take(limit)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if !name_filter(&name) || !is_non_reparse_windows_dir(&path) {
                return None;
            }
            if require_privileged
                && !sparkflow_platform_windows::trusted_roots::is_privileged_directory(&path)
            {
                return None;
            }
            Some((parse_version_key(&name), name, path.join(sub_rel)))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates.into_iter().find_map(|(_, _, cand)| {
        validate_windows_candidate(&cand, expected_root, require_privileged)
    })
}

#[cfg(windows)]
fn highest_toolcache_exe(
    toolcache_root: &Path,
    lang_rel: &str,
    sub_rel: &str,
) -> Option<(PathBuf, fs::File)> {
    let lang_root = toolcache_root.join(lang_rel);
    if !is_non_reparse_windows_dir_chain(&lang_root, toolcache_root, true) {
        return None;
    }
    highest_dir_exe(&lang_root, toolcache_root, sub_rel, 128, true, |_| true)
}

#[cfg(windows)]
fn highest_python3_dir_exe(parent: &Path) -> Option<(PathBuf, fs::File)> {
    if !is_non_reparse_windows_dir(parent) {
        return None;
    }
    highest_dir_exe(parent, parent, "python.exe", 256, false, |n| {
        n.to_ascii_lowercase().starts_with("python3")
    })
}

#[cfg(windows)]
fn resolve_platform_interpreter(interpreter: &str) -> Result<(PathBuf, fs::File), PluginError> {
    let not_found = || {
        PluginError::DisallowedInterpreter(format!(
            "{interpreter} (not found in controlled Windows directories)"
        ))
    };
    let pf_roots = trusted_program_files_roots();
    match interpreter {
        "pwsh" => {
            for root in &pf_roots {
                if let Some(hit) =
                    validate_windows_candidate(&root.join(r"PowerShell\7\pwsh.exe"), root, false)
                {
                    return Ok(hit);
                }
            }
            let sys32 = trusted_windows_system32_dir().ok_or_else(not_found)?;
            let path = sys32.join(r"WindowsPowerShell\v1.0\powershell.exe");
            sparkflow_core_kernel::validate_windows_system_executable(&path)
                .map_err(|_| not_found())?;
            validate_windows_candidate(&path, &sys32, false).ok_or_else(not_found)
        }
        "/bin/sh" | "sh" | "/bin/bash" | "bash" => {
            let rels: &[&str] = if matches!(interpreter, "/bin/bash" | "bash") {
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
                let git_root = root.join("Git");
                if !is_non_reparse_windows_dir(&git_root)
                    || !sparkflow_platform_windows::trusted_roots::is_privileged_directory(
                        &git_root,
                    )
                {
                    continue;
                }
                for rel in rels {
                    if let Some(hit) = validate_windows_candidate(&root.join(rel), root, true) {
                        return Ok(hit);
                    }
                }
            }
            Err(not_found())
        }
        "python3" => {
            for root in &pf_roots {
                if let Some(hit) = highest_python3_dir_exe(root) {
                    return Ok(hit);
                }
            }
            highest_toolcache_exe(
                Path::new(r"C:\hostedtoolcache"),
                r"windows\Python",
                r"x64\python.exe",
            )
            .ok_or_else(not_found)
        }
        "node" => {
            for root in &pf_roots {
                if let Some(hit) =
                    validate_windows_candidate(&root.join(r"nodejs\node.exe"), root, false)
                {
                    return Ok(hit);
                }
            }
            highest_toolcache_exe(
                Path::new(r"C:\hostedtoolcache"),
                r"windows\node",
                r"x64\node.exe",
            )
            .ok_or_else(not_found)
        }
        _ => Err(PluginError::DisallowedInterpreter(interpreter.to_owned())),
    }
}

pub(super) fn modified_nanos(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

#[cfg_attr(all(windows, not(test)), allow(dead_code))]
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
        opts.share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn validate_interpreter_fmeta(path: &Path, fmeta: &fs::Metadata) -> Result<(), PluginError> {
    let err = |msg: &str| PluginError::Execution(format!("interpreter `{}` {msg}", path.display()));
    if fmeta.file_type().is_symlink() || !fmeta.is_file() {
        return Err(err("is not a regular non-symlink file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (fmeta.permissions().mode() & 0o111) == 0 {
            return Err(err("is not executable"));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || fmeta.len() == 0 {
            return Err(err("is a reparse point or empty file"));
        }
    }
    Ok(())
}

/// Opens `canonical_path` once with no-follow flags and streams full SHA-256 + identity.
#[cfg(test)]
pub(crate) fn hash_interpreter_single_handle(
    canonical_path: &Path,
) -> Result<(String, InterpreterFileIdentity), PluginError> {
    let (sha, id, _) = hash_interpreter_single_handle_bounded(canonical_path, None)?;
    Ok((sha, id))
}

#[cfg_attr(all(windows, not(test)), allow(dead_code))]
pub(crate) fn hash_interpreter_single_handle_bounded(
    canonical_path: &Path,
    deadline: Option<Instant>,
) -> Result<(String, InterpreterFileIdentity, Arc<fs::File>), PluginError> {
    check_deadline(deadline)?;
    let file = open_interpreter_nofollow(canonical_path)?;
    hash_open_interpreter_handle_bounded(canonical_path, file, deadline)
}

fn hash_open_interpreter_handle_bounded(
    canonical_path: &Path,
    mut file: fs::File,
    deadline: Option<Instant>,
) -> Result<(String, InterpreterFileIdentity, Arc<fs::File>), PluginError> {
    check_deadline(deadline)?;
    let fmeta = file.metadata()?;
    validate_interpreter_fmeta(canonical_path, &fmeta)?;
    let err = |msg: String| {
        PluginError::Execution(format!("interpreter `{}` {msg}", canonical_path.display()))
    };
    let expected_len = fmeta.len();
    if expected_len > MAX_INTERPRETER_BYTES {
        return Err(err(format!("exceeds {MAX_INTERPRETER_BYTES} bytes")));
    }
    let identity = InterpreterFileIdentity::from_file(&file, &fmeta)?;
    let (mut hasher, mut buf, mut total_read) = (Sha256::new(), [0u8; 64 * 1024], 0u64);
    loop {
        check_deadline(deadline)?;
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PluginError::Io(e)),
        };
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_INTERPRETER_BYTES {
            return Err(err(format!(
                "grew past {MAX_INTERPRETER_BYTES} bytes while hashing"
            )));
        }
        hasher.update(&buf[..n]);
    }
    check_deadline(deadline)?;
    if total_read != expected_len {
        return Err(err(format!(
            "length changed while hashing ({total_read} != {expected_len})"
        )));
    }
    let mut digest = String::with_capacity(7 + 64);
    digest.push_str("sha256:");
    for b in hasher.finalize() {
        let _ = write!(&mut digest, "{b:02x}");
    }
    Ok((digest, identity, Arc::new(file)))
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

/// Validates and extracts a safe single filename preserving extension (e.g. `run.py`, `run.sh`),
/// rejecting Windows batch scripts (`.bat` / `.cmd`) fail-closed (`P0-2`).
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
    let candidate = Path::new(raw);
    let mut comps = candidate.components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(PluginError::UnsafePath(script_path.display().to_string()));
    }
    if is_forbidden_batch_script(candidate) {
        return Err(PluginError::DisallowedInterpreter(format!(
            "batch script `{raw}` is forbidden"
        )));
    }
    Ok(raw.to_owned())
}

fn random_hex_16() -> io::Result<String> {
    let mut buf = [0_u8; 16];
    getrandom::fill(&mut buf).map_err(|e| io::Error::other(format!("CSPRNG error: {e}")))?;
    Ok(hex::encode(buf))
}

/// Ephemeral private (`0o700` dir, `0o600` file on Unix) copy of a plugin's scan-time
/// frozen script bytes, automatically deleted when dropped after child exit.
pub(crate) struct FrozenScriptFile {
    dir: PathBuf,
    filename: String,
    script_path: PathBuf,
    sha256_hex: String,
    #[cfg(unix)]
    dir_dev_ino: (u64, u64),
    #[cfg(unix)]
    unix_dev_ino: (u64, u64),
    #[cfg(windows)]
    windows_identity: (u32, u64),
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

        let raw_base = std::env::temp_dir();
        let base = fs::canonicalize(&raw_base).unwrap_or(raw_base);
        let (mut last_err, mut dir) = (None, None);
        for _ in 0..MAX_FROZEN_DIR_ATTEMPTS {
            let tag = format!("sf-sc-{}", random_hex_16()?);
            let cand = base.join(tag);
            match create_private_dir(&cand) {
                Ok(()) => {
                    dir = Some(cand);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
                Err(e) => return Err(PluginError::Io(e)),
            }
        }
        let dir = dir.ok_or_else(|| {
            PluginError::Io(last_err.unwrap_or_else(|| io::Error::other("frozen script dir")))
        })?;
        #[cfg(unix)]
        let dir_dev_ino = verify_private_frozen_dir(&dir)?;
        let script_path = dir.join(&filename);
        let file = match write_private_file(&script_path, bytes) {
            Ok(file) => file,
            Err(err) => {
                remove_frozen_script_dir(
                    &dir,
                    &filename,
                    #[cfg(unix)]
                    dir_dev_ino,
                );
                return Err(PluginError::Io(err));
            }
        };
        #[cfg(unix)]
        let unix_dev_ino = {
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata()?;
            (meta.dev(), meta.ino())
        };
        #[cfg(windows)]
        let windows_identity =
            sparkflow_platform_windows::trusted_roots::file_identity_by_handle(&file)?;
        drop(file);
        Ok(Self {
            dir,
            filename,
            script_path,
            sha256_hex: frozen_digest,
            #[cfg(unix)]
            dir_dev_ino,
            #[cfg(unix)]
            unix_dev_ino,
            #[cfg(windows)]
            windows_identity,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.script_path
    }

    pub(crate) fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    #[cfg(unix)]
    pub(crate) fn unix_dev_ino(&self) -> (u64, u64) {
        self.unix_dev_ino
    }

    #[cfg(windows)]
    pub(crate) fn windows_file_identity(&self) -> (u32, u64) {
        self.windows_identity
    }
}

impl Drop for FrozenScriptFile {
    fn drop(&mut self) {
        remove_frozen_script_dir(
            &self.dir,
            &self.filename,
            #[cfg(unix)]
            self.dir_dev_ino,
        );
    }
}

#[cfg(unix)]
fn verify_private_frozen_dir(dir: &Path) -> io::Result<(u64, u64)> {
    use rustix::fs::{CWD, Mode, OFlags, fchmod, fstat, openat};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dirfd = openat(CWD, dir, flags, Mode::empty()).map_err(io::Error::from)?;
    let mut st = fstat(&dirfd).map_err(io::Error::from)?;
    if (st.st_mode & 0o777) != 0o700 {
        fchmod(&dirfd, Mode::from_raw_mode(0o700)).map_err(io::Error::from)?;
        st = fstat(&dirfd).map_err(io::Error::from)?;
        if (st.st_mode & 0o777) != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frozen script dir mode verification failed",
            ));
        }
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino as u64))
}

#[cfg(unix)]
fn remove_frozen_script_dir(dir: &Path, filename: &str, expected_dev_ino: (u64, u64)) {
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, openat, unlinkat};
    use std::os::unix::fs::MetadataExt;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(dirfd) = openat(CWD, dir, flags, Mode::empty()) else {
        return;
    };
    let Ok(st) = fstat(&dirfd) else {
        return;
    };
    #[allow(clippy::unnecessary_cast)]
    if (st.st_dev as u64, st.st_ino as u64) != expected_dev_ino {
        return;
    }
    let _ = unlinkat(&dirfd, filename, AtFlags::empty());
    drop(dirfd);
    if fs::symlink_metadata(dir).is_ok_and(|m| {
        !m.file_type().is_symlink() && m.is_dir() && (m.dev(), m.ino()) == expected_dev_ino
    }) {
        let _ = fs::remove_dir(dir);
    }
}

#[cfg(not(unix))]
fn is_non_reparse_dir_non_unix(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        is_non_reparse_windows_dir(dir)
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    }
}

#[cfg(not(unix))]
fn is_non_reparse_file_non_unix(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        fs::symlink_metadata(path).is_ok_and(|m| {
            !m.file_type().is_symlink()
                && m.is_file()
                && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        })
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    }
}

#[cfg(not(unix))]
fn remove_frozen_script_dir(dir: &Path, filename: &str) {
    if !is_non_reparse_dir_non_unix(dir) {
        return;
    }
    let script_path = dir.join(filename);
    if is_non_reparse_file_non_unix(&script_path) {
        let _ = fs::remove_file(&script_path);
    }
    if is_non_reparse_dir_non_unix(dir) {
        let _ = fs::remove_dir(dir);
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

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<fs::File> {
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
    Ok(file)
}

#[cfg(test)]
#[path = "plugin_interpreter_tests.rs"]
mod tests;
