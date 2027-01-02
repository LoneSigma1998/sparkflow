//! Safe on-demand cold-path launcher and embedded control-plane host for `sparkflow-studio`.
//!
//! Strictly obeys `bar-hot-path-pure`: `sparkflow-bar` never links `sparkflow-studio`
//! as a Cargo dependency and never passes session tokens through command-line arguments.
//! On Unix, every on-demand launch binds a per-session `ControlPlaneServer` inside a
//! private `0o700` runtime directory, authenticates `sparkflow-studio` with a 32-byte
//! cryptographic one-time session token passed exclusively via [`STUDIO_TOKEN_ENV`],
//! and shuts down the listener and deletes its socket immediately when Studio exits.

#[path = "studio_async.rs"]
mod studio_async;

pub use studio_async::spawn_studio_on_demand_async;

use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

#[cfg(any(unix, windows))]
use sparkflow_core_control_plane::{ControlPlaneError, ControlPlaneServer, ControlPlaneService};
use sparkflow_core_protocol::SessionToken;

/// Environment variable consumed by `sparkflow-studio` for its one-time session token.
pub const STUDIO_TOKEN_ENV: &str = "SPARKFLOW_STUDIO_TOKEN";
const STUDIO_BINARY_NAME: &str = "sparkflow-studio";
#[cfg(unix)]
const STUDIO_RUNTIME_DIR_NAME: &str = "run";
const STUDIO_ASSETS_SIBLING_DIR: &str = "studio-web";
const STUDIO_ASSETS_MAX_ANCESTORS: usize = 6;

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Handle to an active on-demand `sparkflow-studio` cold-path session.
///
/// Dropping this handle detaches it: the background watchdog thread continues waiting
/// for the `sparkflow-studio` child process to exit, then shuts down the embedded
/// control-plane server and cleans up the per-session socket file.
#[derive(Debug)]
pub struct StudioSessionHandle {
    socket_path: PathBuf,
    child_id: u32,
    running: Arc<AtomicBool>,
    watchdog: Option<JoinHandle<()>>,
}

impl StudioSessionHandle {
    /// Launches `sparkflow-studio` from `bin_dir` backed by an on-demand embedded
    /// control-plane server (on Unix), returning `Ok(None)` if the sibling binary is
    /// absent or is a symlink.
    pub fn launch(bin_dir: &Path, data_dir: &Path) -> io::Result<Option<Self>> {
        spawn_studio_with_watchdog_spawner(
            bin_dir,
            data_dir,
            Arc::new(AtomicBool::new(true)),
            default_watchdog_spawner,
        )
    }

    /// Returns the per-session IPC endpoint path bound for this Studio instance.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the OS process ID of the launched `sparkflow-studio` process.
    #[must_use]
    pub fn child_id(&self) -> u32 {
        self.child_id
    }

    /// Returns `true` until Studio exits and all session resources have been cleaned up.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Waits for `sparkflow-studio` to exit and for the embedded control-plane server
    /// and temporary socket file to be fully cleaned up.
    pub fn wait(&mut self) -> io::Result<()> {
        if let Some(watchdog) = self.watchdog.take() {
            watchdog
                .join()
                .map_err(|_| io::Error::other("studio watchdog thread panicked"))?;
        }
        Ok(())
    }

    /// Reaps the exited `sparkflow-studio` watchdog thread and releases all session resources.
    pub fn finish_reap(mut self) {
        let _ = self.wait();
    }
}

/// Launches `sparkflow-studio` on demand and returns its live [`StudioSessionHandle`] so
/// the async launcher can persist it and prevent duplicate concurrent Studio processes.
pub(crate) fn launch_studio_on_demand(data_dir: &Path) -> io::Result<Option<StudioSessionHandle>> {
    let Some(bin_dir) = current_exe_dir() else {
        eprintln!(
            "sparkflow-bar: unable to determine executable directory; skipping sparkflow-studio launch"
        );
        return Ok(None);
    };
    StudioSessionHandle::launch(&bin_dir, data_dir)
}

/// Launches `sparkflow-studio` on demand if the sibling binary exists alongside the
/// current executable.
///
/// Returns `Ok(true)` if the independent Studio process was spawned, or `Ok(false)` if
/// the sibling binary is absent (logged cleanly without panicking).
pub fn spawn_studio_on_demand(data_dir: &Path) -> io::Result<bool> {
    Ok(launch_studio_on_demand(data_dir)?.is_some())
}

/// Launches `sparkflow-studio` from an explicit binary directory.
///
/// Security invariants:
/// - Only launches a non-symlink regular file named `sparkflow-studio` (or `.exe` on Windows)
///   inside `bin_dir`.
/// - On Unix, binds a real `ControlPlaneServer` inside a private `0o700` runtime
///   directory under `data_dir` and tears it down automatically when Studio exits.
/// - Passes the per-launch 32-byte hex session token exclusively via [`STUDIO_TOKEN_ENV`],
///   never via process `argv`.
pub fn spawn_studio_from_dir(bin_dir: &Path, data_dir: &Path) -> io::Result<bool> {
    Ok(StudioSessionHandle::launch(bin_dir, data_dir)?.is_some())
}

type WatchdogTask = Box<dyn FnOnce() + Send + 'static>;

fn default_watchdog_spawner(name: String, task: WatchdogTask) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name).spawn(task)
}

fn spawn_watchdog_thread<F, C>(
    thread_name: String,
    mut child: Child,
    cleanup_state: C,
    running: Arc<AtomicBool>,
    cleanup: fn(C),
    spawner: F,
) -> io::Result<JoinHandle<()>>
where
    C: Send + 'static,
    F: FnOnce(String, WatchdogTask) -> io::Result<JoinHandle<()>>,
{
    let (handoff_tx, handoff_rx) = mpsc::sync_channel::<(Child, C)>(1);
    let watchdog_running = Arc::clone(&running);

    let spawn_result = spawner(
        thread_name,
        Box::new(move || {
            if let Ok((mut child, cleanup_state)) = handoff_rx.recv() {
                let _ = child.wait();
                cleanup(cleanup_state);
            }
            watchdog_running.store(false, Ordering::Release);
        }),
    );

    let handle = match spawn_result {
        Ok(handle) => handle,
        Err(error) => {
            terminate_and_reap_child(&mut child);
            cleanup(cleanup_state);
            running.store(false, Ordering::Release);
            return Err(error);
        }
    };

    match handoff_tx.send((child, cleanup_state)) {
        Ok(()) => Ok(handle),
        Err(mpsc::SendError((mut child, cleanup_state))) => {
            terminate_and_reap_child(&mut child);
            cleanup(cleanup_state);
            running.store(false, Ordering::Release);
            let _ = handle.join();
            Err(io::Error::other(
                "studio watchdog thread exited before receiving child handle",
            ))
        }
    }
}

fn spawn_studio_with_watchdog_spawner<F>(
    bin_dir: &Path,
    data_dir: &Path,
    running: Arc<AtomicBool>,
    watchdog_spawner: F,
) -> io::Result<Option<StudioSessionHandle>>
where
    F: FnOnce(String, WatchdogTask) -> io::Result<JoinHandle<()>>,
{
    let Some(binary) = find_sibling_studio_binary(bin_dir) else {
        eprintln!(
            "sparkflow-bar: sparkflow-studio binary not found in {}; skipping on-demand launch",
            bin_dir.display()
        );
        return Ok(None);
    };
    #[cfg(any(unix, windows))]
    {
        spawn_ipc_session(&binary, bin_dir, data_dir, running, watchdog_spawner).map(Some)
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        spawn_non_unix_session(&binary, bin_dir, data_dir, running, watchdog_spawner).map(Some)
    }
}

#[cfg(any(unix, windows))]
fn new_control_plane_service() -> io::Result<Arc<ControlPlaneService>> {
    ControlPlaneService::new().map(Arc::new).map_err(|error| {
        io::Error::other(format!(
            "failed to initialize studio control-plane service: {error}"
        ))
    })
}

#[cfg(any(unix, windows))]
fn prepare_ipc_endpoint(data_dir: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    {
        Ok(prepare_runtime_dir(data_dir)?.join(next_session_socket_name()))
    }
    #[cfg(windows)]
    {
        let _ = data_dir;
        Ok(PathBuf::from(next_windows_pipe_name()))
    }
}

#[cfg(any(unix, windows))]
struct IpcWatchdogCleanup {
    shutdown: Arc<AtomicBool>,
    server: Arc<ControlPlaneServer>,
    #[cfg(unix)]
    socket_path: PathBuf,
    server_thread: JoinHandle<()>,
}

#[cfg(any(unix, windows))]
fn shutdown_ipc_control_plane(state: IpcWatchdogCleanup) {
    state.shutdown.store(true, Ordering::Release);
    state.server.stop();
    let _ = state.server_thread.join();
    drop(state.server);
    #[cfg(unix)]
    cleanup_socket_file(&state.socket_path);
}

#[cfg(any(unix, windows))]
fn spawn_ipc_session<F>(
    binary: &Path,
    bin_dir: &Path,
    data_dir: &Path,
    running: Arc<AtomicBool>,
    watchdog_spawner: F,
) -> io::Result<StudioSessionHandle>
where
    F: FnOnce(String, WatchdogTask) -> io::Result<JoinHandle<()>>,
{
    let endpoint_path = prepare_ipc_endpoint(data_dir)?;
    let (token_hex, session_token) = generate_session_token()?;
    let service = new_control_plane_service()?;
    let server = Arc::new(
        ControlPlaneServer::with_service(&endpoint_path, session_token, service)
            .map_err(control_plane_error_to_io)?,
    );

    let mut child = match spawn_studio_process(binary, bin_dir, data_dir, &endpoint_path, token_hex)
    {
        Ok(child) => child,
        Err(error) => {
            server.stop();
            drop(server);
            #[cfg(unix)]
            cleanup_socket_file(&endpoint_path);
            running.store(false, Ordering::Release);
            return Err(error);
        }
    };
    let child_id = child.id();
    let shutdown = Arc::new(AtomicBool::new(false));
    running.store(true, Ordering::Release);

    let server_for_thread = Arc::clone(&server);
    let server_shutdown = Arc::clone(&shutdown);
    let server_thread = match thread::Builder::new()
        .name(format!("sparkflow-studio-cp-{child_id}"))
        .spawn(move || run_control_plane_server_shared(&server_for_thread, &server_shutdown))
    {
        Ok(handle) => handle,
        Err(error) => {
            terminate_and_reap_child(&mut child);
            server.stop();
            drop(server);
            #[cfg(unix)]
            cleanup_socket_file(&endpoint_path);
            running.store(false, Ordering::Release);
            return Err(error);
        }
    };

    let watchdog_cleanup = IpcWatchdogCleanup {
        shutdown,
        server,
        #[cfg(unix)]
        socket_path: endpoint_path.clone(),
        server_thread,
    };
    let watchdog = spawn_watchdog_thread(
        format!("sparkflow-studio-wd-{child_id}"),
        child,
        watchdog_cleanup,
        Arc::clone(&running),
        shutdown_ipc_control_plane,
        watchdog_spawner,
    )?;

    Ok(StudioSessionHandle {
        socket_path: endpoint_path,
        child_id,
        running,
        watchdog: Some(watchdog),
    })
}

#[cfg(all(not(unix), not(windows)))]
fn spawn_non_unix_session<F>(
    binary: &Path,
    bin_dir: &Path,
    data_dir: &Path,
    running: Arc<AtomicBool>,
    watchdog_spawner: F,
) -> io::Result<StudioSessionHandle>
where
    F: FnOnce(String, WatchdogTask) -> io::Result<JoinHandle<()>>,
{
    let socket_path = data_dir.join(next_session_socket_name());
    let (token_hex, _session_token) = generate_session_token()?;
    let child = spawn_studio_process(binary, bin_dir, data_dir, &socket_path, token_hex)?;
    let child_id = child.id();
    running.store(true, Ordering::Release);
    let watchdog = spawn_watchdog_thread(
        format!("sparkflow-studio-wd-{child_id}"),
        child,
        (),
        Arc::clone(&running),
        |()| {},
        watchdog_spawner,
    )?;
    Ok(StudioSessionHandle {
        socket_path,
        child_id,
        running,
        watchdog: Some(watchdog),
    })
}

fn spawn_studio_process(
    binary: &Path,
    bin_dir: &Path,
    data_dir: &Path,
    socket_path: &Path,
    token_hex: String,
) -> io::Result<Child> {
    let mut command = Command::new(binary);
    command
        .arg("--socket")
        .arg(socket_path)
        .arg("--token-env")
        .arg(STUDIO_TOKEN_ENV);
    if let Some(assets_dir) = detect_studio_assets_dir(bin_dir) {
        command.arg("--assets-dir").arg(assets_dir);
    }
    command
        .env(STUDIO_TOKEN_ENV, &token_hex)
        .env("SPARKFLOW_DATA_DIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let spawn_result = command.spawn();
    drop(command);
    token_hex.into_bytes().fill(0);
    spawn_result
}

fn terminate_and_reap_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(any(unix, windows))]
fn run_control_plane_server_shared(server: &ControlPlaneServer, shutdown: &AtomicBool) {
    while !shutdown.load(Ordering::Acquire) {
        let result = server.serve_once();
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        match result {
            Ok(())
            | Err(
                ControlPlaneError::TruncatedLength
                | ControlPlaneError::TruncatedFrame { .. }
                | ControlPlaneError::FrameTooLarge { .. }
                | ControlPlaneError::FrameTimeout
                | ControlPlaneError::Decode(_)
                | ControlPlaneError::HandshakeRejected(_)
                | ControlPlaneError::Authentication
                | ControlPlaneError::UnsafeSocketPath
                | ControlPlaneError::Service(_),
            ) => {}
            Err(ControlPlaneError::Io(ref error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                ) => {}
            Err(error) => {
                eprintln!("sparkflow-bar: studio control-plane server stopped: {error}");
                break;
            }
        }
    }
}

#[cfg(unix)]
fn cleanup_socket_file(socket_path: &Path) {
    if let Ok(metadata) = fs::symlink_metadata(socket_path)
        && !metadata.file_type().is_symlink()
        && metadata.file_type().is_socket()
    {
        let _ = fs::remove_file(socket_path);
    }
}

#[cfg(unix)]
fn prepare_runtime_dir(data_dir: &Path) -> io::Result<PathBuf> {
    match fs::symlink_metadata(data_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "studio data directory must be a non-symlink directory",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(data_dir)?;
        }
        Err(error) => return Err(error),
    }

    let runtime_dir = data_dir.join(STUDIO_RUNTIME_DIR_NAME);
    match fs::DirBuilder::new().mode(0o700).create(&runtime_dir) {
        Ok(()) => {
            fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }

    let metadata = fs::symlink_metadata(&runtime_dir)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "studio runtime directory must be a non-symlink directory",
        ));
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "studio runtime directory must have strict 0700 permissions",
        ));
    }
    Ok(runtime_dir)
}

#[cfg(any(unix, windows))]
fn control_plane_error_to_io(error: ControlPlaneError) -> io::Error {
    match error {
        ControlPlaneError::Io(io_err) => io_err,
        ControlPlaneError::UnsafeSocketPath => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe studio control-plane socket path",
        ),
        other => io::Error::other(format!("studio control-plane server error: {other}")),
    }
}

#[cfg(not(windows))]
fn next_session_socket_name() -> String {
    let pid = std::process::id();
    let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("studio-{pid}-{seq}.sock")
}

#[cfg(windows)]
fn next_windows_pipe_name() -> String {
    let pid = std::process::id();
    let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(r"\\.\pipe\sparkflow-studio-{pid}-{seq}")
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

fn detect_studio_assets_dir(bin_dir: &Path) -> Option<PathBuf> {
    let sibling = bin_dir.join(STUDIO_ASSETS_SIBLING_DIR);
    if is_valid_assets_dir(&sibling) {
        return Some(sibling);
    }
    for ancestor in bin_dir.ancestors().take(STUDIO_ASSETS_MAX_ANCESTORS) {
        let workspace_dist = ancestor
            .join("apps")
            .join("sparkflow-studio")
            .join("web")
            .join("dist");
        if is_valid_assets_dir(&workspace_dist) {
            return Some(workspace_dist);
        }
    }
    None
}

fn is_valid_assets_dir(dir: &Path) -> bool {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return false;
    }
    let index = dir.join("index.html");
    let Ok(index_meta) = fs::symlink_metadata(&index) else {
        return false;
    };
    !index_meta.file_type().is_symlink() && index_meta.is_file()
}

fn generate_session_token() -> io::Result<(String, SessionToken)> {
    SessionToken::generate()
        .map_err(|error| io::Error::other(format!("failed to generate session token: {error}")))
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
        let (token_a, _) = generate_session_token().expect("token a");
        let (token_b, _) = generate_session_token().expect("token b");
        assert_eq!(token_a.len(), 64);
        assert!(
            token_a
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_ne!(token_a, token_b);
    }

    #[test]
    fn detects_valid_assets_dir_for_sibling_and_workspace_dist() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin_dir = tmp.path().join("target").join("debug");
        fs::create_dir_all(&bin_dir).expect("create bin_dir");
        assert!(detect_studio_assets_dir(&bin_dir).is_none());

        let dist_dir = tmp
            .path()
            .join("apps")
            .join("sparkflow-studio")
            .join("web")
            .join("dist");
        fs::create_dir_all(&dist_dir).expect("create dist dir");
        // Missing index.html must not be selected.
        assert!(detect_studio_assets_dir(&bin_dir).is_none());

        fs::write(dist_dir.join("index.html"), b"<!doctype html>").expect("write dist index");
        assert_eq!(detect_studio_assets_dir(&bin_dir), Some(dist_dir));

        let sibling_web = bin_dir.join(STUDIO_ASSETS_SIBLING_DIR);
        fs::create_dir_all(&sibling_web).expect("create sibling web");
        fs::write(sibling_web.join("index.html"), b"<!doctype html>").expect("write sibling index");
        assert_eq!(detect_studio_assets_dir(&bin_dir), Some(sibling_web));
    }

    #[cfg(unix)]
    fn decode_hex_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64, "expected 64 hex chars");
        let mut out = [0_u8; 32];
        let bytes = hex.as_bytes();
        for i in 0..32 {
            let hi = (bytes[i * 2] as char).to_digit(16).expect("hex hi") as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).expect("hex lo") as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[cfg(unix)]
    fn write_executable(path: &Path, body: &str) {
        fs::write(path, body).expect("write script");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod script");
    }

    #[cfg(unix)]
    fn wait_for_file(path: &Path, timeout: std::time::Duration) -> String {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline && !path.exists() {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        fs::read_to_string(path).expect("captured file should exist")
    }

    #[cfg(unix)]
    #[test]
    fn symlink_studio_binary_and_symlink_assets_are_rejected() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let real_bin = tmp.path().join("real-studio");
        write_executable(&real_bin, "#!/bin/sh\nexit 0\n");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        symlink(&real_bin, bin_dir.join(STUDIO_BINARY_NAME)).expect("symlink binary");
        assert!(
            !spawn_studio_from_dir(&bin_dir, &tmp.path().join("data")).expect("graceful reject")
        );

        let real_assets = tmp.path().join("real-web");
        fs::create_dir_all(&real_assets).expect("real web");
        fs::write(real_assets.join("index.html"), b"<main/>").expect("index");
        symlink(&real_assets, bin_dir.join(STUDIO_ASSETS_SIBLING_DIR)).expect("symlink web");
        assert!(detect_studio_assets_dir(&bin_dir).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn spawns_sibling_binary_with_token_in_env_not_argv() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("captured.txt");
        let capture_tmp = tmp.path().join("captured.tmp");
        let assets_dir = tmp.path().join(STUDIO_ASSETS_SIBLING_DIR);
        fs::create_dir_all(&assets_dir).expect("assets dir");
        fs::write(assets_dir.join("index.html"), b"<!doctype html>").expect("index.html");

        let script = tmp.path().join(STUDIO_BINARY_NAME);
        let body = format!(
            "#!/bin/sh\nprintf 'ARGS=%s\\nTOKEN=%s\\nDATA=%s\\n' \"$*\" \"${{{STUDIO_TOKEN_ENV}:-}}\" \"${{SPARKFLOW_DATA_DIR:-}}\" > \"{}\"\nmv \"{}\" \"{}\"\n",
            capture_tmp.display(),
            capture_tmp.display(),
            capture.display()
        );
        write_executable(&script, &body);

        let data_dir = tmp.path().join("data");
        let mut handle = StudioSessionHandle::launch(tmp.path(), &data_dir)
            .expect("spawn fake studio")
            .expect("studio handle");

        let content = wait_for_file(&capture, std::time::Duration::from_secs(3));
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
            !args_line.contains(token_line),
            "session token secret must never appear in argv: {args_line}"
        );
        assert!(
            args_line
                .split_whitespace()
                .all(|arg| arg != "--token" && !arg.starts_with("--token=")),
            "--token flag must never appear in argv: {args_line}"
        );
        assert!(args_line.contains("--socket"));
        assert!(args_line.contains("--token-env"));
        assert!(args_line.contains(STUDIO_TOKEN_ENV));
        assert!(args_line.contains("--assets-dir"));

        handle.wait().expect("watchdog should complete");
        assert!(!handle.is_running());
        assert!(
            !handle.socket_path().exists(),
            "temporary socket should be cleaned up after quick child exit"
        );
    }

    #[cfg(unix)]
    #[test]
    fn embedded_control_plane_handshakes_rejects_bad_token_and_cleans_up_on_exit() {
        use serde_json::json;
        use sparkflow_core_control_plane::ControlPlaneClient;

        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("captured.txt");
        let capture_tmp = tmp.path().join("captured.tmp");
        let release = tmp.path().join("release.flag");
        let script = tmp.path().join(STUDIO_BINARY_NAME);
        let body = format!(
            "#!/bin/sh\nprintf 'ARGS=%s\\nTOKEN=%s\\n' \"$*\" \"${{{STUDIO_TOKEN_ENV}:-}}\" > \"{}\"\nmv \"{}\" \"{}\"\ni=0\nwhile [ ! -f \"{}\" ] && [ \"$i\" -lt 250 ]; do\n  sleep 0.02\n  i=$((i + 1))\ndone\n",
            capture_tmp.display(),
            capture_tmp.display(),
            capture.display(),
            release.display(),
        );
        write_executable(&script, &body);

        let data_dir = tmp.path().join("data");
        let mut handle = StudioSessionHandle::launch(tmp.path(), &data_dir)
            .expect("launch studio session")
            .expect("session handle");
        assert!(handle.is_running());
        assert!(handle.child_id() > 0);

        let content = wait_for_file(&capture, std::time::Duration::from_secs(3));
        let token_hex = content
            .lines()
            .find_map(|line| line.strip_prefix("TOKEN="))
            .expect("captured token");
        let token_bytes = decode_hex_32(token_hex);

        // Verify strict 0o700 private runtime directory and 0o600 UDS socket permissions.
        let runtime_dir = handle.socket_path().parent().expect("runtime dir");
        let dir_meta = fs::symlink_metadata(runtime_dir).expect("runtime dir metadata");
        assert!(!dir_meta.file_type().is_symlink() && dir_meta.is_dir());
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

        let sock_meta = fs::symlink_metadata(handle.socket_path()).expect("socket metadata");
        assert!(!sock_meta.file_type().is_symlink() && sock_meta.file_type().is_socket());
        assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);

        // Wrong token must be rejected without consuming the valid one-time token.
        let wrong_err = ControlPlaneClient::connect(handle.socket_path(), [0xff_u8; 32])
            .err()
            .expect("wrong token must fail handshake");
        assert!(
            matches!(wrong_err, ControlPlaneError::HandshakeRejected(_)),
            "expected HandshakeRejected, got: {wrong_err:?}"
        );

        // Valid one-time token completes real Protobuf handshake and serves RPCs.
        let mut client = ControlPlaneClient::connect(handle.socket_path(), token_bytes)
            .expect("valid one-time token should authenticate");
        let rotated_session = client.session_id().to_vec();
        assert_eq!(rotated_session.len(), 32);

        let workflows = client
            .call("req-1", "workflow.list", json!({}))
            .expect("workflow.list RPC");
        assert_eq!(workflows.status_code, 200);
        let audit = client
            .call("req-2", "audit.verify_chain", json!({}))
            .expect("audit.verify_chain RPC");
        assert_eq!(audit.status_code, 200);
        drop(client);

        // Replaying the consumed one-time launch token must be rejected.
        let replay_err = ControlPlaneClient::connect(handle.socket_path(), token_bytes)
            .err()
            .expect("one-time token replay must fail");
        assert!(matches!(
            replay_err,
            ControlPlaneError::HandshakeRejected(_)
        ));

        // Reconnecting with the rotated session token must succeed and handle studio.close.
        let mut reconnected = ControlPlaneClient::connect(handle.socket_path(), rotated_session)
            .expect("session rotation reconnect");
        let closed = reconnected
            .call("req-3", "studio.close", json!({}))
            .expect("studio.close RPC");
        assert_eq!(closed.status_code, 200);
        drop(reconnected);

        // Release child process and verify automatic server shutdown and socket cleanup.
        fs::write(&release, b"exit").expect("write release marker");
        handle.wait().expect("watchdog wait");
        assert!(!handle.is_running());
        assert!(
            fs::symlink_metadata(handle.socket_path()).is_err(),
            "socket file must be removed after studio exit: {}",
            handle.socket_path().display()
        );
        assert!(
            ControlPlaneClient::connect(handle.socket_path(), [0_u8; 32]).is_err(),
            "control-plane listener must no longer accept connections"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_insecure_runtime_directory_permissions_and_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let script = tmp.path().join(STUDIO_BINARY_NAME);
        write_executable(&script, "#!/bin/sh\nexit 0\n");

        // Case 1: existing runtime dir with loose 0o755 permissions must fail closed.
        let data_loose = tmp.path().join("data-loose");
        let loose_run = data_loose.join(STUDIO_RUNTIME_DIR_NAME);
        fs::create_dir_all(&loose_run).expect("create loose run dir");
        fs::set_permissions(&loose_run, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        let err = StudioSessionHandle::launch(tmp.path(), &data_loose)
            .expect_err("loose runtime dir must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Case 2: symlink runtime dir must fail closed.
        let data_link = tmp.path().join("data-link");
        let target_dir = tmp.path().join("outside-run");
        fs::create_dir_all(&data_link).expect("create data_link");
        fs::create_dir_all(&target_dir).expect("create target_dir");
        fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        symlink(&target_dir, data_link.join(STUDIO_RUNTIME_DIR_NAME)).expect("symlink run");
        let err = StudioSessionHandle::launch(tmp.path(), &data_link)
            .expect_err("symlink runtime dir must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn detached_spawn_studio_from_dir_cleans_up_socket_after_exit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let done = tmp.path().join("done.flag");
        let script = tmp.path().join(STUDIO_BINARY_NAME);
        let body = format!("#!/bin/sh\necho ok > \"{}\"\n", done.display());
        write_executable(&script, &body);

        let data_dir = tmp.path().join("data");
        assert!(spawn_studio_from_dir(tmp.path(), &data_dir).expect("detached spawn"));
        let _ = wait_for_file(&done, std::time::Duration::from_secs(3));

        let runtime_dir = data_dir.join(STUDIO_RUNTIME_DIR_NAME);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut remaining_sockets = 1_usize;
        while std::time::Instant::now() < deadline {
            remaining_sockets = fs::read_dir(&runtime_dir)
                .expect("read runtime dir")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "sock"))
                .count();
            if remaining_sockets == 0 {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            remaining_sockets, 0,
            "detached watchdog must remove per-session socket after Studio exits"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_named_pipe_control_plane_handshakes_rejects_bad_token_and_stops_cleanly() {
        let pipe_path = PathBuf::from(next_windows_pipe_name());
        let (token_hex, session_token) = generate_session_token().expect("generate token");
        let service = Arc::new(ControlPlaneService::new().expect("service"));
        let server = Arc::new(
            ControlPlaneServer::with_service(&pipe_path, session_token, service)
                .expect("bind named pipe control plane"),
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_bg = Arc::clone(&server);
        let shutdown_bg = Arc::clone(&shutdown);
        let server_thread = thread::spawn(move || {
            run_control_plane_server_shared(&server_bg, &shutdown_bg);
        });

        // Wrong token must be rejected.
        let wrong = [0xFF_u8; 32];
        assert!(
            sparkflow_core_control_plane::ControlPlaneClient::connect(&pipe_path, wrong).is_err(),
            "wrong session token must be rejected over Windows Named Pipe"
        );

        // Valid 32-byte token decoded from hex must authenticate and serve workflow.list.
        let mut valid_bytes = [0_u8; 32];
        for (idx, chunk) in token_hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = (chunk[0] as char).to_digit(16).expect("hex hi") as u8;
            let lo = (chunk[1] as char).to_digit(16).expect("hex lo") as u8;
            valid_bytes[idx] = (hi << 4) | lo;
        }
        let mut client =
            sparkflow_core_control_plane::ControlPlaneClient::connect(&pipe_path, valid_bytes)
                .expect("valid session token handshake over Windows Named Pipe");
        let reply = client
            .call("req-1", "workflow.list", serde_json::json!({}))
            .expect("workflow.list RPC over Windows Named Pipe");
        assert_eq!(reply.status_code, 200);
        drop(client);

        shutdown.store(true, Ordering::Release);
        server.stop();
        server_thread.join().expect("server thread stops cleanly");
    }

    #[cfg(unix)]
    fn unix_process_exists(pid: u32) -> bool {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(unix)]
    fn assert_unix_process_reaped(pid: u32) {
        assert!(!unix_process_exists(pid), "child {pid} must be reaped");
        let stat = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        assert!(stat.is_empty(), "child {pid} must not be zombie: {stat}");
    }

    fn spawn_long_lived_test_child() -> Child {
        #[cfg(unix)]
        let (prog, args): (&str, &[&str]) = ("sleep", &["30"]);
        #[cfg(windows)]
        let (prog, args): (&str, &[&str]) = ("ping", &["-n", "30", "127.0.0.1"]);
        Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn long-lived child")
    }

    #[test]
    fn watchdog_spawn_error_and_send_error_reap_child_and_cleanup_state() {
        struct MockCleanup {
            shutdown: Arc<AtomicBool>,
            stopped: Arc<AtomicBool>,
            server_thread: JoinHandle<()>,
        }
        fn run_cleanup(s: MockCleanup) {
            s.shutdown.store(true, Ordering::Release);
            s.stopped.store(true, Ordering::Release);
            let _ = s.server_thread.join();
        }
        fn fail_spawn(_: String, _: WatchdogTask) -> io::Result<JoinHandle<()>> {
            Err(io::Error::other("simulated watchdog spawn error"))
        }
        fn drop_rx_spawn(_: String, task: WatchdogTask) -> io::Result<JoinHandle<()>> {
            drop(task);
            Ok(thread::spawn(|| {}))
        }

        for spawner in [fail_spawn as fn(_, _) -> _, drop_rx_spawn] {
            let child = spawn_long_lived_test_child();
            let pid = child.id();
            #[cfg(unix)]
            assert!(unix_process_exists(pid), "child {pid} should be alive");

            let (shutdown, stopped, exited, running) = (
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(true)),
            );
            let (sh, st, ex) = (
                Arc::clone(&shutdown),
                Arc::clone(&stopped),
                Arc::clone(&exited),
            );
            let server_thread = thread::spawn(move || {
                while !sh.load(Ordering::Acquire) && !st.load(Ordering::Acquire) {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                ex.store(true, Ordering::Release);
            });
            let state = MockCleanup {
                shutdown: Arc::clone(&shutdown),
                stopped: Arc::clone(&stopped),
                server_thread,
            };

            assert!(
                spawn_watchdog_thread(
                    format!("sparkflow-studio-wd-{pid}"),
                    child,
                    state,
                    Arc::clone(&running),
                    run_cleanup,
                    spawner,
                )
                .is_err()
            );
            assert!(!running.load(Ordering::Acquire));
            assert!(shutdown.load(Ordering::Acquire) && stopped.load(Ordering::Acquire));
            assert!(exited.load(Ordering::Acquire));
            #[cfg(unix)]
            assert_unix_process_reaped(pid);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_watchdog_spawn_failure_reaps_child_cleans_socket_and_allows_relaunch() {
        use sparkflow_core_control_plane::ControlPlaneClient;

        let tmp = tempfile::tempdir().expect("tempdir");
        let (pid_tmp, pid_file) = (tmp.path().join("pid.tmp"), tmp.path().join("pid"));
        let (relaunch_flag, relaunch_done) = (tmp.path().join("relaunch"), tmp.path().join("done"));
        let body = format!(
            "#!/bin/sh\nif [ -f \"{}\" ]; then echo ok > \"{}\"; exit 0; fi\nprintf '%s\\n' \"$$\" > \"{}\"\nmv \"{}\" \"{}\"\nexec sleep 30\n",
            relaunch_flag.display(),
            relaunch_done.display(),
            pid_tmp.display(),
            pid_tmp.display(),
            pid_file.display(),
        );
        write_executable(&tmp.path().join(STUDIO_BINARY_NAME), &body);

        let data_dir = tmp.path().join("data");
        let run_dir = data_dir.join(STUDIO_RUNTIME_DIR_NAME);
        let running = Arc::new(AtomicBool::new(true));
        let observed = Arc::new(std::sync::Mutex::new(None::<(u32, PathBuf)>));
        let (obs_cap, pid_cap, run_cap) =
            (Arc::clone(&observed), pid_file.clone(), run_dir.clone());

        let err = spawn_studio_with_watchdog_spawner(
            tmp.path(),
            &data_dir,
            Arc::clone(&running),
            move |name, _task| {
                assert!(name.starts_with("sparkflow-studio-wd-"));
                let pid: u32 = wait_for_file(&pid_cap, std::time::Duration::from_secs(3))
                    .trim()
                    .parse()
                    .expect("child pid");
                assert!(unix_process_exists(pid), "child {pid} must be alive");
                let sock = fs::read_dir(&run_cap)
                    .expect("runtime dir")
                    .filter_map(Result::ok)
                    .map(|e| e.path())
                    .find(|p| p.extension().is_some_and(|e| e == "sock"))
                    .expect("socket should exist");
                *obs_cap.lock().expect("lock") = Some((pid, sock));
                Err(io::Error::other("simulated watchdog spawn failure"))
            },
        )
        .expect_err("watchdog spawn failure must fail");
        assert!(err.to_string().contains("simulated watchdog spawn failure"));

        let (failed_pid, failed_sock) = observed.lock().expect("lock").clone().expect("observed");
        assert!(!running.load(Ordering::Acquire));
        assert_unix_process_reaped(failed_pid);
        assert!(
            fs::symlink_metadata(&failed_sock).is_err(),
            "socket removed"
        );
        assert!(ControlPlaneClient::connect(&failed_sock, [0_u8; 32]).is_err());

        fs::write(&relaunch_flag, b"go").expect("relaunch flag");
        let mut relaunched = StudioSessionHandle::launch(tmp.path(), &data_dir)
            .expect("relaunch must succeed")
            .expect("session handle");
        assert_eq!(
            wait_for_file(&relaunch_done, std::time::Duration::from_secs(3)).trim(),
            "ok"
        );
        relaunched.wait().expect("relaunch wait");
        assert!(!relaunched.is_running());
        assert!(fs::symlink_metadata(relaunched.socket_path()).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_watchdog_spawn_failure_reaps_child_stops_pipe_and_allows_relaunch() {
        use sparkflow_core_control_plane::ControlPlaneClient;

        let pipe_path = PathBuf::from(next_windows_pipe_name());
        let (_, session_token) = generate_session_token().expect("token");
        let service = new_control_plane_service().expect("service");
        let server = Arc::new(
            ControlPlaneServer::with_service(&pipe_path, session_token, service).expect("pipe"),
        );
        let (shutdown, running) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        );
        let (srv_bg, sh_bg) = (Arc::clone(&server), Arc::clone(&shutdown));
        let server_thread = thread::spawn(move || run_control_plane_server_shared(&srv_bg, &sh_bg));

        let child = spawn_long_lived_test_child();
        let cleanup = IpcWatchdogCleanup {
            shutdown: Arc::clone(&shutdown),
            server: Arc::clone(&server),
            server_thread,
        };
        assert!(
            spawn_watchdog_thread(
                format!("sparkflow-studio-wd-{}", child.id()),
                child,
                cleanup,
                Arc::clone(&running),
                shutdown_ipc_control_plane,
                |_, _| Err(io::Error::other("simulated windows watchdog failure")),
            )
            .is_err()
        );
        assert!(!running.load(Ordering::Acquire));
        assert!(server.is_stopped());
        assert!(ControlPlaneClient::connect(&pipe_path, [0_u8; 32]).is_err());

        let tmp = tempfile::tempdir().expect("tempdir");
        let binary = std::env::current_exe().expect("current test exe");
        let retry_running = Arc::new(AtomicBool::new(true));
        assert!(
            spawn_ipc_session(
                &binary,
                tmp.path(),
                tmp.path(),
                Arc::clone(&retry_running),
                |_, _| Err(io::Error::other("simulated session watchdog failure")),
            )
            .is_err()
        );
        assert!(!retry_running.load(Ordering::Acquire));

        let mut relaunched = spawn_ipc_session(
            &binary,
            tmp.path(),
            tmp.path(),
            Arc::new(AtomicBool::new(true)),
            default_watchdog_spawner,
        )
        .expect("subsequent Windows Studio launch must succeed");
        relaunched.wait().expect("relaunch wait");
        assert!(!relaunched.is_running());
    }
}
