//! Cross-platform authenticated local IPC transport for `sparkflow-script-host`.
//!
//! - Unix: private `0o700` directory + `0o600` Unix Domain Socket (`UnixListener`/`UnixStream`).
//! - Windows: hardened local Named Pipe (`\\.\pipe\sparkflow-*`) with
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, explicit
//!   owner-only DACL, and bounded overlapped I/O timeouts.

use crate::HostError;
#[cfg(unix)]
use crate::helpers::unique_suffix;
#[cfg(windows)]
use crate::helpers::windows_pipe_endpoint;
#[cfg(unix)]
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

#[cfg(windows)]
use sparkflow_script_runtime::windows_pipe::{NamedPipeStream, WindowsPipeListener};

pub(crate) struct HostListener {
    #[cfg(unix)]
    inner: UnixListener,
    #[cfg(windows)]
    inner: WindowsPipeListener,
}

impl HostListener {
    #[cfg(unix)]
    pub(crate) fn bind(
        parent_dir: Option<&Path>,
        counter: u64,
    ) -> Result<(Self, PathBuf), HostError> {
        let parent = parent_dir.map(Path::to_path_buf).unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "sfsh-{}-{}",
                std::process::id(),
                (unique_suffix() as u64).wrapping_add(counter)
            ))
        });
        let parent = ensure_private_socket_dir(&parent)?;
        let socket_path = parent.join("host.sock");
        remove_stale_socket(&socket_path)?;
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        Ok((Self { inner: listener }, socket_path))
    }

    #[cfg(windows)]
    pub(crate) fn bind(
        parent_dir: Option<&Path>,
        _counter: u64,
    ) -> Result<(Self, PathBuf), HostError> {
        let pipe_path = windows_pipe_endpoint(parent_dir)?;
        let listener = WindowsPipeListener::bind(&pipe_path).map_err(|err| {
            if err.kind() == io::ErrorKind::PermissionDenied {
                HostError::Protocol(err.to_string())
            } else {
                HostError::Io(err)
            }
        })?;
        Ok((Self { inner: listener }, pipe_path))
    }

    #[cfg(unix)]
    pub(crate) fn accept(&self) -> Result<Option<HostStream>, HostError> {
        let (stream, _) = self.inner.accept()?;
        Ok(Some(HostStream { inner: stream }))
    }

    #[cfg(windows)]
    pub(crate) fn accept(&self) -> Result<Option<HostStream>, HostError> {
        Ok(self
            .inner
            .accept()?
            .map(|stream| HostStream { inner: stream }))
    }

    #[cfg(unix)]
    pub(crate) fn wake_for_shutdown(&self, endpoint: &Path) {
        let _ = UnixStream::connect(endpoint);
    }

    #[cfg(windows)]
    pub(crate) fn wake_for_shutdown(&self, _endpoint: &Path) {
        self.inner.stop();
    }

    pub(crate) fn cleanup_endpoint(endpoint: &Path) {
        #[cfg(unix)]
        {
            let _ = fs::remove_file(endpoint);
            if endpoint.file_name().is_some_and(|name| name == "host.sock")
                && let Some(parent) = endpoint.parent()
                && parent
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("sfsh-"))
            {
                let _ = fs::remove_dir(parent);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = endpoint;
        }
    }
}

#[derive(Debug)]
pub(crate) struct HostStream {
    #[cfg(unix)]
    inner: UnixStream,
    #[cfg(windows)]
    inner: NamedPipeStream,
}

impl HostStream {
    #[cfg(unix)]
    pub(crate) fn connect(path: &Path) -> Result<Self, HostError> {
        Ok(Self {
            inner: UnixStream::connect(path)?,
        })
    }

    #[cfg(windows)]
    pub(crate) fn connect(path: &Path) -> Result<Self, HostError> {
        let inner = NamedPipeStream::connect(path).map_err(|err| {
            if err.kind() == io::ErrorKind::InvalidInput {
                HostError::Protocol(err.to_string())
            } else {
                HostError::Io(err)
            }
        })?;
        Ok(Self { inner })
    }

    pub(crate) fn try_clone(&self) -> Result<Self, HostError> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    #[cfg(unix)]
    pub(crate) fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostError> {
        self.inner.set_read_timeout(timeout)?;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostError> {
        self.inner.set_read_timeout(timeout);
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn set_write_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostError> {
        self.inner.set_write_timeout(timeout)?;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn set_write_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostError> {
        self.inner.set_write_timeout(timeout);
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn read_interruptible_until(
        &self,
        buf: &mut [u8],
        poll_slice: Duration,
        deadline: Option<Instant>,
        should_stop: impl Fn() -> bool,
    ) -> io::Result<usize> {
        self.inner
            .read_interruptible_until(buf, poll_slice, deadline, should_stop)
    }

    #[cfg(windows)]
    pub(crate) fn server_pid(&self) -> io::Result<u32> {
        self.inner.server_pid()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn server_pid(&self) -> io::Result<u32> {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `pid` is a valid stack buffer of size `len` for `getsockopt(LOCAL_PEERPID)`.
        let res = unsafe {
            libc::getsockopt(
                self.inner.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        if res != 0 {
            return Err(io::Error::last_os_error());
        }
        u32::try_from(pid)
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| io::Error::other("kernel reported invalid Unix peer PID"))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn server_pid(&self) -> io::Result<u32> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` is a valid stack buffer of size `len` for `getsockopt(SO_PEERCRED)`.
        let res = unsafe {
            libc::getsockopt(
                self.inner.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if res != 0 {
            return Err(io::Error::last_os_error());
        }
        u32::try_from(cred.pid)
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| io::Error::other("kernel reported invalid Unix peer PID"))
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
    pub(crate) fn server_pid(&self) -> io::Result<u32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer PID verification unsupported on this Unix target",
        ))
    }
}

impl Read for HostStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for HostStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(unix)]
fn ensure_private_socket_dir(parent: &Path) -> Result<PathBuf, HostError> {
    let normalized: PathBuf = parent.components().collect();
    if normalized.as_os_str().is_empty() {
        return Err(HostError::Protocol(
            "socket parent must be a real directory".into(),
        ));
    }
    match fs::symlink_metadata(&normalized) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(HostError::Protocol(
                    "socket parent must be a real directory".into(),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&normalized)
            {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(create_err) => return Err(create_err.into()),
            }
        }
        Err(error) => return Err(error.into()),
    }

    // Re-open with O_NOFOLLOW | O_DIRECTORY so a symlink swap or racing creator
    // cannot bypass ownership/mode checks, and tighten mode via fchmod on the fd.
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&normalized)
        .map_err(|error| {
            if matches!(
                error.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) {
                HostError::Protocol("socket parent must be a real directory".into())
            } else {
                HostError::Io(error)
            }
        })?;
    let metadata = dir.metadata()?;
    if !metadata.is_dir() {
        return Err(HostError::Protocol(
            "socket parent must be a real directory".into(),
        ));
    }
    // SAFETY: geteuid only reads the current process credentials.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(HostError::Protocol("socket parent owner mismatch".into()));
    }
    if (metadata.mode() & 0o777) != 0o700 {
        // SAFETY: `dir` is a valid open directory fd verified with O_NOFOLLOW | O_DIRECTORY.
        if unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
            return Err(HostError::Io(io::Error::last_os_error()));
        }
    }
    Ok(normalized)
}

#[cfg(unix)]
fn remove_stale_socket(path: &Path) -> Result<(), HostError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
                return Err(HostError::Protocol(
                    "socket path is not a stale Unix socket".into(),
                ));
            }
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(HostError::Protocol(
                        "an active script host already owns the socket".into(),
                    ));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
