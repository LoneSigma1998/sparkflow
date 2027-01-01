//! Platform enforcement for the host process.
//!
//! The WASM limits in `sparkflow-wasm-runtime` protect the guest.  This module
//! adds the process-level policy around the host itself.  macOS runs the host
//! under a fresh Seatbelt child, while Windows assigns the current process to
//! a Job Object before it accepts any IPC connections.

use std::io;
use std::path::Path;

#[cfg(windows)]
use sparkflow_wasm_runtime::JobObjectLimits;
#[cfg(target_os = "macos")]
use sparkflow_wasm_runtime::SeatbeltProfile;

#[cfg(target_os = "macos")]
use std::process::Command;
use std::process::ExitStatus;

#[cfg(target_os = "macos")]
const SANDBOXED_ENV: &str = "SPARKFLOW_WASM_HOST_SANDBOXED";

/// Applies the platform policy before the host starts listening.
///
/// On macOS, `Some(status)` means this process launched the sandboxed child and
/// the caller should return that child's status.  The child sets an internal
/// environment marker and returns `None` from this function, so it does not
/// recursively spawn itself.  Other platforms apply their policy in place.
pub(crate) fn apply(socket: &Path) -> io::Result<Option<ExitStatus>> {
    #[cfg(target_os = "macos")]
    {
        apply_macos(socket)
    }
    #[cfg(windows)]
    {
        let _ = socket;
        let limits = JobObjectLimits::new(64 * 1024 * 1024, 32, 32)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        apply_windows_job_object(limits)?;
        Ok(None)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = socket;
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
fn apply_macos(socket: &Path) -> io::Result<Option<ExitStatus>> {
    if std::env::var_os(SANDBOXED_ENV).is_some() {
        return Ok(None);
    }

    let executable = std::fs::canonicalize(std::env::current_exe()?)?;
    let executable_dir = executable.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "host executable has no parent")
    })?;
    let requested_parent = socket
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "host socket has no parent"))?;
    std::fs::create_dir_all(requested_parent)?;
    let socket_parent = std::fs::canonicalize(requested_parent)?;
    let metadata = std::fs::symlink_metadata(&socket_parent)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "host socket parent is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            std::fs::set_permissions(&socket_parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let file_name = socket.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "host socket has no file name")
    })?;
    let canonical_socket = socket_parent.join(file_name);
    let profile = SeatbeltProfile::for_executable(
        [
            executable_dir.to_path_buf(),
            "/usr/lib".into(),
            "/System/Library".into(),
            "/usr/bin".into(),
        ],
        canonical_socket.clone(),
        executable.clone(),
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    // The socket directory is private and explicit.  It needs write access so
    // the child can create and remove the endpoint while runtime paths remain
    // read-only.
    let mut rendered = profile.render();
    rendered.push_str("(allow file-read* (subpath \"");
    rendered.push_str(&escape_profile_path(&socket_parent));
    rendered.push_str("\"))\n");
    rendered.push_str("(allow file-write* (subpath \"");
    rendered.push_str(&escape_profile_path(&socket_parent));
    rendered.push_str("\"))\n");

    let mut command = Command::new("/usr/bin/sandbox-exec");
    command
        .arg("-p")
        .arg(rendered)
        .arg(executable)
        .args(std::env::args_os().skip(1))
        .env(SANDBOXED_ENV, "1")
        .env("SPARKFLOW_WASM_HOST_SOCKET", canonical_socket);
    command.status().map(Some)
}

#[cfg(target_os = "macos")]
fn escape_profile_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(windows)]
fn apply_windows_job_object(limits: JobObjectLimits) -> io::Result<()> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // The handle intentionally remains open for the lifetime of the process.
    // Closing it would activate JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(io::Error::from_raw_os_error(unsafe {
            GetLastError() as i32
        }));
    }
    let mut information: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    information.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    information.BasicLimitInformation.ActiveProcessLimit =
        limits.active_process_limit.min(limits.process_count_limit);
    information.ProcessMemoryLimit =
        usize::try_from(limits.process_memory_bytes).map_err(|_| {
            unsafe { CloseHandle(job) };
            io::Error::new(io::ErrorKind::InvalidInput, "job memory limit is too large")
        })?;
    let info_size =
        u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).map_err(|_| {
            unsafe { CloseHandle(job) };
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "job limit structure is too large",
            )
        })?;
    let set_ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&information as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            info_size,
        )
    };
    if set_ok == 0 {
        let error = unsafe { GetLastError() as i32 };
        unsafe { CloseHandle(job) };
        return Err(io::Error::from_raw_os_error(error));
    }
    if unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) } == 0 {
        let error = unsafe { GetLastError() as i32 };
        unsafe { CloseHandle(job) };
        return Err(io::Error::from_raw_os_error(error));
    }
    // `HANDLE` is a raw pointer. Letting this value go out of scope does not
    // close the kernel handle, so the job remains attached for process life.
    Ok(())
}
