#![cfg(windows)]

use std::{
    io,
    os::windows::io::AsRawHandle,
    process::Child,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
            JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
            JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
            JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
            JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME},
    },
};

const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const STD_INPUT_HANDLE: u32 = (-10_i32) as u32;
const JOB_DRAIN_WAIT_LIMIT: Duration = Duration::from_millis(200);

#[repr(C)]
struct ThreadEntry32 {
    dw_size: u32,
    cnt_usage: u32,
    th32_thread_id: u32,
    th32_owner_process_id: u32,
    tp_base_pri: i32,
    tp_delta_pri: i32,
    dw_flags: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> HANDLE;
    fn Thread32First(h_snapshot: HANDLE, lpte: *mut ThreadEntry32) -> i32;
    fn Thread32Next(h_snapshot: HANDLE, lpte: *mut ThreadEntry32) -> i32;
    fn GetStdHandle(n_std_handle: u32) -> HANDLE;
}

/// Returns `true` when this Windows process's stdin is attached to a pipe
/// (e.g., spawned by Sparkflow Core with piped stdin for parent-death detection).
pub fn stdin_is_pipe_or_socket() -> bool {
    // SAFETY: GetStdHandle and GetFileType only inspect stdin handle metadata.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    unsafe { GetFileType(handle) == FILE_TYPE_PIPE }
}

pub struct WindowsJobObject {
    handle: HANDLE,
}

// SAFETY: An owned Win32 Job Object handle is process-wide and safe to send or
// share across threads. The handle is closed at most once.
unsafe impl Send for WindowsJobObject {}
unsafe impl Sync for WindowsJobObject {}

impl WindowsJobObject {
    fn create_configured(read_only_sandbox: bool) -> io::Result<HANDLE> {
        // SAFETY: null name and attributes request an unnamed private job.
        let handle = unsafe { CreateJobObjectW(null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        // SAFETY: limits is a correctly sized Win32 structure for this class.
        let configured = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(err);
        }
        if read_only_sandbox {
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            };
            // SAFETY: `ui` matches `JobObjectBasicUIRestrictions`.
            let ui_ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            };
            if ui_ok == 0 {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }
        }
        Ok(handle)
    }

    /// Creates a Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
    /// (and full UI restrictions when `read_only_sandbox` is set) and assigns
    /// the given raw process handle to it.
    pub(crate) fn attach_handle(
        process_handle: HANDLE,
        read_only_sandbox: bool,
    ) -> io::Result<Self> {
        let handle = Self::create_configured(read_only_sandbox)?;
        // SAFETY: `handle` is a newly created Job Object and `process_handle` is a valid process handle.
        let assigned = unsafe { AssignProcessToJobObject(handle, process_handle) };
        if assigned == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(err);
        }
        Ok(Self { handle })
    }

    /// Attaches a `CREATE_SUSPENDED` child process to a Job Object BEFORE
    /// resuming its primary thread so no grandchild can ever escape the job.
    pub fn attach_suspended_child(child: &Child, read_only_sandbox: bool) -> io::Result<Self> {
        let job = Self::attach_handle(child.as_raw_handle(), read_only_sandbox)?;
        if let Err(err) = resume_process_threads(child.id()) {
            job.terminate(1);
            return Err(err);
        }
        Ok(job)
    }

    /// Backwards-compatible attachment helper for an already-running child.
    pub fn attach(child: &Child) -> io::Result<Self> {
        Self::attach_handle(child.as_raw_handle(), false)
    }

    pub fn terminate(&self, exit_code: u32) {
        if self.handle.is_null() {
            return;
        }
        // SAFETY: handle remains valid while non-null.
        unsafe {
            let _ = TerminateJobObject(self.handle, exit_code);
        }
    }

    /// Terminates every process in the job (including grandchildren still
    /// holding stdout/stderr handles), waits briefly until the kernel reports
    /// zero active processes, and closes the Job handle (`KILL_ON_JOB_CLOSE`).
    pub fn terminate_and_close(&mut self, exit_code: u32) {
        if self.handle.is_null() {
            return;
        }
        self.terminate(exit_code);
        let deadline = Instant::now() + JOB_DRAIN_WAIT_LIMIT;
        while Instant::now() < deadline {
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle,
                    JobObjectBasicAccountingInformation,
                    (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    null_mut(),
                )
            };
            if ok == 0 || info.ActiveProcesses == 0 {
                break;
            }
            self.terminate(exit_code);
            thread::sleep(Duration::from_millis(1));
        }
        let handle = self.handle;
        self.handle = null_mut();
        // SAFETY: this object owns `handle` and closes it exactly once.
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
}

impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        self.terminate_and_close(1);
    }
}

fn resume_process_threads(pid: u32) -> io::Result<()> {
    // SAFETY: TH32CS_SNAPTHREAD enumerates threads to locate the suspended primary thread.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut entry: ThreadEntry32 = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ThreadEntry32>() as u32;
    let mut resumed = 0usize;
    let mut last_err = None;
    let mut ok = unsafe { Thread32First(snapshot, &mut entry) };
    while ok != 0 {
        if entry.th32_owner_process_id == pid {
            let thread_handle =
                unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id) };
            if thread_handle.is_null() {
                last_err = Some(io::Error::last_os_error());
            } else {
                let prev_count = unsafe { ResumeThread(thread_handle) };
                unsafe { CloseHandle(thread_handle) };
                if prev_count == u32::MAX {
                    last_err = Some(io::Error::last_os_error());
                } else {
                    resumed += 1;
                }
            }
        }
        ok = unsafe { Thread32Next(snapshot, &mut entry) };
    }
    unsafe { CloseHandle(snapshot) };
    if resumed > 0 {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| {
            io::Error::other(format!("no suspended primary thread found for pid {pid}"))
        }))
    }
}
