//! Windows Low-Integrity Restricted Token child spawning for read-only
//! (`Pure`) script queries and persistent JSON-RPC workers.
//!
//! Spawns the child with `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + Low
//! Integrity Level (`S-1-16-4096`) via `CreateProcessAsUserW(...,
//! CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT)`, binds it
//! to a hardened `WindowsJobObject` BEFORE calling `ResumeThread`, and blocks
//! writes to all Medium/High integrity paths (`NO_WRITE_UP`) at the Windows
//! kernel level.

#![cfg(any(windows, test))]

use std::collections::BTreeMap;
use std::path::Path;

/// Escapes a single argument according to Microsoft CRT / `CommandLineToArgvW`
/// rules so arbitrary query arguments cannot split or inject flags.
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'"'))
    {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a NUL-terminated UTF-16 Windows command line for `CreateProcessAsUserW`.
pub(crate) fn build_windows_command_line(program: &Path, args: &[String]) -> Vec<u16> {
    let raw_program = program.to_string_lossy();
    let display_program = raw_program
        .strip_prefix(r"\\?\")
        .filter(|rest| rest.len() >= 3 && rest.as_bytes()[1] == b':' && rest.as_bytes()[2] == b'\\')
        .unwrap_or(raw_program.as_ref());
    let mut line = quote_windows_arg(display_program);
    for arg in args {
        line.push(' ');
        line.push_str(&quote_windows_arg(arg));
    }
    line.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Builds a case-insensitively sorted, double-NUL-terminated UTF-16 environment
/// block required by `CREATE_UNICODE_ENVIRONMENT`.
pub(crate) fn build_windows_environment_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    let mut pairs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    pairs.sort_by_key(|(a, _)| a.to_ascii_uppercase());
    let mut block = Vec::new();
    for (k, v) in pairs {
        if k.contains('\0') || k.contains('=') || v.contains('\0') {
            continue;
        }
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(windows)]
mod imp {
    use super::{build_windows_command_line, build_windows_environment_block};
    use crate::windows_job::WindowsJobObject;
    use std::{
        collections::BTreeMap,
        fs, io,
        os::windows::io::FromRawHandle,
        os::windows::process::ExitStatusExt,
        path::Path,
        process::ExitStatus,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
            INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0,
        },
        Security::{
            AllocateAndInitializeSid, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, FreeSid,
            GetLengthSid, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY,
            SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
        },
        Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
        System::Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, PROCESS_INFORMATION,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
            WaitForSingleObject,
        },
    };

    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
    const SECURITY_MANDATORY_LOW_RID: u32 = 0x0000_1000;
    const SECURITY_MANDATORY_LABEL_AUTHORITY: SID_IDENTIFIER_AUTHORITY = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 16],
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut HANDLE,
            h_write_pipe: *mut HANDLE,
            lp_pipe_attributes: *const SECURITY_ATTRIBUTES,
            n_size: u32,
        ) -> i32;
    }

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn new(handle: HANDLE) -> io::Result<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(handle))
            }
        }
        fn raw(&self) -> HANDLE {
            self.0
        }
        fn into_raw(mut self) -> HANDLE {
            let h = self.0;
            self.0 = null_mut();
            h
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: owned Win32 handle closed once.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    pub(crate) struct RestrictedWindowsChild {
        process: OwnedHandle,
        pid: u32,
        stdin: Option<fs::File>,
        stdout: Option<fs::File>,
        stderr: Option<fs::File>,
    }

    // SAFETY: Win32 process handle and pipe handles are safe to send.
    unsafe impl Send for RestrictedWindowsChild {}

    impl RestrictedWindowsChild {
        pub(crate) fn id(&self) -> u32 {
            self.pid
        }

        pub(crate) fn take_stdin(&mut self) -> Option<fs::File> {
            self.stdin.take()
        }

        pub(crate) fn take_stdout(&mut self) -> Option<fs::File> {
            self.stdout.take()
        }

        pub(crate) fn take_stderr(&mut self) -> Option<fs::File> {
            self.stderr.take()
        }

        pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            // SAFETY: check WaitForSingleObject(0) before GetExitCodeProcess so
            // exit code 259 (STILL_ACTIVE) cannot be confused with a live process.
            let waited = unsafe { WaitForSingleObject(self.process.raw(), 0) };
            if waited == WAIT_OBJECT_0 {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            } else {
                Ok(None)
            }
        }

        pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
            let waited = unsafe { WaitForSingleObject(self.process.raw(), INFINITE) };
            if waited != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
            let mut code: u32 = 0;
            if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(ExitStatus::from_raw(code))
        }

        pub(crate) fn kill(&mut self) -> io::Result<()> {
            if unsafe { TerminateProcess(self.process.raw(), 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    fn create_low_integrity_restricted_token() -> io::Result<OwnedHandle> {
        let mut current_token: HANDLE = null_mut();
        // SAFETY: opens current process primary token with least access needed.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &mut current_token,
            )
        };
        if opened == 0 {
            return Err(io::Error::last_os_error());
        }
        let current = OwnedHandle::new(current_token)?;

        let mut restricted_raw: HANDLE = null_mut();
        // SAFETY: creates a restricted primary token stripping privileges.
        let ok = unsafe {
            CreateRestrictedToken(
                current.raw(),
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut restricted_raw,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let restricted = OwnedHandle::new(restricted_raw)?;

        let mut low_sid = null_mut();
        // SAFETY: allocates the well-known Low Mandatory Integrity Level SID S-1-16-4096.
        let sid_ok = unsafe {
            AllocateAndInitializeSid(
                &SECURITY_MANDATORY_LABEL_AUTHORITY,
                1,
                SECURITY_MANDATORY_LOW_RID,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut low_sid,
            )
        };
        if sid_ok == 0 || low_sid.is_null() {
            return Err(io::Error::last_os_error());
        }

        let sid_len = unsafe { GetLengthSid(low_sid) } as usize;
        let hdr_len = std::mem::size_of::<TOKEN_MANDATORY_LABEL>();
        let total_len = hdr_len.saturating_add(sid_len);
        // Pack `TOKEN_MANDATORY_LABEL` and the SID bytes contiguously in an 8-byte
        // aligned buffer so `SetTokenInformation(TokenIntegrityLevel)` receives the
        // full required `sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(low_sid)`.
        let mut tml_words = vec![0u64; total_len.div_ceil(std::mem::size_of::<u64>())];
        let buf_ptr = tml_words.as_mut_ptr().cast::<u8>();
        let sid_dst = unsafe { buf_ptr.add(hdr_len) };
        // SAFETY: `low_sid` is valid for `sid_len` bytes and `sid_dst` is within `tml_words`.
        unsafe {
            std::ptr::copy_nonoverlapping(low_sid.cast::<u8>(), sid_dst, sid_len);
            let tml = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: sid_dst.cast(),
                    Attributes: SE_GROUP_INTEGRITY,
                },
            };
            std::ptr::write(buf_ptr.cast::<TOKEN_MANDATORY_LABEL>(), tml);
        }
        // SAFETY: sets TokenIntegrityLevel to Low IL so NO_WRITE_UP blocks Medium/High writes.
        let set_ok = unsafe {
            SetTokenInformation(
                restricted.raw(),
                TokenIntegrityLevel,
                buf_ptr.cast(),
                total_len as u32,
            )
        };
        let set_err = (set_ok == 0).then(io::Error::last_os_error);
        unsafe { FreeSid(low_sid) };
        if let Some(err) = set_err {
            return Err(err);
        }
        Ok(restricted)
    }

    fn create_child_pipe(parent_owns_read: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let mut read_h: HANDLE = null_mut();
        let mut write_h: HANDLE = null_mut();
        if unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let read = OwnedHandle::new(read_h)?;
        let write = OwnedHandle::new(write_h)?;
        // Parent's end must NOT be inherited by child processes so EOF works cleanly.
        let parent_end = if parent_owns_read {
            read.raw()
        } else {
            write.raw()
        };
        if unsafe { SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((read, write))
    }

    fn open_inheritable_nul(desired_access: u32) -> io::Result<OwnedHandle> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let wide: Vec<u16> = r"\\.\NUL"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        OwnedHandle::new(h)
    }

    pub(crate) fn spawn_low_integrity_child(
        program: &Path,
        args: &[String],
        env: &BTreeMap<String, String>,
        current_dir: Option<&Path>,
        pipe_stdin: bool,
        pipe_stderr: bool,
    ) -> io::Result<(RestrictedWindowsChild, WindowsJobObject)> {
        let token = create_low_integrity_restricted_token()?;
        let (child_stdin, parent_stdin) = if pipe_stdin {
            let (read, write) = create_child_pipe(false)?;
            (read, Some(write))
        } else {
            (open_inheritable_nul(GENERIC_READ)?, None)
        };
        let (stdout_read, stdout_write) = create_child_pipe(true)?;
        let (parent_stderr, child_stderr) = if pipe_stderr {
            let (read, write) = create_child_pipe(true)?;
            (Some(read), write)
        } else {
            (None, open_inheritable_nul(GENERIC_WRITE)?)
        };

        let strip_drive_verbatim = |p: &Path| -> String {
            let raw = p.to_string_lossy();
            raw.strip_prefix(r"\\?\")
                .filter(|rest| {
                    rest.len() >= 3 && rest.as_bytes()[1] == b':' && rest.as_bytes()[2] == b'\\'
                })
                .unwrap_or(raw.as_ref())
                .to_owned()
        };
        let wide_program: Vec<u16> = strip_drive_verbatim(program)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut wide_cmdline = build_windows_command_line(program, args);
        let wide_env = build_windows_environment_block(env);
        let wide_cwd: Option<Vec<u16>> = current_dir.map(|dir| {
            strip_drive_verbatim(dir)
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect()
        });

        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = child_stdin.raw();
        startup.hStdOutput = stdout_write.raw();
        startup.hStdError = child_stderr.raw();

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        // SAFETY: all pointers remain valid across CreateProcessAsUserW; child starts suspended.
        let created = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                wide_program.as_ptr(),
                wide_cmdline.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                wide_env.as_ptr().cast(),
                wide_cwd.as_ref().map_or(null(), Vec::as_ptr),
                &startup,
                &mut pi,
            )
        };
        let create_err = (created == 0).then(io::Error::last_os_error);
        // Close parent copies of child std handles immediately so EOF works cleanly.
        drop(child_stdin);
        drop(stdout_write);
        drop(child_stderr);

        if let Some(err) = create_err {
            return Err(err);
        }

        let process = OwnedHandle::new(pi.hProcess)?;
        let thread = OwnedHandle::new(pi.hThread)?;
        let job = match WindowsJobObject::attach_handle(process.raw(), true) {
            Ok(job) => job,
            Err(err) => {
                unsafe {
                    let _ = TerminateProcess(process.raw(), 1);
                }
                return Err(err);
            }
        };
        if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
            let err = io::Error::last_os_error();
            job.terminate(1);
            return Err(err);
        }
        drop(thread);

        // SAFETY: pipe handles are valid owned Win32 handles transferred once.
        let stdin_pipe =
            parent_stdin.map(|h| unsafe { fs::File::from_raw_handle(h.into_raw().cast()) });
        let stdout_file = unsafe { fs::File::from_raw_handle(stdout_read.into_raw().cast()) };
        let stderr_file =
            parent_stderr.map(|h| unsafe { fs::File::from_raw_handle(h.into_raw().cast()) });
        Ok((
            RestrictedWindowsChild {
                process,
                pid: pi.dwProcessId,
                stdin: stdin_pipe,
                stdout: Some(stdout_file),
                stderr: stderr_file,
            },
            job,
        ))
    }
}

#[cfg(windows)]
pub(crate) use imp::{RestrictedWindowsChild, spawn_low_integrity_child};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_arg_quoting_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(r"C:\dir\"), r"C:\dir\");
        assert_eq!(quote_windows_arg(r"C:\my dir\"), r#""C:\my dir\\""#);
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);
        let cmdline = build_windows_command_line(
            Path::new(r"C:\Program Files\Python\python.exe"),
            &[String::from("run.py"), String::from("hello world")],
        );
        let decoded = String::from_utf16(&cmdline).expect("valid utf16");
        assert_eq!(
            decoded,
            "\"C:\\Program Files\\Python\\python.exe\" run.py \"hello world\"\0"
        );
    }

    #[test]
    fn windows_env_block_is_sorted_and_double_nul_terminated() {
        let mut env = BTreeMap::new();
        env.insert("z_key".into(), "2".into());
        env.insert("A_KEY".into(), "1".into());
        env.insert("BAD=KEY".into(), "drop".into());
        let block = build_windows_environment_block(&env);
        let decoded = String::from_utf16(&block).expect("valid utf16");
        assert_eq!(decoded, "A_KEY=1\0z_key=2\0\0");
    }
}
