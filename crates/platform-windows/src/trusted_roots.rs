//! Immutable Windows OS directory resolution via kernel/Shell APIs
//! (`GetSystemWindowsDirectoryW` and `SHGetKnownFolderPath`), completely
//! ignoring mutable user/process environment variables (`SystemRoot`, `WINDIR`,
//! `ProgramFiles`, `ProgramFiles(x86)`).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Returns the canonical non-reparse Windows system directory obtained directly
/// from Win32 `GetSystemWindowsDirectoryW` (never consulting `SystemRoot`/`WINDIR`).
#[must_use]
pub fn system_windows_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        win32_impl::system_windows_dir()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Returns canonical non-reparse Program Files roots obtained directly from Win32
/// `SHGetKnownFolderPath` (`FOLDERID_ProgramFiles`, `FOLDERID_ProgramFilesX86`),
/// never consulting mutable `ProgramFiles` / `ProgramFiles(x86)` env overrides.
#[must_use]
pub fn program_files_dirs() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        win32_impl::program_files_dirs()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Resolves the canonical kernel path of an already-opened [`File`] handle via
/// Win32 `GetFinalPathNameByHandleW` (eliminating path-based `canonicalize` TOCTOU).
pub fn final_path_by_handle(file: &File) -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        win32_impl::final_path_by_handle(file)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "final_path_by_handle is Windows-only",
        ))
    }
}

/// Returns stable NTFS `(volume_serial_number, file_index)` identity from an
/// already-opened [`File`] handle via Win32 `GetFileInformationByHandle`.
pub fn file_identity_by_handle(file: &File) -> io::Result<(u32, u64)> {
    #[cfg(windows)]
    {
        win32_impl::file_identity_by_handle(file)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "file_identity_by_handle is Windows-only",
        ))
    }
}

/// Returns `true` iff `path` exists as a non-reparse directory whose Windows
/// security owner is a privileged system principal (`BUILTIN\Administrators`,
/// `NT AUTHORITY\SYSTEM`, or `NT SERVICE\TrustedInstaller`).
#[must_use]
pub fn is_privileged_directory(path: &Path) -> bool {
    #[cfg(windows)]
    {
        win32_impl::is_privileged_directory(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

#[cfg(windows)]
mod win32_impl {
    use std::ffi::OsString;
    use std::fs::{self, File};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, OWNER_SECURITY_INFORMATION, PSID,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_NAME_NORMALIZED, GetFileInformationByHandle,
        GetFinalPathNameByHandleW,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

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

    pub(super) fn final_path_by_handle(file: &File) -> io::Result<PathBuf> {
        let handle = file.as_raw_handle();
        let mut buf = vec![0u16; 512];
        // SAFETY: `handle` is an open Win32 file handle owned by `file` and `buf` is writable.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let final_len = if (len as usize) >= buf.len() {
            buf.resize(len as usize + 1, 0);
            // SAFETY: resized `buf` fits the exact UTF-16 length reported by Win32.
            let len2 = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    FILE_NAME_NORMALIZED,
                )
            };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return Err(io::Error::last_os_error());
            }
            len2 as usize
        } else {
            len as usize
        };
        Ok(strip_extended_prefix(PathBuf::from(OsString::from_wide(
            &buf[..final_len],
        ))))
    }

    pub(super) fn file_identity_by_handle(file: &File) -> io::Result<(u32, u64)> {
        let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        // SAFETY: `file.as_raw_handle()` is a live OS handle and `info` points to writable memory.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
        let info = unsafe { info.assume_init() };
        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok((info.dwVolumeSerialNumber, file_index))
    }

    fn sid_matches_well_known(owner_sid: PSID, well_known: i32) -> bool {
        let mut sid_buf = [0u8; 68];
        let mut sid_size = sid_buf.len() as u32;
        // SAFETY: `sid_buf` is 68 bytes (SECURITY_MAX_SID_SIZE) and writable.
        let created = unsafe {
            CreateWellKnownSid(
                well_known,
                ptr::null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &mut sid_size,
            )
        };
        if created == 0 {
            return false;
        }
        // SAFETY: both `owner_sid` and `sid_buf` are valid Win32 SIDs.
        unsafe { EqualSid(owner_sid, sid_buf.as_mut_ptr().cast()) != 0 }
    }

    pub(super) fn is_privileged_directory(path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return false;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut owner_sid: PSID = ptr::null_mut();
        let mut sec_desc = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `sec_desc` is freed via `LocalFree` below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sec_desc,
            )
        };
        let privileged = status == ERROR_SUCCESS
            && !owner_sid.is_null()
            && (sid_matches_well_known(owner_sid, WinBuiltinAdministratorsSid)
                || sid_matches_well_known(owner_sid, WinLocalSystemSid));
        if !sec_desc.is_null() {
            // SAFETY: `sec_desc` was allocated by `GetNamedSecurityInfoW`.
            unsafe { LocalFree(sec_desc) };
        }
        privileged
    }

    fn validate_real_dir(path: &Path) -> Option<PathBuf> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return None;
        }
        let canonical = fs::canonicalize(path).ok()?;
        let canon_meta = fs::symlink_metadata(&canonical).ok()?;
        if canon_meta.file_type().is_symlink()
            || !canon_meta.is_dir()
            || (canon_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return None;
        }
        Some(strip_extended_prefix(canonical))
    }

    pub(super) fn system_windows_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 260];
        // SAFETY: `buf` is valid writable UTF-16 storage of length `buf.len()`.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 {
            return None;
        }
        let final_len = if (len as usize) >= buf.len() {
            buf.resize(len as usize + 1, 0);
            // SAFETY: resized `buf` fits the exact length reported by Win32.
            let len2 = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return None;
            }
            len2 as usize
        } else {
            len as usize
        };
        let path = PathBuf::from(OsString::from_wide(&buf[..final_len]));
        validate_real_dir(&path)
    }

    fn known_folder_dir(folder_id: *const windows_sys::core::GUID) -> Option<PathBuf> {
        let mut raw_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `folder_id` points to a static GUID constant and `raw_ptr` receives
        // a CoTaskMem-allocated NUL-terminated UTF-16 string freed unconditionally below.
        let hr = unsafe {
            SHGetKnownFolderPath(
                folder_id,
                KF_FLAG_DEFAULT as u32,
                ptr::null_mut(),
                &mut raw_ptr,
            )
        };
        if raw_ptr.is_null() {
            return None;
        }
        let result = if hr >= 0 {
            let mut len = 0usize;
            // SAFETY: `raw_ptr` is a valid NUL-terminated UTF-16 string allocated by Shell32.
            unsafe {
                while *raw_ptr.add(len) != 0 && len < 32_768 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw_ptr, len);
                let path = PathBuf::from(OsString::from_wide(slice));
                validate_real_dir(&path)
            }
        } else {
            None
        };
        // SAFETY: `raw_ptr` was allocated by `SHGetKnownFolderPath` and must be freed via `CoTaskMemFree`.
        unsafe { CoTaskMemFree(raw_ptr.cast()) };
        result
    }

    pub(super) fn program_files_dirs() -> Vec<PathBuf> {
        let mut out = Vec::new();
        for folder in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86] {
            if let Some(dir) = known_folder_dir(folder)
                && !out.contains(&dir)
            {
                out.push(dir);
            }
        }
        out
    }
}
