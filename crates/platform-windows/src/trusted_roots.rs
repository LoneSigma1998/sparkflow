//! Immutable Windows OS directory resolution via kernel/Shell APIs
//! (`GetSystemWindowsDirectoryW` and `SHGetKnownFolderPath`), completely
//! ignoring mutable user/process environment variables (`SystemRoot`, `WINDIR`,
//! `ProgramFiles`, `ProgramFiles(x86)`).

use std::path::PathBuf;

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

#[cfg(windows)]
mod win32_impl {
    use std::ffi::OsString;
    use std::fs;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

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
