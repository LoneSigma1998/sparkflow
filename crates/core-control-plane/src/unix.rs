#![cfg(unix)]

use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use crate::transport::ControlPlaneError;

pub(crate) fn verify_peer_uid(
    stream: &std::os::unix::net::UnixStream,
) -> Result<(), ControlPlaneError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let mut credential = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credential as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if result != 0 || credential.uid != unsafe { libc::geteuid() } {
            return Err(ControlPlaneError::UnsafeSocketPath);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let mut uid = 0_u32;
        let mut gid = 0_u32;
        let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if result != 0 || uid != unsafe { libc::geteuid() } {
            return Err(ControlPlaneError::UnsafeSocketPath);
        }
    }
    Ok(())
}

pub(crate) fn prepare_socket_parent(parent: &Path) -> Result<(), ControlPlaneError> {
    if parent.exists() {
        let metadata = std::fs::symlink_metadata(parent)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o777 != 0o700
        {
            return Err(ControlPlaneError::UnsafeSocketPath);
        }
    } else {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(ControlPlaneError::UnsafeSocketPath);
    }
    Ok(())
}

pub(crate) fn prepare_socket_path(path: &Path) -> Result<(), ControlPlaneError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
                return Err(ControlPlaneError::UnsafeSocketPath);
            }
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(ControlPlaneError::UnsafeSocketPath);
            }
            std::fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(ControlPlaneError::Io(error)),
    }
    Ok(())
}

pub(crate) fn set_socket_permissions(path: &Path) -> Result<(), ControlPlaneError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}
