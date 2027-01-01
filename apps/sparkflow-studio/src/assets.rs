//! Bounded, symlink-safe static asset loading for the Studio shell.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; worker-src 'self' blob:; connect-src 'none'; object-src 'none'";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub body: Vec<u8>,
    pub mime_type: &'static str,
    pub content_security_policy: &'static str,
}

#[derive(Debug, Error)]
pub enum AssetError {
    #[error("asset root does not exist: {0}")]
    RootMissing(PathBuf),
    #[error("asset root must be a real directory")]
    InvalidRoot,
    #[error("asset path is invalid: {0}")]
    InvalidPath(String),
    #[error("asset path escapes the configured root")]
    PathEscape,
    #[error("asset is not a regular file")]
    NotAFile,
    #[error("asset exceeds the {limit}-byte read limit")]
    TooLarge { limit: u64 },
    #[error("asset I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug)]
pub struct AssetLoader {
    root: PathBuf,
    canonical_root: PathBuf,
    max_bytes: u64,
}

impl AssetLoader {
    pub fn new(root: impl AsRef<Path>, max_bytes: usize) -> Result<Self, AssetError> {
        if max_bytes == 0 {
            return Err(AssetError::TooLarge { limit: 0 });
        }
        let root = root.as_ref();
        let metadata = fs::symlink_metadata(root).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                AssetError::RootMissing(root.to_path_buf())
            } else {
                AssetError::Io(error)
            }
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(AssetError::InvalidRoot);
        }
        Ok(Self {
            root: root.to_path_buf(),
            canonical_root: fs::canonicalize(root)?,
            max_bytes: max_bytes as u64,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn load(&self, relative: impl AsRef<Path>) -> Result<Asset, AssetError> {
        let relative = relative.as_ref();
        validate_relative_path(relative)?;
        let candidate = self.root.join(relative);
        let mut current = self.root.clone();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(AssetError::InvalidPath(relative.display().to_string()));
            };
            current.push(name);
            if fs::symlink_metadata(&current)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(AssetError::PathEscape);
            }
        }
        let canonical = fs::canonicalize(&candidate).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                AssetError::InvalidPath(relative.display().to_string())
            } else {
                AssetError::Io(error)
            }
        })?;
        if !canonical.starts_with(&self.canonical_root) {
            return Err(AssetError::PathEscape);
        }
        let metadata = fs::metadata(&canonical)?;
        if !metadata.is_file() {
            return Err(AssetError::NotAFile);
        }
        if metadata.len() > self.max_bytes {
            return Err(AssetError::TooLarge {
                limit: self.max_bytes,
            });
        }
        let mut body = Vec::with_capacity(metadata.len() as usize);
        File::open(&canonical)?
            .take(self.max_bytes.saturating_add(1))
            .read_to_end(&mut body)?;
        if body.len() as u64 > self.max_bytes {
            return Err(AssetError::TooLarge {
                limit: self.max_bytes,
            });
        }
        Ok(Asset {
            body,
            mime_type: mime_type(&canonical),
            content_security_policy: CONTENT_SECURITY_POLICY,
        })
    }
}

fn validate_relative_path(path: &Path) -> Result<(), AssetError> {
    let text = path.to_string_lossy();
    if path.as_os_str().is_empty() || path.as_os_str().to_string_lossy().contains('\0') {
        return Err(AssetError::InvalidPath(text.into_owned()));
    }
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                #[cfg(unix)]
                if name.to_string_lossy().contains('\\') {
                    return Err(AssetError::InvalidPath(text.into_owned()));
                }
                #[cfg(not(unix))]
                let _ = name;
            }
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                return Err(AssetError::InvalidPath(text.into_owned()));
            }
        }
    }
    Ok(())
}

fn mime_type(path: &Path) -> &'static str {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_traversal_and_reports_mime() {
        let directory = tempfile::tempdir().expect("tempdir");
        fs::write(directory.path().join("app.js"), b"ok").expect("asset");
        let loader = AssetLoader::new(directory.path(), 16).expect("loader");
        let asset = loader.load("app.js").expect("read asset");
        assert_eq!(asset.mime_type, "text/javascript; charset=utf-8");
        assert_eq!(asset.content_security_policy, CONTENT_SECURITY_POLICY);
        assert_eq!(
            CONTENT_SECURITY_POLICY,
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; worker-src 'self' blob:; connect-src 'none'; object-src 'none'"
        );
        fs::create_dir_all(directory.path().join("assets")).expect("nested dir");
        fs::write(directory.path().join("assets/index.js"), b"nested").expect("nested asset");
        let nested = Path::new("assets").join("index.js");
        assert_eq!(loader.load(nested).expect("nested read").body, b"nested");
        assert!(matches!(
            loader.load("../../etc/passwd"),
            Err(AssetError::InvalidPath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::NamedTempFile::new().expect("outside");
        symlink(outside.path(), directory.path().join("escape")).expect("symlink");
        assert!(matches!(
            AssetLoader::new(directory.path(), 16)
                .expect("loader")
                .load("escape"),
            Err(AssetError::PathEscape)
        ));
    }
}
