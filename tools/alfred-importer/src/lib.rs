//! Zero-trust, static-only importer for `.alfredworkflow` packages.
//!
//! Archives are read into an isolated quarantine directory. No package code is
//! executed and every generated workflow is a disabled draft.

mod archive;
mod emit;
mod plist_analyzer;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::PathBuf;
use thiserror::Error;

pub use archive::{
    ExtractedEntry, ImportLimits, MAX_ARCHIVE_BYTES, MAX_FILES, MAX_UNCOMPRESSED_BYTES,
};
pub use plist_analyzer::{analyze_plist, detect_blocking_reasons, scan_script_text};

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("archive exceeds the {limit} byte package limit (got {actual})")]
    ArchiveTooLarge { limit: u64, actual: u64 },
    #[error("archive contains too many entries (limit {limit}, got {actual})")]
    TooManyFiles { limit: usize, actual: usize },
    #[error("archive expands beyond the {limit} byte limit")]
    UncompressedTooLarge { limit: u64 },
    #[error("unsafe archive path `{0}`")]
    UnsafePath(String),
    #[error("symbolic links are not allowed in an Alfred package: `{0}`")]
    SymlinkEntry(String),
    #[error("archive entry escapes the quarantine directory: `{0}`")]
    SymlinkEscape(String),
    #[error("archive has no info.plist")]
    MissingInfoPlist,
    #[error("invalid info.plist: {0}")]
    InvalidPlist(String),
    #[error("invalid package output directory: {0}")]
    InvalidOutputDirectory(String),
    #[error("script file exceeds the scan limit of {limit} bytes: {path}")]
    ScriptTooLarge { path: String, limit: u64 },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::ser::Error),
    #[error("workflow IR validation error: {0}")]
    Ir(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub source_sha256: String,
    pub quarantine_dir: PathBuf,
    pub original_package: PathBuf,
    pub report_path: PathBuf,
    pub workflow_path: PathBuf,
    pub layout_path: PathBuf,
    pub report: ImportReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub schema_version: u32,
    pub source_sha256: String,
    pub platform: Vec<String>,
    pub quarantined: bool,
    pub execution_enabled: bool,
    pub files: Vec<ImportedFile>,
    pub nodes: Vec<ImportedNode>,
    pub blocking_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedFile {
    pub path: String,
    pub size: u64,
    pub executable: bool,
    pub binary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedNode {
    pub id: String,
    pub uid: Option<String>,
    pub title: Option<String>,
    pub node_type: String,
    pub capabilities: Vec<String>,
    pub blocking_reasons: Vec<String>,
    pub enabled: bool,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AlfredImporter {
    limits: ImportLimits,
}

impl AlfredImporter {
    pub fn new(limits: ImportLimits) -> Self {
        Self { limits }
    }
    pub fn limits(&self) -> ImportLimits {
        self.limits
    }

    /// Reads a package with a metadata check and a hard bounded stream.
    pub fn import_path(
        &self,
        archive_path: impl AsRef<std::path::Path>,
        output_dir: impl AsRef<std::path::Path>,
    ) -> Result<ImportResult, ImportError> {
        archive::import_path(self, archive_path.as_ref(), output_dir.as_ref())
    }

    /// Imports already-read bytes. Callers must still respect the package limit.
    pub fn import_bytes(
        &self,
        bytes: &[u8],
        source_name: Option<&std::ffi::OsStr>,
        output_dir: impl AsRef<std::path::Path>,
    ) -> Result<ImportResult, ImportError> {
        if bytes.len() as u64 > self.limits.max_archive_bytes {
            return Err(ImportError::ArchiveTooLarge {
                limit: self.limits.max_archive_bytes,
                actual: bytes.len() as u64,
            });
        }
        archive::import_bytes(self, bytes, source_name, output_dir.as_ref())
    }
}

pub fn import_archive(
    archive_path: impl AsRef<std::path::Path>,
    output_dir: impl AsRef<std::path::Path>,
) -> Result<ImportResult, ImportError> {
    AlfredImporter::default().import_path(archive_path, output_dir)
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Cursor, Write};
    use tempfile::tempdir;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    fn package(plist: &str, extras: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut bytes);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("info.plist", options).unwrap();
        writer.write_all(plist.as_bytes()).unwrap();
        for (name, contents) in extras {
            writer.start_file(*name, options).unwrap();
            writer.write_all(contents).unwrap();
        }
        writer.finish().unwrap();
        bytes.into_inner()
    }

    fn plist(objects: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>objects</key><array>{objects}</array></dict></plist>"#
        )
    }

    #[test]
    fn imports_quarantine_payload_and_disabled_outputs() {
        let dir = tempdir().unwrap();
        let bytes = package(
            &plist(
                r#"<dict><key>uid</key><string>one</string><key>type</key><string>alfred.workflow.input.hotkey</string><key>title</key><string>Open</string></dict>"#,
            ),
            &[],
        );
        let result = AlfredImporter::default()
            .import_bytes(
                &bytes,
                Some(std::ffi::OsStr::new("demo.alfredworkflow")),
                dir.path(),
            )
            .unwrap();
        assert!(result.quarantine_dir.join("payload/info.plist").exists());
        assert!(result.report_path.exists() && result.layout_path.exists());
        assert_eq!(result.report.platform, vec!["macos"]);
        assert!(!result.report.execution_enabled && result.report.nodes[0].quarantined);
        let workflow = fs::read_to_string(result.workflow_path).unwrap();
        let layout = fs::read_to_string(result.layout_path).unwrap();
        assert!(workflow.contains("enabled = false"));
        assert!(workflow.contains("quarantined = true"));
        sparkflow_core_ir::parse_files(&workflow, &layout).unwrap();
    }

    #[test]
    fn rejects_parent_absolute_colon_and_nul_paths() {
        let dir = tempdir().unwrap();
        for name in ["../escape", "/tmp/escape", "C:/escape", "nul\0escape"] {
            let mut bytes = Cursor::new(Vec::new());
            let mut writer = zip::ZipWriter::new(&mut bytes);
            if writer
                .start_file(name, SimpleFileOptions::default())
                .is_err()
            {
                continue;
            }
            writer.write_all(b"x").unwrap();
            writer.finish().unwrap();
            let error = AlfredImporter::default()
                .import_bytes(&bytes.into_inner(), None, dir.path())
                .unwrap_err();
            assert!(
                matches!(error, ImportError::UnsafePath(_)),
                "{name}: {error:?}"
            );
        }
    }

    #[test]
    fn rejects_symlink_entries_before_payload_write() {
        let dir = tempdir().unwrap();
        let mut bytes = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut bytes);
        writer
            .start_file("escape", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"../../outside").unwrap();
        writer.finish().unwrap();
        let mut raw = bytes.into_inner();
        let central = raw
            .windows(4)
            .rposition(|window| window == b"\x50\x4b\x01\x02")
            .unwrap();
        raw[central + 38..central + 42].copy_from_slice(&(0o120777_u32 << 16).to_le_bytes());
        let error = AlfredImporter::default()
            .import_bytes(&raw, None, dir.path())
            .unwrap_err();
        assert!(matches!(error, ImportError::SymlinkEntry(_)));
    }

    #[test]
    fn rejects_zip_bomb_by_actual_stream_bytes() {
        let dir = tempdir().unwrap();
        let bytes = package(&plist(""), &[("large.txt", &[b'x'; 64])]);
        let importer = AlfredImporter::new(ImportLimits {
            max_archive_bytes: MAX_ARCHIVE_BYTES,
            max_files: MAX_FILES,
            max_uncompressed_bytes: 32,
        });
        let error = importer.import_bytes(&bytes, None, dir.path()).unwrap_err();
        assert!(matches!(error, ImportError::UncompressedTooLarge { .. }));
        assert!(!dir.path().read_dir().unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("quarantine-")
        }));
    }

    #[test]
    fn rejects_forged_small_central_directory_size_using_stream_count() {
        let dir = tempdir().unwrap();
        let mut raw = package(&plist(""), &[("large.txt", &[b'x'; 64])]);
        let central = raw
            .windows(4)
            .rposition(|window| window == b"\x50\x4b\x01\x02")
            .unwrap();
        raw[central + 24..central + 28].copy_from_slice(&1_u32.to_le_bytes());
        let importer = AlfredImporter::new(ImportLimits {
            max_archive_bytes: MAX_ARCHIVE_BYTES,
            max_files: MAX_FILES,
            max_uncompressed_bytes: 32,
        });
        let error = importer.import_bytes(&raw, None, dir.path()).unwrap_err();
        assert!(matches!(error, ImportError::UncompressedTooLarge { .. }));
    }

    #[test]
    fn detects_manifest_and_bundled_script_blockers() {
        let dir = tempdir().unwrap();
        let xml = plist(
            r#"<dict><key>uid</key><string>script</string><key>type</key><string>alfred.workflow.action.runscript</string><key>config</key><dict><key>script</key><string>echo ok</string></dict></dict>"#,
        );
        let bytes = package(
            &xml,
            &[
                (
                    "run.sh",
                    b"#!/bin/sh\nosascript -l JavaScript \"$alfred_workflow_data\"\n/usr/local/bin/private-tool",
                ),
                ("bin/private-tool", b"#!/bin/sh\n/usr/bin/osascript -e 'tell app'"),
            ],
        );
        let result = AlfredImporter::default()
            .import_bytes(&bytes, None, dir.path())
            .unwrap();
        assert!(
            result
                .report
                .blocking_reasons
                .iter()
                .any(|r| r.contains("osascript"))
        );
        assert!(
            result
                .report
                .blocking_reasons
                .iter()
                .any(|r| r.contains("JXA"))
        );
        assert!(
            result
                .report
                .blocking_reasons
                .iter()
                .any(|r| r.contains("private environment"))
        );
        assert!(
            result
                .report
                .blocking_reasons
                .iter()
                .any(|r| r.contains("absolute-path"))
        );
    }

    #[test]
    fn malicious_uid_is_serialized_without_toml_injection() {
        let dir = tempdir().unwrap();
        let xml = plist(
            r#"<dict><key>uid</key><string>bad\nuid\"\nextra = true</string><key>type</key><string>alfred.workflow.input.keyword</string></dict>"#,
        );
        let bytes = package(&xml, &[]);
        let result = AlfredImporter::default()
            .import_bytes(&bytes, None, dir.path())
            .unwrap();
        let workflow = fs::read_to_string(result.workflow_path).unwrap();
        assert!(!workflow.contains("extra = true"));
        sparkflow_core_ir::parse_files(&workflow, &fs::read_to_string(result.layout_path).unwrap())
            .unwrap();
    }
}
