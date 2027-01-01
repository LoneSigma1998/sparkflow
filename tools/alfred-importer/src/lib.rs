//! Zero-trust, static-only importer for `.alfredworkflow` packages.
//!
//! The importer never executes package code. It first validates and extracts the
//! archive into a fresh quarantine directory, then parses `info.plist` and emits
//! disabled draft artifacts for human review.

use plist::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zip::ZipArchive;

pub const MAX_ARCHIVE_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_FILES: usize = 2_000;
pub const MAX_UNCOMPRESSED_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    pub max_archive_bytes: u64,
    pub max_files: usize,
    pub max_uncompressed_bytes: u64,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: MAX_ARCHIVE_BYTES,
            max_files: MAX_FILES,
            max_uncompressed_bytes: MAX_UNCOMPRESSED_BYTES,
        }
    }
}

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
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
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
    pub uid: Option<String>,
    pub title: Option<String>,
    pub node_type: String,
    pub capabilities: Vec<String>,
    pub blocking_reasons: Vec<String>,
    pub enabled: bool,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Layout {
    schema_version: u32,
    source_sha256: String,
    quarantined: bool,
    nodes: Vec<LayoutNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LayoutNode {
    uid: Option<String>,
    title: Option<String>,
    node_type: String,
    x: i64,
    y: i64,
}

#[derive(Debug, Clone)]
struct ExtractedEntry {
    path: String,
    size: u64,
    executable: bool,
    binary: bool,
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

    /// Import an archive from disk. No script, binary, or workflow hook is run.
    pub fn import_path(
        &self,
        archive_path: impl AsRef<Path>,
        output_dir: impl AsRef<Path>,
    ) -> Result<ImportResult, ImportError> {
        let archive_path = archive_path.as_ref();
        let bytes = fs::read(archive_path)?;
        self.import_bytes(&bytes, archive_path.file_name(), output_dir)
    }

    /// Import archive bytes into a newly created quarantine directory.
    pub fn import_bytes(
        &self,
        bytes: &[u8],
        source_name: Option<&std::ffi::OsStr>,
        output_dir: impl AsRef<Path>,
    ) -> Result<ImportResult, ImportError> {
        self.check_archive_size(bytes.len() as u64)?;
        let digest = hex_digest(bytes);
        let output_dir = prepare_output_dir(output_dir.as_ref())?;
        let quarantine_dir = create_quarantine_dir(&output_dir, &digest)?;
        let result = self.import_into_quarantine(bytes, source_name, &quarantine_dir, digest);
        if result.is_err() {
            let _ = fs::remove_dir_all(&quarantine_dir);
        }
        result
    }

    fn check_archive_size(&self, size: u64) -> Result<(), ImportError> {
        if size > self.limits.max_archive_bytes {
            return Err(ImportError::ArchiveTooLarge {
                limit: self.limits.max_archive_bytes,
                actual: size,
            });
        }
        Ok(())
    }

    fn import_into_quarantine(
        &self,
        bytes: &[u8],
        source_name: Option<&std::ffi::OsStr>,
        quarantine_dir: &Path,
        digest: String,
    ) -> Result<ImportResult, ImportError> {
        let original_name = safe_original_name(source_name);
        let original_package = quarantine_dir.join(original_name);
        write_new_file(&original_package, bytes)?;

        let cursor = Cursor::new(bytes);
        let mut archive = ZipArchive::new(cursor)?;
        if archive.len() > self.limits.max_files {
            return Err(ImportError::TooManyFiles {
                limit: self.limits.max_files,
                actual: archive.len(),
            });
        }

        let mut total_uncompressed = 0_u64;
        let mut entries = Vec::with_capacity(archive.len());
        let mut plist_bytes = None;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            let raw_name = entry.name().to_owned();
            let relative = validate_archive_path(&raw_name)?;
            if is_symlink(&entry) {
                return Err(ImportError::SymlinkEntry(raw_name));
            }
            let size = entry.size();
            total_uncompressed =
                total_uncompressed
                    .checked_add(size)
                    .ok_or(ImportError::UncompressedTooLarge {
                        limit: self.limits.max_uncompressed_bytes,
                    })?;
            if total_uncompressed > self.limits.max_uncompressed_bytes {
                return Err(ImportError::UncompressedTooLarge {
                    limit: self.limits.max_uncompressed_bytes,
                });
            }

            let destination = quarantine_dir.join(&relative);
            ensure_no_symlink_ancestors(quarantine_dir, &relative)?;
            if entry.is_dir() || raw_name.ends_with('/') {
                fs::create_dir_all(&destination)?;
                entries.push(ExtractedEntry {
                    path: relative.to_string_lossy().replace('\\', "/"),
                    size: 0,
                    executable: false,
                    binary: false,
                });
                continue;
            }
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)?;
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            if content.len() as u64 != size {
                return Err(ImportError::UncompressedTooLarge {
                    limit: self.limits.max_uncompressed_bytes,
                });
            }
            output.write_all(&content)?;
            output.sync_all()?;
            let executable = entry
                .unix_mode()
                .map(|mode| mode & 0o111 != 0)
                .unwrap_or(false);
            let binary =
                looks_like_binary(&content) || executable && !is_textual_extension(&relative);
            if relative == Path::new("info.plist") || relative.ends_with(Path::new("/info.plist")) {
                plist_bytes = Some(content.clone());
            }
            entries.push(ExtractedEntry {
                path: relative.to_string_lossy().replace('\\', "/"),
                size,
                executable,
                binary,
            });
        }

        let plist_bytes = plist_bytes.ok_or(ImportError::MissingInfoPlist)?;
        let plist = Value::from_reader(Cursor::new(plist_bytes))
            .map_err(|error| ImportError::InvalidPlist(error.to_string()))?;
        let nodes = analyze_plist(&plist, &entries);
        let mut blocking_reasons = BTreeSet::new();
        for node in &nodes {
            blocking_reasons.extend(node.blocking_reasons.iter().cloned());
        }
        for entry in &entries {
            if entry.binary {
                blocking_reasons.insert("external closed binary".to_string());
            }
        }
        let report = ImportReport {
            schema_version: 1,
            source_sha256: digest.clone(),
            platform: vec!["macos".to_string()],
            quarantined: true,
            execution_enabled: false,
            files: entries
                .iter()
                .map(|entry| ImportedFile {
                    path: entry.path.clone(),
                    size: entry.size,
                    executable: entry.executable,
                    binary: entry.binary,
                })
                .collect(),
            nodes: nodes.clone(),
            blocking_reasons: blocking_reasons.into_iter().collect(),
        };

        let report_path = quarantine_dir.join("import-report.json");
        write_json(&report_path, &report)?;
        let workflow_path = quarantine_dir.join("workflow.toml");
        write_workflow(&workflow_path, &report)?;
        let layout_path = quarantine_dir.join("layout.json");
        write_layout(&layout_path, &report)?;

        Ok(ImportResult {
            source_sha256: digest,
            quarantine_dir: quarantine_dir.to_path_buf(),
            original_package,
            report_path,
            workflow_path,
            layout_path,
            report,
        })
    }
}

/// Convenience wrapper using the default quarantine limits.
pub fn import_archive(
    archive_path: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
) -> Result<ImportResult, ImportError> {
    AlfredImporter::default().import_path(archive_path, output_dir)
}

fn prepare_output_dir(path: &Path) -> Result<PathBuf, ImportError> {
    fs::create_dir_all(path)?;
    let canonical = fs::canonicalize(path)?;
    if !canonical.is_dir() {
        return Err(ImportError::InvalidOutputDirectory(
            canonical.display().to_string(),
        ));
    }
    Ok(canonical)
}

fn create_quarantine_dir(parent: &Path, digest: &str) -> Result<PathBuf, ImportError> {
    let prefix = &digest[..16];
    for attempt in 0..100_u16 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let path = parent.join(format!("quarantine-{prefix}{suffix}"));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(ImportError::InvalidOutputDirectory(
        "unable to allocate a quarantine directory".to_string(),
    ))
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ImportError> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn safe_original_name(source_name: Option<&std::ffi::OsStr>) -> OsString {
    source_name
        .map(Path::new)
        .and_then(Path::file_name)
        .filter(|name| !name.is_empty())
        .map(OsString::from)
        .unwrap_or_else(|| OsString::from("workflow.alfredworkflow"))
}

fn validate_archive_path(raw: &str) -> Result<PathBuf, ImportError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(ImportError::UnsafePath(raw.to_string()));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(ImportError::UnsafePath(raw.to_string()));
    }
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ImportError::UnsafePath(raw.to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ImportError::UnsafePath(raw.to_string()));
    }
    Ok(clean)
}

fn ensure_no_symlink_ancestors(root: &Path, relative: &Path) -> Result<(), ImportError> {
    let mut current = root.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        current.push(component.as_os_str());
        if components.peek().is_none() {
            break;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(ImportError::SymlinkEscape(relative.display().to_string()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn is_symlink<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> bool {
    entry
        .unix_mode()
        .map(|mode| mode & 0o170000 == 0o120000)
        .unwrap_or(false)
}

fn looks_like_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
}

fn is_textual_extension(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("sh")
            | Some("bash")
            | Some("zsh")
            | Some("py")
            | Some("rb")
            | Some("js")
            | Some("jxa")
            | Some("applescript")
            | Some("scpt")
            | Some("txt")
            | Some("json")
            | Some("xml")
            | Some("plist")
    )
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn analyze_plist(value: &Value, entries: &[ExtractedEntry]) -> Vec<ImportedNode> {
    let objects = match value {
        Value::Dictionary(dictionary) => dictionary.get("objects").and_then(Value::as_array),
        _ => None,
    };
    if let Some(objects) = objects {
        let nodes = objects
            .iter()
            .filter_map(|object| analyze_object(object, entries))
            .collect::<Vec<_>>();
        if !nodes.is_empty() {
            return nodes;
        }
    }
    let mut reasons = BTreeSet::new();
    let mut text = String::new();
    collect_strings(value, &mut text);
    reasons.extend(detect_blocking_reasons(&text));
    vec![ImportedNode {
        uid: None,
        title: None,
        node_type: "workflow".to_string(),
        capabilities: vec!["static-analysis".to_string()],
        blocking_reasons: reasons.into_iter().collect(),
        enabled: false,
        quarantined: true,
    }]
}

fn analyze_object(value: &Value, entries: &[ExtractedEntry]) -> Option<ImportedNode> {
    let dictionary = value.as_dictionary()?;
    let node_type = dictionary
        .get("type")
        .and_then(Value::as_string)
        .unwrap_or("unknown")
        .to_string();
    let uid = dictionary
        .get("uid")
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);
    let title = dictionary
        .get("title")
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);
    let mut text = String::new();
    collect_strings(value, &mut text);
    let lower_type = node_type.to_ascii_lowercase();
    let mut capabilities = BTreeSet::new();
    if lower_type.contains("hotkey") {
        capabilities.insert("hotkey".to_string());
    }
    if lower_type.contains("keyword") {
        capabilities.insert("keyword".to_string());
    }
    if lower_type.contains("snippet") {
        capabilities.insert("snippet".to_string());
    }
    if lower_type.contains("scriptfilter") || lower_type.contains("script filter") {
        capabilities.insert("script-filter".to_string());
    }
    if lower_type.contains("runscript") || lower_type.contains("run script") {
        capabilities.insert("run-script".to_string());
    }
    if lower_type.contains("openurl") || lower_type.contains("open url") {
        capabilities.insert("open-url".to_string());
    }
    if lower_type.contains("copy") && lower_type.contains("clipboard") {
        capabilities.insert("copy-to-clipboard".to_string());
    }
    if lower_type.contains("terminal") {
        capabilities.insert("terminal-command".to_string());
    }
    if capabilities.is_empty() {
        capabilities.insert("static-analysis".to_string());
    }
    let mut reasons = detect_blocking_reasons(&text);
    if entries
        .iter()
        .any(|entry| entry.binary && text.contains(&entry.path))
    {
        reasons.insert("external closed binary".to_string());
    }
    Some(ImportedNode {
        uid,
        title,
        node_type,
        capabilities: capabilities.into_iter().collect(),
        blocking_reasons: reasons.into_iter().collect(),
        enabled: false,
        quarantined: true,
    })
}

fn collect_strings(value: &Value, output: &mut String) {
    match value {
        Value::String(string) => {
            output.push_str(string);
            output.push('\n');
        }
        Value::Array(array) => {
            for item in array {
                collect_strings(item, output);
            }
        }
        Value::Dictionary(dictionary) => {
            for (key, item) in dictionary {
                output.push_str(key);
                output.push('\n');
                collect_strings(item, output);
            }
        }
        _ => {}
    }
}

fn detect_blocking_reasons(text: &str) -> BTreeSet<String> {
    let lower = text.to_ascii_lowercase();
    let mut reasons = BTreeSet::new();
    if lower.contains("applescript") || lower.contains("osascript") {
        reasons.insert("AppleScript / osascript".to_string());
    }
    if lower.contains("jxa")
        || lower.contains("javascript for automation")
        || lower.contains("osascript -l javascript")
        || lower.contains("osascript -l jxa")
    {
        reasons.insert("JXA".to_string());
    }
    if lower.contains("alfred ui script")
        || lower.contains("ui script")
        || lower.contains("alfreduiscript")
    {
        reasons.insert("Alfred UI Script".to_string());
    }
    if lower.contains("alfred_workflow")
        || lower.contains("alfred preferences")
        || lower.contains("alfred_preferences")
    {
        reasons.insert("private environment variable".to_string());
    }
    reasons
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), ImportError> {
    let mut file = File::create(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn write_workflow(path: &Path, report: &ImportReport) -> Result<(), ImportError> {
    let mut output = String::new();
    output.push_str("version = 1\n");
    output.push_str("platform = [\"macos\"]\n");
    output.push_str(&format!("source_sha256 = \"{}\"\n", report.source_sha256));
    output.push_str("enabled = false\nquarantined = true\n\n");
    for node in &report.nodes {
        output.push_str("[[nodes]]\n");
        if let Some(uid) = &node.uid {
            output.push_str(&format!("uid = \"{}\"\n", toml_escape(uid)));
        }
        output.push_str(&format!("kind = \"{}\"\n", toml_escape(&node.node_type)));
        output.push_str("enabled = false\nquarantined = true\n");
        output.push_str("capabilities = [");
        for (index, capability) in node.capabilities.iter().enumerate() {
            if index > 0 {
                output.push_str(", ");
            }
            output.push_str(&format!("\"{}\"", toml_escape(capability)));
        }
        output.push_str("]\n");
        output.push_str("blocking_reasons = [");
        for (index, reason) in node.blocking_reasons.iter().enumerate() {
            if index > 0 {
                output.push_str(", ");
            }
            output.push_str(&format!("\"{}\"", toml_escape(reason)));
        }
        output.push_str("]\n\n");
    }
    fs::write(path, output)?;
    Ok(())
}

fn write_layout(path: &Path, report: &ImportReport) -> Result<(), ImportError> {
    let layout = Layout {
        schema_version: 1,
        source_sha256: report.source_sha256.clone(),
        quarantined: true,
        nodes: report
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| LayoutNode {
                uid: node.uid.clone(),
                title: node.title.clone(),
                node_type: node.node_type.clone(),
                x: (index as i64 % 4) * 240,
                y: (index as i64 / 4) * 140,
            })
            .collect(),
    };
    write_json(path, &layout)
}

fn toml_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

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
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>objects</key><array>{objects}</array></dict></plist>"#
        )
    }

    #[test]
    fn imports_to_quarantine_with_disabled_nodes_and_hash() {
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
        assert!(result
            .quarantine_dir
            .starts_with(fs::canonicalize(dir.path()).unwrap()));
        assert_eq!(result.report.platform, vec!["macos"]);
        assert!(!result.report.execution_enabled);
        assert!(result.report.nodes[0].quarantined);
        assert!(!result.report.nodes[0].enabled);
        assert!(result.original_package.exists());
        assert!(result.report_path.exists());
        assert!(result.layout_path.exists());
        let expected = hex_digest(&bytes);
        assert_eq!(result.source_sha256, expected);
        let workflow = fs::read_to_string(result.workflow_path).unwrap();
        assert!(workflow.contains("enabled = false"));
        assert!(workflow.contains("quarantined = true"));
    }

    #[test]
    fn rejects_parent_path() {
        let dir = tempdir().unwrap();
        let mut bytes = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut bytes);
        writer
            .start_file("../escape", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"x").unwrap();
        writer.finish().unwrap();
        let error = AlfredImporter::default()
            .import_bytes(&bytes.into_inner(), None, dir.path())
            .unwrap_err();
        assert!(matches!(error, ImportError::UnsafePath(_)));
    }

    #[test]
    fn rejects_absolute_path() {
        let dir = tempdir().unwrap();
        let mut bytes = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut bytes);
        writer
            .start_file("/tmp/escape", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"x").unwrap();
        writer.finish().unwrap();
        let error = AlfredImporter::default()
            .import_bytes(&bytes.into_inner(), None, dir.path())
            .unwrap_err();
        assert!(matches!(error, ImportError::UnsafePath(_)));
    }

    #[test]
    fn rejects_symlink_entries_before_extraction() {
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
        let symlink_mode = (0o120777_u32 << 16).to_le_bytes();
        raw[central + 38..central + 42].copy_from_slice(&symlink_mode);
        let error = AlfredImporter::default()
            .import_bytes(&raw, None, dir.path())
            .unwrap_err();
        assert!(matches!(error, ImportError::SymlinkEntry(_)));
    }

    #[test]
    fn rejects_zip_bomb_by_expanded_limit() {
        let dir = tempdir().unwrap();
        let bytes = package(&plist(""), &[("large.txt", &[b'x'; 64])]);
        let importer = AlfredImporter::new(ImportLimits {
            max_archive_bytes: MAX_ARCHIVE_BYTES,
            max_files: MAX_FILES,
            max_uncompressed_bytes: 32,
        });
        let error = importer.import_bytes(&bytes, None, dir.path()).unwrap_err();
        assert!(matches!(error, ImportError::UncompressedTooLarge { .. }));
    }

    #[test]
    fn detects_apple_script_jxa_and_private_environment() {
        let dir = tempdir().unwrap();
        let xml = plist(
            r#"<dict><key>uid</key><string>script</string><key>type</key><string>alfred.workflow.action.runscript</string><key>config</key><dict><key>script</key><string>osascript -l JavaScript "$alfred_workflow_data"</string></dict></dict>"#,
        );
        let bytes = package(&xml, &[]);
        let result = AlfredImporter::default()
            .import_bytes(&bytes, None, dir.path())
            .unwrap();
        let reasons = &result.report.nodes[0].blocking_reasons;
        assert!(reasons.iter().any(|reason| reason.contains("AppleScript")));
        assert!(reasons.iter().any(|reason| reason == "JXA"));
        assert!(reasons
            .iter()
            .any(|reason| reason == "private environment variable"));
        assert!(result.report.blocking_reasons.len() >= 3);
    }

    #[test]
    fn identifies_script_filter_open_url_and_clipboard_capabilities() {
        let dir = tempdir().unwrap();
        let xml = plist(
            r#"
            <dict><key>uid</key><string>sf</string><key>type</key><string>alfred.workflow.input.scriptfilter</string></dict>
            <dict><key>uid</key><string>url</string><key>type</key><string>alfred.workflow.action.openurl</string></dict>
            <dict><key>uid</key><string>copy</string><key>type</key><string>alfred.workflow.action.copytoclipboard</string></dict>"#,
        );
        let bytes = package(&xml, &[]);
        let result = AlfredImporter::default()
            .import_bytes(&bytes, None, dir.path())
            .unwrap();
        assert_eq!(result.report.nodes.len(), 3);
        assert!(result
            .report
            .nodes
            .iter()
            .any(|node| node.capabilities.contains(&"script-filter".to_string())));
        assert!(result
            .report
            .nodes
            .iter()
            .any(|node| node.capabilities.contains(&"open-url".to_string())));
        assert!(result
            .report
            .nodes
            .iter()
            .any(|node| node.capabilities.contains(&"copy-to-clipboard".to_string())));
    }
}
