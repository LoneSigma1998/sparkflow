use crate::emit::write_outputs;
use crate::plist_analyzer::{analyze_plist, scan_script_text};
use crate::{AlfredImporter, ImportError, ImportReport, ImportedFile, hex_digest};
use plist::Value;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

pub const MAX_ARCHIVE_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_FILES: usize = 2_000;
pub const MAX_UNCOMPRESSED_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_SCRIPT_SCAN_BYTES: u64 = 2 * 1024 * 1024;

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

#[derive(Debug, Clone)]
pub struct ExtractedEntry {
    pub path: String,
    pub size: u64,
    pub executable: bool,
    pub binary: bool,
    pub is_dir: bool,
}

pub fn import_path(
    importer: &AlfredImporter,
    archive_path: &Path,
    output_dir: &Path,
) -> Result<crate::ImportResult, ImportError> {
    let mut file = File::open(archive_path)?;
    let size = file.metadata()?.len();
    if size > importer.limits().max_archive_bytes {
        return Err(ImportError::ArchiveTooLarge {
            limit: importer.limits().max_archive_bytes,
            actual: size,
        });
    }
    let mut limited = Read::by_ref(&mut file).take(importer.limits().max_archive_bytes + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > importer.limits().max_archive_bytes {
        return Err(ImportError::ArchiveTooLarge {
            limit: importer.limits().max_archive_bytes,
            actual: bytes.len() as u64,
        });
    }
    import_bytes(importer, &bytes, archive_path.file_name(), output_dir)
}

pub fn import_bytes(
    importer: &AlfredImporter,
    bytes: &[u8],
    source_name: Option<&OsStr>,
    output_dir: &Path,
) -> Result<crate::ImportResult, ImportError> {
    let output_dir = prepare_output_dir(output_dir)?;
    let digest = hex_digest(bytes);
    let quarantine_dir = create_quarantine_dir(&output_dir, &digest)?;
    let result = import_into_quarantine(importer, bytes, source_name, &quarantine_dir, digest);
    if result.is_err() {
        let _ = fs::remove_dir_all(&quarantine_dir);
    }
    result
}

fn import_into_quarantine(
    importer: &AlfredImporter,
    bytes: &[u8],
    source_name: Option<&OsStr>,
    quarantine_dir: &Path,
    digest: String,
) -> Result<crate::ImportResult, ImportError> {
    let original_package = quarantine_dir.join(safe_original_name(source_name));
    write_new_file(&original_package, bytes)?;
    let payload = quarantine_dir.join("payload");
    fs::create_dir(&payload)?;
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    if archive.len() > importer.limits().max_files {
        return Err(ImportError::TooManyFiles {
            limit: importer.limits().max_files,
            actual: archive.len(),
        });
    }
    let mut total = 0_u64;
    let mut entries = Vec::with_capacity(archive.len());
    let mut plist_path = None;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let raw_name = entry.name().to_owned();
        let relative = validate_archive_path(&raw_name)?;
        if is_symlink(&entry) {
            return Err(ImportError::SymlinkEntry(raw_name));
        }
        let destination = payload.join(&relative);
        ensure_no_symlink_ancestors(&payload, &relative)?;
        if entry.is_dir() || raw_name.ends_with('/') {
            fs::create_dir_all(&destination)?;
            entries.push(ExtractedEntry {
                path: relative.to_string_lossy().replace('\\', "/"),
                size: 0,
                executable: false,
                binary: false,
                is_dir: true,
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
        let remaining = importer
            .limits()
            .max_uncompressed_bytes
            .saturating_sub(total);
        let copied = io::copy(
            &mut (&mut entry).take(remaining.saturating_add(1)),
            &mut output,
        )?;
        if copied > remaining {
            return Err(ImportError::UncompressedTooLarge {
                limit: importer.limits().max_uncompressed_bytes,
            });
        }
        output.sync_all()?;
        total = total
            .checked_add(copied)
            .ok_or(ImportError::UncompressedTooLarge {
                limit: importer.limits().max_uncompressed_bytes,
            })?;
        let executable = entry
            .unix_mode()
            .map(|mode| mode & 0o111 != 0)
            .unwrap_or(false);
        let binary =
            looks_like_binary(&destination) || (executable && !is_textual_extension(&relative));
        if relative.file_name() == Some(OsStr::new("info.plist")) {
            plist_path = Some(destination.clone());
        }
        entries.push(ExtractedEntry {
            path: relative.to_string_lossy().replace('\\', "/"),
            size: copied,
            executable,
            binary,
            is_dir: false,
        });
    }
    let plist_path = plist_path.ok_or(ImportError::MissingInfoPlist)?;
    let plist_bytes = read_bounded_file(&plist_path, importer.limits().max_uncompressed_bytes)?;
    let plist = Value::from_reader(Cursor::new(plist_bytes))
        .map_err(|error| ImportError::InvalidPlist(error.to_string()))?;
    let mut nodes = analyze_plist(&plist, &entries);
    let mut blocking = BTreeSet::new();
    for node in &nodes {
        blocking.extend(node.blocking_reasons.iter().cloned());
    }
    for entry in &entries {
        if entry.binary {
            blocking.insert("external closed binary".to_string());
        }
        if entry.is_dir {
            continue;
        }
        if is_script_candidate(&payload.join(&entry.path))? {
            let path = payload.join(&entry.path);
            let text = read_script(&path)?;
            blocking.extend(scan_script_text(&text));
        }
    }
    for node in &mut nodes {
        node.blocking_reasons = blocking.iter().cloned().collect();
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
        nodes,
        blocking_reasons: blocking.into_iter().collect(),
    };
    let (report_path, workflow_path, layout_path) = write_outputs(quarantine_dir, &report)?;
    Ok(crate::ImportResult {
        source_sha256: digest,
        quarantine_dir: quarantine_dir.to_path_buf(),
        original_package,
        report_path,
        workflow_path,
        layout_path,
        report,
    })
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
    for attempt in 0..100_u16 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let path = parent.join(format!("quarantine-{}{}", &digest[..16], suffix));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(ImportError::InvalidOutputDirectory(
        "unable to allocate a quarantine directory".into(),
    ))
}
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ImportError> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn safe_original_name(source_name: Option<&OsStr>) -> OsString {
    source_name
        .map(Path::new)
        .and_then(Path::file_name)
        .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
        .map(OsString::from)
        .unwrap_or_else(|| OsString::from("workflow.alfredworkflow"))
}

pub fn validate_archive_path(raw: &str) -> Result<PathBuf, ImportError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains(':') || raw.contains('\\') {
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
fn looks_like_binary(path: &Path) -> bool {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut bytes = [0_u8; 4];
    let size = file.read(&mut bytes).unwrap_or(0);
    size >= 2
        && (bytes.starts_with(b"MZ")
            || bytes.starts_with(b"\x7fELF")
            || bytes.starts_with(&[0xfe, 0xed])
            || bytes.starts_with(&[0xcf, 0xfa]))
}
fn is_textual_extension(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some(
            "sh" | "bash"
                | "zsh"
                | "py"
                | "rb"
                | "js"
                | "jxa"
                | "applescript"
                | "scpt"
                | "txt"
                | "json"
                | "xml"
                | "plist"
        )
    )
}
fn read_bounded_file(path: &Path, limit: u64) -> Result<Vec<u8>, ImportError> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(ImportError::UncompressedTooLarge { limit });
    }
    Ok(bytes)
}
fn is_script_path(path: &Path) -> bool {
    matches!(path.extension().and_then(|ext| ext.to_str()).map(|s| s.to_ascii_lowercase()), Some(ext) if matches!(ext.as_str(), "sh"|"bash"|"zsh"|"applescript"|"scpt"|"jxa"|"py"|"js"|"rb"))
}
fn is_script_candidate(path: &Path) -> Result<bool, ImportError> {
    if is_script_path(path) {
        return Ok(true);
    }
    let mut file = File::open(path)?;
    let mut prefix = [0_u8; 2];
    let count = file.read(&mut prefix)?;
    Ok(count == 2 && prefix == *b"#!")
}
fn read_script(path: &Path) -> Result<String, ImportError> {
    let bytes = read_bounded_file(path, MAX_SCRIPT_SCAN_BYTES).map_err(|error| {
        if matches!(error, ImportError::UncompressedTooLarge { .. }) {
            ImportError::ScriptTooLarge {
                path: path.display().to_string(),
                limit: MAX_SCRIPT_SCAN_BYTES,
            }
        } else {
            error
        }
    })?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    if text.starts_with("#!") || is_script_path(path) {
        Ok(text)
    } else {
        Ok(String::new())
    }
}
