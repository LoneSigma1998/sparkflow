//! Controlled script interpreter resolution (zero ambient `PATH` lookup), bounded
//! SHA-256 digest caching, and ephemeral private (`0o700`/`0o600`) frozen script
//! materialization (`#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use crate::plugins::plugin_exec::WorkflowToml;
use crate::plugins::plugin_integrity::{MAX_SCRIPT_FILE_BYTES, sha256_hex};
use crate::plugins::{InstalledPlugin, PluginError, non_empty};

const MAX_FULL_INTERP_HASH_BYTES: u64 = 4 * 1024 * 1024;
const LARGE_INTERP_PREFIX_BYTES: usize = 1024 * 1024;
const MAX_DIGEST_CACHE_ENTRIES: usize = 64;
const MAX_CONCURRENT_REAPERS: usize = 16;
static FROZEN_NONCE: AtomicU64 = AtomicU64::new(1);
static ACTIVE_REAPERS: AtomicUsize = AtomicUsize::new(0);

struct ReaperSlotGuard;
impl Drop for ReaperSlotGuard {
    fn drop(&mut self) {
        ACTIVE_REAPERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Runs `task` on a bounded lightweight reaper thread (capped at `MAX_CONCURRENT_REAPERS`)
/// so timed-out host eviction never blocks the 120ms hot/warm caller. Falls back to
/// synchronous execution if the reaper cap is reached or thread spawning fails.
pub(crate) fn spawn_bounded_reaper(name: &str, task: impl FnOnce() + Send + 'static) {
    let mut cur = ACTIVE_REAPERS.load(Ordering::Acquire);
    let reserved = loop {
        if cur >= MAX_CONCURRENT_REAPERS {
            break false;
        }
        match ACTIVE_REAPERS.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break true,
            Err(next) => cur = next,
        }
    };
    if reserved {
        let guard = ReaperSlotGuard;
        let _ = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let _guard = guard;
                task();
            });
        return;
    }
    task();
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedInterpreter {
    pub(crate) canonical_path: PathBuf,
    pub(crate) sha256: String,
}

type DigestCacheKey = (PathBuf, u64, u128);
static INTERP_DIGEST_CACHE: OnceLock<Mutex<BTreeMap<DigestCacheKey, String>>> = OnceLock::new();

#[cfg(target_os = "macos")]
const MACOS_TRUSTED_ROOTS: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/usr/local",
    "/opt/homebrew",
    "/Library/Developer/CommandLineTools",
    "/Library/Frameworks/Python.framework",
    "/Applications/Xcode.app/Contents/Developer",
];

#[cfg(target_os = "macos")]
const MACOS_SEARCH_DIRS: &[&str] = &[
    "/Library/Developer/CommandLineTools/usr/bin",
    "/Applications/Xcode.app/Contents/Developer/usr/bin",
    "/Library/Frameworks/Python.framework/Versions/Current/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
];

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_TRUSTED_ROOTS: &[&str] = &[
    "/usr/local",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/lib",
];

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_SEARCH_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

/// Resolves an allowed script interpreter strictly from OS-controlled directories
/// (NEVER consulting ambient `PATH`), canonicalizes it, validates it is a regular
/// executable file under a trusted root, and computes its cached bounded SHA-256 digest.
pub(crate) fn resolve_controlled_interpreter(
    interpreter: &str,
) -> Result<ResolvedInterpreter, PluginError> {
    if interpreter.is_empty()
        || interpreter != interpreter.trim()
        || interpreter.contains('\0')
        || interpreter.chars().any(char::is_control)
    {
        return Err(PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if !matches!(
        interpreter,
        "/bin/sh" | "sh" | "bash" | "python3" | "node" | "pwsh" | "cmd"
    ) {
        return Err(PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }

    let canonical_path = resolve_platform_interpreter(interpreter)?;
    let sha256 = cached_interpreter_digest(&canonical_path)?;
    Ok(ResolvedInterpreter {
        canonical_path,
        sha256,
    })
}

#[cfg(unix)]
fn is_under_trusted_root(path: &Path, roots: &[&str]) -> bool {
    if roots.iter().any(|root| path.starts_with(Path::new(root))) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        // Support versioned Xcode bundles (e.g. /Applications/Xcode_16.2.app/Contents/Developer/...)
        // resolved via /Applications/Xcode.app symlink on CI and developer macOS hosts.
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix("/Applications/"))
            && let Some((bundle, tail)) = rest.split_once('/')
            && bundle.starts_with("Xcode")
            && bundle.ends_with(".app")
            && tail.starts_with("Contents/Developer/")
        {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn validate_unix_canonical_exe(candidate: &Path, roots: &[&str]) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let canonical = fs::canonicalize(candidate).ok()?;
    if !canonical.is_absolute() || !is_under_trusted_root(&canonical, roots) {
        return None;
    }
    let meta = fs::symlink_metadata(&canonical).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || (meta.permissions().mode() & 0o111) == 0
    {
        return None;
    }
    Some(canonical)
}

#[cfg(target_os = "macos")]
fn resolve_platform_interpreter(interpreter: &str) -> Result<PathBuf, PluginError> {
    if interpreter == "/bin/sh" {
        return validate_unix_canonical_exe(Path::new("/bin/sh"), MACOS_TRUSTED_ROOTS)
            .ok_or_else(|| PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if matches!(interpreter, "python3" | "node" | "bash" | "sh") {
        for dir in MACOS_SEARCH_DIRS {
            let cand = Path::new(dir).join(interpreter);
            if let Some(canonical) = validate_unix_canonical_exe(&cand, MACOS_TRUSTED_ROOTS) {
                return Ok(canonical);
            }
        }
    }
    Err(PluginError::DisallowedInterpreter(format!(
        "{interpreter} (not found in controlled macOS directories)"
    )))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_platform_interpreter(interpreter: &str) -> Result<PathBuf, PluginError> {
    if interpreter == "/bin/sh" {
        return validate_unix_canonical_exe(Path::new("/bin/sh"), UNIX_TRUSTED_ROOTS)
            .ok_or_else(|| PluginError::DisallowedInterpreter(interpreter.to_owned()));
    }
    if matches!(interpreter, "python3" | "node" | "bash" | "sh") {
        for dir in UNIX_SEARCH_DIRS {
            let cand = Path::new(dir).join(interpreter);
            if let Some(canonical) = validate_unix_canonical_exe(&cand, UNIX_TRUSTED_ROOTS) {
                return Ok(canonical);
            }
        }
    }
    Err(PluginError::DisallowedInterpreter(format!(
        "{interpreter} (not found in controlled Unix directories)"
    )))
}

#[cfg(windows)]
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

#[cfg(windows)]
fn is_windows_apps_alias(path: &Path) -> bool {
    path.to_string_lossy()
        .to_ascii_lowercase()
        .contains(r"\windowsapps\")
}

#[cfg(windows)]
fn validate_windows_candidate(path: &Path) -> Option<PathBuf> {
    if is_windows_apps_alias(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let canonical = fs::canonicalize(path).ok()?;
    if is_windows_apps_alias(&canonical) {
        return None;
    }
    let canon_meta = fs::symlink_metadata(&canonical).ok()?;
    if canon_meta.file_type().is_symlink() || !canon_meta.is_file() || canon_meta.len() == 0 {
        return None;
    }
    Some(strip_extended_prefix(canonical))
}

#[cfg(windows)]
fn trusted_program_files_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for env_name in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(val) = std::env::var_os(env_name) {
            let p = PathBuf::from(val);
            let s = p.to_string_lossy();
            let b = s.as_bytes();
            let valid_drive =
                b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
            if valid_drive
                && fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                && !roots.contains(&p)
            {
                roots.push(p);
            }
        }
    }
    let fallback = PathBuf::from(r"C:\Program Files");
    if !roots.contains(&fallback) {
        roots.push(fallback);
    }
    roots
}

#[cfg(windows)]
fn parse_version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
}

#[cfg(windows)]
fn highest_toolcache_exe(root: &Path, sub_rel: &str) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(root).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(root)
        .ok()?
        .take(128)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            let m = fs::symlink_metadata(&path).ok()?;
            if m.file_type().is_symlink() || !m.is_dir() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let ver = parse_version_key(&name);
            Some((ver, name, path.join(sub_rel)))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates
        .into_iter()
        .find_map(|(_, _, cand)| validate_windows_candidate(&cand))
}

#[cfg(windows)]
fn highest_python3_dir_exe(parent: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(parent).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(parent)
        .ok()?
        .take(256)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().starts_with("python3") {
                return None;
            }
            let path = entry.path();
            let m = fs::symlink_metadata(&path).ok()?;
            if m.file_type().is_symlink() || !m.is_dir() {
                return None;
            }
            let ver = parse_version_key(&name);
            Some((ver, name, path.join("python.exe")))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates
        .into_iter()
        .find_map(|(_, _, cand)| validate_windows_candidate(&cand))
}

#[cfg(windows)]
fn resolve_platform_interpreter(interpreter: &str) -> Result<PathBuf, PluginError> {
    let not_found = || {
        PluginError::DisallowedInterpreter(format!(
            "{interpreter} (not found in controlled Windows directories)"
        ))
    };
    let pf_roots = trusted_program_files_roots();
    match interpreter {
        "cmd" => {
            let raw = sparkflow_core_kernel::trusted_windows_system_exe(r"System32\cmd.exe");
            let path = Path::new(&raw);
            sparkflow_core_kernel::validate_windows_system_executable(path)
                .map_err(|_| not_found())?;
            validate_windows_candidate(path).ok_or_else(not_found)
        }
        "pwsh" => {
            for root in &pf_roots {
                if let Some(p) = validate_windows_candidate(&root.join(r"PowerShell\7\pwsh.exe")) {
                    return Ok(p);
                }
            }
            let ps = sparkflow_core_kernel::trusted_windows_system_exe(
                r"System32\WindowsPowerShell\v1.0\powershell.exe",
            );
            let path = Path::new(&ps);
            sparkflow_core_kernel::validate_windows_system_executable(path)
                .map_err(|_| not_found())?;
            validate_windows_candidate(path).ok_or_else(not_found)
        }
        "/bin/sh" | "sh" | "bash" => {
            let rels: &[&str] = if interpreter == "bash" {
                &[r"Git\bin\bash.exe", r"Git\usr\bin\bash.exe"]
            } else {
                &[
                    r"Git\bin\sh.exe",
                    r"Git\usr\bin\sh.exe",
                    r"Git\bin\bash.exe",
                    r"Git\usr\bin\bash.exe",
                ]
            };
            for root in &pf_roots {
                for rel in rels {
                    if let Some(p) = validate_windows_candidate(&root.join(rel)) {
                        return Ok(p);
                    }
                }
            }
            Err(not_found())
        }
        "python3" => {
            if let Some(p) = highest_toolcache_exe(
                Path::new(r"C:\hostedtoolcache\windows\Python"),
                r"x64\python.exe",
            ) {
                return Ok(p);
            }
            for root in &pf_roots {
                if let Some(p) = highest_python3_dir_exe(root) {
                    return Ok(p);
                }
            }
            if let Some(p) = highest_python3_dir_exe(Path::new(r"C:\")) {
                return Ok(p);
            }
            Err(not_found())
        }
        "node" => {
            if let Some(p) = highest_toolcache_exe(
                Path::new(r"C:\hostedtoolcache\windows\node"),
                r"x64\node.exe",
            ) {
                return Ok(p);
            }
            for root in &pf_roots {
                if let Some(p) = validate_windows_candidate(&root.join(r"nodejs\node.exe")) {
                    return Ok(p);
                }
            }
            Err(not_found())
        }
        _ => Err(PluginError::DisallowedInterpreter(interpreter.to_owned())),
    }
}

fn modified_nanos(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

fn cached_interpreter_digest(canonical_path: &Path) -> Result<String, PluginError> {
    let meta = fs::symlink_metadata(canonical_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::Execution(format!(
            "interpreter `{}` is not a regular non-symlink file",
            canonical_path.display()
        )));
    }
    let key: DigestCacheKey = (
        canonical_path.to_path_buf(),
        meta.len(),
        modified_nanos(&meta),
    );
    let cache = INTERP_DIGEST_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(&key)
    {
        return Ok(hit.clone());
    }
    let digest = compute_bounded_interpreter_digest(canonical_path, &meta)?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_DIGEST_CACHE_ENTRIES
            && !guard.contains_key(&key)
            && let Some(first) = guard.keys().next().cloned()
        {
            guard.remove(&first);
        }
        guard.insert(key, digest.clone());
    }
    Ok(digest)
}

fn compute_bounded_interpreter_digest(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<String, PluginError> {
    let mtime_ns = modified_nanos(meta);
    match fs::File::open(path) {
        Ok(file) => {
            let fmeta = file.metadata()?;
            if !fmeta.is_file() {
                return Err(PluginError::Execution(format!(
                    "interpreter `{}` is not a regular file",
                    path.display()
                )));
            }
            if fmeta.len() <= MAX_FULL_INTERP_HASH_BYTES {
                let mut buf = Vec::with_capacity(fmeta.len() as usize);
                file.take(MAX_FULL_INTERP_HASH_BYTES + 1)
                    .read_to_end(&mut buf)?;
                if buf.len() as u64 <= MAX_FULL_INTERP_HASH_BYTES {
                    return Ok(format!("sha256:{}", sha256_hex(&buf)));
                }
            }
            let mut prefix = Vec::with_capacity(LARGE_INTERP_PREFIX_BYTES);
            fs::File::open(path)?
                .take(LARGE_INTERP_PREFIX_BYTES as u64)
                .read_to_end(&mut prefix)?;
            let mut payload = Vec::with_capacity(64 + prefix.len());
            payload.extend_from_slice(b"sparkflow:interp-bounded:v1\0");
            payload.extend_from_slice(&fmeta.len().to_le_bytes());
            payload.extend_from_slice(&mtime_ns.to_le_bytes());
            payload.extend_from_slice(&prefix);
            Ok(format!("sha256:{}", sha256_hex(&payload)))
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let mut payload = Vec::with_capacity(128);
            payload.extend_from_slice(b"sparkflow:interp-meta:v1\0");
            payload.extend_from_slice(path.to_string_lossy().as_bytes());
            payload.push(0);
            payload.extend_from_slice(&meta.len().to_le_bytes());
            payload.extend_from_slice(&mtime_ns.to_le_bytes());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                payload.extend_from_slice(&meta.dev().to_le_bytes());
                payload.extend_from_slice(&meta.ino().to_le_bytes());
                payload.extend_from_slice(&meta.mode().to_le_bytes());
            }
            Ok(format!("sha256:{}", sha256_hex(&payload)))
        }
        Err(err) => Err(PluginError::Io(err)),
    }
}

/// Extracts the declared interpreter from raw `workflow.toml` bytes.
pub(crate) fn extract_workflow_interpreter(raw_workflow_toml: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw_workflow_toml).ok()?;
    let wf: WorkflowToml = toml::from_str(text).ok()?;
    if let (Some(_), Some(ip)) = (
        non_empty(wf.script.as_deref()),
        non_empty(wf.interpreter.as_deref()),
    ) {
        return Some(ip.to_owned());
    }
    for node in &wf.nodes {
        if let Some(c) = &node.config
            && (node.node_type.eq_ignore_ascii_case("script")
                || (c.script.is_some() && c.interpreter.is_some()))
            && let (Some(_), Some(ip)) = (
                non_empty(c.script.as_deref()),
                non_empty(c.interpreter.as_deref()),
            )
        {
            return Some(ip.to_owned());
        }
    }
    None
}

/// Extracts the declared interpreter from raw script filter `plugin.json`/`alfred-script.json` bytes.
pub(crate) fn extract_script_manifest_interpreter(manifest_bytes: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(manifest_bytes).ok()?;
    non_empty(val.get("interpreter").and_then(serde_json::Value::as_str)).map(str::to_owned)
}

/// Validates and extracts a safe single filename preserving extension (e.g. `run.py`, `run.cmd`).
pub(crate) fn sanitize_script_filename(script_path: &Path) -> Result<String, PluginError> {
    let raw = script_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty()
        || raw.len() > 128
        || raw.contains(['/', '\\', '\0', '<', '>', ':', '"', '|', '?', '*'])
        || raw.chars().any(char::is_control)
    {
        return Err(PluginError::UnsafePath(script_path.display().to_string()));
    }
    let mut comps = Path::new(raw).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(PluginError::UnsafePath(script_path.display().to_string()));
    }
    Ok(raw.to_owned())
}

/// Ephemeral private (`0o700` dir, `0o600` file on Unix) copy of a plugin's scan-time
/// frozen script bytes, automatically deleted when dropped after child exit.
pub(crate) struct FrozenScriptFile {
    dir: PathBuf,
    script_path: PathBuf,
}

impl FrozenScriptFile {
    pub(crate) fn materialize(plugin: &InstalledPlugin) -> Result<Self, PluginError> {
        let integrity = &plugin.trust.integrity;
        let bytes = integrity
            .frozen_script_bytes
            .as_deref()
            .ok_or_else(|| PluginError::Execution("missing frozen script bytes".into()))?;
        if bytes.len() > MAX_SCRIPT_FILE_BYTES {
            return Err(PluginError::Execution(format!(
                "frozen script exceeds {MAX_SCRIPT_FILE_BYTES} bytes"
            )));
        }
        let frozen_digest = sha256_hex(bytes);
        if !integrity
            .tracked_files
            .iter()
            .any(|f| !f.normalize_lf && f.sha256_hex == frozen_digest)
        {
            return Err(PluginError::Execution(
                "frozen script digest mismatch against tracked package integrity".into(),
            ));
        }
        let filename = match integrity.script_filename.as_deref() {
            Some(name) => sanitize_script_filename(Path::new(name))?,
            None => "script".to_owned(),
        };

        let base = std::env::temp_dir();
        let mut last_err = None;
        let mut dir = None;
        for _ in 0..8 {
            let tag = format!(
                "sf-sc-{}-{}",
                std::process::id(),
                FROZEN_NONCE.fetch_add(1, Ordering::Relaxed)
            );
            let cand = base.join(tag);
            match create_private_dir(&cand) {
                Ok(()) => {
                    dir = Some(cand);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                }
                Err(e) => return Err(PluginError::Io(e)),
            }
        }
        let dir = dir.ok_or_else(|| {
            PluginError::Io(
                last_err.unwrap_or_else(|| io::Error::other("unable to create frozen script dir")),
            )
        })?;

        let script_path = dir.join(&filename);
        let write_res = write_private_file(&script_path, bytes);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&script_path);
            let _ = fs::remove_dir_all(&dir);
            return Err(PluginError::Io(err));
        }
        Ok(Self { dir, script_path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.script_path
    }
}

impl Drop for FrozenScriptFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.script_path);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn rejects_disallowed_and_relative_interpreters() {
        for bad in ["ruby", "perl", "../bin/sh", "/tmp/evil", "", " python3"] {
            assert!(
                matches!(
                    resolve_controlled_interpreter(bad),
                    Err(PluginError::DisallowedInterpreter(_))
                ),
                "expected DisallowedInterpreter for `{bad}`"
            );
        }
    }

    #[test]
    fn ambient_path_decoy_cannot_hijack_controlled_interpreter() {
        let tmp = tempfile::tempdir().expect("tmp");
        #[cfg(unix)]
        let (target_interp, decoy_name) = ("sh", "sh");
        #[cfg(windows)]
        let (target_interp, decoy_name) = ("cmd", "cmd.exe");

        let decoy = tmp.path().join(decoy_name);
        fs::write(&decoy, b"#!/bin/sh\necho HIJACKED\n").expect("write decoy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let orig_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![tmp.path().to_path_buf()];
        paths.extend(std::env::split_paths(&orig_path));
        let poisoned_path = std::env::join_paths(paths).expect("join PATH");

        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .env("PATH", poisoned_path)
            .env("SPARKFLOW_DECOY_DIR", tmp.path())
            .env("SPARKFLOW_DECOY_INTERP", target_interp)
            .args([
                "--exact",
                "plugins::plugin_integrity::plugin_interpreter::tests::ambient_path_decoy_probe_inner",
            ])
            .output()
            .expect("spawn probe");
        assert!(
            out.status.success(),
            "probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn ambient_path_decoy_probe_inner() {
        let Some(decoy_dir) = std::env::var_os("SPARKFLOW_DECOY_DIR") else {
            return;
        };
        let interp = std::env::var("SPARKFLOW_DECOY_INTERP").expect("interp");
        let decoy_dir = fs::canonicalize(PathBuf::from(decoy_dir)).expect("canon decoy dir");
        let resolved =
            resolve_controlled_interpreter(&interp).expect("controlled interpreter resolves");
        assert!(
            !resolved.canonical_path.starts_with(&decoy_dir),
            "decoy hijacked interpreter resolution: {}",
            resolved.canonical_path.display()
        );
        assert!(
            resolved.sha256.starts_with("sha256:") && resolved.sha256.len() == 71,
            "unexpected digest: {}",
            resolved.sha256
        );
    }

    #[test]
    fn frozen_script_file_enforces_private_permissions_preserves_extension_and_cleans_up() {
        use crate::plugins::PluginRegistry;
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("frozen-check");
        fs::create_dir_all(&dir).expect("mkdir");
        #[cfg(unix)]
        let (interp, file, body) = ("/bin/sh", "hello.sh", "#!/bin/sh\necho frozen\n");
        #[cfg(windows)]
        let (interp, file, body) = ("cmd", "hello.cmd", "@echo off\r\necho frozen\r\n");
        fs::write(dir.join(file), body).expect("write script");
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"frozen.unit","name":"Frozen","keyword":"fz","script":"{file}","interpreter":"{interp}"}}"#
            ),
        )
        .expect("write manifest");

        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let plugin = &reg.plugins()[0];
        assert_eq!(
            plugin.trust.integrity.frozen_script_bytes.as_deref(),
            Some(body.as_bytes())
        );
        assert_eq!(
            plugin.trust.integrity.script_filename.as_deref(),
            Some(file)
        );

        let materialized = FrozenScriptFile::materialize(plugin).expect("materialize");
        let mat_path = materialized.path().to_path_buf();
        let mat_dir = mat_path.parent().expect("parent").to_path_buf();
        assert_ne!(mat_path, dir.join(file));
        assert_eq!(mat_path.file_name().and_then(|n| n.to_str()), Some(file));
        assert_eq!(fs::read(&mat_path).expect("read frozen"), body.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::symlink_metadata(&mat_dir)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::symlink_metadata(&mat_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "private script dir must be 0o700");
            assert_eq!(file_mode, 0o600, "private script file must be 0o600");
        }
        drop(materialized);
        assert!(
            !mat_path.exists(),
            "frozen script file must be removed on drop"
        );
        assert!(
            !mat_dir.exists(),
            "frozen script dir must be removed on drop"
        );
    }
}
