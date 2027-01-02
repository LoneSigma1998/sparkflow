//! Scan-to-execute anti-TOCTOU package integrity verification with strict `120ms`
//! total deadline enforcement (chunked hashing + bounded background scan with
//! `CleanupCoordinator` handoff), pure-Rust FIPS 180-4 SHA-256 helpers, and
//! canonical `sparkflow-wasm-host` workflow hash computation (`#![forbid(unsafe_code)]`).

#[path = "plugin_interpreter.rs"]
pub(crate) mod plugin_interpreter;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::plugins::plugin_exec::{WasmCapabilityRaw, WasmManifestRaw, parse_wasm_manifest};
use crate::plugins::plugin_reaper;
use crate::plugins::{
    InstalledPlugin, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS, PluginError, PluginKind, non_empty,
    read_bounded,
};

const WORKFLOW_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-workflow:v1\0";
const SHA256_PREFIX: &str = "sha256:";
const HASH_CHUNK_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_INTEGRITY_SCANS: usize = 16;
pub(crate) const MAX_WASM_MODULE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_SCRIPT_FILE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_DEPENDENCY_LOCK_BYTES: usize = 64 * 1024;
static ACTIVE_INTEGRITY_SCANS: AtomicUsize = AtomicUsize::new(0);
#[cfg(unix)]
static WASM_SOCK_NONCE: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
pub(crate) fn create_private_wasm_socket() -> io::Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    let tag = format!(
        "sfwh-{}-{}",
        std::process::id(),
        WASM_SOCK_NONCE.fetch_add(1, Ordering::Relaxed)
    );
    let base =
        std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| PathBuf::from("/tmp"));
    let cand = base.join(&tag);
    let dir = if cand.join("h.sock").as_os_str().len() < 96 {
        cand
    } else {
        PathBuf::from("/tmp").join(&tag)
    };
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok((dir.clone(), dir.join("h.sock")))
}

pub(crate) fn decode_hex_32(hex: &str) -> Option<Vec<u8>> {
    (hex.len() == 64 && hex.is_ascii()).then(|| {
        (0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
            .collect()
    })?
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenFileDigest {
    pub rel_path: String,
    pub sha256_hex: String,
    pub max_bytes: usize,
    pub normalize_lf: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenWasmPackage {
    pub wasm_bytes: Arc<[u8]>,
    pub manifest_bytes: Arc<[u8]>,
    pub workflow_hash: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageIntegrity {
    pub tracked_files: Vec<FrozenFileDigest>,
    pub absent_optional_files: Vec<String>,
    pub wasm_package: Option<FrozenWasmPackage>,
    pub frozen_script_bytes: Option<Arc<[u8]>>,
    pub script_filename: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ResolvedWasmQuota {
    pub max_memory_bytes: u64,
    pub max_fuel: u64,
    pub max_output_bytes: u64,
    pub max_duration_ms: u32,
    pub max_concurrent_requests: u32,
}

#[derive(Serialize)]
struct CanonicalCapability<'a> {
    name: &'a str,
    parameters: BTreeMap<&'a str, &'a str>,
    sensitive: bool,
}

#[derive(Serialize)]
struct CanonicalWasmManifestMetadata<'a> {
    id: &'a str,
    version: &'a str,
    signer: &'a str,
    capabilities: Vec<CanonicalCapability<'a>>,
    quota: ResolvedWasmQuota,
}

/// Computes the exact canonical SHA-256 workflow hash matching
/// `apps/sparkflow-wasm-host/src/dispatch.rs::canonical_workflow_hash`.
pub(crate) fn canonical_wasm_workflow_hash(
    plugin_id: &str,
    version: &str,
    signer: &str,
    capabilities: &[WasmCapabilityRaw],
    quota: ResolvedWasmQuota,
    wasm_bytes: &[u8],
) -> Result<String, PluginError> {
    let mut claims: Vec<CanonicalCapability<'_>> = capabilities
        .iter()
        .take(128)
        .map(|claim| {
            let parameters = claim
                .parameters
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<BTreeMap<_, _>>();
            CanonicalCapability {
                name: claim.name.as_str(),
                parameters,
                sensitive: claim.sensitive,
            }
        })
        .collect();
    claims.sort_by(|left, right| left.name.cmp(right.name));

    let metadata = CanonicalWasmManifestMetadata {
        id: plugin_id,
        version,
        signer,
        capabilities: claims,
        quota: ResolvedWasmQuota {
            max_duration_ms: quota.max_duration_ms.min(MAX_SCRIPT_TIMEOUT_MS as u32),
            ..quota
        },
    };
    let manifest_bytes =
        serde_json::to_vec(&metadata).map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    let module_digest = sha256_raw(wasm_bytes);

    let mut payload =
        Vec::with_capacity(WORKFLOW_HASH_DOMAIN.len() + 8 + manifest_bytes.len() + 8 + 32);
    payload.extend_from_slice(WORKFLOW_HASH_DOMAIN);
    payload.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(&manifest_bytes);
    payload.extend_from_slice(&(wasm_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(&module_digest);
    Ok(format!("{SHA256_PREFIX}{}", sha256_hex(&payload)))
}

/// Builds the canonical `HostRequest::Register` manifest JSON and exact `expected_workflow_hash`
/// from already-validated frozen manifest and WASM bytes.
pub(crate) fn build_wasm_wire_manifest_and_hash(
    plugin_id: &str,
    trust_signer: &str,
    manifest_bytes: &[u8],
    wasm_bytes: &[u8],
) -> Result<(Value, String, WasmManifestRaw), PluginError> {
    let parsed = parse_wasm_manifest(manifest_bytes)?;
    let quota = parsed.quota.unwrap_or_default().to_resolved()?;
    let caps: Vec<WasmCapabilityRaw> = parsed.capabilities.iter().take(128).cloned().collect();
    let version = non_empty(parsed.version.as_deref()).unwrap_or("0.1.0");
    let signer = non_empty(Some(trust_signer)).unwrap_or("sparkflow.local.wasm");
    let expected_hash =
        canonical_wasm_workflow_hash(plugin_id, version, signer, &caps, quota, wasm_bytes)?;
    let wire_manifest = json!({
        "id": plugin_id,
        "version": version,
        "signer": signer,
        "capabilities": caps,
        "quota": quota,
    });
    Ok((wire_manifest, expected_hash, parsed))
}

/// Normalizes CRLF line endings to LF (matching `dependency.lock` digest calculation).
pub(crate) fn normalize_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn check_scan_deadline(deadline: Instant, budget_ms: u64) -> Result<(), PluginError> {
    if Instant::now() >= deadline {
        return Err(PluginError::TimedOut {
            timeout_ms: budget_ms,
        });
    }
    Ok(())
}

fn sha256_hex_chunked(
    bytes: &[u8],
    deadline: Instant,
    budget_ms: u64,
) -> Result<String, PluginError> {
    let mut hasher = Sha256::new();
    for chunk in bytes.chunks(HASH_CHUNK_BYTES) {
        check_scan_deadline(deadline, budget_ms)?;
        hasher.update(chunk);
    }
    check_scan_deadline(deadline, budget_ms)?;
    let raw: [u8; 32] = hasher.finalize().into();
    let mut hex = String::with_capacity(64);
    for byte in raw {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn verify_package_files_and_interpreter_inner(
    plugin: &InstalledPlugin,
    deadline: Instant,
    budget_ms: u64,
) -> Result<Option<plugin_interpreter::ResolvedInterpreter>, PluginError> {
    check_scan_deadline(deadline, budget_ms)?;
    let mismatch =
        || PluginError::Execution("plugin package integrity mismatch (modified after scan)".into());
    let root_meta = fs::symlink_metadata(&plugin.root_dir).map_err(|_| mismatch())?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(mismatch());
    }
    let integrity = &plugin.trust.integrity;
    if integrity.tracked_files.is_empty() {
        return Err(mismatch());
    }
    for entry in &integrity.tracked_files {
        check_scan_deadline(deadline, budget_ms)?;
        let raw = read_bounded(&plugin.root_dir, &entry.rel_path, entry.max_bytes)
            .map_err(|_| mismatch())?;
        check_scan_deadline(deadline, budget_ms)?;
        let actual = if entry.normalize_lf {
            let normalized = normalize_lf(&raw);
            sha256_hex_chunked(&normalized, deadline, budget_ms)?
        } else {
            sha256_hex_chunked(&raw, deadline, budget_ms)?
        };
        if actual != entry.sha256_hex {
            return Err(mismatch());
        }
    }
    for absent_name in &integrity.absent_optional_files {
        check_scan_deadline(deadline, budget_ms)?;
        match fs::symlink_metadata(plugin.root_dir.join(absent_name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(mismatch()),
        }
    }
    if let Some(ref frozen) = integrity.wasm_package {
        check_scan_deadline(deadline, budget_ms)?;
        let (_, recomputed, _) = build_wasm_wire_manifest_and_hash(
            &plugin.id,
            &plugin.trust.signer,
            &frozen.manifest_bytes,
            &frozen.wasm_bytes,
        )
        .map_err(|_| mismatch())?;
        check_scan_deadline(deadline, budget_ms)?;
        if recomputed != frozen.workflow_hash
            || plugin.trust.wasm_workflow_hash.as_deref() != Some(frozen.workflow_hash.as_str())
        {
            return Err(mismatch());
        }
    }
    let script_interp = match &plugin.kind {
        PluginKind::ScriptFilter { interpreter, .. } => Some(interpreter.as_str()),
        PluginKind::Workflow {
            script: Some(s), ..
        } => Some(s.interpreter.as_str()),
        PluginKind::Workflow { script: None, .. } | PluginKind::Wasm { .. } => None,
    };
    if let Some(interp) = script_interp {
        check_scan_deadline(deadline, budget_ms)?;
        let Some(frozen_bytes) = integrity.frozen_script_bytes.as_deref() else {
            return Err(mismatch());
        };
        if frozen_bytes.len() > MAX_SCRIPT_FILE_BYTES {
            return Err(mismatch());
        }
        let frozen_digest = sha256_hex_chunked(frozen_bytes, deadline, budget_ms)?;
        if !integrity
            .tracked_files
            .iter()
            .any(|e| !e.normalize_lf && e.sha256_hex == frozen_digest)
        {
            return Err(mismatch());
        }
        let resolved =
            verify_and_resolve_script_interpreter_with_deadline(plugin, interp, Some(deadline))?;
        check_scan_deadline(deadline, budget_ms)?;
        return Ok(Some(resolved));
    }
    check_scan_deadline(deadline, budget_ms)?;
    Ok(None)
}

struct ActiveScanSlotGuard;
impl ActiveScanSlotGuard {
    fn try_acquire() -> Result<Self, PluginError> {
        loop {
            let cur = ACTIVE_INTEGRITY_SCANS.load(Ordering::Acquire);
            if cur >= MAX_CONCURRENT_INTEGRITY_SCANS {
                return Err(PluginError::Execution(
                    "integrity verification concurrency cap reached".into(),
                ));
            }
            if ACTIVE_INTEGRITY_SCANS
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(Self);
            }
        }
    }
}
impl Drop for ActiveScanSlotGuard {
    fn drop(&mut self) {
        ACTIVE_INTEGRITY_SCANS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Runs package + interpreter integrity verification on a bounded background
/// thread waited on strictly until `deadline`. If a stalled filesystem read
/// exceeds `deadline`, the unfinished `JoinHandle` is handed to
/// `CleanupCoordinator` using a pre-reserved cleanup slot and the caller
/// immediately returns `Err(PluginError::TimedOut)` (`P1-5`).
fn run_bounded_integrity_scan(
    plugin: &InstalledPlugin,
    deadline: Instant,
) -> Result<(u64, Option<plugin_interpreter::ResolvedInterpreter>), PluginError> {
    let rem_before = deadline.saturating_duration_since(Instant::now());
    if rem_before.is_zero() {
        return Err(PluginError::TimedOut {
            timeout_ms: MAX_SCRIPT_TIMEOUT_MS,
        });
    }
    let budget_ms = rem_before
        .as_millis()
        .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;

    #[cfg(test)]
    TEST_VERIFY_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    #[cfg(test)]
    let injected_delay = TEST_SCAN_DELAY.with(std::cell::Cell::get);

    let cleanup_slot = plugin_reaper::reserve_cleanup_slots(1)?;
    let scan_guard = ActiveScanSlotGuard::try_acquire()?;
    let plugin_cloned = plugin.clone();
    let (tx, rx) = mpsc::sync_channel(1);

    let handle = thread::Builder::new()
        .name("sf-verify".into())
        .spawn(move || {
            let _guard = scan_guard;
            #[cfg(test)]
            if !injected_delay.is_zero() {
                thread::sleep(injected_delay);
            }
            let res =
                verify_package_files_and_interpreter_inner(&plugin_cloned, deadline, budget_ms);
            let _ = tx.try_send(res);
        })
        .map_err(|e| PluginError::Execution(format!("failed to spawn verifier thread: {e}")))?;

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        cleanup_slot.submit_join_handle(handle);
        return Err(PluginError::TimedOut {
            timeout_ms: budget_ms,
        });
    }

    match rx.recv_timeout(rem) {
        Ok(result) => {
            if handle.is_finished() {
                let _ = handle.join();
                drop(cleanup_slot);
            } else {
                cleanup_slot.submit_join_handle(handle);
            }
            if Instant::now() >= deadline {
                return Err(PluginError::TimedOut {
                    timeout_ms: budget_ms,
                });
            }
            result.map(|interp| (budget_ms, interp))
        }
        Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            cleanup_slot.submit_join_handle(handle);
            Err(PluginError::TimedOut {
                timeout_ms: budget_ms,
            })
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_SCAN_DELAY: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}

#[cfg(test)]
pub(crate) fn reset_test_verify_call_count() {
    TEST_VERIFY_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn test_verify_call_count() -> usize {
    TEST_VERIFY_CALLS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) struct TestScanDelayGuard(Duration);

#[cfg(test)]
impl TestScanDelayGuard {
    pub(crate) fn set(delay: Duration) -> Self {
        let prev = TEST_SCAN_DELAY.with(|c| c.replace(delay));
        Self(prev)
    }
}

#[cfg(test)]
impl Drop for TestScanDelayGuard {
    fn drop(&mut self) {
        TEST_SCAN_DELAY.with(|c| c.set(self.0));
    }
}

/// Unforgeable proof that package files and controlled interpreter were verified ONCE
/// within `deadline`, avoiding duplicate disk/SHA-256 scans on immediate execution.
pub(crate) struct PreVerifiedExecution {
    plugin_id: String,
    deadline: Instant,
    budget_ms: u64,
    resolved_interpreter: Option<plugin_interpreter::ResolvedInterpreter>,
}

impl PreVerifiedExecution {
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) fn budget_ms(&self) -> u64 {
        self.budget_ms
    }

    pub(crate) fn matches_plugin(&self, plugin_id: &str) -> bool {
        self.plugin_id == plugin_id
    }

    pub(crate) fn take_interpreter(
        self,
        plugin: &InstalledPlugin,
        interpreter: &str,
    ) -> Result<(Instant, u64, plugin_interpreter::ResolvedInterpreter), PluginError> {
        if self.plugin_id != plugin.id {
            return Err(PluginError::Execution(
                "pre-verified execution token plugin_id mismatch".into(),
            ));
        }
        let declared = match &plugin.kind {
            PluginKind::ScriptFilter { interpreter: i, .. } => Some(i.as_str()),
            PluginKind::Workflow {
                script: Some(s), ..
            } => Some(s.interpreter.as_str()),
            PluginKind::Workflow { script: None, .. } | PluginKind::Wasm { .. } => None,
        };
        if declared == Some(interpreter)
            && let Some(resolved) = self.resolved_interpreter
        {
            return Ok((self.deadline, self.budget_ms, resolved));
        }
        Err(PluginError::Execution(
            "pre-verified execution token missing matching interpreter".into(),
        ))
    }
}

/// Verifies plugin package files and (for script plugins) controlled interpreter ONCE
/// inside `deadline`, failing closed immediately if `deadline` is exceeded (`P1-5`).
pub(crate) fn verify_plugin_for_execution(
    plugin: &InstalledPlugin,
    deadline: Instant,
) -> Result<PreVerifiedExecution, PluginError> {
    let (budget_ms, resolved_interpreter) = run_bounded_integrity_scan(plugin, deadline)?;
    if Instant::now() >= deadline {
        return Err(PluginError::TimedOut {
            timeout_ms: budget_ms,
        });
    }
    Ok(PreVerifiedExecution {
        plugin_id: plugin.id.clone(),
        deadline,
        budget_ms,
        resolved_interpreter,
    })
}

/// Re-verifies all frozen plugin package files on disk using strict no-follow metadata
/// checks and bounded SHA-256 rehashing within the `120ms` warm-path budget.
pub fn verify_plugin_package_integrity(plugin: &InstalledPlugin) -> Result<(), PluginError> {
    verify_plugin_package_integrity_with_deadline(
        plugin,
        Instant::now() + Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS),
    )
}

/// Deadline-bounded variant of [`verify_plugin_package_integrity`] (`P1-5`).
pub fn verify_plugin_package_integrity_with_deadline(
    plugin: &InstalledPlugin,
    deadline: Instant,
) -> Result<(), PluginError> {
    run_bounded_integrity_scan(plugin, deadline).map(|_| ())
}

/// Verifies package integrity once within `deadline` and returns the freshly
/// single-handle-verified controlled interpreter (SHA-256, OS file identity,
/// and held open file handle bound).
pub(crate) fn verify_script_package_and_interpreter_with_deadline(
    plugin: &InstalledPlugin,
    interpreter: &str,
    deadline: Instant,
) -> Result<plugin_interpreter::ResolvedInterpreter, PluginError> {
    let (_, resolved) = run_bounded_integrity_scan(plugin, deadline)?;
    let declared = match &plugin.kind {
        PluginKind::ScriptFilter { interpreter: i, .. } => Some(i.as_str()),
        PluginKind::Workflow {
            script: Some(s), ..
        } => Some(s.interpreter.as_str()),
        PluginKind::Workflow { script: None, .. } | PluginKind::Wasm { .. } => None,
    };
    if declared == Some(interpreter)
        && let Some(fresh) = resolved
    {
        return Ok(fresh);
    }
    verify_and_resolve_script_interpreter_with_deadline(plugin, interpreter, Some(deadline))
}

/// Resolves `interpreter` from OS-controlled directories and freshly verifies it matches the
/// canonical path, SHA-256 digest, and OS file identity bound into `plugin.trust` at scan time.
pub(crate) fn verify_and_resolve_script_interpreter_with_deadline(
    plugin: &InstalledPlugin,
    interpreter: &str,
    deadline: Option<Instant>,
) -> Result<plugin_interpreter::ResolvedInterpreter, PluginError> {
    let expected_path = plugin
        .trust
        .resolved_interpreter_path
        .as_deref()
        .ok_or_else(|| {
            PluginError::DisallowedInterpreter(format!("{interpreter} (unresolved at scan time)"))
        })?;
    let expected_sha = plugin
        .trust
        .resolved_interpreter_sha256
        .as_deref()
        .ok_or_else(|| {
            PluginError::DisallowedInterpreter(format!(
                "{interpreter} (missing interpreter digest)"
            ))
        })?;
    let expected_identity = plugin
        .trust
        .resolved_interpreter_identity
        .as_ref()
        .ok_or_else(|| {
            PluginError::DisallowedInterpreter(format!(
                "{interpreter} (missing interpreter file identity)"
            ))
        })?;
    let resolved =
        plugin_interpreter::resolve_controlled_interpreter_with_deadline(interpreter, deadline)?;
    if resolved.canonical_path != expected_path
        || resolved.sha256 != expected_sha
        || &resolved.identity != expected_identity
    {
        return Err(PluginError::Execution(
            "plugin interpreter integrity mismatch (modified after scan)".into(),
        ));
    }
    Ok(resolved)
}

/// Helper returning relative POSIX/OS path string inside `root_dir`, rejecting paths outside root.
pub(crate) fn relative_package_path(root_dir: &Path, path: &Path) -> Result<String, PluginError> {
    let rel = path
        .strip_prefix(root_dir)
        .map_err(|_| PluginError::UnsafePath(path.display().to_string()))?;
    let s = rel.to_string_lossy().into_owned();
    if s.is_empty() {
        return Err(PluginError::UnsafePath(path.display().to_string()));
    }
    Ok(s)
}

/// SHA-256 returning 32 raw digest bytes (`#![forbid(unsafe_code)]`, hardware-accelerated via `sha2`).
pub(crate) fn sha256_raw(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Pure-Rust FIPS 180-4 SHA-256 lowercase hex digest.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let raw = sha256_raw(data);
    let mut hex = String::with_capacity(64);
    for byte in raw {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub(crate) fn tracked_manifest(rel_path: &str, bytes: &[u8]) -> FrozenFileDigest {
    FrozenFileDigest {
        rel_path: rel_path.to_owned(),
        sha256_hex: sha256_hex(bytes),
        max_bytes: MAX_MANIFEST_BYTES,
        normalize_lf: false,
    }
}

pub(crate) fn push_lock_integrity(
    tracked: &mut Vec<FrozenFileDigest>,
    absent: &mut Vec<String>,
    lock_on_disk: Option<&str>,
) {
    if let Some(digest) = lock_on_disk {
        tracked.push(FrozenFileDigest {
            rel_path: "dependency.lock".into(),
            sha256_hex: digest.to_owned(),
            max_bytes: MAX_DEPENDENCY_LOCK_BYTES,
            normalize_lf: true,
        });
    } else {
        absent.push("dependency.lock".into());
    }
}

fn normalize_hex_hash(raw: &str) -> Result<String, PluginError> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix(SHA256_PREFIX).unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidManifest(
            "dependencies_lock_hash must be 64 hex chars".into(),
        ));
    }
    Ok(hex_part.to_ascii_lowercase())
}

fn extract_lock_format(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value: toml::Value = toml::from_str(text).ok()?;
    value
        .get("format")
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Resolves and verifies `dependency.lock` against any declared `dependencies_lock_hash`.
/// Fails closed if `declared_hash` is specified while `dependency.lock` is missing or a symlink.
pub(crate) fn resolve_dependency_lock(
    dir: &Path,
    plugin_id: &str,
    declared_hash: Option<&str>,
    fallback_spec: &[u8],
) -> Result<(String, String, Option<String>), PluginError> {
    let declared = match non_empty(declared_hash) {
        Some(raw) => Some(normalize_hex_hash(raw)?),
        None => None,
    };
    let lock_path = dir.join("dependency.lock");
    let on_disk = match fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(PluginError::UnsafePath("dependency.lock".into()));
        }
        Ok(_) => {
            let raw = read_bounded(dir, "dependency.lock", MAX_DEPENDENCY_LOCK_BYTES)?;
            let normalized = normalize_lf(&raw);
            let digest = sha256_hex(&normalized);
            let format = extract_lock_format(&normalized)
                .unwrap_or_else(|| "sparkflow-dependency-lock-v1".to_owned());
            Some((digest, format))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(PluginError::Io(e)),
    };

    match (declared, on_disk) {
        (Some(expected), Some((actual, format))) => {
            if expected != actual {
                return Err(PluginError::InvalidManifest(format!(
                    "dependency.lock SHA-256 mismatch for `{plugin_id}`: expected {expected}, got {actual}"
                )));
            }
            Ok((actual.clone(), format, Some(actual)))
        }
        (Some(expected), None) => Err(PluginError::InvalidManifest(format!(
            "workflow declares dependencies_lock_hash ({expected}) but dependency.lock is missing"
        ))),
        (None, Some((actual, format))) => Ok((actual.clone(), format, Some(actual))),
        (None, None) => {
            let mut payload = Vec::with_capacity(32 + plugin_id.len() + fallback_spec.len());
            payload.extend_from_slice(b"sparkflow:implicit-lock:v1\0");
            payload.extend_from_slice(plugin_id.as_bytes());
            payload.push(0);
            payload.extend_from_slice(fallback_spec);
            Ok((
                sha256_hex(&payload),
                "sparkflow-implicit-lock-v1".to_owned(),
                None,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_wasm_workflow_hash_sorts_capabilities_and_params_and_clamps_duration() {
        let wasm = b"\0asm\x01\0\0\0";
        let quota_unclamped = ResolvedWasmQuota {
            max_memory_bytes: 1_048_576,
            max_fuel: 2_000_000,
            max_output_bytes: 65_536,
            max_duration_ms: 500,
            max_concurrent_requests: 4,
        };
        let quota_clamped = ResolvedWasmQuota {
            max_duration_ms: 120,
            ..quota_unclamped
        };
        let caps_a = vec![
            WasmCapabilityRaw {
                name: "z.cap".into(),
                parameters: vec![("b".into(), "2".into()), ("a".into(), "1".into())],
                sensitive: false,
            },
            WasmCapabilityRaw {
                name: "a.cap".into(),
                parameters: vec![("k".into(), "v".into())],
                sensitive: true,
            },
        ];
        let caps_b = vec![
            WasmCapabilityRaw {
                name: "a.cap".into(),
                parameters: vec![("k".into(), "v".into())],
                sensitive: true,
            },
            WasmCapabilityRaw {
                name: "z.cap".into(),
                parameters: vec![("a".into(), "1".into()), ("b".into(), "2".into())],
                sensitive: false,
            },
        ];
        let h1 = canonical_wasm_workflow_hash(
            "demo.wasm",
            "1.0.0",
            "demo.signer",
            &caps_a,
            quota_unclamped,
            wasm,
        )
        .expect("hash 1");
        let h2 = canonical_wasm_workflow_hash(
            "demo.wasm",
            "1.0.0",
            "demo.signer",
            &caps_b,
            quota_clamped,
            wasm,
        )
        .expect("hash 2");
        assert_eq!(h1, h2);
        assert!(h1.starts_with("sha256:") && h1.len() == 71);
        let h_diff = canonical_wasm_workflow_hash(
            "demo.wasm",
            "1.0.0",
            "demo.signer",
            &caps_b,
            quota_clamped,
            b"\0asm\x01\0\0\x01",
        )
        .expect("hash diff");
        assert_ne!(h1, h_diff);
    }

    #[test]
    fn slow_or_expired_integrity_scan_fails_closed_within_budget() {
        use crate::plugins::PluginRegistry;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("slow-scan");
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\necho ok\n");
        #[cfg(windows)]
        let (interp, file, body) = ("python3", "run.py", "print('ok')\n");
        fs::write(dir.join(file), body).unwrap();
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"slow.scan","name":"Slow","keyword":"ss","script":"{file}","interpreter":"{interp}"}}"#
            ),
        )
        .unwrap();
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let plugin = &reg.plugins()[0];

        let expired = Instant::now() - Duration::from_millis(1);
        let err = verify_plugin_package_integrity_with_deadline(plugin, expired).unwrap_err();
        assert!(matches!(err, PluginError::TimedOut { .. }));

        let _delay = TestScanDelayGuard::set(Duration::from_millis(600));
        let t0 = Instant::now();
        let err = verify_plugin_package_integrity_with_deadline(
            plugin,
            Instant::now() + Duration::from_millis(45),
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::TimedOut { .. }), "got {err:?}");
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "slow scan exceeded deadline: {:?}",
            t0.elapsed()
        );
    }
}
