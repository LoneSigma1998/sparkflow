//! Scan-to-execute anti-TOCTOU package integrity verification, pure-Rust FIPS 180-4
//! SHA-256 helpers, and canonical `sparkflow-wasm-host` workflow hash computation
//! (`#![forbid(unsafe_code)]`).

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
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde_json::{Value, json};

use crate::plugins::plugin_exec::{WasmCapabilityRaw, WasmManifestRaw, parse_wasm_manifest};
use crate::plugins::{
    InstalledPlugin, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS, PluginError, PluginKind, non_empty,
    read_bounded,
};

const WORKFLOW_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-workflow:v1\0";
const SHA256_PREFIX: &str = "sha256:";
pub(crate) const MAX_WASM_MODULE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_SCRIPT_FILE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_DEPENDENCY_LOCK_BYTES: usize = 64 * 1024;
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

fn verify_package_files_and_interpreter(
    plugin: &InstalledPlugin,
) -> Result<Option<plugin_interpreter::ResolvedInterpreter>, PluginError> {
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
        let raw = read_bounded(&plugin.root_dir, &entry.rel_path, entry.max_bytes)
            .map_err(|_| mismatch())?;
        let actual = if entry.normalize_lf {
            sha256_hex(&normalize_lf(&raw))
        } else {
            sha256_hex(&raw)
        };
        if actual != entry.sha256_hex {
            return Err(mismatch());
        }
    }
    for absent_name in &integrity.absent_optional_files {
        match fs::symlink_metadata(plugin.root_dir.join(absent_name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(mismatch()),
        }
    }
    if let Some(ref frozen) = integrity.wasm_package {
        let (_, recomputed, _) = build_wasm_wire_manifest_and_hash(
            &plugin.id,
            &plugin.trust.signer,
            &frozen.manifest_bytes,
            &frozen.wasm_bytes,
        )
        .map_err(|_| mismatch())?;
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
        let Some(frozen_bytes) = integrity.frozen_script_bytes.as_deref() else {
            return Err(mismatch());
        };
        if frozen_bytes.len() > MAX_SCRIPT_FILE_BYTES {
            return Err(mismatch());
        }
        let frozen_digest = sha256_hex(frozen_bytes);
        if !integrity
            .tracked_files
            .iter()
            .any(|e| !e.normalize_lf && e.sha256_hex == frozen_digest)
        {
            return Err(mismatch());
        }
        let resolved = verify_and_resolve_script_interpreter(plugin, interp)?;
        return Ok(Some(resolved));
    }
    Ok(None)
}

/// Re-verifies all frozen plugin package files on disk using strict no-follow metadata checks
/// and bounded SHA-256 rehashing, eliminating scan-to-execute TOCTOU tampering.
pub fn verify_plugin_package_integrity(plugin: &InstalledPlugin) -> Result<(), PluginError> {
    verify_package_files_and_interpreter(plugin).map(|_| ())
}

/// Verifies package integrity once and returns the freshly single-handle-verified
/// controlled interpreter (both SHA-256 digest and OS file identity checked).
pub(crate) fn verify_script_package_and_interpreter(
    plugin: &InstalledPlugin,
    interpreter: &str,
) -> Result<plugin_interpreter::ResolvedInterpreter, PluginError> {
    let resolved = verify_package_files_and_interpreter(plugin)?;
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
    verify_and_resolve_script_interpreter(plugin, interpreter)
}

/// Resolves `interpreter` from OS-controlled directories and freshly verifies it matches the
/// canonical path, SHA-256 digest, and OS file identity bound into `plugin.trust` at scan time.
pub(crate) fn verify_and_resolve_script_interpreter(
    plugin: &InstalledPlugin,
    interpreter: &str,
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
    let resolved = plugin_interpreter::resolve_controlled_interpreter(interpreter)?;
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

/// Pure-Rust FIPS 180-4 SHA-256 returning 32 raw digest bytes (`#![forbid(unsafe_code)]`).
pub(crate) fn sha256_raw(data: &[u8]) -> [u8; 32] {
    const INIT: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut state = INIT;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let mut tail = [0_u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total - 8..total].copy_from_slice(&bit_len.to_be_bytes());
    let (tail_blocks, _) = tail.as_chunks::<64>();
    compress(&mut state, &tail_blocks[0]);
    if total == 128 {
        compress(&mut state, &tail_blocks[1]);
    }
    let mut out = [0_u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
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
}
