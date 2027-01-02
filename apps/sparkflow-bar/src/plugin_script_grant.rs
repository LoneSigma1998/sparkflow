//! Cross-platform (Unix + Windows) HMAC-SHA256 `CoreGrantToken` minting for
//! `sparkflow-script-host` (`P0-3`, `P1-4`, `P1-8`, `#![forbid(unsafe_code)]`).
//!
//! Matches `apps/sparkflow-script-host/src/grant_token.rs` and `trust.rs`
//! byte-for-byte on both Unix (`FileIdentity::Unix { dev, ino }`) and Windows
//! (`FileIdentity::Windows { volume_serial, file_index }`).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};
use sparkflow_core_kernel::{ExecutionEffect, GrantApprovalSource};

use crate::plugins::plugin_integrity::plugin_interpreter::{FrozenScriptFile, ResolvedInterpreter};
use crate::plugins::plugin_integrity::sha256_hex;
use crate::plugins::plugin_invoke::effect_to_wire_str;
use crate::plugins::{InstalledPlugin, PluginError};

const MAC_KEY_DOMAIN: &[u8] = b"sparkflow.script-host.grant-mac.v1\0";
const GRANT_CLAIMS_MAC_DOMAIN: &[u8] = b"sparkflow.script-host.core-grant-claims.v2\0";
const WORKFLOW_SCHEMA: &str = "sparkflow.script-host.workflow.v2";
const QUERY_ENV_KEY: &str = "SPARKFLOW_QUERY";
pub(crate) const SCRIPT_HOST_POLICY_VERSION: &str = "sparkflow.script-host.policy.v1";
const CORE_GRANT_TTL_MS: u64 = 15_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum HostFileIdentity {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(windows)]
    Windows { volume_serial: u32, file_index: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CoreGrantClaims {
    pub grant_id: String,
    pub approval_source: GrantApprovalSource,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub program_digest: String,
    pub program_identity: HostFileIdentity,
    pub script_identity: Option<HostFileIdentity>,
    pub args_env_digest: String,
    pub effect: &'static str,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub signer: String,
    pub policy_version: String,
    pub resource: String,
    pub expires_at_unix_ms: u64,
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CoreGrantToken {
    pub claims: CoreGrantClaims,
    pub mac_hex: String,
}

#[derive(Serialize)]
struct CanonicalWorkflowDoc<'a> {
    args: &'a [String],
    batch: bool,
    cross_boundary_write: bool,
    effect: &'static str,
    env_entries_sha256: &'a str,
    env_keys: Vec<&'a str>,
    program: &'a str,
    program_digest: &'a str,
    program_digest_source: &'static str,
    program_identity: HostFileIdentity,
    schema: &'static str,
    script_digest_source: &'static str,
    script_identity: Option<HostFileIdentity>,
    script_path: Option<&'a str>,
    script_sha256: &'a str,
    sensitive: bool,
}

/// Derives the 32-byte per-launch grant MAC key from the 64-hex IPC session token.
pub(crate) fn derive_grant_mac_key(session_token_hex: &str) -> Result<[u8; 32], PluginError> {
    let raw = hex::decode(session_token_hex).map_err(|_| {
        PluginError::Execution("script-host session token must be valid hex".into())
    })?;
    if raw.len() != 32 {
        return Err(PluginError::Execution(
            "script-host session token must be 32 bytes".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(MAC_KEY_DOMAIN);
    hasher.update(&raw);
    Ok(hasher.finalize().into())
}

/// RFC 2104 HMAC-SHA256 keyed by a 32-byte secret.
pub(crate) fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

fn generate_nonce_hex() -> Result<String, PluginError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| PluginError::Execution(format!("failed to generate grant nonce: {e}")))?;
    Ok(hex::encode(bytes))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

pub(crate) fn normalized_lock_hex(plugin: &InstalledPlugin) -> Result<String, PluginError> {
    let raw = plugin
        .trust
        .dependency_lock_sha256
        .strip_prefix("sha256:")
        .unwrap_or(&plugin.trust.dependency_lock_sha256)
        .trim();
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::Execution(
            "invalid plugin dependency_lock_sha256 for script-host grant".into(),
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

fn resolved_program_identity(resolved_interp: &ResolvedInterpreter) -> HostFileIdentity {
    #[cfg(unix)]
    {
        HostFileIdentity::Unix {
            dev: resolved_interp.identity.dev,
            ino: resolved_interp.identity.ino,
        }
    }
    #[cfg(windows)]
    {
        HostFileIdentity::Windows {
            volume_serial: resolved_interp.identity.volume_serial_number,
            file_index: resolved_interp.identity.file_index,
        }
    }
}

fn frozen_script_identity(frozen_script: &FrozenScriptFile) -> HostFileIdentity {
    #[cfg(unix)]
    {
        let (dev, ino) = frozen_script.unix_dev_ino();
        HostFileIdentity::Unix { dev, ino }
    }
    #[cfg(windows)]
    {
        let (volume_serial, file_index) = frozen_script.windows_file_identity();
        HostFileIdentity::Windows {
            volume_serial,
            file_index,
        }
    }
}

/// Derives [`GrantApprovalSource`] strictly from `grant_id` (`P1-9`):
/// - `user-grant-<id>` -> `GrantApprovalSource::UserApproved`
/// - `external-static:<id>` -> `GrantApprovalSource::StaticAllowed`
/// - anything else -> fail-closed error.
pub(crate) fn approval_source_for_grant_id(
    grant_id: &str,
) -> Result<GrantApprovalSource, PluginError> {
    let trimmed = grant_id.trim();
    if trimmed.is_empty() || trimmed != grant_id || trimmed.chars().any(char::is_control) {
        return Err(PluginError::Execution(
            "invalid script-host grant_id".into(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("user-grant-")
        && !rest.is_empty()
    {
        return Ok(GrantApprovalSource::UserApproved);
    }
    if let Some(rest) = trimmed.strip_prefix("external-static:")
        && !rest.is_empty()
    {
        return Ok(GrantApprovalSource::StaticAllowed);
    }
    Err(PluginError::Execution(format!(
        "unrecognized grant_id provenance prefix `{trimmed}`"
    )))
}

/// Validates that `raw` is a local path (rejecting Windows UNC shares,
/// Win32/NT device paths, root-relative `\...` paths, drive-relative `C:foo`
/// paths, and NTFS Alternate Data Streams fail-closed) and strips `\\?\`
/// strictly for local drive paths matching `\\?\[A-Za-z]:\` (`P1-1`, `P1-9`).
pub(crate) fn validate_and_strip_local_path(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("invalid script path");
    }
    if trimmed.starts_with(r"\??\")
        || trimmed.starts_with("/??/")
        || trimmed.starts_with(r"/??\")
        || trimmed.starts_with(r"\??/")
    {
        return Err("Windows UNC and Win32 device paths are forbidden");
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            if bytes[2..].contains(&b':') {
                return Err("Windows NTFS alternate data streams are forbidden");
            }
            return Ok(rest);
        }
        return Err("Windows UNC and Win32 device paths are forbidden");
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'\\'
        || (bytes.len() >= 2 && bytes[0] == b'/' && matches!(bytes[1], b'/' | b'\\'))
    {
        return Err("Windows UNC, device, and root-relative paths are forbidden");
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() < 3 || !matches!(bytes[2], b'\\' | b'/') {
            return Err("Windows drive-relative paths are forbidden");
        }
        if bytes[2..].contains(&b':') {
            return Err("Windows NTFS alternate data streams are forbidden");
        }
        return Ok(trimmed);
    }
    if bytes.contains(&b':') {
        return Err("Windows NTFS alternate data streams are forbidden");
    }
    Ok(trimmed)
}

pub(crate) fn script_resource_uri(raw: &str) -> Result<String, PluginError> {
    let stripped =
        validate_and_strip_local_path(raw).map_err(|msg| PluginError::Execution(msg.into()))?;
    let normalized = stripped.replace('\\', "/");
    let body = normalized.trim_start_matches('/');
    if body.is_empty() {
        return Err(PluginError::Execution("invalid script path".into()));
    }
    Ok(format!("script://{body}"))
}

fn canonical_claims_mac_preimage(claims: &CoreGrantClaims) -> Result<Vec<u8>, PluginError> {
    let canonical =
        serde_json::to_vec(claims).map_err(|e| PluginError::Execution(e.to_string()))?;
    let mut preimage = Vec::with_capacity(GRANT_CLAIMS_MAC_DOMAIN.len() + canonical.len());
    preimage.extend_from_slice(GRANT_CLAIMS_MAC_DOMAIN);
    preimage.extend_from_slice(&canonical);
    Ok(preimage)
}

/// Mints and HMAC-SHA256 signs a short-lived single-use [`CoreGrantToken`] bound
/// to every security dimension verified by `sparkflow-script-host`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn mint_core_grant_token(
    grant_mac_key: &[u8; 32],
    grant_id: &str,
    plugin: &InstalledPlugin,
    resolved_interp: &ResolvedInterpreter,
    frozen_script: &FrozenScriptFile,
    args: &[String],
    query: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<CoreGrantToken, PluginError> {
    let approval_source = approval_source_for_grant_id(grant_id)?;
    let requires_user_approval = plugin.trust.effect != ExecutionEffect::Pure
        || plugin.trust.sensitive
        || plugin.trust.batch
        || plugin.trust.cross_boundary_write;
    if requires_user_approval && approval_source != GrantApprovalSource::UserApproved {
        return Err(PluginError::Execution(
            "non-pure or risk-flagged script plugin requires user-approved grant".into(),
        ));
    }

    let program_canon = std::fs::canonicalize(&resolved_interp.canonical_path)
        .unwrap_or_else(|_| resolved_interp.canonical_path.clone());
    let program_str = program_canon.to_str().ok_or_else(|| {
        PluginError::Execution("resolved interpreter path must be valid UTF-8".into())
    })?;
    validate_and_strip_local_path(program_str).map_err(|msg| PluginError::Execution(msg.into()))?;
    let program_digest = resolved_interp
        .sha256
        .strip_prefix("sha256:")
        .unwrap_or(&resolved_interp.sha256)
        .to_ascii_lowercase();
    let program_identity = resolved_program_identity(resolved_interp);

    let script_canon =
        std::fs::canonicalize(frozen_script.path()).unwrap_or_else(|_| frozen_script.path().into());
    let script_path_str = script_canon.to_string_lossy().into_owned();
    let resource = script_resource_uri(&script_path_str)?;
    let script_identity = Some(frozen_script_identity(frozen_script));
    let script_sha256 = frozen_script.sha256_hex();

    let env_keys: Vec<&str> = env.keys().map(String::as_str).collect();
    let static_env: BTreeMap<&str, &str> = env
        .iter()
        .filter(|(k, _)| k.as_str() != QUERY_ENV_KEY)
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let env_entries_sha256 = sha256_hex(
        &serde_json::to_vec(&static_env).map_err(|e| PluginError::Execution(e.to_string()))?,
    );
    let args_env_digest = sha256_hex(
        &serde_json::to_vec(&(args, query, env))
            .map_err(|e| PluginError::Execution(e.to_string()))?,
    );

    let effect = effect_to_wire_str(plugin.trust.effect);
    let workflow_doc = CanonicalWorkflowDoc {
        args,
        batch: plugin.trust.batch,
        cross_boundary_write: plugin.trust.cross_boundary_write,
        effect,
        env_entries_sha256: &env_entries_sha256,
        env_keys,
        program: program_str,
        program_digest: &program_digest,
        program_digest_source: "file",
        program_identity,
        schema: WORKFLOW_SCHEMA,
        script_digest_source: "file",
        script_identity,
        script_path: Some(&script_path_str),
        script_sha256,
        sensitive: plugin.trust.sensitive,
    };
    let workflow_hash = sha256_hex(
        &serde_json::to_vec(&workflow_doc).map_err(|e| PluginError::Execution(e.to_string()))?,
    );
    let dependency_lock_hash = normalized_lock_hex(plugin)?;
    let claims = CoreGrantClaims {
        grant_id: grant_id.to_owned(),
        approval_source,
        workflow_hash,
        dependency_lock_hash,
        program_digest,
        program_identity,
        script_identity,
        args_env_digest,
        effect,
        sensitive: plugin.trust.sensitive,
        batch: plugin.trust.batch,
        cross_boundary_write: plugin.trust.cross_boundary_write,
        signer: plugin.trust.signer.clone(),
        policy_version: SCRIPT_HOST_POLICY_VERSION.to_owned(),
        resource,
        expires_at_unix_ms: now_unix_ms().saturating_add(CORE_GRANT_TTL_MS),
        nonce: generate_nonce_hex()?,
    };
    let preimage = canonical_claims_mac_preimage(&claims)?;
    let mac = hmac_sha256(grant_mac_key, &preimage);
    Ok(CoreGrantToken {
        claims,
        mac_hex: hex::encode(mac),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_source_derives_strictly_from_grant_id_and_fails_closed() {
        assert_eq!(
            approval_source_for_grant_id("user-grant-1").expect("user grant"),
            GrantApprovalSource::UserApproved
        );
        assert_eq!(
            approval_source_for_grant_id("external-static:1:plugin://demo/pure")
                .expect("static grant"),
            GrantApprovalSource::StaticAllowed
        );
        for bad in [
            "",
            "   ",
            "user-grant-",
            "external-static:",
            "grant-1",
            "forged-grant-42",
            "user-grant-1\n",
            " user-grant-1",
        ] {
            assert!(
                approval_source_for_grant_id(bad).is_err(),
                "expected grant_id `{bad:?}` to fail closed"
            );
        }
    }

    #[test]
    fn script_resource_uri_accepts_local_verbatim_and_rejects_unc_and_device_paths() {
        assert_eq!(
            script_resource_uri(r"\\?\C:\Users\dev\run.py").expect("local verbatim"),
            "script://C:/Users/dev/run.py"
        );
        assert_eq!(
            script_resource_uri("/tmp/sf/run.py").expect("unix"),
            "script://tmp/sf/run.py"
        );
        for forbidden in [
            r"\\?\UNC\srv\share\run.py",
            r"\\?\unc\srv\share\run.py",
            r"\\srv\share\run.py",
            "//srv/share/run.py",
            "//attacker/share/evil.py",
            r"/\attacker\share\evil.py",
            r"\/attacker/share/evil.py",
            "  //attacker/share/evil.py  ",
            r"  \\attacker\share\evil.py  ",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\run.py",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\run.py",
            r"\\?\Pipe\sparkflow-test",
            r"\??\C:\Users\dev\run.py",
            "/??/C:/evil.py",
            r"\\?\C:\dir\run.py:evil",
            r"C:\dir\run.py:evil",
            r"C:\dir\evil.bat::$DATA",
            "C:run.py",
            "C:",
            r"\run.py",
            "run.py:evil",
            "/tmp/run.py:evil",
        ] {
            assert!(
                script_resource_uri(forbidden).is_err(),
                "expected UNC/device/ADS/relative path `{forbidden}` to fail closed"
            );
        }
    }

    #[test]
    fn claims_mac_preimage_is_domain_separated_and_binds_approval_source() {
        let key = [0x42_u8; 32];
        #[cfg(unix)]
        let id = HostFileIdentity::Unix { dev: 1, ino: 2 };
        #[cfg(windows)]
        let id = HostFileIdentity::Windows {
            volume_serial: 1,
            file_index: 2,
        };
        let mut claims = CoreGrantClaims {
            grant_id: "user-grant-9".into(),
            approval_source: GrantApprovalSource::UserApproved,
            workflow_hash: "a".repeat(64),
            dependency_lock_hash: "b".repeat(64),
            program_digest: "c".repeat(64),
            program_identity: id,
            script_identity: Some(id),
            args_env_digest: "d".repeat(64),
            effect: "reversible",
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            signer: "sparkflow.test".into(),
            policy_version: SCRIPT_HOST_POLICY_VERSION.into(),
            resource: "script://tmp/run.py".into(),
            expires_at_unix_ms: 1_900_000_000_000,
            nonce: "0".repeat(32),
        };
        let pre_user = canonical_claims_mac_preimage(&claims).expect("preimage user");
        assert!(pre_user.starts_with(GRANT_CLAIMS_MAC_DOMAIN));
        let mac_user = hmac_sha256(&key, &pre_user);

        claims.approval_source = GrantApprovalSource::StaticAllowed;
        let pre_static = canonical_claims_mac_preimage(&claims).expect("preimage static");
        let mac_static = hmac_sha256(&key, &pre_static);
        assert_ne!(
            mac_user, mac_static,
            "mutating approval_source must change HMAC-SHA256 digest"
        );
    }
}
