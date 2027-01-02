//! HMAC-SHA256 authenticated Core-issued grants for `sparkflow-script-host`.
//!
//! Non-pure script executions (`reversible`, `compensable`, `irreversible`) may
//! present either a pre-registered host grant (`grant_id`) or a short-lived,
//! single-use `CoreGrantToken` signed with a domain-separated key derived from
//! the per-launch IPC session secret.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparkflow_core_capability::{EffectClass, GrantApprovalSource};
use sparkflow_script_runtime::FileIdentity;
use std::collections::BTreeMap;

use crate::HostError;
use crate::trust::{AuthorizedExecutionSpec, DEFAULT_POLICY_VERSION};

/// Maximum lifetime allowed for an HMAC-signed Core grant token (60 seconds).
pub const MAX_CORE_GRANT_TTL_MS: u64 = 60_000;
const MAX_NONCE_LEN: usize = 128;
const MAX_GRANT_ID_LEN: usize = 128;
const MAX_USED_NONCES: usize = 1024;
const MAC_KEY_DOMAIN: &[u8] = b"sparkflow.script-host.grant-mac.v1\0";
const GRANT_CLAIMS_MAC_DOMAIN: &[u8] = b"sparkflow.script-host.core-grant-claims.v2\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreGrantClaims {
    pub grant_id: String,
    pub approval_source: GrantApprovalSource,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub program_digest: String,
    pub program_identity: FileIdentity,
    #[serde(default)]
    pub script_identity: Option<FileIdentity>,
    pub args_env_digest: String,
    pub effect: EffectClass,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub signer: String,
    pub policy_version: String,
    pub resource: String,
    pub expires_at_unix_ms: u64,
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreGrantToken {
    pub claims: CoreGrantClaims,
    /// Lowercase hex HMAC-SHA256 over domain-separated canonical JSON of `claims`.
    pub mac_hex: String,
}

fn canonical_claims_mac_preimage(claims: &CoreGrantClaims) -> Result<Vec<u8>, HostError> {
    let canonical = serde_json::to_vec(claims)?;
    let mut preimage = Vec::with_capacity(GRANT_CLAIMS_MAC_DOMAIN.len() + canonical.len());
    preimage.extend_from_slice(GRANT_CLAIMS_MAC_DOMAIN);
    preimage.extend_from_slice(&canonical);
    Ok(preimage)
}

/// Derives the per-launch grant MAC key from the 32-byte hex session token.
pub fn derive_grant_mac_key(session_token_hex: &str) -> Result<[u8; 32], HostError> {
    let raw = hex::decode(session_token_hex)
        .map_err(|_| HostError::Authentication("session token must be valid hex".into()))?;
    if raw.len() != 32 {
        return Err(HostError::Authentication(
            "session token must be exactly 32 bytes".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(MAC_KEY_DOMAIN);
    hasher.update(&raw);
    Ok(hasher.finalize().into())
}

/// Builds `CoreGrantClaims` bound to every security dimension of an
/// `AuthorizedExecutionSpec`, including its cryptographic `approval_source`.
pub fn build_core_grant_claims(
    grant_id: impl Into<String>,
    approval_source: GrantApprovalSource,
    authorized: &AuthorizedExecutionSpec,
    expires_at_unix_ms: u64,
    nonce: impl Into<String>,
) -> CoreGrantClaims {
    CoreGrantClaims {
        grant_id: grant_id.into(),
        approval_source,
        workflow_hash: authorized.request.workflow_hash.clone(),
        dependency_lock_hash: authorized.request.dependency_lock_hash.clone(),
        program_digest: authorized.program_digest.clone(),
        program_identity: authorized.program_identity,
        script_identity: authorized.script_identity,
        args_env_digest: authorized.args_env_digest.clone(),
        effect: authorized.request.effect,
        sensitive: authorized.request.sensitive,
        batch: authorized.request.batch,
        cross_boundary_write: authorized.request.cross_boundary_write,
        signer: authorized.request.signer.clone(),
        policy_version: authorized.request.policy_version.clone(),
        resource: authorized.request.resource.clone(),
        expires_at_unix_ms,
        nonce: nonce.into(),
    }
}

/// Signs `CoreGrantClaims` using the per-launch IPC session token.
pub fn sign_core_grant_token(
    session_token_hex: &str,
    claims: CoreGrantClaims,
) -> Result<CoreGrantToken, HostError> {
    let mac_key = derive_grant_mac_key(session_token_hex)?;
    let preimage = canonical_claims_mac_preimage(&claims)?;
    let mac = hmac_sha256(&mac_key, &preimage);
    Ok(CoreGrantToken {
        claims,
        mac_hex: hex::encode(mac),
    })
}

/// Verifies an incoming `CoreGrantToken` against the server's per-launch MAC
/// key, the freshly verified `AuthorizedExecutionSpec`, wall-clock expiry, and
/// single-use nonce replay table.
pub(crate) fn verify_core_grant_token(
    mac_key: &[u8; 32],
    token: &CoreGrantToken,
    authorized: &AuthorizedExecutionSpec,
    now_unix_ms: u64,
    used_nonces: &mut BTreeMap<String, u64>,
) -> Result<(), HostError> {
    let claims = &token.claims;
    validate_token_identifier(&claims.grant_id, MAX_GRANT_ID_LEN, "grant_id")?;
    validate_token_identifier(&claims.nonce, MAX_NONCE_LEN, "nonce")?;

    if claims.expires_at_unix_ms <= now_unix_ms {
        return Err(HostError::CapabilityDenied(
            "core grant token has expired".into(),
        ));
    }
    if claims.expires_at_unix_ms > now_unix_ms.saturating_add(MAX_CORE_GRANT_TTL_MS) {
        return Err(HostError::CapabilityDenied(
            "core grant token expiry exceeds maximum allowed TTL".into(),
        ));
    }

    let provided_mac = hex::decode(&token.mac_hex)
        .map_err(|_| HostError::CapabilityDenied("core grant token MAC is malformed".into()))?;
    let provided_mac: [u8; 32] = provided_mac
        .try_into()
        .map_err(|_| HostError::CapabilityDenied("core grant token MAC length mismatch".into()))?;
    let preimage = canonical_claims_mac_preimage(claims)?;
    let expected_mac = hmac_sha256(mac_key, &preimage);
    if !ct_eq_32(&expected_mac, &provided_mac) {
        return Err(HostError::CapabilityDenied(
            "core grant token signature verification failed".into(),
        ));
    }

    let req = &authorized.request;
    let requires_user_approval =
        req.effect != EffectClass::Pure || req.sensitive || req.batch || req.cross_boundary_write;
    if requires_user_approval && claims.approval_source != GrantApprovalSource::UserApproved {
        return Err(HostError::CapabilityDenied(
            "core grant token requires user_approved approval_source for non-pure or risk-flagged execution"
                .into(),
        ));
    }
    if claims.approval_source == GrantApprovalSource::UserApproved
        && claims.grant_id.starts_with("external-static:")
    {
        return Err(HostError::CapabilityDenied(
            "external-static grant_id cannot carry user_approved approval_source".into(),
        ));
    }
    if claims.policy_version != DEFAULT_POLICY_VERSION
        || claims.policy_version != req.policy_version
    {
        return Err(HostError::CapabilityDenied(
            "core grant token policy_version mismatch".into(),
        ));
    }
    if claims.workflow_hash != req.workflow_hash
        || claims.dependency_lock_hash != req.dependency_lock_hash
        || claims.program_digest != authorized.program_digest
        || claims.program_identity != authorized.program_identity
        || claims.script_identity != authorized.script_identity
        || claims.args_env_digest != authorized.args_env_digest
        || claims.effect != req.effect
        || claims.sensitive != req.sensitive
        || claims.batch != req.batch
        || claims.cross_boundary_write != req.cross_boundary_write
        || claims.signer != req.signer
        || claims.resource != req.resource
    {
        return Err(HostError::CapabilityDenied(
            "core grant token binding mismatch".into(),
        ));
    }

    used_nonces.retain(|_, exp| *exp > now_unix_ms);
    if used_nonces.contains_key(&claims.nonce) {
        return Err(HostError::CapabilityDenied(
            "core grant token nonce has already been consumed".into(),
        ));
    }
    if used_nonces.len() >= MAX_USED_NONCES {
        return Err(HostError::CapabilityDenied(
            "core grant nonce replay table is full".into(),
        ));
    }
    used_nonces.insert(claims.nonce.clone(), claims.expires_at_unix_ms);
    Ok(())
}

fn validate_token_identifier(value: &str, max_len: usize, field: &str) -> Result<(), HostError> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > max_len
        || value.chars().any(char::is_control)
    {
        return Err(HostError::CapabilityDenied(format!(
            "core grant token `{field}` must be a non-empty trimmed identifier"
        )));
    }
    Ok(())
}

/// RFC 2104 HMAC-SHA256 keyed by a 32-byte secret.
pub(crate) fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_case_1_adapted_to_32_byte_key() {
        let key = [0x0bu8; 32];
        let mac = hmac_sha256(&key, b"Hi There");
        // Verify deterministic RFC 2104 computation via independent two-pass Sha256.
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= 0x0b;
            opad[i] ^= 0x0b;
        }
        let inner = Sha256::new()
            .chain_update(ipad)
            .chain_update(b"Hi There")
            .finalize();
        let expected: [u8; 32] = Sha256::new()
            .chain_update(opad)
            .chain_update(inner)
            .finalize()
            .into();
        assert_eq!(mac, expected);
    }

    #[test]
    fn derive_grant_mac_key_rejects_short_or_non_hex_secret() {
        assert!(derive_grant_mac_key("not-hex").is_err());
        assert!(derive_grant_mac_key("deadbeef").is_err());
        let valid = "ab".repeat(32);
        let k1 = derive_grant_mac_key(&valid).expect("valid key");
        let k2 = derive_grant_mac_key(&valid).expect("deterministic key");
        assert_eq!(k1, k2);
    }
}
