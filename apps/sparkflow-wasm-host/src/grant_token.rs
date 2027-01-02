//! Authenticated cross-process Core Approved Grant Tokens (`P1-9`, `P0-2` v2).
//!
//! When Core approves a `PermissionConfirm` dialog, Core mints a short-lived,
//! single-use v2 [`ApprovedGrantToken`] authenticated with HMAC-SHA256 using
//! the per-launch IPC `session_token` shared between Core and
//! `sparkflow-wasm-host`. Every trust-context field (`token_version`,
//! `grant_id`, `nonce`, `workflow_id`, `module_hash`, `workflow_hash`,
//! `dependency_lock_hash`, `policy_version`, `signer`, `capability`,
//! `canonical_params_digest`, `resource_scope`, `effect`, `sensitive`,
//! `batch`, `cross_boundary_write`, `approval_source`, `issued_at_ms`,
//! `expires_at_ms`) is bound into the HMAC payload and verified fail-closed
//! against [`ExpectedGrantContext`].

use crate::HostError;
use crate::dispatch::{
    is_inherently_sensitive_capability, validate_policy_version, validate_workflow_hash,
};
use crate::helpers::encode_hex;
use getrandom::fill as random_fill;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparkflow_core_capability::EffectClass as CoreEffectClass;
use std::collections::{BTreeMap, HashMap};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Current supported schema version for [`ApprovedGrantToken`].
pub const APPROVED_GRANT_TOKEN_VERSION: u32 = 2;
/// Approval source indicating explicit interactive user approval (`PermissionConfirm`).
pub const APPROVAL_SOURCE_USER_APPROVED: &str = "user_approved";
/// Approval source indicating a static-policy allow (strictly rejected for any
/// non-pure, risk-flagged, or inherently sensitive invocation).
pub const APPROVAL_SOURCE_STATIC_ALLOWED: &str = "static_allowed";
/// Maximum permitted lifetime (`expires_at_ms - issued_at_ms`) for an
/// [`ApprovedGrantToken`] (60 seconds).
pub const MAX_APPROVED_GRANT_TTL_MS: u64 = 60_000;
/// Maximum allowed clock skew before `issued_at_ms` (5 seconds).
pub const MAX_APPROVED_GRANT_CLOCK_SKEW_MS: u64 = 5_000;
/// Entropy size of a grant nonce in bytes (128 bits = 32 hex characters).
pub const GRANT_NONCE_BYTES: usize = 16;
/// Hard ceiling on approved grants attached to a single `Invoke` request.
pub const MAX_APPROVED_GRANTS_PER_INVOKE: usize = 16;
/// Bounded maximum number of live nonces tracked per host session.
pub(crate) const MAX_REPLAY_CACHE_ENTRIES: usize = 4_096;

const APPROVED_GRANT_MAC_DOMAIN: &[u8] = b"sparkflow:approved-grant-token:v2\0";
const CANONICAL_PARAMS_DIGEST_DOMAIN: &[u8] = b"sparkflow:approved-grant-params:v1\0";
const HMAC_BLOCK_SIZE: usize = 64;
const MAX_FIELD_LEN: usize = 256;

/// Canonical lowercase wire representation of [`CoreEffectClass`].
pub const fn effect_class_name(effect: CoreEffectClass) -> &'static str {
    match effect {
        CoreEffectClass::Pure => "pure",
        CoreEffectClass::Reversible => "reversible",
        CoreEffectClass::Compensable => "compensable",
        CoreEffectClass::Irreversible => "irreversible",
    }
}

/// Returns `true` iff `value` is a canonical lowercase effect name.
pub fn is_valid_effect_name(value: &str) -> bool {
    matches!(
        value,
        "pure" | "reversible" | "compensable" | "irreversible"
    )
}

/// Returns `true` iff `value` is a recognized approval source identifier.
pub fn is_valid_approval_source(value: &str) -> bool {
    matches!(
        value,
        APPROVAL_SOURCE_USER_APPROVED | APPROVAL_SOURCE_STATIC_ALLOWED
    )
}

/// Unsigned v2 payload of an [`ApprovedGrantToken`] binding the complete
/// cryptographic trust context into the HMAC-SHA256 tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedGrantPayload {
    pub token_version: u32,
    pub grant_id: String,
    pub nonce: String,
    pub workflow_id: String,
    pub module_hash: String,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub policy_version: String,
    pub signer: String,
    pub capability: String,
    pub canonical_params_digest: String,
    pub resource_scope: String,
    pub effect: String,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub approval_source: String,
    #[serde(alias = "issued_at_unix_ms")]
    pub issued_at_ms: u64,
    #[serde(alias = "expires_at_unix_ms")]
    pub expires_at_ms: u64,
}

/// HMAC-SHA256-authenticated single-use v2 capability grant minted by Core for
/// a specific WASM host invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedGrantToken {
    pub token_version: u32,
    pub grant_id: String,
    pub nonce: String,
    pub workflow_id: String,
    pub module_hash: String,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub policy_version: String,
    pub signer: String,
    pub capability: String,
    pub canonical_params_digest: String,
    pub resource_scope: String,
    pub effect: String,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub approval_source: String,
    #[serde(alias = "issued_at_unix_ms")]
    pub issued_at_ms: u64,
    #[serde(alias = "expires_at_unix_ms")]
    pub expires_at_ms: u64,
    pub mac_hex: String,
}

impl ApprovedGrantToken {
    /// Signs `payload` with `session_token` using domain-separated HMAC-SHA256.
    pub fn sign(session_token: &str, payload: ApprovedGrantPayload) -> Self {
        let mac_hex = compute_approved_grant_mac(session_token, &payload);
        Self {
            token_version: payload.token_version,
            grant_id: payload.grant_id,
            nonce: payload.nonce,
            workflow_id: payload.workflow_id,
            module_hash: payload.module_hash,
            workflow_hash: payload.workflow_hash,
            dependency_lock_hash: payload.dependency_lock_hash,
            policy_version: payload.policy_version,
            signer: payload.signer,
            capability: payload.capability,
            canonical_params_digest: payload.canonical_params_digest,
            resource_scope: payload.resource_scope,
            effect: payload.effect,
            sensitive: payload.sensitive,
            batch: payload.batch,
            cross_boundary_write: payload.cross_boundary_write,
            approval_source: payload.approval_source,
            issued_at_ms: payload.issued_at_ms,
            expires_at_ms: payload.expires_at_ms,
            mac_hex,
        }
    }

    /// Extracts the unsigned payload covered by `mac_hex`.
    pub fn payload(&self) -> ApprovedGrantPayload {
        ApprovedGrantPayload {
            token_version: self.token_version,
            grant_id: self.grant_id.clone(),
            nonce: self.nonce.clone(),
            workflow_id: self.workflow_id.clone(),
            module_hash: self.module_hash.clone(),
            workflow_hash: self.workflow_hash.clone(),
            dependency_lock_hash: self.dependency_lock_hash.clone(),
            policy_version: self.policy_version.clone(),
            signer: self.signer.clone(),
            capability: self.capability.clone(),
            canonical_params_digest: self.canonical_params_digest.clone(),
            resource_scope: self.resource_scope.clone(),
            effect: self.effect.clone(),
            sensitive: self.sensitive,
            batch: self.batch,
            cross_boundary_write: self.cross_boundary_write,
            approval_source: self.approval_source.clone(),
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Complete expected trust context verified against an [`ApprovedGrantToken`].
#[derive(Clone, Copy, Debug)]
pub struct ExpectedGrantContext<'a> {
    pub workflow_id: &'a str,
    pub module_hash: &'a str,
    pub workflow_hash: &'a str,
    pub dependency_lock_hash: &'a str,
    pub policy_version: &'a str,
    pub signer: &'a str,
    pub capability: &'a str,
    pub expected_params_digest: &'a str,
    pub resource_scope: &'a str,
    pub effect: &'a str,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub approval_source: &'a str,
    pub now_unix_ms: u64,
}

/// Backwards-compatible alias for [`ExpectedGrantContext`].
pub type GrantVerificationContext<'a> = ExpectedGrantContext<'a>;

/// Explicit fail-closed verification errors for [`ApprovedGrantToken`].
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ApprovedGrantError {
    #[error("approved grant verification requires an authenticated session token")]
    EmptySessionToken,
    #[error(
        "approved grant token_version {0} is unsupported (expected {APPROVED_GRANT_TOKEN_VERSION})"
    )]
    UnsupportedTokenVersion(u32),
    #[error("approved grant field `{0}` is malformed")]
    MalformedField(&'static str),
    #[error("approved grant MAC verification failed")]
    InvalidMac,
    #[error("approved grant TTL is invalid or exceeds {MAX_APPROVED_GRANT_TTL_MS}ms")]
    InvalidTtl,
    #[error("approved grant is not yet valid")]
    NotYetValid,
    #[error("approved grant has expired")]
    Expired,
    #[error("approved grant workflow_id does not match loaded module")]
    WorkflowIdMismatch,
    #[error("approved grant module_hash does not match loaded WASM module")]
    ModuleHashMismatch,
    #[error("approved grant workflow_hash does not match loaded module")]
    WorkflowHashMismatch,
    #[error("approved grant dependency_lock_hash does not match registered plugin")]
    DependencyLockHashMismatch,
    #[error("approved grant policy_version does not match registered plugin")]
    PolicyVersionMismatch,
    #[error("approved grant signer does not match registered plugin")]
    SignerMismatch,
    #[error("approved grant capability does not match invocation")]
    CapabilityMismatch,
    #[error("approved grant canonical_params_digest does not match invocation")]
    ParamsDigestMismatch,
    #[error("approved grant resource_scope does not match invocation")]
    ResourceScopeMismatch,
    #[error("approved grant effect does not match invocation")]
    EffectMismatch,
    #[error("approved grant risk flag `{0}` does not match invocation")]
    RiskFlagMismatch(&'static str),
    #[error(
        "approved grant approval_source `static_allowed` is rejected for privileged or non-pure invocations"
    )]
    StaticApprovalNotAllowed,
    #[error("approved grant approval_source does not match required approval source")]
    ApprovalSourceMismatch,
    #[error("approved grant_id does not match requested grant_id")]
    GrantIdMismatch,
    #[error("approved grant nonce replay detected")]
    ReplayDetected,
    #[error("approved grant replay cache is full")]
    ReplayCacheFull,
}

/// Generates a cryptographically random 128-bit lowercase hex nonce.
pub fn generate_grant_nonce() -> Result<String, HostError> {
    let mut bytes = [0_u8; GRANT_NONCE_BYTES];
    random_fill(&mut bytes)
        .map_err(|_| HostError::Runtime("grant nonce entropy unavailable".to_owned()))?;
    Ok(encode_hex(&bytes))
}

/// Computes the canonical SHA-256 hex digest over capability name, resolved
/// resource scope, declared capability parameter specifications, and runtime
/// invocation parameter/variable values.
pub fn compute_canonical_params_digest(
    capability: &str,
    resource_scope: &str,
    declared_capability_params: &[(String, String)],
    invocation_params: &[(String, String)],
) -> String {
    let declared = declared_capability_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut runtime = invocation_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect::<Vec<_>>();
    runtime.sort_unstable();

    let mut hasher = Sha256::new();
    hasher.update(CANONICAL_PARAMS_DIGEST_DOMAIN);
    hash_len_prefixed(&mut hasher, capability);
    hash_len_prefixed(&mut hasher, resource_scope);
    hasher.update((declared.len() as u64).to_le_bytes());
    for (key, spec) in declared {
        hash_len_prefixed(&mut hasher, key);
        hash_len_prefixed(&mut hasher, spec);
    }
    hasher.update((runtime.len() as u64).to_le_bytes());
    for (key, value) in runtime {
        hash_len_prefixed(&mut hasher, key);
        hash_len_prefixed(&mut hasher, value);
    }
    encode_hex(&hasher.finalize())
}

/// Computes the domain-separated HMAC-SHA256 hex tag for an
/// [`ApprovedGrantPayload`] keyed by the per-launch IPC `session_token`.
pub fn compute_approved_grant_mac(session_token: &str, token: &ApprovedGrantPayload) -> String {
    let key = normalize_mac_key(session_token);
    let message = serialize_grant_payload(token);
    let tag = hmac_sha256(&key, &message);
    encode_hex(&tag)
}

/// Verifies a v2 [`ApprovedGrantToken`] fail-closed against the session token,
/// wall-clock time bounds, and every field of [`ExpectedGrantContext`].
pub fn verify_approved_grant_token(
    session_token: &str,
    token: &ApprovedGrantToken,
    expected: &ExpectedGrantContext<'_>,
) -> Result<(), ApprovedGrantError> {
    if session_token.is_empty() {
        return Err(ApprovedGrantError::EmptySessionToken);
    }
    if token.token_version != APPROVED_GRANT_TOKEN_VERSION {
        return Err(ApprovedGrantError::UnsupportedTokenVersion(
            token.token_version,
        ));
    }
    validate_identifier(&token.grant_id, "grant_id")?;
    validate_hex_exact(&token.nonce, GRANT_NONCE_BYTES * 2, "nonce")?;
    validate_identifier(&token.workflow_id, "workflow_id")?;
    let normalized_token_module_hash = validate_workflow_hash(&token.module_hash)
        .map_err(|_| ApprovedGrantError::MalformedField("module_hash"))?;
    let normalized_token_wf_hash = validate_workflow_hash(&token.workflow_hash)
        .map_err(|_| ApprovedGrantError::MalformedField("workflow_hash"))?;
    let normalized_token_lock_hash = validate_workflow_hash(&token.dependency_lock_hash)
        .map_err(|_| ApprovedGrantError::MalformedField("dependency_lock_hash"))?;
    validate_policy_version(&token.policy_version)
        .map_err(|_| ApprovedGrantError::MalformedField("policy_version"))?;
    validate_identifier(&token.signer, "signer")?;
    validate_identifier(&token.capability, "capability")?;
    let token_params_digest = decode_hex_32(&token.canonical_params_digest).ok_or(
        ApprovedGrantError::MalformedField("canonical_params_digest"),
    )?;
    validate_identifier(&token.resource_scope, "resource_scope")?;
    if !is_valid_effect_name(&token.effect) {
        return Err(ApprovedGrantError::MalformedField("effect"));
    }
    if !is_valid_approval_source(&token.approval_source) {
        return Err(ApprovedGrantError::MalformedField("approval_source"));
    }
    let provided_mac =
        decode_hex_32(&token.mac_hex).ok_or(ApprovedGrantError::MalformedField("mac_hex"))?;

    // 1. Constant-time HMAC-SHA256 verification over all v2 claims.
    let key = normalize_mac_key(session_token);
    let payload = token.payload();
    let expected_mac = hmac_sha256(&key, &serialize_grant_payload(&payload));
    if !bool::from(provided_mac.ct_eq(&expected_mac)) {
        return Err(ApprovedGrantError::InvalidMac);
    }

    // 2. Strict TTL and clock-skew window checks.
    if token.expires_at_ms <= token.issued_at_ms {
        return Err(ApprovedGrantError::InvalidTtl);
    }
    let ttl_ms = token.expires_at_ms - token.issued_at_ms;
    if ttl_ms > MAX_APPROVED_GRANT_TTL_MS {
        return Err(ApprovedGrantError::InvalidTtl);
    }
    if expected
        .now_unix_ms
        .saturating_add(MAX_APPROVED_GRANT_CLOCK_SKEW_MS)
        < token.issued_at_ms
    {
        return Err(ApprovedGrantError::NotYetValid);
    }
    if expected.now_unix_ms > token.expires_at_ms {
        return Err(ApprovedGrantError::Expired);
    }

    // 3. Exact cryptographic trust-context binding checks.
    if token.workflow_id != expected.workflow_id {
        return Err(ApprovedGrantError::WorkflowIdMismatch);
    }
    let normalized_expected_module_hash = validate_workflow_hash(expected.module_hash)
        .map_err(|_| ApprovedGrantError::ModuleHashMismatch)?;
    if normalized_token_module_hash != normalized_expected_module_hash {
        return Err(ApprovedGrantError::ModuleHashMismatch);
    }
    let normalized_expected_wf_hash = validate_workflow_hash(expected.workflow_hash)
        .map_err(|_| ApprovedGrantError::WorkflowHashMismatch)?;
    if normalized_token_wf_hash != normalized_expected_wf_hash {
        return Err(ApprovedGrantError::WorkflowHashMismatch);
    }
    let normalized_expected_lock_hash = validate_workflow_hash(expected.dependency_lock_hash)
        .map_err(|_| ApprovedGrantError::DependencyLockHashMismatch)?;
    if normalized_token_lock_hash != normalized_expected_lock_hash {
        return Err(ApprovedGrantError::DependencyLockHashMismatch);
    }
    if token.policy_version != expected.policy_version {
        return Err(ApprovedGrantError::PolicyVersionMismatch);
    }
    if token.signer != expected.signer {
        return Err(ApprovedGrantError::SignerMismatch);
    }
    if token.capability != expected.capability {
        return Err(ApprovedGrantError::CapabilityMismatch);
    }
    let expected_params_digest = decode_hex_32(expected.expected_params_digest)
        .ok_or(ApprovedGrantError::ParamsDigestMismatch)?;
    if !bool::from(token_params_digest.ct_eq(&expected_params_digest)) {
        return Err(ApprovedGrantError::ParamsDigestMismatch);
    }
    if token.resource_scope != expected.resource_scope {
        return Err(ApprovedGrantError::ResourceScopeMismatch);
    }
    if !is_valid_effect_name(expected.effect) || token.effect != expected.effect {
        return Err(ApprovedGrantError::EffectMismatch);
    }
    if token.sensitive != expected.sensitive {
        return Err(ApprovedGrantError::RiskFlagMismatch("sensitive"));
    }
    if token.batch != expected.batch {
        return Err(ApprovedGrantError::RiskFlagMismatch("batch"));
    }
    if token.cross_boundary_write != expected.cross_boundary_write {
        return Err(ApprovedGrantError::RiskFlagMismatch("cross_boundary_write"));
    }

    // 4. Defense-in-depth approval_source enforcement (`P0-2`):
    //    `static_allowed` is NEVER valid for inherently sensitive capabilities,
    //    non-pure effects, or any risk-flagged invocation.
    let requires_user_approval = is_inherently_sensitive_capability(&token.capability)
        || token.effect != "pure"
        || token.sensitive
        || token.batch
        || token.cross_boundary_write;
    if token.approval_source == APPROVAL_SOURCE_STATIC_ALLOWED && requires_user_approval {
        return Err(ApprovedGrantError::StaticApprovalNotAllowed);
    }
    if !is_valid_approval_source(expected.approval_source)
        || token.approval_source != expected.approval_source
    {
        return Err(ApprovedGrantError::ApprovalSourceMismatch);
    }

    Ok(())
}

/// Bounded per-session replay cache storing consumed grant nonces until expiry.
///
/// Unexpired nonces are never evicted; if the cache remains at capacity after
/// pruning expired entries, new grants fail closed with
/// [`ApprovedGrantError::ReplayCacheFull`].
#[derive(Debug)]
pub(crate) struct GrantReplayCache {
    seen: HashMap<String, u64>,
    max_entries: usize,
}

impl Default for GrantReplayCache {
    fn default() -> Self {
        Self::with_capacity(MAX_REPLAY_CACHE_ENTRIES)
    }
}

impl GrantReplayCache {
    pub(crate) fn with_capacity(max_entries: usize) -> Self {
        Self {
            seen: HashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Atomically checks that none of `nonces_with_expiry` have been seen
    /// before (nor duplicated within the batch), prunes expired entries,
    /// ensures capacity, and records all nonces.
    pub(crate) fn check_and_record_batch(
        &mut self,
        nonces_with_expiry: &[(String, u64)],
        now_unix_ms: u64,
    ) -> Result<(), ApprovedGrantError> {
        let mut normalized = Vec::with_capacity(nonces_with_expiry.len());
        for (nonce, expires_at) in nonces_with_expiry {
            let lower = nonce.to_ascii_lowercase();
            if self.seen.contains_key(&lower)
                || normalized.iter().any(|(existing, _)| existing == &lower)
            {
                return Err(ApprovedGrantError::ReplayDetected);
            }
            normalized.push((lower, *expires_at));
        }
        self.seen.retain(|_, expires_at| now_unix_ms <= *expires_at);
        if self.seen.len().saturating_add(normalized.len()) > self.max_entries {
            return Err(ApprovedGrantError::ReplayCacheFull);
        }
        for (nonce, expires_at) in normalized {
            self.seen.insert(nonce, expires_at);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }
}

/// Redacted wrapper for the authenticated per-launch session token so `Debug`
/// output can never expose key material.
#[derive(Clone)]
pub(crate) struct RedactedSessionSecret(String);

impl RedactedSessionSecret {
    pub(crate) fn new(token_hex: String) -> Self {
        Self(token_hex)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RedactedSessionSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RedactedSessionSecret([REDACTED])")
    }
}

fn normalize_mac_key(session_token: &str) -> Vec<u8> {
    if session_token.len() == 64
        && session_token.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(decoded) = hex::decode(session_token)
    {
        return decoded;
    }
    session_token.as_bytes().to_vec()
}

fn serialize_grant_payload(payload: &ApprovedGrantPayload) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(APPROVED_GRANT_MAC_DOMAIN);
    out.extend_from_slice(&payload.token_version.to_le_bytes());
    push_len_prefixed(&mut out, &payload.grant_id);
    push_len_prefixed(&mut out, &payload.nonce);
    push_len_prefixed(&mut out, &payload.workflow_id);
    push_len_prefixed(&mut out, &payload.module_hash);
    push_len_prefixed(&mut out, &payload.workflow_hash);
    push_len_prefixed(&mut out, &payload.dependency_lock_hash);
    push_len_prefixed(&mut out, &payload.policy_version);
    push_len_prefixed(&mut out, &payload.signer);
    push_len_prefixed(&mut out, &payload.capability);
    push_len_prefixed(&mut out, &payload.canonical_params_digest);
    push_len_prefixed(&mut out, &payload.resource_scope);
    push_len_prefixed(&mut out, &payload.effect);
    out.push(u8::from(payload.sensitive));
    out.push(u8::from(payload.batch));
    out.push(u8::from(payload.cross_boundary_write));
    push_len_prefixed(&mut out, &payload.approval_source);
    out.extend_from_slice(&payload.issued_at_ms.to_le_bytes());
    out.extend_from_slice(&payload.expires_at_ms.to_le_bytes());
    out
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn hash_len_prefixed(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0_u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36_u8; HMAC_BLOCK_SIZE];
    let mut outer_pad = [0x5c_u8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        inner_pad[i] ^= key_block[i];
        outer_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn validate_identifier(value: &str, field: &'static str) -> Result<(), ApprovedGrantError> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > MAX_FIELD_LEN
        || value.chars().any(char::is_control)
    {
        return Err(ApprovedGrantError::MalformedField(field));
    }
    Ok(())
}

fn validate_hex_exact(
    value: &str,
    expected_len: usize,
    field: &'static str,
) -> Result<(), ApprovedGrantError> {
    if value.len() != expected_len || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApprovedGrantError::MalformedField(field));
    }
    Ok(())
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let decoded = hex::decode(value).ok()?;
    decoded.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vectors() {
        let key1 = [0x0b_u8; 20];
        let mac1 = hmac_sha256(&key1, b"Hi There");
        assert_eq!(
            encode_hex(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key6 = [0xaa_u8; 131];
        let mac6 = hmac_sha256(
            &key6,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            encode_hex(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn canonical_params_digest_is_order_independent_and_sensitive_to_every_field() {
        let a = compute_canonical_params_digest(
            "fs.write",
            "/tmp/out.txt",
            &[("z".into(), "string".into()), ("a".into(), "path".into())],
            &[
                ("z".into(), "hello".into()),
                ("a".into(), "/tmp/out.txt".into()),
            ],
        );
        let b = compute_canonical_params_digest(
            "fs.write",
            "/tmp/out.txt",
            &[("a".into(), "path".into()), ("z".into(), "string".into())],
            &[
                ("a".into(), "/tmp/out.txt".into()),
                ("z".into(), "hello".into()),
            ],
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);

        let mutated_val = compute_canonical_params_digest(
            "fs.write",
            "/tmp/out.txt",
            &[("a".into(), "path".into()), ("z".into(), "string".into())],
            &[
                ("a".into(), "/tmp/out.txt".into()),
                ("z".into(), "evil".into()),
            ],
        );
        assert_ne!(a, mutated_val);

        let mutated_resource = compute_canonical_params_digest(
            "fs.write",
            "/tmp/other.txt",
            &[("a".into(), "path".into()), ("z".into(), "string".into())],
            &[
                ("a".into(), "/tmp/out.txt".into()),
                ("z".into(), "hello".into()),
            ],
        );
        assert_ne!(a, mutated_resource);
    }

    #[test]
    fn replay_cache_rejects_duplicates_prunes_expired_and_fails_closed_when_full() {
        let mut cache = GrantReplayCache::with_capacity(2);
        let n1 = "01".repeat(16);
        let n2 = "02".repeat(16);
        let n3 = "03".repeat(16);

        cache
            .check_and_record_batch(&[(n1.clone(), 100)], 50)
            .expect("first nonce");
        assert_eq!(
            cache.check_and_record_batch(&[(n1.to_ascii_uppercase(), 100)], 50),
            Err(ApprovedGrantError::ReplayDetected)
        );
        cache
            .check_and_record_batch(&[(n2.clone(), 200)], 50)
            .expect("second nonce");
        assert_eq!(cache.len(), 2);

        assert_eq!(
            cache.check_and_record_batch(&[(n3.clone(), 250)], 90),
            Err(ApprovedGrantError::ReplayCacheFull)
        );

        cache
            .check_and_record_batch(&[(n3, 250)], 101)
            .expect("n3 fits after n1 expires");
        assert_eq!(cache.len(), 2);
    }
}
