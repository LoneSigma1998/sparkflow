//! Authenticated cross-process Core Approved Grant Tokens (`P1-9`).
//!
//! When Core approves a `PermissionConfirm` dialog, Core mints a short-lived,
//! single-use [`ApprovedGrantToken`] authenticated with HMAC-SHA256 using the
//! per-launch IPC `session_token` shared between Core and `sparkflow-wasm-host`.
//! `sparkflow-wasm-host` verifies the MAC in constant time, enforces TTL and
//! clock-skew ceilings, checks workflow/capability/params binding, and rejects
//! any nonce replay before installing a single-use grant into its local
//! `CapabilityBroker`.

use crate::HostError;
use crate::dispatch::validate_workflow_hash;
use crate::helpers::encode_hex;
use getrandom::fill as random_fill;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Maximum permitted lifetime (`expires_at_unix_ms - issued_at_unix_ms`) for an
/// [`ApprovedGrantToken`] (60 seconds).
pub const MAX_APPROVED_GRANT_TTL_MS: u64 = 60_000;
/// Maximum allowed clock skew before `issued_at_unix_ms` (5 seconds).
pub const MAX_APPROVED_GRANT_CLOCK_SKEW_MS: u64 = 5_000;
/// Entropy size of a grant nonce in bytes (128 bits = 32 hex characters).
pub const GRANT_NONCE_BYTES: usize = 16;
/// Hard ceiling on approved grants attached to a single `Invoke` request.
pub const MAX_APPROVED_GRANTS_PER_INVOKE: usize = 16;
/// Bounded maximum number of live nonces tracked per host session.
pub(crate) const MAX_REPLAY_CACHE_ENTRIES: usize = 4_096;

const APPROVED_GRANT_MAC_DOMAIN: &[u8] = b"sparkflow:approved-grant-token:v1\0";
const CANONICAL_PARAMS_DIGEST_DOMAIN: &[u8] = b"sparkflow:approved-grant-params:v1\0";
const HMAC_BLOCK_SIZE: usize = 64;
const MAX_FIELD_LEN: usize = 256;

/// Unsigned payload of an [`ApprovedGrantToken`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedGrantPayload {
    pub grant_id: String,
    pub nonce: String,
    pub workflow_id: String,
    pub workflow_hash: String,
    pub capability: String,
    pub canonical_params_digest: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

/// HMAC-SHA256-authenticated single-use capability grant minted by Core for a
/// specific WASM host invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedGrantToken {
    pub grant_id: String,
    pub nonce: String,
    pub workflow_id: String,
    pub workflow_hash: String,
    pub capability: String,
    pub canonical_params_digest: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub mac_hex: String,
}

impl ApprovedGrantToken {
    /// Signs `payload` with `session_token` using domain-separated HMAC-SHA256.
    pub fn sign(session_token: &str, payload: ApprovedGrantPayload) -> Self {
        let mac_hex = compute_approved_grant_mac(session_token, &payload);
        Self {
            grant_id: payload.grant_id,
            nonce: payload.nonce,
            workflow_id: payload.workflow_id,
            workflow_hash: payload.workflow_hash,
            capability: payload.capability,
            canonical_params_digest: payload.canonical_params_digest,
            issued_at_unix_ms: payload.issued_at_unix_ms,
            expires_at_unix_ms: payload.expires_at_unix_ms,
            mac_hex,
        }
    }

    /// Extracts the unsigned payload covered by `mac_hex`.
    pub fn payload(&self) -> ApprovedGrantPayload {
        ApprovedGrantPayload {
            grant_id: self.grant_id.clone(),
            nonce: self.nonce.clone(),
            workflow_id: self.workflow_id.clone(),
            workflow_hash: self.workflow_hash.clone(),
            capability: self.capability.clone(),
            canonical_params_digest: self.canonical_params_digest.clone(),
            issued_at_unix_ms: self.issued_at_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
        }
    }
}

/// Expected invocation context verified against an [`ApprovedGrantToken`].
#[derive(Clone, Copy, Debug)]
pub struct GrantVerificationContext<'a> {
    pub workflow_id: &'a str,
    pub workflow_hash: &'a str,
    pub capability: &'a str,
    pub expected_params_digest: &'a str,
    pub now_unix_ms: u64,
}

/// Explicit fail-closed verification errors for [`ApprovedGrantToken`].
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ApprovedGrantError {
    #[error("approved grant verification requires an authenticated session token")]
    EmptySessionToken,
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
    #[error("approved grant workflow_hash does not match loaded module")]
    WorkflowHashMismatch,
    #[error("approved grant capability does not match invocation")]
    CapabilityMismatch,
    #[error("approved grant canonical_params_digest does not match invocation")]
    ParamsDigestMismatch,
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

/// Verifies an [`ApprovedGrantToken`] fail-closed against the session token,
/// wall-clock time bounds, module identity, and canonical parameter digest.
pub fn verify_approved_grant_token(
    session_token: &str,
    token: &ApprovedGrantToken,
    expected: &GrantVerificationContext<'_>,
) -> Result<(), ApprovedGrantError> {
    if session_token.is_empty() {
        return Err(ApprovedGrantError::EmptySessionToken);
    }
    validate_identifier(&token.grant_id, "grant_id")?;
    validate_hex_exact(&token.nonce, GRANT_NONCE_BYTES * 2, "nonce")?;
    validate_identifier(&token.workflow_id, "workflow_id")?;
    let normalized_token_hash = validate_workflow_hash(&token.workflow_hash)
        .map_err(|_| ApprovedGrantError::MalformedField("workflow_hash"))?;
    validate_identifier(&token.capability, "capability")?;
    let token_params_digest = decode_hex_32(&token.canonical_params_digest).ok_or(
        ApprovedGrantError::MalformedField("canonical_params_digest"),
    )?;
    let provided_mac =
        decode_hex_32(&token.mac_hex).ok_or(ApprovedGrantError::MalformedField("mac_hex"))?;

    // 1. Constant-time HMAC-SHA256 verification.
    let key = normalize_mac_key(session_token);
    let payload = token.payload();
    let expected_mac = hmac_sha256(&key, &serialize_grant_payload(&payload));
    if !bool::from(provided_mac.ct_eq(&expected_mac)) {
        return Err(ApprovedGrantError::InvalidMac);
    }

    // 2. Strict TTL and clock-skew window checks.
    if token.expires_at_unix_ms <= token.issued_at_unix_ms {
        return Err(ApprovedGrantError::InvalidTtl);
    }
    let ttl_ms = token.expires_at_unix_ms - token.issued_at_unix_ms;
    if ttl_ms > MAX_APPROVED_GRANT_TTL_MS {
        return Err(ApprovedGrantError::InvalidTtl);
    }
    if expected
        .now_unix_ms
        .saturating_add(MAX_APPROVED_GRANT_CLOCK_SKEW_MS)
        < token.issued_at_unix_ms
    {
        return Err(ApprovedGrantError::NotYetValid);
    }
    if expected.now_unix_ms > token.expires_at_unix_ms {
        return Err(ApprovedGrantError::Expired);
    }

    // 3. Exact workflow_id, workflow_hash, capability, and params binding checks.
    if token.workflow_id != expected.workflow_id {
        return Err(ApprovedGrantError::WorkflowIdMismatch);
    }
    let normalized_expected_hash = validate_workflow_hash(expected.workflow_hash)
        .map_err(|_| ApprovedGrantError::WorkflowHashMismatch)?;
    if normalized_token_hash != normalized_expected_hash {
        return Err(ApprovedGrantError::WorkflowHashMismatch);
    }
    if token.capability != expected.capability {
        return Err(ApprovedGrantError::CapabilityMismatch);
    }
    let expected_params_digest = decode_hex_32(expected.expected_params_digest)
        .ok_or(ApprovedGrantError::ParamsDigestMismatch)?;
    if !bool::from(token_params_digest.ct_eq(&expected_params_digest)) {
        return Err(ApprovedGrantError::ParamsDigestMismatch);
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
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(APPROVED_GRANT_MAC_DOMAIN);
    push_len_prefixed(&mut out, &payload.grant_id);
    push_len_prefixed(&mut out, &payload.nonce);
    push_len_prefixed(&mut out, &payload.workflow_id);
    push_len_prefixed(&mut out, &payload.workflow_hash);
    push_len_prefixed(&mut out, &payload.capability);
    push_len_prefixed(&mut out, &payload.canonical_params_digest);
    out.extend_from_slice(&payload.issued_at_unix_ms.to_le_bytes());
    out.extend_from_slice(&payload.expires_at_unix_ms.to_le_bytes());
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
        // RFC 4231 Test Case 1
        let key1 = [0x0b_u8; 20];
        let mac1 = hmac_sha256(&key1, b"Hi There");
        assert_eq!(
            encode_hex(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key > 64-byte block size)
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

        // Unexpired entries cannot be evicted -> fail closed.
        assert_eq!(
            cache.check_and_record_batch(&[(n3.clone(), 250)], 90),
            Err(ApprovedGrantError::ReplayCacheFull)
        );

        // Once n1 expires (now=101 > 100), it is pruned and n3 fits.
        cache
            .check_and_record_batch(&[(n3, 250)], 101)
            .expect("n3 fits after n1 expires");
        assert_eq!(cache.len(), 2);
    }
}
