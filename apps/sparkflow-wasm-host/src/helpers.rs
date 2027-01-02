use super::{CapabilityAuthorization, CoreEffectClass};
use getrandom::fill as random_fill;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub(crate) const SESSION_TTL_MS: u64 = 2 * 60 * 1000;

#[derive(Clone, Debug)]
pub(crate) struct SessionCredential {
    digest: [u8; 32],
    expires_at_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionError {
    #[error("session entropy unavailable")]
    Entropy,
}

pub(crate) fn generate_session(now_ms: u64) -> Result<(Vec<u8>, SessionCredential), SessionError> {
    let mut token = [0_u8; 32];
    random_fill(&mut token).map_err(|_| SessionError::Entropy)?;
    let credential = SessionCredential {
        digest: Sha256::digest(token).into(),
        expires_at_ms: now_ms.saturating_add(SESSION_TTL_MS),
    };
    Ok((token.to_vec(), credential))
}

impl SessionCredential {
    pub(crate) fn matches(&self, candidate: &[u8], now_ms: u64) -> bool {
        if now_ms >= self.expires_at_ms || candidate.len() != self.digest.len() {
            return false;
        }
        let digest: [u8; 32] = Sha256::digest(candidate).into();
        bool::from(digest.ct_eq(&self.digest))
    }
}

impl Default for CapabilityAuthorization {
    fn default() -> Self {
        Self {
            grant_id: None,
            effect: CoreEffectClass::Reversible,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            resource: None,
            expected_workflow_hash: None,
            dependency_lock_hash: None,
            policy_version: None,
            approved_grants: Vec::new(),
        }
    }
}

pub(super) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(u64::MAX)
        })
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
