use super::{CapabilityAuthorization, CoreEffectClass};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use getrandom::fill as random_fill;
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use subtle::ConstantTimeEq;

#[cfg(unix)]
pub(crate) const SESSION_TTL_MS: u64 = 2 * 60 * 1000;

#[cfg(unix)]
#[derive(Clone, Debug)]
pub(crate) struct SessionCredential {
    digest: [u8; 32],
    expires_at_ms: u64,
}

#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionError {
    #[error("session entropy unavailable")]
    Entropy,
}

#[cfg(unix)]
pub(crate) fn generate_session(now_ms: u64) -> Result<(Vec<u8>, SessionCredential), SessionError> {
    let mut token = [0_u8; 32];
    random_fill(&mut token).map_err(|_| SessionError::Entropy)?;
    let credential = SessionCredential {
        digest: Sha256::digest(token).into(),
        expires_at_ms: now_ms.saturating_add(SESSION_TTL_MS),
    };
    Ok((token.to_vec(), credential))
}

#[cfg(unix)]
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
        }
    }
}

#[cfg(unix)]
pub(super) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(u64::MAX)
        })
}
