use getrandom::fill as random_fill;
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

use crate::transport::ControlPlaneError;

pub(crate) const SESSION_BYTES: usize = 32;

#[derive(Debug)]
struct SessionState {
    digest: [u8; SESSION_BYTES],
    expires_at_ms: u64,
    hard_expires_at_ms: u64,
}

#[derive(Debug)]
pub(crate) struct SessionStore {
    current: Mutex<Option<SessionState>>,
    ttl: Duration,
}

impl SessionStore {
    const HARD_TTL: Duration = Duration::from_secs(12 * 60 * 60);
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            current: Mutex::new(None),
            ttl,
        }
    }

    pub(crate) fn issue(&self) -> Result<Vec<u8>, ControlPlaneError> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| ControlPlaneError::Authentication)?;
        let mut id = [0_u8; SESSION_BYTES];
        random_fill(&mut id).map_err(|_| ControlPlaneError::Authentication)?;
        let now = unix_now_ms();
        let hard = now.saturating_add(Self::HARD_TTL.as_millis().try_into().unwrap_or(u64::MAX));
        let expiry = now
            .saturating_add(self.ttl.as_millis().try_into().unwrap_or(u64::MAX))
            .min(hard);
        *guard = Some(SessionState {
            digest: Sha256::digest(id).into(),
            expires_at_ms: expiry,
            hard_expires_at_ms: hard,
        });
        Ok(id.to_vec())
    }

    pub(crate) fn rotate_if_valid(
        &self,
        candidate: &[u8],
    ) -> Result<Option<Vec<u8>>, ControlPlaneError> {
        let digest = Sha256::digest(candidate);
        let now = unix_now_ms();
        let mut guard = self
            .current
            .lock()
            .map_err(|_| ControlPlaneError::Authentication)?;
        let hard_expires_at_ms = guard.as_ref().map_or(0, |state| state.hard_expires_at_ms);
        let valid = guard.as_ref().is_some_and(|state| {
            now < state.expires_at_ms && bool::from(digest.ct_eq(&state.digest))
        });
        if !valid {
            return Ok(None);
        }
        let mut id = [0_u8; SESSION_BYTES];
        random_fill(&mut id).map_err(|_| ControlPlaneError::Authentication)?;
        let hard = hard_expires_at_ms;
        let expiry = now
            .saturating_add(self.ttl.as_millis().try_into().unwrap_or(u64::MAX))
            .min(hard);
        *guard = Some(SessionState {
            digest: Sha256::digest(id).into(),
            expires_at_ms: expiry,
            hard_expires_at_ms: hard,
        });
        Ok(Some(id.to_vec()))
    }

    pub(crate) fn validate(&self, candidate: &[u8]) -> bool {
        let digest = Sha256::digest(candidate);
        let Ok(mut guard) = self.current.lock() else {
            return false;
        };
        let now = unix_now_ms();
        let Some(state) = guard.as_mut() else {
            return false;
        };
        if now >= state.expires_at_ms || !bool::from(digest.ct_eq(&state.digest)) {
            return false;
        }
        state.expires_at_ms = now
            .saturating_add(self.ttl.as_millis().try_into().unwrap_or(u64::MAX))
            .min(state.hard_expires_at_ms);
        true
    }
}

pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| value.as_millis().try_into().unwrap_or(u64::MAX))
}
