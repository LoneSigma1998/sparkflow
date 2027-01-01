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
}

#[derive(Debug)]
pub(crate) struct SessionStore {
    current: Mutex<Option<SessionState>>,
    ttl: Duration,
}

impl SessionStore {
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
        let expiry =
            unix_now_ms().saturating_add(self.ttl.as_millis().try_into().unwrap_or(u64::MAX));
        *guard = Some(SessionState {
            digest: Sha256::digest(id).into(),
            expires_at_ms: expiry,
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
        let valid = guard.as_ref().is_some_and(|state| {
            now < state.expires_at_ms && bool::from(digest.ct_eq(&state.digest))
        });
        if !valid {
            return Ok(None);
        }
        let mut id = [0_u8; SESSION_BYTES];
        random_fill(&mut id).map_err(|_| ControlPlaneError::Authentication)?;
        let expiry = now.saturating_add(self.ttl.as_millis().try_into().unwrap_or(u64::MAX));
        *guard = Some(SessionState {
            digest: Sha256::digest(id).into(),
            expires_at_ms: expiry,
        });
        Ok(Some(id.to_vec()))
    }

    pub(crate) fn validate(&self, candidate: &[u8]) -> bool {
        let digest = Sha256::digest(candidate);
        let Ok(guard) = self.current.lock() else {
            return false;
        };
        guard.as_ref().is_some_and(|state| {
            unix_now_ms() < state.expires_at_ms && bool::from(digest.ct_eq(&state.digest))
        })
    }
}

pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| value.as_millis().try_into().unwrap_or(u64::MAX))
}
