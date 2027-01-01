use getrandom::fill as random_fill;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;

const TOKEN_BYTES: usize = 32;
const DEFAULT_TTL_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("session token must be exactly {TOKEN_BYTES} bytes")]
    InvalidLength,
    #[error("randomness provider failed")]
    EntropyUnavailable,
    #[error("session token has already been consumed")]
    AlreadyConsumed,
    #[error("session token has expired")]
    Expired,
    #[error("session token does not match")]
    Mismatch,
}

/// A non-cloneable, one-time bearer token validator.
///
/// Only a SHA-256 digest and an atomic consumed bit are retained. The plaintext
/// is returned exactly once by [`SessionToken::generate`].
pub struct SessionToken {
    digest: [u8; 32],
    expires_at_unix_ms: u64,
    consumed: AtomicBool,
}

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionToken")
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("consumed", &self.consumed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl SessionToken {
    /// Creates a random token with a short process-launch lifetime.
    pub fn generate() -> Result<(String, Self), TokenError> {
        let now = unix_now_ms();
        Self::generate_with_expiry(now.saturating_add(DEFAULT_TTL_MS))
    }

    pub fn generate_with_expiry(expires_at_unix_ms: u64) -> Result<(String, Self), TokenError> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        random_fill(&mut bytes).map_err(|_| TokenError::EntropyUnavailable)?;
        let token = hex::encode(bytes);
        Ok((
            token,
            Self::from_plaintext_with_expiry(&bytes, expires_at_unix_ms)?,
        ))
    }

    /// Creates a validator from exactly 32 plaintext bytes with the default TTL.
    /// Use [`Self::from_plaintext_with_expiry`] when the handshake supplies an
    /// explicit `expires_at_unix_ms`.
    pub fn from_plaintext(bytes: &[u8]) -> Result<Self, TokenError> {
        Self::from_plaintext_with_expiry(bytes, unix_now_ms().saturating_add(DEFAULT_TTL_MS))
    }

    pub fn from_plaintext_with_expiry(
        bytes: &[u8],
        expires_at_unix_ms: u64,
    ) -> Result<Self, TokenError> {
        if bytes.len() != TOKEN_BYTES {
            return Err(TokenError::InvalidLength);
        }
        Ok(Self {
            digest: digest(bytes),
            expires_at_unix_ms,
            consumed: AtomicBool::new(false),
        })
    }

    pub fn from_hex(token: &str) -> Result<Self, TokenError> {
        let bytes = hex::decode(token).map_err(|_| TokenError::InvalidLength)?;
        Self::from_plaintext(&bytes)
    }

    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// Constant-time validation that atomically consumes the token.
    pub fn consume(&self, candidate: &[u8]) -> Result<(), TokenError> {
        self.consume_at(candidate, unix_now_ms())
    }

    pub fn consume_at(&self, candidate: &[u8], now_unix_ms: u64) -> Result<(), TokenError> {
        if self.expires_at_unix_ms != 0 && now_unix_ms >= self.expires_at_unix_ms {
            return Err(TokenError::Expired);
        }
        if candidate.len() != TOKEN_BYTES {
            return Err(TokenError::InvalidLength);
        }
        let matches: bool = digest(candidate).ct_eq(&self.digest).into();
        if !matches {
            return Err(TokenError::Mismatch);
        }
        self.consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| TokenError::AlreadyConsumed)
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_one_time_and_atomically_consumed() {
        let (token, validator) = SessionToken::generate_with_expiry(u64::MAX).expect("entropy");
        let bytes = hex::decode(token).expect("hex");
        validator.consume_at(&bytes, 1).expect("first use");
        assert_eq!(
            validator.consume_at(&bytes, 1),
            Err(TokenError::AlreadyConsumed)
        );
    }

    #[test]
    fn malformed_plaintext_and_expired_token_are_rejected() {
        assert_eq!(
            SessionToken::from_plaintext(b"bad").err(),
            Some(TokenError::InvalidLength)
        );
        let bytes = [7_u8; TOKEN_BYTES];
        let validator = SessionToken::from_plaintext_with_expiry(&bytes, 10).expect("token");
        assert_eq!(validator.consume_at(&bytes, 10), Err(TokenError::Expired));
    }
}
