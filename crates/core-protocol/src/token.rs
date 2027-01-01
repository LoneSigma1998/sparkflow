use getrandom::fill as random_fill;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

const TOKEN_BYTES: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("session token must be exactly {TOKEN_BYTES} bytes")]
    InvalidLength,
    #[error("randomness provider failed")]
    EntropyUnavailable,
    #[error("session token has already been consumed")]
    AlreadyConsumed,
}

/// A one-time bearer token. Only the digest is retained by the validator.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionToken {
    digest: [u8; 32],
    #[serde(skip)]
    consumed: bool,
}

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionToken")
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl SessionToken {
    /// Creates a cryptographically random token and returns the plaintext once.
    pub fn generate() -> Result<(String, Self), TokenError> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        random_fill(&mut bytes).map_err(|_| TokenError::EntropyUnavailable)?;
        let token = hex::encode(bytes);
        Ok((token, Self::from_plaintext(&bytes)))
    }

    /// Creates a validator from a plaintext token. This is useful at process launch.
    pub fn from_plaintext(bytes: &[u8]) -> Self {
        Self {
            digest: digest(bytes),
            consumed: false,
        }
    }

    /// Creates a validator from a hex encoded token.
    pub fn from_hex(token: &str) -> Result<Self, TokenError> {
        let bytes = hex::decode(token).map_err(|_| TokenError::InvalidLength)?;
        if bytes.len() != TOKEN_BYTES {
            return Err(TokenError::InvalidLength);
        }
        Ok(Self::from_plaintext(&bytes))
    }

    /// Constant-time validation that consumes the token on success.
    pub fn consume(&mut self, candidate: &[u8]) -> Result<(), TokenError> {
        if self.consumed {
            return Err(TokenError::AlreadyConsumed);
        }
        if candidate.len() != TOKEN_BYTES {
            return Err(TokenError::InvalidLength);
        }
        let matches = digest(candidate).ct_eq(&self.digest).into();
        if matches {
            self.consumed = true;
            Ok(())
        } else {
            Err(TokenError::InvalidLength)
        }
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_one_time_and_constant_time_comparable() {
        let (token, mut validator) = SessionToken::generate().expect("entropy");
        let bytes = hex::decode(token).expect("hex");
        validator.consume(&bytes).expect("first use");
        assert_eq!(validator.consume(&bytes), Err(TokenError::AlreadyConsumed));
    }

    #[test]
    fn malformed_token_is_rejected() {
        assert_eq!(
            SessionToken::from_hex("bad"),
            Err(TokenError::InvalidLength)
        );
    }
}
