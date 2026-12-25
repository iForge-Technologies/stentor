//! Argon2id password hashing and verification.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use stentor_core::RngSource;
use thiserror::Error;
use zeroize::Zeroize;

/// Errors raised while hashing or verifying passwords.
#[derive(Debug, Error)]
pub enum PasswordError {
    /// Random salt generation failed.
    #[error("salt generation failed: {0}")]
    Rng(String),
    /// Argon2id hashing failed.
    #[error("password hashing failed: {0}")]
    Hash(String),
    /// Stored password hash was malformed.
    #[error("invalid stored password hash: {0}")]
    InvalidHash(String),
}

/// Hash a password with Argon2id using an injectable [`RngSource`] for the salt.
pub fn hash_password(password: &str, rng: &dyn RngSource) -> Result<String, PasswordError> {
    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt)
        .map_err(|e| PasswordError::Rng(e.to_string()))?;
    let res = Argon2::default()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| PasswordError::Hash(e.to_string()));
    salt.zeroize();
    res
}

/// Verify a plaintext password against a PHC Argon2id hash string.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, PasswordError> {
    let parsed =
        PasswordHash::new(phc_hash).map_err(|e| PasswordError::InvalidHash(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::SeededRng;

    #[test]
    fn argon2_roundtrip() {
        let rng = SeededRng::new(7);
        let hash = hash_password("correct-horse-battery-staple", &rng).expect("hash");
        assert!(verify_password("correct-horse-battery-staple", &hash).expect("verify"));
        assert!(!verify_password("wrong-password", &hash).expect("verify"));
    }
}
