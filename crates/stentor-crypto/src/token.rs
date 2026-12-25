//! Opaque random bearer tokens, SHA-256 at-rest hashing, and constant-time checks.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use stentor_core::{CoreError, RngSource};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroized wrapper around a raw opaque bearer token (never logged in plaintext).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OpaqueToken(String);

impl OpaqueToken {
    /// Wrap an existing token string.
    #[must_use]
    pub fn from_string(value: String) -> Self {
        Self(value)
    }

    /// Borrow the raw token value (send only over TLS to the owning client).
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for OpaqueToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpaqueToken([REDACTED])")
    }
}

/// Generate a 32-byte (256-bit) URL-safe random opaque token.
pub fn generate_opaque_token(rng: &dyn RngSource, prefix: &str) -> Result<OpaqueToken, CoreError> {
    let mut raw = [0u8; 32];
    rng.fill_bytes(&mut raw)?;
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    raw.zeroize();
    Ok(OpaqueToken(format!("{prefix}_{encoded}")))
}

/// Compute the SHA-256 hex digest of an opaque token for storage at rest.
#[must_use]
pub fn hash_opaque_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"stentor:token:v1:");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time byte-slice equality helper.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Verify a presented token against a stored SHA-256 hex digest in constant time.
#[must_use]
pub fn verify_opaque_token(token: &str, stored_hash_hex: &str) -> bool {
    let candidate = hash_opaque_token(token);
    constant_time_eq(candidate.as_bytes(), stored_hash_hex.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::SeededRng;

    #[test]
    fn token_generation_and_verification() {
        let rng = SeededRng::new(42);
        let tok = generate_opaque_token(&rng, "st").expect("token");
        assert!(tok.expose().starts_with("st_"));
        let hash = hash_opaque_token(tok.expose());
        assert!(verify_opaque_token(tok.expose(), &hash));
        assert!(!verify_opaque_token("st_wrong", &hash));
        assert_eq!(format!("{tok:?}"), "OpaqueToken([REDACTED])");
    }
}
