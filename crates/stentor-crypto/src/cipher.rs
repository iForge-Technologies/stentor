//! Payload cipher abstraction and debug-only `NullCipher`.

use stentor_core::ConversationId;
use thiserror::Error;

/// Errors raised during payload encryption or decryption.
#[derive(Debug, Error)]
pub enum CipherError {
    /// Ciphertext failed authentication or framing validation.
    #[error("decryption failed: {0}")]
    Decrypt(String),
    /// Encryption failed.
    #[error("encryption failed: {0}")]
    Encrypt(String),
}

/// Abstract conversation payload cipher implemented by MLS (Phase 3) and test doubles.
pub trait Cipher: Send + Sync {
    /// Encrypt `plaintext` for `conversation_id`.
    fn encrypt(
        &self,
        conversation_id: ConversationId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CipherError>;

    /// Decrypt `ciphertext` for `conversation_id`.
    fn decrypt(
        &self,
        conversation_id: ConversationId,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CipherError>;

    /// Protocol capability label advertised during `Hello`.
    fn capability_name(&self) -> &'static str;
}

/// Debug/test-only passthrough cipher for Phase 2 opaque-payload testing.
///
/// Prefixes bytes with a `NULL` magic header so test fixtures are visibly distinct
/// from real ciphertext. **Cannot be compiled in release builds.**
#[cfg(feature = "insecure-test-cipher")]
#[derive(Debug, Default, Clone, Copy)]
pub struct NullCipher;

#[cfg(feature = "insecure-test-cipher")]
const NULL_PREFIX: &[u8; 4] = b"NUL0";

#[cfg(feature = "insecure-test-cipher")]
impl Cipher for NullCipher {
    fn encrypt(
        &self,
        _conversation_id: ConversationId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        let mut out = Vec::with_capacity(NULL_PREFIX.len() + plaintext.len());
        out.extend_from_slice(NULL_PREFIX);
        out.extend_from_slice(plaintext);
        Ok(out)
    }

    fn decrypt(
        &self,
        _conversation_id: ConversationId,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        ciphertext
            .strip_prefix(NULL_PREFIX)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| CipherError::Decrypt("missing NullCipher magic prefix".into()))
    }

    fn capability_name(&self) -> &'static str {
        "opaque-v1-test-null"
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "insecure-test-cipher")]
    #[test]
    fn null_cipher_roundtrip() {
        use super::*;
        let c = NullCipher;
        let conv = ConversationId::new_v7();
        let ct = c.encrypt(conv, b"hello").expect("enc");
        assert_ne!(&ct[..], b"hello");
        assert_eq!(c.decrypt(conv, &ct).expect("dec"), b"hello");
        assert!(c.decrypt(conv, b"bad").is_err());
    }
}
