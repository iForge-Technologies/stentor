//! Authenticated local-at-rest encryption (`XChaCha20-Poly1305`) for MLS snapshots
//! and client database payloads, with zeroized key material.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use stentor_core::RngSource;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Nonce length in bytes for XChaCha20-Poly1305.
pub const XNONCE_LEN: usize = 24;

/// Version byte prefix for sealed storage envelopes.
const SEAL_VERSION: u8 = 1;

/// Errors returned by [`KeyStoreCipher`].
#[derive(Debug, Error)]
pub enum KeyStoreError {
    /// Random nonce generation failed.
    #[error("nonce rng error: {0}")]
    Rng(String),
    /// AEAD encryption failed.
    #[error("keystore encryption failed")]
    Encrypt,
    /// AEAD decryption or authentication failed (tampered or wrong key/AAD).
    #[error("keystore decryption failed")]
    Decrypt,
    /// Envelope header or length was invalid.
    #[error("malformed encrypted envelope")]
    Malformed,
}

/// Zeroized 256-bit key used to seal local E2EE state and message payloads at rest.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StorageKey([u8; 32]);

impl StorageKey {
    /// Wrap a raw 32-byte key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generate a fresh random 256-bit storage key.
    pub fn generate(rng: &dyn RngSource) -> Result<Self, KeyStoreError> {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes)
            .map_err(|e| KeyStoreError::Rng(e.to_string()))?;
        Ok(Self(bytes))
    }

    /// Borrow key bytes (never log or transmit to the server).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Authenticated encryption helper wrapping `XChaCha20-Poly1305`.
pub struct KeyStoreCipher {
    cipher: XChaCha20Poly1305,
}

impl KeyStoreCipher {
    /// Initialize from a [`StorageKey`].
    #[must_use]
    pub fn new(key: &StorageKey) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.as_bytes().into()),
        }
    }

    /// Seal `plaintext` with a random 24-byte nonce and associated data `aad`.
    /// Output format: `[version(1) || nonce(24) || ciphertext_with_tag]`.
    pub fn seal(
        &self,
        rng: &dyn RngSource,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        let mut nonce_bytes = [0u8; XNONCE_LEN];
        rng.fill_bytes(&mut nonce_bytes)
            .map_err(|e| KeyStoreError::Rng(e.to_string()))?;
        let nonce = XNonce::from(nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| KeyStoreError::Encrypt)?;
        let mut out = Vec::with_capacity(1 + XNONCE_LEN + ct.len());
        out.push(SEAL_VERSION);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        nonce_bytes.zeroize();
        Ok(out)
    }

    /// Open and authenticate a sealed envelope produced by [`Self::seal`].
    pub fn open(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        if envelope.len() < 1 + XNONCE_LEN + 16 || envelope[0] != SEAL_VERSION {
            return Err(KeyStoreError::Malformed);
        }
        let nonce_arr: [u8; XNONCE_LEN] = envelope[1..1 + XNONCE_LEN]
            .try_into()
            .map_err(|_| KeyStoreError::Malformed)?;
        let nonce = XNonce::from(nonce_arr);
        let ct = &envelope[1 + XNONCE_LEN..];
        self.cipher
            .decrypt(&nonce, Payload { msg: ct, aad })
            .map_err(|_| KeyStoreError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::SeededRng;

    #[test]
    fn seal_open_and_tamper_rejection() {
        let rng = SeededRng::new(99);
        let key = StorageKey::generate(&rng).expect("key");
        let cipher = KeyStoreCipher::new(&key);
        let sealed = cipher
            .seal(&rng, b"table:messages", b"secret-data")
            .expect("seal");
        assert_eq!(
            cipher.open(b"table:messages", &sealed).expect("open"),
            b"secret-data"
        );
        assert!(cipher.open(b"table:other", &sealed).is_err());

        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(cipher.open(b"table:messages", &flipped).is_err());

        let wrong_key = StorageKey::generate(&rng).expect("key2");
        assert!(
            KeyStoreCipher::new(&wrong_key)
                .open(b"table:messages", &sealed)
                .is_err()
        );
    }
}
