//! Account root E2EE identity keys, signed device certificates, safety numbers,
//! key-change detection, and recovery-key backup envelopes (ADR-0014).

use argon2::Argon2;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use stentor_core::{AccountId, DeviceId, RngSource};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::keystore::{KeyStoreCipher, StorageKey};

const CERT_DOMAIN: &[u8] = b"stentor:device-cert:v1:";
const SAFETY_DOMAIN: &[u8] = b"stentor:safety-number:v1:";
const RECOVERY_DOMAIN: &[u8] = b"stentor:recovery-backup:v1:";

/// Errors returned by identity, certificate, and recovery helpers.
#[derive(Debug, Error)]
pub enum IdentityError {
    /// RNG failure.
    #[error("rng error: {0}")]
    Rng(String),
    /// Invalid Ed25519 public key bytes.
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    /// Invalid Ed25519 signature bytes or signature verification failed.
    #[error("invalid device certificate signature")]
    InvalidSignature,
    /// Certificate account/device mismatch or expired.
    #[error("device certificate rejected: {0}")]
    CertificateRejected(&'static str),
    /// Recovery key derivation or decryption failed.
    #[error("recovery backup error: {0}")]
    Recovery(String),
}

/// Long-lived Ed25519 root account identity keypair (never stored on server in plaintext).
pub struct AccountIdentity {
    /// Owning account identifier.
    pub account_id: AccountId,
    signing: SigningKey,
}

impl AccountIdentity {
    /// Generate a fresh root identity keypair using an injectable [`RngSource`].
    pub fn generate(account_id: AccountId, rng: &dyn RngSource) -> Result<Self, IdentityError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed)
            .map_err(|e| IdentityError::Rng(e.to_string()))?;
        let signing = SigningKey::from_bytes(&seed);
        Ok(Self {
            account_id,
            signing,
        })
    }

    /// Reconstruct from a 32-byte Ed25519 seed (e.g. from recovery backup).
    #[must_use]
    pub fn from_seed(account_id: AccountId, seed: &[u8; 32]) -> Self {
        Self {
            account_id,
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// Export the 32-byte Ed25519 secret seed (handle with care; zeroize after use).
    #[must_use]
    pub fn secret_seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// Return the public Ed25519 verifying key bytes (32 bytes).
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Sign a [`DeviceCertificate`] authorizing `device_id` and its signing public key.
    #[must_use]
    pub fn sign_device_certificate(
        &self,
        device_id: DeviceId,
        device_signing_pk: [u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> DeviceCertificate {
        let payload = cert_payload(
            self.account_id,
            device_id,
            &self.public_key_bytes(),
            &device_signing_pk,
            issued_at_ms,
            expires_at_ms,
        );
        let sig = self.signing.sign(&payload);
        DeviceCertificate {
            account_id: self.account_id,
            device_id,
            identity_pk: self.public_key_bytes().to_vec(),
            device_signing_pk: device_signing_pk.to_vec(),
            issued_at_ms,
            expires_at_ms,
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Seal the root identity seed under `passphrase` using Argon2id + XChaCha20-Poly1305.
    pub fn export_recovery_backup(
        &self,
        passphrase: &str,
        rng: &dyn RngSource,
    ) -> Result<Vec<u8>, IdentityError> {
        let mut salt = Zeroizing::new([0u8; 16]);
        rng.fill_bytes(&mut *salt)
            .map_err(|e| IdentityError::Rng(e.to_string()))?;
        let key = derive_recovery_key(passphrase, &*salt)?;
        let cipher = KeyStoreCipher::new(&key);
        let seed = Zeroizing::new(self.secret_seed());
        let sealed = cipher
            .seal(rng, RECOVERY_DOMAIN, &*seed)
            .map_err(|e| IdentityError::Recovery(e.to_string()))?;
        let mut out = Vec::with_capacity(1 + 16 + sealed.len());
        out.push(1u8);
        out.extend_from_slice(&*salt);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Restore an [`AccountIdentity`] from a recovery backup produced by [`Self::export_recovery_backup`].
    pub fn restore_from_recovery_backup(
        account_id: AccountId,
        passphrase: &str,
        blob: &[u8],
    ) -> Result<Self, IdentityError> {
        if blob.len() < 18 || blob[0] != 1 {
            return Err(IdentityError::Recovery("malformed recovery blob".into()));
        }
        let salt = &blob[1..17];
        let key = derive_recovery_key(passphrase, salt)?;
        let cipher = KeyStoreCipher::new(&key);
        let seed_vec =
            Zeroizing::new(cipher.open(RECOVERY_DOMAIN, &blob[17..]).map_err(|_| {
                IdentityError::Recovery("wrong passphrase or tampered backup".into())
            })?);
        let seed = Zeroizing::new(
            <[u8; 32]>::try_from(seed_vec.as_slice())
                .map_err(|_| IdentityError::Recovery("invalid seed length".into()))?,
        );
        Ok(Self::from_seed(account_id, &seed))
    }
}

fn derive_recovery_key(passphrase: &str, salt: &[u8]) -> Result<StorageKey, IdentityError> {
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key_bytes)
        .map_err(|e| IdentityError::Recovery(e.to_string()))?;
    Ok(StorageKey::from_bytes(*key_bytes))
}

/// Signed credential proving a device belongs to an account's pinned E2EE identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Certified device identifier.
    pub device_id: DeviceId,
    /// Account root Ed25519 verifying key bytes (32 bytes).
    pub identity_pk: Vec<u8>,
    /// Device Ed25519 signing public key bytes (32 bytes).
    pub device_signing_pk: Vec<u8>,
    /// Certificate issuance timestamp (ms).
    pub issued_at_ms: u64,
    /// Certificate expiry timestamp (ms).
    pub expires_at_ms: u64,
    /// Ed25519 signature bytes (64 bytes).
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    /// Verify signature integrity, optional pinned identity key, and expiry at `now_ms`.
    pub fn verify(
        &self,
        expected_account: AccountId,
        expected_identity_pk: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        if self.account_id != expected_account {
            return Err(IdentityError::CertificateRejected("account mismatch"));
        }
        if self.expires_at_ms <= now_ms {
            return Err(IdentityError::CertificateRejected("certificate expired"));
        }
        let id_pk_arr: [u8; 32] = self
            .identity_pk
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidPublicKey)?;
        if let Some(pinned) = expected_identity_pk
            && &id_pk_arr != pinned
        {
            return Err(IdentityError::CertificateRejected("identity key changed"));
        }
        let dev_pk_arr: [u8; 32] = self
            .device_signing_pk
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidPublicKey)?;
        let sig_arr: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;

        let vk =
            VerifyingKey::from_bytes(&id_pk_arr).map_err(|_| IdentityError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&sig_arr);
        let payload = cert_payload(
            self.account_id,
            self.device_id,
            &id_pk_arr,
            &dev_pk_arr,
            self.issued_at_ms,
            self.expires_at_ms,
        );
        vk.verify(&payload, &sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

fn cert_payload(
    account_id: AccountId,
    device_id: DeviceId,
    identity_pk: &[u8; 32],
    device_signing_pk: &[u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(CERT_DOMAIN.len() + 16 + 16 + 32 + 32 + 16);
    buf.extend_from_slice(CERT_DOMAIN);
    buf.extend_from_slice(account_id.as_bytes());
    buf.extend_from_slice(device_id.as_bytes());
    buf.extend_from_slice(identity_pk);
    buf.extend_from_slice(device_signing_pk);
    buf.extend_from_slice(&issued_at_ms.to_be_bytes());
    buf.extend_from_slice(&expires_at_ms.to_be_bytes());
    buf
}

/// Symmetric 60-digit safety number derived from two accounts' identity keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyNumber {
    /// 12 groups of 5 decimal digits for human out-of-band comparison.
    pub formatted: String,
    /// Compact URI payload suitable for QR code verification.
    pub qr_uri: String,
}

/// Compute a symmetric [`SafetyNumber`] for `(account_a, pk_a)` and `(account_b, pk_b)`.
#[must_use]
pub fn compute_safety_number(
    account_a: AccountId,
    pk_a: &[u8; 32],
    account_b: AccountId,
    pk_b: &[u8; 32],
) -> SafetyNumber {
    let mut pairs = [(account_a, pk_a), (account_b, pk_b)];
    pairs.sort_by_key(|(acc, _)| *acc);
    let mut hasher = Sha256::new();
    hasher.update(SAFETY_DOMAIN);
    for (acc, pk) in pairs {
        hasher.update(acc.as_bytes());
        hasher.update(pk);
    }
    let digest = hasher.finalize();
    let mut groups = Vec::with_capacity(12);
    for idx in 0..12 {
        let base = idx * 2;
        let val = u32::from(digest[base]) * 256 + u32::from(digest[base + 1]);
        let five_digits = (val * 1000 + u32::from(digest[(base + 12) % 32])) % 100_000;
        groups.push(format!("{five_digits:05}"));
    }
    let formatted = groups.join(" ");
    let qr_uri = format!("stentor://verify/{}", hex::encode(&digest[..16]));
    SafetyNumber { formatted, qr_uri }
}

/// Outcome of checking a peer's identity key against locally pinned TOFU state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityPinOutcome {
    /// First time seeing this account; key has been pinned.
    FirstTrust,
    /// Matches previously pinned identity key.
    VerifiedMatch,
    /// Identity key changed — caller MUST display a key-change alert.
    KeyChanged,
}

/// Client-side pin tracker raising key-change alerts when an identity key changes.
#[derive(Debug, Default, Clone)]
pub struct IdentityPinStore {
    pins: HashMap<AccountId, [u8; 32]>,
}

impl IdentityPinStore {
    /// Create an empty pin store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe `(account_id, identity_pk)` and detect unexpected key changes.
    pub fn check_and_pin(
        &mut self,
        account_id: AccountId,
        identity_pk: [u8; 32],
    ) -> IdentityPinOutcome {
        match self.pins.get(&account_id) {
            None => {
                self.pins.insert(account_id, identity_pk);
                IdentityPinOutcome::FirstTrust
            }
            Some(existing) if existing == &identity_pk => IdentityPinOutcome::VerifiedMatch,
            Some(_) => IdentityPinOutcome::KeyChanged,
        }
    }

    /// Explicitly accept a rotated key after user re-verification.
    pub fn accept_key_change(&mut self, account_id: AccountId, new_pk: [u8; 32]) {
        self.pins.insert(account_id, new_pk);
    }

    /// Return the currently pinned identity key bytes for `account_id`, if any.
    #[must_use]
    pub fn pinned_key(&self, account_id: AccountId) -> Option<&[u8; 32]> {
        self.pins.get(&account_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::SeededRng;

    #[test]
    fn cert_verification_and_auth_reset_isolation() {
        let rng = SeededRng::new(11);
        let acc = AccountId::new_v7();
        let dev = DeviceId::new_v7();
        let id = AccountIdentity::generate(acc, &rng).expect("id");
        let attacker_id = AccountIdentity::generate(acc, &rng).expect("attacker");
        let dev_pk = [7u8; 32];

        let cert = id.sign_device_certificate(dev, dev_pk, 100, 10_000);
        cert.verify(acc, Some(&id.public_key_bytes()), 500)
            .expect("valid cert");
        // Expired rejected
        assert!(
            cert.verify(acc, Some(&id.public_key_bytes()), 10_001)
                .is_err()
        );
        // Attacker / reset identity rejected against pinned key
        let forged = attacker_id.sign_device_certificate(dev, dev_pk, 100, 10_000);
        assert!(
            forged
                .verify(acc, Some(&id.public_key_bytes()), 500)
                .is_err()
        );
    }

    #[test]
    fn safety_number_is_symmetric() {
        let rng = SeededRng::new(22);
        let a = AccountId::new_v7();
        let b = AccountId::new_v7();
        let id_a = AccountIdentity::generate(a, &rng).expect("a");
        let id_b = AccountIdentity::generate(b, &rng).expect("b");
        assert_eq!(
            compute_safety_number(a, &id_a.public_key_bytes(), b, &id_b.public_key_bytes()),
            compute_safety_number(b, &id_b.public_key_bytes(), a, &id_a.public_key_bytes())
        );
    }

    #[test]
    fn recovery_backup_roundtrip_and_wrong_passphrase() {
        let rng = SeededRng::new(33);
        let acc = AccountId::new_v7();
        let id = AccountIdentity::generate(acc, &rng).expect("id");
        let blob = id
            .export_recovery_backup("my-recovery-secret-123", &rng)
            .expect("export");
        let restored =
            AccountIdentity::restore_from_recovery_backup(acc, "my-recovery-secret-123", &blob)
                .expect("restore");
        assert_eq!(id.public_key_bytes(), restored.public_key_bytes());
        assert!(AccountIdentity::restore_from_recovery_backup(acc, "wrong-pass", &blob).is_err());
    }
}
