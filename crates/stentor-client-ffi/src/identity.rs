//! Account identity keys, signed device certificates, safety numbers, and TOFU pinning.

use std::sync::{Arc, Mutex};

use stentor_core::{AccountId, DeviceId, OsRngSource};
use stentor_crypto::{
    AccountIdentity, DeviceCertificate, IdentityPinOutcome, IdentityPinStore,
    compute_safety_number, constant_time_eq,
};
use zeroize::Zeroize;

use crate::error::StentorFfiError;

/// Signed credential proving a device belongs to an account's pinned E2EE identity key.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDeviceCertificate {
    /// Owning account UUID string.
    pub account_id: String,
    /// Certified device UUID string.
    pub device_id: String,
    /// Account root Ed25519 verifying key bytes (32 bytes).
    pub identity_pk: Vec<u8>,
    /// Device Ed25519 signing public key bytes (32 bytes).
    pub device_signing_pk: Vec<u8>,
    /// Certificate issuance timestamp in milliseconds.
    pub issued_at_ms: u64,
    /// Certificate expiry timestamp in milliseconds.
    pub expires_at_ms: u64,
    /// Ed25519 signature bytes (64 bytes).
    pub signature: Vec<u8>,
}

/// Symmetric 60-digit safety number and QR URI for out-of-band key verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSafetyNumber {
    /// 12 groups of 5 decimal digits separated by single spaces.
    pub formatted: String,
    /// Compact `stentor://verify/...` payload suitable for QR codes.
    pub qr_uri: String,
}

/// Outcome of observing a peer's identity key against locally pinned TOFU state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPinOutcome {
    /// First time seeing this account; key has been pinned.
    FirstTrust,
    /// Matches previously pinned identity key.
    VerifiedMatch,
    /// Identity key changed; caller MUST alert the user before trusting.
    KeyChanged,
}

/// Long-lived Ed25519 root account identity keypair exposed via UniFFI.
#[derive(uniffi::Object)]
pub struct FfiAccountIdentity {
    inner: AccountIdentity,
}

#[uniffi::export]
impl FfiAccountIdentity {
    /// Generate a fresh root identity keypair using OS randomness.
    #[uniffi::constructor]
    pub fn generate(account_id: String) -> Result<Arc<Self>, StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let rng = OsRngSource;
        let inner = AccountIdentity::generate(acc, &rng)
            .map_err(|e| StentorFfiError::Identity(e.to_string()))?;
        Ok(Arc::new(Self { inner }))
    }

    /// Reconstruct an identity from a 32-byte Ed25519 seed.
    #[uniffi::constructor]
    pub fn from_seed(account_id: String, seed: Vec<u8>) -> Result<Arc<Self>, StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let seed_arr = to_array_32(&seed, "seed")?;
        let mut owned = seed_arr;
        let inner = AccountIdentity::from_seed(acc, &owned);
        owned.zeroize();
        Ok(Arc::new(Self { inner }))
    }

    /// Restore an identity from an Argon2id + XChaCha20-Poly1305 recovery backup blob.
    #[uniffi::constructor]
    pub fn restore_from_recovery_backup(
        account_id: String,
        passphrase: String,
        blob: Vec<u8>,
    ) -> Result<Arc<Self>, StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let inner = AccountIdentity::restore_from_recovery_backup(acc, &passphrase, &blob)
            .map_err(|e| StentorFfiError::Identity(e.to_string()))?;
        Ok(Arc::new(Self { inner }))
    }

    /// Return the owning account UUID string.
    pub fn account_id(&self) -> String {
        self.inner.account_id.to_string()
    }

    /// Return the 32-byte Ed25519 public verifying key bytes.
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key_bytes().to_vec()
    }

    /// Export the 32-byte Ed25519 secret seed for secure OS keystore persistence.
    pub fn export_secret_seed(&self) -> Vec<u8> {
        let mut seed = self.inner.secret_seed();
        let out = seed.to_vec();
        seed.zeroize();
        out
    }

    /// Sign a [`FfiDeviceCertificate`] authorizing `device_id` and its signing key.
    pub fn sign_device_certificate(
        &self,
        device_id: String,
        device_signing_pk: Vec<u8>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<FfiDeviceCertificate, StentorFfiError> {
        let dev = parse_device_id(&device_id)?;
        let pk = to_array_32(&device_signing_pk, "device_signing_pk")?;
        let cert = self
            .inner
            .sign_device_certificate(dev, pk, issued_at_ms, expires_at_ms);
        Ok(FfiDeviceCertificate {
            account_id: cert.account_id.to_string(),
            device_id: cert.device_id.to_string(),
            identity_pk: cert.identity_pk,
            device_signing_pk: cert.device_signing_pk,
            issued_at_ms: cert.issued_at_ms,
            expires_at_ms: cert.expires_at_ms,
            signature: cert.signature,
        })
    }

    /// Seal the root identity seed under `passphrase` for offline backup.
    pub fn export_recovery_backup(&self, passphrase: String) -> Result<Vec<u8>, StentorFfiError> {
        let rng = OsRngSource;
        self.inner
            .export_recovery_backup(&passphrase, &rng)
            .map_err(|e| StentorFfiError::Identity(e.to_string()))
    }

    /// Compute the symmetric safety number and QR payload between this account and a peer.
    pub fn safety_number_with(
        &self,
        peer_account_id: String,
        peer_public_key: Vec<u8>,
    ) -> Result<FfiSafetyNumber, StentorFfiError> {
        let peer_acc = parse_account_id(&peer_account_id)?;
        let peer_pk = to_array_32(&peer_public_key, "peer_public_key")?;
        let local_pk = self.inner.public_key_bytes();
        let sn = compute_safety_number(self.inner.account_id, &local_pk, peer_acc, &peer_pk);
        Ok(FfiSafetyNumber {
            formatted: sn.formatted,
            qr_uri: sn.qr_uri,
        })
    }
}

/// Verify a [`FfiDeviceCertificate`] against expected account, optional pinned identity key, and `now_ms`.
#[uniffi::export]
pub fn verify_device_certificate(
    cert: FfiDeviceCertificate,
    expected_account_id: String,
    expected_identity_pk: Option<Vec<u8>>,
    now_ms: u64,
) -> Result<(), StentorFfiError> {
    let expected_acc = parse_account_id(&expected_account_id)?;
    let pinned = match expected_identity_pk {
        Some(bytes) => Some(to_array_32(&bytes, "expected_identity_pk")?),
        None => None,
    };
    let native_cert = DeviceCertificate {
        account_id: parse_account_id(&cert.account_id)?,
        device_id: parse_device_id(&cert.device_id)?,
        identity_pk: cert.identity_pk,
        device_signing_pk: cert.device_signing_pk,
        issued_at_ms: cert.issued_at_ms,
        expires_at_ms: cert.expires_at_ms,
        signature: cert.signature,
    };
    native_cert
        .verify(expected_acc, pinned.as_ref(), now_ms)
        .map_err(|e| StentorFfiError::Identity(e.to_string()))
}

/// Compute a symmetric [`FfiSafetyNumber`] from two accounts' 32-byte Ed25519 identity keys.
#[uniffi::export]
pub fn compute_safety_number_record(
    account_a: String,
    public_key_a: Vec<u8>,
    account_b: String,
    public_key_b: Vec<u8>,
) -> Result<FfiSafetyNumber, StentorFfiError> {
    let acc_a = parse_account_id(&account_a)?;
    let acc_b = parse_account_id(&account_b)?;
    let pk_a = to_array_32(&public_key_a, "public_key_a")?;
    let pk_b = to_array_32(&public_key_b, "public_key_b")?;
    let sn = compute_safety_number(acc_a, &pk_a, acc_b, &pk_b);
    Ok(FfiSafetyNumber {
        formatted: sn.formatted,
        qr_uri: sn.qr_uri,
    })
}

/// Verify a candidate formatted 60-digit safety number or `stentor://verify/...` QR URI in constant time.
#[uniffi::export]
pub fn verify_safety_number(
    account_a: String,
    public_key_a: Vec<u8>,
    account_b: String,
    public_key_b: Vec<u8>,
    candidate: String,
) -> Result<bool, StentorFfiError> {
    let expected = compute_safety_number_record(account_a, public_key_a, account_b, public_key_b)?;
    let trimmed = candidate.trim();
    if trimmed.starts_with("stentor://verify/") {
        return Ok(constant_time_eq(
            trimmed.as_bytes(),
            expected.qr_uri.as_bytes(),
        ));
    }
    let norm_candidate: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let norm_expected: String = expected
        .formatted
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    Ok(constant_time_eq(
        norm_candidate.as_bytes(),
        norm_expected.as_bytes(),
    ))
}

/// Thread-safe client-side TOFU identity key pin store raising key-change alerts.
#[derive(uniffi::Object)]
pub struct FfiIdentityPinStore {
    inner: Mutex<IdentityPinStore>,
}

#[uniffi::export]
impl FfiIdentityPinStore {
    /// Construct an empty identity pin store.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(IdentityPinStore::new()),
        })
    }

    /// Check `identity_pk` against pinned state for `account_id`, pinning on first trust.
    pub fn check_and_pin(
        &self,
        account_id: String,
        identity_pk: Vec<u8>,
    ) -> Result<FfiPinOutcome, StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let pk = to_array_32(&identity_pk, "identity_pk")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("pin store mutex poisoned".into()))?;
        let outcome = match guard.check_and_pin(acc, pk) {
            IdentityPinOutcome::FirstTrust => FfiPinOutcome::FirstTrust,
            IdentityPinOutcome::VerifiedMatch => FfiPinOutcome::VerifiedMatch,
            IdentityPinOutcome::KeyChanged => FfiPinOutcome::KeyChanged,
        };
        Ok(outcome)
    }

    /// Explicitly accept a rotated identity key after out-of-band user re-verification.
    pub fn accept_key_change(
        &self,
        account_id: String,
        new_identity_pk: Vec<u8>,
    ) -> Result<(), StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let pk = to_array_32(&new_identity_pk, "new_identity_pk")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("pin store mutex poisoned".into()))?;
        guard.accept_key_change(acc, pk);
        Ok(())
    }

    /// Return the currently pinned 32-byte key for `account_id`, if any.
    pub fn pinned_key(&self, account_id: String) -> Result<Option<Vec<u8>>, StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("pin store mutex poisoned".into()))?;
        Ok(guard.pinned_key(acc).map(|k| k.to_vec()))
    }
}

pub(crate) fn parse_account_id(raw: &str) -> Result<AccountId, StentorFfiError> {
    AccountId::parse_str(raw)
        .map_err(|e| StentorFfiError::InvalidArgument(format!("account_id: {e}")))
}

pub(crate) fn parse_device_id(raw: &str) -> Result<DeviceId, StentorFfiError> {
    DeviceId::parse_str(raw)
        .map_err(|e| StentorFfiError::InvalidArgument(format!("device_id: {e}")))
}

pub(crate) fn to_array_32(bytes: &[u8], name: &str) -> Result<[u8; 32], StentorFfiError> {
    bytes.try_into().map_err(|_| {
        StentorFfiError::InvalidArgument(format!("{name} must be 32 bytes, got {}", bytes.len()))
    })
}
