//! RFC 9605 SFrame end-to-end media frame encryption for Stentor group calls.
//!
//! Wraps `sframe = "=2.1.1"` (`rust-crypto` backend) with MLS exporter key
//! derivation (RFC 9605 §5.2, ADR-0015), a bounded two-epoch grace window
//! (`epoch` and `epoch - 1` only), replay protection via `FrameValidation`
//! (`screen -> Token -> decrypt -> record`), and zeroization of retired keys.
//!
//! This module does not depend on `openmls` unless the `e2ee` feature is
//! enabled, so it compiles cleanly on `wasm32-unknown-unknown`.

use std::collections::{BTreeSet, HashMap};

use sframe::{
    CipherSuite,
    error::SframeError as RawSframeError,
    frame::{
        EncryptedFrameView, MediaFrameView, MonotonicCounter,
        validation::{ReplayAttackProtectionError, ReplayAttackProtectionStore, Tolerance},
    },
    header::KeyId,
    key::{DecryptionKey, EncryptionKey},
    mls::{MlsExporter, MlsKeyId, MlsKeyIdBitRange},
};
use stentor_core::ConversationId;
use thiserror::Error;
use zeroize::Zeroizing;

/// RFC 9605 §5.2 MLS-Exporter label for SFrame group base secrets.
pub const SFRAME_MLS_EXPORTER_LABEL: &str = "SFrame 1.0 MLS";

/// Byte length of the MLS-Exporter secret feeding SFrame key derivation.
pub const SFRAME_SECRET_LEN: usize = 32;

/// Default grace window (milliseconds) for decrypting in-flight `epoch - 1` frames.
pub const DEFAULT_EPOCH_GRACE_MS: u64 = 5_000;

/// Default sliding-window replay tolerance per Key ID (in frames).
pub const DEFAULT_REPLAY_TOLERANCE: usize = 128;

/// Number of least-significant MLS epoch bits encoded in [`MlsKeyId`].
///
/// Four bits encode `0..=15`, cleanly distinguishing `epoch`, `epoch - 1`, and
/// `epoch - 2` during concurrent commit transitions.
pub const DEFAULT_EPOCH_BITS: u8 = 4;

/// Number of sender/member index bits encoded in [`MlsKeyId`] (up to 65,536 senders).
pub const DEFAULT_SENDER_BITS: u8 = 16;

/// Default RFC 9605 cipher suite (mandatory-to-implement AES-GCM-128 + HKDF-SHA256).
pub const DEFAULT_CIPHER_SUITE: CipherSuite = CipherSuite::AesGcm128Sha256;

/// Build the RFC 9605 §5.2 MLS-Exporter context: `group_id_bytes || epoch_be_u64`.
#[must_use]
pub fn mls_sframe_context(group_id: ConversationId, epoch: u64) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(16 + 8);
    ctx.extend_from_slice(group_id.as_bytes());
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx
}

/// Default Stentor [`MlsKeyIdBitRange`] (`E = 4` epoch bits, `S = 16` sender bits).
///
/// # Panics
/// Never panics because `4 + 16 = 20 <= MlsKeyIdBitRange::MAX (63)`.
#[must_use]
pub fn default_key_id_bit_range() -> MlsKeyIdBitRange {
    // SAFETY invariant: constants 4 + 16 <= 63, verified by unit tests.
    match MlsKeyIdBitRange::try_new(DEFAULT_EPOCH_BITS, DEFAULT_SENDER_BITS) {
        Ok(range) => range,
        Err(_) => unreachable!("DEFAULT_EPOCH_BITS + DEFAULT_SENDER_BITS <= 63"),
    }
}

/// Errors returned by Stentor SFrame operations.
#[derive(Debug, Error)]
pub enum SframeError {
    /// Exporter secret length did not match [`SFRAME_SECRET_LEN`].
    #[error("invalid SFrame exporter secret length: expected {expected} bytes, got {actual}")]
    InvalidSecretLength {
        /// Expected secret length in bytes.
        expected: usize,
        /// Actual secret length in bytes.
        actual: usize,
    },
    /// Sender ID or epoch did not fit the configured [`MlsKeyIdBitRange`].
    #[error("invalid SFrame key ID component: {0}")]
    InvalidKeyId(String),
    /// Attempted to rotate to an epoch less than or equal to the current epoch.
    #[error("SFrame epoch regression: current {current}, received {received}")]
    EpochRegression {
        /// Currently active epoch.
        current: u64,
        /// Attempted target epoch.
        received: u64,
    },
    /// Frame carried an expired or unknown epoch (`epoch - 2` or expired `epoch - 1`).
    #[error(
        "SFrame frame epoch expired or outside grace window (epoch_lsb={epoch_lsb}, current_epoch={current_epoch})"
    )]
    EpochExpired {
        /// Epoch LSB decoded from the frame's Key ID.
        epoch_lsb: u64,
        /// Receiver's current MLS epoch.
        current_epoch: u64,
    },
    /// No decryption key is registered for the frame's Key ID.
    #[error("missing SFrame decryption key for key_id={key_id}")]
    MissingKey {
        /// Unregistered Key ID carried in the SFrame header.
        key_id: KeyId,
    },
    /// Frame was rejected by the replay-protection sliding window.
    #[error("SFrame frame rejected by replay protection (key_id={key_id}, counter={counter})")]
    ReplayRejected {
        /// Key ID carried in the SFrame header.
        key_id: KeyId,
        /// Frame counter carried in the SFrame header.
        counter: u64,
    },
    /// Frame claimed a sender ID that has been removed/evicted from the session.
    #[error("SFrame frame rejected from removed sender_id={sender_id}")]
    SenderRemoved {
        /// Removed sender index.
        sender_id: u64,
    },
    /// Frame header or buffer was malformed.
    #[error("malformed SFrame frame: {0}")]
    MalformedFrame(String),
    /// Key derivation failed.
    #[error("SFrame key derivation failed: {0}")]
    KeyDerivation(String),
    /// AEAD frame encryption failed.
    #[error("SFrame encryption failed: {0}")]
    EncryptionFailed(String),
    /// AEAD frame decryption or authentication failed.
    #[error("SFrame decryption failed: {0}")]
    DecryptionFailed(String),
    /// Frame counter exhausted for the current epoch key; rotate the epoch.
    #[error("SFrame frame counter exhausted; epoch rotation required")]
    CounterExhausted,
    /// Session key material has been explicitly zeroized and cannot be used.
    #[error("SFrame session has been zeroized")]
    SessionZeroized,
    /// Underlying MLS error when deriving secrets directly from [`crate::mls::MlsClient`].
    #[cfg(feature = "e2ee")]
    #[error(transparent)]
    Mls(#[from] crate::mls::MlsError),
}

/// Zeroizing [`MlsExporter`] adapter over a pre-exported MLS group secret.
///
/// Allows `sframe`'s `EncryptionKey::derive_from_mls` and
/// `DecryptionKey::derive_from_mls` to run identically on native and WASM
/// targets without linking `openmls`.
pub struct EpochSecretExporter {
    secret: Zeroizing<Vec<u8>>,
}

impl EpochSecretExporter {
    /// Wrap a 32-byte MLS exporter secret for SFrame key derivation.
    pub fn new(secret: &[u8]) -> Result<Self, SframeError> {
        if secret.len() != SFRAME_SECRET_LEN {
            return Err(SframeError::InvalidSecretLength {
                expected: SFRAME_SECRET_LEN,
                actual: secret.len(),
            });
        }
        Ok(Self {
            secret: Zeroizing::new(secret.to_vec()),
        })
    }
}

impl MlsExporter for EpochSecretExporter {
    type BaseKey = Zeroizing<Vec<u8>>;
    type Error = SframeError;

    fn export_secret(
        &self,
        _label: &str,
        _context: &[u8],
        _key_length: usize,
    ) -> Result<Self::BaseKey, Self::Error> {
        Ok(Zeroizing::new(self.secret.to_vec()))
    }
}

/// Borrowed [`MlsExporter`] avoiding per-sender heap copies of the 32-byte secret.
struct EpochSecretRefExporter<'a>(&'a [u8; SFRAME_SECRET_LEN]);

impl MlsExporter for EpochSecretRefExporter<'_> {
    type BaseKey = Zeroizing<[u8; SFRAME_SECRET_LEN]>;
    type Error = SframeError;

    fn export_secret(
        &self,
        _label: &str,
        _context: &[u8],
        _key_length: usize,
    ) -> Result<Self::BaseKey, Self::Error> {
        Ok(Zeroizing::new(*self.0))
    }
}

/// Derived key material holder for a single SFrame epoch.
struct EpochKeys {
    epoch: u64,
    epoch_lsb: u64,
    exporter_secret: Zeroizing<[u8; SFRAME_SECRET_LEN]>,
    /// Decryption keys indexed by full `KeyId` (`context_id = 0`, `member_index`, `epoch_lsb`).
    /// Each `sframe::DecryptionKey` wraps a `ZeroizeOnDrop` `Secret`.
    decryption_keys: HashMap<KeyId, DecryptionKey>,
    /// Inclusive deadline in milliseconds for accepting frames from this epoch (only set on `previous`).
    grace_deadline_ms: Option<u64>,
}

impl EpochKeys {
    fn new(
        epoch: u64,
        epoch_lsb: u64,
        secret: &[u8],
        grace_deadline_ms: Option<u64>,
    ) -> Result<Self, SframeError> {
        let arr: [u8; SFRAME_SECRET_LEN] =
            secret
                .try_into()
                .map_err(|_| SframeError::InvalidSecretLength {
                    expected: SFRAME_SECRET_LEN,
                    actual: secret.len(),
                })?;
        Ok(Self {
            epoch,
            epoch_lsb,
            exporter_secret: Zeroizing::new(arr),
            decryption_keys: HashMap::new(),
            grace_deadline_ms,
        })
    }

    fn insert_sender(
        &mut self,
        sender_id: u64,
        cipher_suite: CipherSuite,
        bit_range: MlsKeyIdBitRange,
    ) -> Result<KeyId, SframeError> {
        let mls_key_id = MlsKeyId::try_new(0u64, self.epoch, sender_id, bit_range)
            .map_err(|e| SframeError::InvalidKeyId(e.to_string()))?;
        let key_id = KeyId::from(mls_key_id);
        let exporter = EpochSecretRefExporter(&self.exporter_secret);
        let dec_key = DecryptionKey::derive_from_mls(cipher_suite, &exporter, mls_key_id)
            .map_err(|e| SframeError::KeyDerivation(e.to_string()))?;
        self.decryption_keys.insert(key_id, dec_key);
        Ok(key_id)
    }

    fn remove_sender(&mut self, sender_id: u64, bit_range: MlsKeyIdBitRange) -> Option<KeyId> {
        let mls_key_id = MlsKeyId::try_new(0u64, self.epoch, sender_id, bit_range).ok()?;
        let key_id = KeyId::from(mls_key_id);
        self.decryption_keys.remove(&key_id).map(|_| key_id)
    }
}

/// Helper to derive a single SFrame encryption key for `(epoch, sender_id)`.
pub fn derive_encryption_key(
    cipher_suite: CipherSuite,
    epoch: u64,
    sender_id: u64,
    exporter_secret: &[u8],
    bit_range: MlsKeyIdBitRange,
) -> Result<(KeyId, EncryptionKey), SframeError> {
    let arr: [u8; SFRAME_SECRET_LEN] =
        exporter_secret
            .try_into()
            .map_err(|_| SframeError::InvalidSecretLength {
                expected: SFRAME_SECRET_LEN,
                actual: exporter_secret.len(),
            })?;
    let mls_key_id = MlsKeyId::try_new(0u64, epoch, sender_id, bit_range)
        .map_err(|e| SframeError::InvalidKeyId(e.to_string()))?;
    let secret = Zeroizing::new(arr);
    let exporter = EpochSecretRefExporter(&secret);
    let key = EncryptionKey::derive_from_mls(cipher_suite, &exporter, mls_key_id)
        .map_err(|e| SframeError::KeyDerivation(e.to_string()))?;
    Ok((KeyId::from(mls_key_id), key))
}

/// Export the RFC 9605 §5.2 SFrame group base secret from an [`crate::mls::MlsClient`].
#[cfg(feature = "e2ee")]
pub fn export_mls_sframe_secret(
    mls: &crate::mls::MlsClient,
    group_id: ConversationId,
) -> Result<(u64, Zeroizing<Vec<u8>>), SframeError> {
    let epoch = mls
        .group_epoch(group_id)
        .ok_or(crate::mls::MlsError::UnknownGroup(group_id))?;
    let ctx = mls_sframe_context(group_id, epoch);
    let secret = mls.export_secret(group_id, SFRAME_MLS_EXPORTER_LABEL, &ctx, SFRAME_SECRET_LEN)?;
    Ok((epoch, secret))
}

/// Stateful RFC 9605 SFrame sender/receiver session for a single group call participant.
///
/// Retains decryption keys for at most two epochs simultaneously (`current` and
/// `current - 1` within the grace window), validates frames via `sframe`'s
/// `screen -> Token -> decrypt -> record` replay protection pipeline, and
/// zeroizes key material on epoch expiry, removal, or explicit [`Self::zeroize`].
pub struct SframeSession {
    cipher_suite: CipherSuite,
    bit_range: MlsKeyIdBitRange,
    local_sender_id: u64,
    grace_window_ms: u64,
    sender_key: Option<EncryptionKey>,
    sender_counter: MonotonicCounter,
    current_epoch: Option<EpochKeys>,
    previous_epoch: Option<EpochKeys>,
    remote_senders: BTreeSet<u64>,
    removed_senders: BTreeSet<u64>,
    replay_store: ReplayAttackProtectionStore,
}

impl SframeSession {
    /// Create a new [`SframeSession`] using [`DEFAULT_CIPHER_SUITE`] and [`DEFAULT_REPLAY_TOLERANCE`].
    pub fn new(
        local_sender_id: u64,
        epoch: u64,
        exporter_secret: &[u8],
        grace_window_ms: u64,
    ) -> Result<Self, SframeError> {
        Self::with_options(
            DEFAULT_CIPHER_SUITE,
            default_key_id_bit_range(),
            local_sender_id,
            epoch,
            exporter_secret,
            grace_window_ms,
            DEFAULT_REPLAY_TOLERANCE,
        )
    }

    /// Create a new [`SframeSession`] with explicit cipher suite, Key ID bit layout, and replay window.
    pub fn with_options(
        cipher_suite: CipherSuite,
        bit_range: MlsKeyIdBitRange,
        local_sender_id: u64,
        epoch: u64,
        exporter_secret: &[u8],
        grace_window_ms: u64,
        replay_tolerance: usize,
    ) -> Result<Self, SframeError> {
        let (local_kid, sender_key) = derive_encryption_key(
            cipher_suite,
            epoch,
            local_sender_id,
            exporter_secret,
            bit_range,
        )?;
        let epoch_lsb = MlsKeyId::from_key_id(local_kid, bit_range).epoch_lsb();
        let current = EpochKeys::new(epoch, epoch_lsb, exporter_secret, None)?;

        Ok(Self {
            cipher_suite,
            bit_range,
            local_sender_id,
            grace_window_ms,
            sender_key: Some(sender_key),
            sender_counter: MonotonicCounter::default(),
            current_epoch: Some(current),
            previous_epoch: None,
            remote_senders: BTreeSet::new(),
            removed_senders: BTreeSet::new(),
            replay_store: ReplayAttackProtectionStore::new(Tolerance::new(replay_tolerance)),
        })
    }

    /// Construct a session directly from the current epoch of an [`crate::mls::MlsClient`] group.
    #[cfg(feature = "e2ee")]
    pub fn from_mls_group(
        mls: &crate::mls::MlsClient,
        group_id: ConversationId,
        local_sender_id: u64,
        grace_window_ms: u64,
    ) -> Result<Self, SframeError> {
        let (epoch, secret) = export_mls_sframe_secret(mls, group_id)?;
        Self::new(local_sender_id, epoch, &secret, grace_window_ms)
    }

    /// Return this session's local sender index.
    #[must_use]
    pub const fn local_sender_id(&self) -> u64 {
        self.local_sender_id
    }

    /// Return the currently active MLS epoch (or `0` if zeroized).
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch.as_ref().map_or(0, |e| e.epoch)
    }

    /// Return the active `epoch - 1` value if a grace-window epoch is currently retained.
    #[must_use]
    pub fn previous_epoch(&self) -> Option<u64> {
        self.previous_epoch.as_ref().map(|e| e.epoch)
    }

    /// Return the configured grace window duration in milliseconds.
    #[must_use]
    pub const fn grace_window_ms(&self) -> u64 {
        self.grace_window_ms
    }

    /// Return the number of decryption keys currently held across active epochs.
    #[must_use]
    pub fn retained_key_count(&self) -> usize {
        let cur = self
            .current_epoch
            .as_ref()
            .map_or(0, |e| e.decryption_keys.len());
        let prev = self
            .previous_epoch
            .as_ref()
            .map_or(0, |e| e.decryption_keys.len());
        cur + prev
    }

    /// Register a remote sender so decryption keys are derived for it in the
    /// current epoch and on subsequent epoch rotations.
    pub fn register_remote_sender(&mut self, sender_id: u64) -> Result<(), SframeError> {
        if self.removed_senders.contains(&sender_id) {
            return Err(SframeError::SenderRemoved { sender_id });
        }
        let current = self
            .current_epoch
            .as_mut()
            .ok_or(SframeError::SessionZeroized)?;
        current.insert_sender(sender_id, self.cipher_suite, self.bit_range)?;
        self.remote_senders.insert(sender_id);
        Ok(())
    }

    /// Encrypt a media payload using the current epoch sender key and no extra metadata.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SframeError> {
        self.encrypt_frame_with_metadata(plaintext, &[])
    }

    /// Encrypt a media payload with optional unencrypted, authenticated metadata (AAD).
    pub fn encrypt_frame_with_metadata(
        &mut self,
        plaintext: &[u8],
        metadata: &[u8],
    ) -> Result<Vec<u8>, SframeError> {
        let sender_key = self
            .sender_key
            .as_ref()
            .ok_or(SframeError::SessionZeroized)?;
        let media =
            MediaFrameView::try_with_meta_data(&mut self.sender_counter, plaintext, metadata)
                .map_err(|e| match e {
                    RawSframeError::CounterCreationFailed(_) => SframeError::CounterExhausted,
                    other => SframeError::EncryptionFailed(other.to_string()),
                })?;
        let encrypted = media
            .encrypt(sender_key)
            .map_err(|e| SframeError::EncryptionFailed(e.to_string()))?;
        Ok(encrypted.sframe_cipher_text().to_vec())
    }

    /// Decrypt and replay-validate an SFrame ciphertext at timestamp `now_ms`.
    pub fn decrypt_frame(
        &mut self,
        ciphertext: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, SframeError> {
        self.decrypt_frame_with_metadata(ciphertext, &[], now_ms)
    }

    /// Decrypt and replay-validate an SFrame ciphertext with optional authenticated metadata.
    ///
    /// Enforces:
    /// 1. Rejected immediately if `sender_id` was removed.
    /// 2. Rejected immediately if the epoch is `epoch - 2` or older, or an expired `epoch - 1`.
    /// 3. Screened against the replay window BEFORE AEAD decryption, and recorded ONLY
    ///    after AEAD authentication succeeds (`screen -> Token -> decrypt -> record`).
    pub fn decrypt_frame_with_metadata(
        &mut self,
        ciphertext: &[u8],
        metadata: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, SframeError> {
        let current_epoch = self
            .current_epoch
            .as_ref()
            .ok_or(SframeError::SessionZeroized)?;
        let view = EncryptedFrameView::try_with_meta_data(ciphertext, metadata)
            .map_err(|e| SframeError::MalformedFrame(e.to_string()))?;
        let key_id = view.header().key_id();
        let counter = view.header().counter();
        let mls_kid = MlsKeyId::from_key_id(key_id, self.bit_range);

        if mls_kid.context_id() != 0 {
            return Err(SframeError::MissingKey { key_id });
        }
        let sender_id = mls_kid.member_index();
        if self.removed_senders.contains(&sender_id) {
            return Err(SframeError::SenderRemoved { sender_id });
        }

        let epoch_lsb = mls_kid.epoch_lsb();
        let dec_key = if epoch_lsb == current_epoch.epoch_lsb {
            current_epoch
                .decryption_keys
                .get(&key_id)
                .ok_or(SframeError::MissingKey { key_id })?
        } else if let Some(prev) = self.previous_epoch.as_ref() {
            if epoch_lsb == prev.epoch_lsb {
                let deadline = prev.grace_deadline_ms.unwrap_or(0);
                if now_ms > deadline {
                    return Err(SframeError::EpochExpired {
                        epoch_lsb,
                        current_epoch: current_epoch.epoch,
                    });
                }
                prev.decryption_keys
                    .get(&key_id)
                    .ok_or(SframeError::MissingKey { key_id })?
            } else {
                return Err(SframeError::EpochExpired {
                    epoch_lsb,
                    current_epoch: current_epoch.epoch,
                });
            }
        } else {
            return Err(SframeError::EpochExpired {
                epoch_lsb,
                current_epoch: current_epoch.epoch,
            });
        };

        let media = view
            .validated_decrypt(dec_key, &mut self.replay_store)
            .map_err(|err| {
                if err.source_as::<ReplayAttackProtectionError>().is_some() {
                    SframeError::ReplayRejected { key_id, counter }
                } else {
                    SframeError::DecryptionFailed(err.to_string())
                }
            })?;

        Ok(media.payload().to_vec())
    }

    /// Advance the session to `new_epoch` using `new_exporter_secret`.
    ///
    /// At most one prior epoch (`new_epoch - 1`) is retained for the grace
    /// window (`now_ms + grace_window_ms`). Any older epoch keys are dropped and
    /// zeroized immediately. If epochs were skipped (`new_epoch > current + 1`),
    /// no previous epoch is retained.
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        new_exporter_secret: &[u8],
        now_ms: u64,
    ) -> Result<(), SframeError> {
        let current = self
            .current_epoch
            .as_ref()
            .ok_or(SframeError::SessionZeroized)?;
        if new_epoch <= current.epoch {
            return Err(SframeError::EpochRegression {
                current: current.epoch,
                received: new_epoch,
            });
        }

        // Pre-derive the new sender key and epoch keys before mutating state so errors leave session intact.
        let (local_kid, new_sender_key) = derive_encryption_key(
            self.cipher_suite,
            new_epoch,
            self.local_sender_id,
            new_exporter_secret,
            self.bit_range,
        )?;
        let new_epoch_lsb = MlsKeyId::from_key_id(local_kid, self.bit_range).epoch_lsb();
        let mut next = EpochKeys::new(new_epoch, new_epoch_lsb, new_exporter_secret, None)?;
        for &sender_id in &self.remote_senders {
            next.insert_sender(sender_id, self.cipher_suite, self.bit_range)?;
        }

        // Drop and clean replay windows for any retired previous epoch.
        if let Some(retired) = self.previous_epoch.take() {
            for &kid in retired.decryption_keys.keys() {
                self.replay_store.remove(kid);
            }
            drop(retired);
        }

        if let Some(mut old_current) = self.current_epoch.take() {
            if new_epoch == old_current.epoch.saturating_add(1) && self.grace_window_ms > 0 {
                old_current.grace_deadline_ms = Some(now_ms.saturating_add(self.grace_window_ms));
                self.previous_epoch = Some(old_current);
            } else {
                for &kid in old_current.decryption_keys.keys() {
                    self.replay_store.remove(kid);
                }
                drop(old_current);
            }
        }

        // Clear any stale replay windows that would collide with wrapped epoch LSBs.
        for &kid in next.decryption_keys.keys() {
            self.replay_store.remove(kid);
        }

        self.sender_key = Some(new_sender_key);
        self.sender_counter = MonotonicCounter::default();
        self.current_epoch = Some(next);
        Ok(())
    }

    /// Advance the session directly from an [`crate::mls::MlsClient`] group's current epoch.
    #[cfg(feature = "e2ee")]
    pub fn rotate_from_mls_group(
        &mut self,
        mls: &crate::mls::MlsClient,
        group_id: ConversationId,
        now_ms: u64,
    ) -> Result<u64, SframeError> {
        let (epoch, secret) = export_mls_sframe_secret(mls, group_id)?;
        self.rotate_epoch(epoch, &secret, now_ms)?;
        Ok(epoch)
    }

    /// Remove `removed_sender_id` immediately from all retained epochs and rotate
    /// to `new_epoch` with `new_exporter_secret`.
    ///
    /// Both the removed sender's `epoch - 1` grace key and its replay window are
    /// purged and zeroized before rotation so post-rekey frames (or late frames
    /// from the removed sender) are rejected immediately.
    pub fn remove_sender_and_rekey(
        &mut self,
        removed_sender_id: u64,
        new_epoch: u64,
        new_exporter_secret: &[u8],
        now_ms: u64,
    ) -> Result<(), SframeError> {
        self.remote_senders.remove(&removed_sender_id);
        self.removed_senders.insert(removed_sender_id);

        if let Some(current) = self.current_epoch.as_mut()
            && let Some(kid) = current.remove_sender(removed_sender_id, self.bit_range)
        {
            self.replay_store.remove(kid);
        }
        if let Some(prev) = self.previous_epoch.as_mut()
            && let Some(kid) = prev.remove_sender(removed_sender_id, self.bit_range)
        {
            self.replay_store.remove(kid);
        }

        self.rotate_epoch(new_epoch, new_exporter_secret, now_ms)
    }

    /// Evict and zeroize any grace-window epoch keys whose deadline is strictly
    /// earlier than `now_ms`. Returns the number of decryption keys evicted.
    pub fn evict_expired_keys(&mut self, now_ms: u64) -> usize {
        let expired = self
            .previous_epoch
            .as_ref()
            .is_some_and(|prev| now_ms > prev.grace_deadline_ms.unwrap_or(0));
        if !expired {
            return 0;
        }
        let Some(prev) = self.previous_epoch.take() else {
            return 0;
        };
        let evicted = prev.decryption_keys.len();
        for &kid in prev.decryption_keys.keys() {
            self.replay_store.remove(kid);
        }
        drop(prev);
        evicted
    }

    /// Drop and zeroize all key material, replay windows, and sender state.
    pub fn zeroize(&mut self) {
        self.sender_key = None;
        self.current_epoch = None;
        self.previous_epoch = None;
        self.remote_senders.clear();
        self.removed_senders.clear();
        self.replay_store.retain(|_| false);
        self.sender_counter = MonotonicCounter::default();
    }
}

impl Drop for SframeSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sframe::header::SframeHeader;

    fn test_secret(seed: u8) -> [u8; SFRAME_SECRET_LEN] {
        [seed; SFRAME_SECRET_LEN]
    }

    #[test]
    fn round_trip_encrypt_decrypt_and_reject_tamper_without_poisoning_replay_window() {
        let secret = test_secret(0x42);
        let mut alice = SframeSession::new(1, 0, &secret, DEFAULT_EPOCH_GRACE_MS).expect("alice");
        let mut bob = SframeSession::new(2, 0, &secret, DEFAULT_EPOCH_GRACE_MS).expect("bob");
        bob.register_remote_sender(1).expect("reg alice");

        let pt = b"opus-frame-payload-001";
        let ct = alice.encrypt_frame(pt).expect("encrypt");
        assert_ne!(ct.as_slice(), pt);

        // Tamper with the ciphertext auth tag; header (and counter) stays intact.
        let mut tampered = ct.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert!(matches!(
            bob.decrypt_frame(&tampered, 100),
            Err(SframeError::DecryptionFailed(_))
        ));

        // Genuine frame with the exact same counter MUST still decrypt (window untouched).
        let decrypted = bob.decrypt_frame(&ct, 101).expect("genuine decrypt");
        assert_eq!(decrypted, pt);

        // Replaying the exact same valid ciphertext MUST fail.
        assert!(matches!(
            bob.decrypt_frame(&ct, 102),
            Err(SframeError::ReplayRejected { .. })
        ));
    }

    #[test]
    fn epoch_grace_window_accepts_prev_within_deadline_and_rejects_after_and_epoch_minus_2() {
        let s0 = test_secret(0x10);
        let s1 = test_secret(0x11);
        let s2 = test_secret(0x12);

        let mut alice = SframeSession::new(1, 0, &s0, 5_000).expect("alice");
        let mut bob = SframeSession::new(2, 0, &s0, 5_000).expect("bob");
        bob.register_remote_sender(1).expect("reg");

        let f_e0 = alice.encrypt_frame(b"epoch-0-frame").expect("e0");

        // Advance both to epoch 1 at t = 1_000 -> grace deadline = 6_000.
        alice.rotate_epoch(1, &s1, 1_000).expect("a rot 1");
        bob.rotate_epoch(1, &s1, 1_000).expect("b rot 1");
        let f_e1_late_a = alice.encrypt_frame(b"epoch-1-within-grace").expect("e1a");
        let f_e1_late_b = alice.encrypt_frame(b"epoch-1-after-grace").expect("e1b");

        // Frame from epoch 0 decrypts within grace window (t = 5_999 <= 6_000).
        assert_eq!(
            bob.decrypt_frame(&f_e0, 5_999).expect("e0 in grace"),
            b"epoch-0-frame"
        );

        // Advance to epoch 2 at t = 7_000 -> epoch 1 grace deadline = 12_000; epoch 0 dropped.
        alice.rotate_epoch(2, &s2, 7_000).expect("a rot 2");
        bob.rotate_epoch(2, &s2, 7_000).expect("b rot 2");
        let f_e2 = alice.encrypt_frame(b"epoch-2-current").expect("e2");

        // epoch - 2 (epoch 0) MUST be rejected immediately even if frame is forged or old.
        let f_e0_second = {
            let mut old_alice = SframeSession::new(1, 0, &s0, 5_000).expect("old a");
            old_alice.encrypt_frame(b"epoch-0-too-old").expect("e0 old")
        };
        assert!(matches!(
            bob.decrypt_frame(&f_e0_second, 7_001),
            Err(SframeError::EpochExpired { .. })
        ));

        // epoch - 1 (epoch 1) still decrypts at t = 12_000 (inclusive deadline).
        assert_eq!(
            bob.decrypt_frame(&f_e1_late_a, 12_000)
                .expect("e1 at deadline"),
            b"epoch-1-within-grace"
        );

        // epoch - 1 (epoch 1) rejected after deadline (t = 12_001).
        assert!(matches!(
            bob.decrypt_frame(&f_e1_late_b, 12_001),
            Err(SframeError::EpochExpired { .. })
        ));

        // Explicit eviction purges the expired grace-window key.
        assert_eq!(bob.evict_expired_keys(12_001), 1);
        assert!(bob.previous_epoch().is_none());

        // Current epoch 2 decrypts normally.
        assert_eq!(
            bob.decrypt_frame(&f_e2, 12_002).expect("e2"),
            b"epoch-2-current"
        );
    }

    #[test]
    fn skipped_epoch_drops_previous_grace_keys_and_rejects_regression() {
        let mut s = SframeSession::new(1, 2, &test_secret(2), 5_000).expect("s");
        s.register_remote_sender(3).expect("reg");
        assert!(matches!(
            s.rotate_epoch(2, &test_secret(2), 100),
            Err(SframeError::EpochRegression {
                current: 2,
                received: 2
            })
        ));
        s.rotate_epoch(4, &test_secret(4), 200).expect("skip to 4");
        assert!(s.previous_epoch().is_none());
        assert_eq!(s.retained_key_count(), 1);
    }

    #[test]
    fn removed_member_cannot_decrypt_post_rekey_and_is_blocked_on_receive() {
        let s0 = test_secret(0x20);
        let s1 = test_secret(0x21);

        let mut alice = SframeSession::new(1, 0, &s0, 5_000).expect("alice");
        let mut bob = SframeSession::new(2, 0, &s0, 5_000).expect("bob");
        let mut carol = SframeSession::new(3, 0, &s0, 5_000).expect("carol");

        alice.register_remote_sender(2).expect("a->b");
        alice.register_remote_sender(3).expect("a->c");
        bob.register_remote_sender(1).expect("b->a");
        bob.register_remote_sender(3).expect("b->c");
        carol.register_remote_sender(1).expect("c->a");

        let pre_carol = carol.encrypt_frame(b"carol-before-kick").expect("c pre");
        assert_eq!(
            alice.decrypt_frame(&pre_carol, 100).expect("ok pre"),
            b"carol-before-kick"
        );

        // Kick carol and rekey to epoch 1 with fresh exporter secret.
        let carol_late_e0 = carol.encrypt_frame(b"carol-late-e0").expect("c late");
        alice
            .remove_sender_and_rekey(3, 1, &s1, 200)
            .expect("alice kick");
        bob.remove_sender_and_rekey(3, 1, &s1, 200)
            .expect("bob kick");

        // Late epoch-0 frame from evicted carol is rejected immediately.
        assert!(matches!(
            alice.decrypt_frame(&carol_late_e0, 201),
            Err(SframeError::SenderRemoved { sender_id: 3 })
        ));

        // Remaining members communicate normally at epoch 1.
        let post_alice = alice.encrypt_frame(b"post-kick-secret").expect("a post");
        assert_eq!(
            bob.decrypt_frame(&post_alice, 202).expect("b dec post"),
            b"post-kick-secret"
        );

        // Carol (still on epoch 0) cannot decrypt post-rekey frame.
        assert!(matches!(
            carol.decrypt_frame(&post_alice, 202),
            Err(SframeError::EpochExpired { .. })
        ));

        // Even if Carol forged a header claiming epoch 1 with old key material, decryption fails.
        let hdr = SframeHeader::deserialize(&post_alice).expect("hdr");
        assert_ne!(hdr.key_id(), 0);
        let mut fake_carol = SframeSession::new(3, 1, &s0, 5_000).expect("fake c");
        fake_carol.register_remote_sender(1).expect("fc->a");
        assert!(matches!(
            fake_carol.decrypt_frame(&post_alice, 202),
            Err(SframeError::DecryptionFailed(_))
        ));
    }

    #[test]
    fn rejects_invalid_secret_length_and_zeroized_session() {
        assert!(matches!(
            SframeSession::new(1, 0, &[0u8; 16], 5_000),
            Err(SframeError::InvalidSecretLength {
                expected: 32,
                actual: 16
            })
        ));
        let mut s = SframeSession::new(1, 0, &test_secret(9), 5_000).expect("s");
        s.zeroize();
        assert_eq!(s.retained_key_count(), 0);
        assert!(matches!(
            s.encrypt_frame(b"nope"),
            Err(SframeError::SessionZeroized)
        ));
    }

    #[cfg(feature = "e2ee")]
    #[test]
    fn mls_exporter_round_trip_and_member_removal() {
        use crate::mls::MlsClient;
        use stentor_core::{AccountId, DeviceId};

        let conv = ConversationId::new_v7();
        let mut alice_mls = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("a");
        let mut bob_mls = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("b");
        let mut carol_mls = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("c");

        alice_mls.create_group(conv).expect("create");
        let bob_kp = bob_mls.generate_key_package().expect("b kp");
        let carol_kp = carol_mls.generate_key_package().expect("c kp");
        let add = alice_mls
            .add_members(conv, &[bob_kp, carol_kp])
            .expect("add");
        alice_mls.merge_pending_commit(conv).expect("a merge");
        let welcome = add.welcome_bytes.as_deref().expect("welcome");
        bob_mls.join_from_welcome(conv, welcome).expect("b join");
        carol_mls.join_from_welcome(conv, welcome).expect("c join");

        let mut alice_sf = SframeSession::from_mls_group(&alice_mls, conv, 1, 5_000).expect("a sf");
        let mut bob_sf = SframeSession::from_mls_group(&bob_mls, conv, 2, 5_000).expect("b sf");
        let mut carol_sf = SframeSession::from_mls_group(&carol_mls, conv, 3, 5_000).expect("c sf");
        alice_sf.register_remote_sender(2).expect("reg b");
        bob_sf.register_remote_sender(1).expect("reg a");
        carol_sf.register_remote_sender(1).expect("c reg a");

        // All three derive matching epoch-1 secrets from real OpenMLS exporter.
        let e1_frame = alice_sf.encrypt_frame(b"mls-epoch-1-media").expect("enc");
        assert_eq!(
            bob_sf.decrypt_frame(&e1_frame, 1_000).expect("b dec"),
            b"mls-epoch-1-media"
        );
        assert_eq!(
            carol_sf.decrypt_frame(&e1_frame, 1_000).expect("c dec"),
            b"mls-epoch-1-media"
        );

        // Remove Carol in MLS -> advance to epoch 2 -> rotate SFrame sessions.
        let carol_leaf = alice_mls
            .find_member_leaf(conv, carol_mls.device_id)
            .expect("carol leaf");
        let rem = alice_mls
            .remove_members(conv, &[carol_leaf])
            .expect("remove");
        alice_mls.merge_pending_commit(conv).expect("a merge rem");
        bob_mls
            .process_incoming(conv, &rem.commit_bytes)
            .expect("b merge rem");

        let new_epoch = alice_sf
            .rotate_from_mls_group(&alice_mls, conv, 2_000)
            .expect("a rot");
        assert_eq!(new_epoch, 2);
        let (_, b_secret) = export_mls_sframe_secret(&bob_mls, conv).expect("b secret");
        bob_sf
            .remove_sender_and_rekey(3, new_epoch, &b_secret, 2_000)
            .expect("b rot");

        let e2_frame = alice_sf.encrypt_frame(b"mls-epoch-2-secret").expect("enc2");
        assert_eq!(
            bob_sf.decrypt_frame(&e2_frame, 2_001).expect("b dec2"),
            b"mls-epoch-2-secret"
        );
        assert!(carol_sf.decrypt_frame(&e2_frame, 2_001).is_err());
    }
}
