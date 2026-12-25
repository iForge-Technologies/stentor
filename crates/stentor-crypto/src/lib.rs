//! Cryptographic helpers, zeroized secrets, opaque token hashing, Argon2id
//! password hashing, identity certificates, bucket length padding, encrypted
//! key store, QR device linking, and MLS (RFC 9420) E2EE for Stentor.
//!
//! Debug/test harnesses may opt into `NullCipher` via `insecure-test-cipher`,
//! which fails to compile in release builds.

#![forbid(unsafe_code)]

#[cfg(all(feature = "insecure-test-cipher", not(debug_assertions)))]
compile_error!(
    "feature `insecure-test-cipher` MUST NOT be enabled in release builds; \
     it disables encryption and is for debug/test harnesses only"
);

pub mod cipher;
#[cfg(feature = "e2ee")]
pub mod groups;
#[cfg(feature = "e2ee")]
pub mod identity;
#[cfg(feature = "e2ee")]
pub mod keystore;
#[cfg(feature = "e2ee")]
pub mod linking;
#[cfg(feature = "e2ee")]
pub mod mls;
#[cfg(feature = "e2ee")]
pub mod mls_storage;
#[cfg(feature = "e2ee")]
pub mod padding;
#[cfg(feature = "password")]
pub mod password;
#[cfg(feature = "sframe")]
pub mod sframe;
#[cfg(feature = "e2ee")]
pub mod stream;
pub mod token;

#[cfg(feature = "insecure-test-cipher")]
pub use cipher::NullCipher;
pub use cipher::{Cipher, CipherError};
#[cfg(feature = "e2ee")]
pub use groups::{
    GROUP_RECEIPT_CAP, GroupError, GroupMetadata, GroupPermissions, GroupRole,
    should_emit_group_receipt,
};
#[cfg(feature = "e2ee")]
pub use identity::{
    AccountIdentity, DeviceCertificate, IdentityError, IdentityPinOutcome, IdentityPinStore,
    SafetyNumber, compute_safety_number,
};
#[cfg(feature = "e2ee")]
pub use keystore::{KeyStoreCipher, KeyStoreError, StorageKey};
#[cfg(feature = "e2ee")]
pub use linking::{
    HistoryEntry, LinkTransferPayload, LinkingError, LinkingQrPayload, LinkingSession,
    open_link_transfer, seal_link_transfer,
};
#[cfg(feature = "e2ee")]
pub use mls::{DEFAULT_CIPHERSUITE, MlsClient, MlsError, MlsIncoming, PendingCommitBundle};
#[cfg(feature = "e2ee")]
pub use mls_storage::{MLS_STATE_AAD, MlsStateSnapshot};
#[cfg(feature = "e2ee")]
pub use padding::{PaddingError, pad_payload, unpad_payload};
#[cfg(feature = "password")]
pub use password::{PasswordError, hash_password, verify_password};
#[cfg(all(feature = "sframe", feature = "e2ee"))]
pub use sframe::export_mls_sframe_secret;
#[cfg(feature = "sframe")]
pub use sframe::{
    DEFAULT_CIPHER_SUITE as SFRAME_DEFAULT_CIPHER_SUITE,
    DEFAULT_EPOCH_BITS as SFRAME_DEFAULT_EPOCH_BITS,
    DEFAULT_EPOCH_GRACE_MS as SFRAME_DEFAULT_EPOCH_GRACE_MS,
    DEFAULT_REPLAY_TOLERANCE as SFRAME_DEFAULT_REPLAY_TOLERANCE,
    DEFAULT_SENDER_BITS as SFRAME_DEFAULT_SENDER_BITS, EpochSecretExporter,
    SFRAME_MLS_EXPORTER_LABEL, SFRAME_SECRET_LEN, SframeError, SframeSession,
    default_key_id_bit_range, derive_encryption_key, mls_sframe_context,
};
#[cfg(feature = "e2ee")]
pub use stream::{
    AlignedCiphertextRange, DEFAULT_CHUNK_SIZE, STREAM_KEY_SIZE, STREAM_NONCE_PREFIX_LEN,
    STREAM_TAG_SIZE, StreamDecryptor, StreamEncryptor, StreamError, StreamHeader, StreamKey,
    build_aad, build_nonce, ciphertext_len_for_plaintext, encrypt_bytes,
    map_plaintext_range_to_ciphertext, plaintext_len_for_ciphertext,
};
pub use token::{
    OpaqueToken, constant_time_eq, generate_opaque_token, hash_opaque_token, verify_opaque_token,
};
