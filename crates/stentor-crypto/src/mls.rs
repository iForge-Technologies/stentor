//! MLS (RFC 9420) end-to-end encryption engine wrapping `openmls 0.9.2` (ADR-0003).
//!
//! Provides unified forward secrecy (FS) and post-compromise security (PCS) across
//! 1:1 chats, multi-device accounts (one leaf client per device), and groups.

use openmls::{
    credentials::BasicCredential,
    framing::ProcessedMessageContent,
    group::{
        ExternalCommitBuilder, GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
        StagedWelcome,
    },
    key_packages::{KeyPackage, KeyPackageIn},
    messages::group_info::VerifiableGroupInfo,
    prelude::{
        Ciphersuite, CredentialWithKey, LeafNodeIndex, LeafNodeParameters, MlsMessageBodyIn,
        MlsMessageIn, MlsMessageOut, ProtocolMessage, ProtocolVersion, Sender, WireFormatPolicy,
    },
    treesync::RatchetTreeIn,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use stentor_core::{AccountId, ConversationId, DeviceId, RngSource};
use thiserror::Error;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

use crate::keystore::KeyStoreCipher;
use crate::mls_storage::MlsStateSnapshot;
use crate::padding::{pad_payload, unpad_payload};
use crate::token::constant_time_eq;

/// Default Stentor MLS ciphersuite (Curve25519 + ChaCha20-Poly1305 + SHA-256 + Ed25519).
pub const DEFAULT_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Errors returned by [`MlsClient`].
#[derive(Debug, Error)]
pub enum MlsError {
    /// MLS group was not found locally.
    #[error("unknown MLS group: {0}")]
    UnknownGroup(ConversationId),
    /// TLS wire serialization/deserialization failed.
    #[error("MLS codec error: {0}")]
    Codec(String),
    /// OpenMLS cryptographic or state-machine error.
    #[error("MLS error: {0}")]
    OpenMls(String),
    /// Payload padding validation failed.
    #[error(transparent)]
    Padding(#[from] crate::padding::PaddingError),
    /// Received unexpected MLS message kind.
    #[error("unexpected MLS message type: {0}")]
    UnexpectedMessage(&'static str),
    /// Encrypted state persistence or restoration failed.
    #[error("MLS storage error: {0}")]
    Storage(String),
}

/// Staged commit outputs returned before merging locally (CAS-first per ADR-0003).
#[derive(Debug, Clone)]
pub struct PendingCommitBundle {
    /// TLS-serialized MLS Commit message.
    pub commit_bytes: Vec<u8>,
    /// Optional TLS-serialized Welcome message (when adding members).
    pub welcome_bytes: Option<Vec<u8>>,
    /// Optional TLS-serialized `GroupInfo` (for External Commit recovery).
    pub group_info_bytes: Option<Vec<u8>>,
}

/// Result of processing an incoming TLS-serialized MLS frame.
#[derive(Clone, PartialEq, Eq)]
pub enum MlsIncoming {
    /// Authenticated, decrypted, unpadded application plaintext.
    Application {
        /// Original plaintext bytes.
        plaintext: Vec<u8>,
        /// Sender device ID extracted from the authenticated MLS credential.
        sender_device: Option<DeviceId>,
    },
    /// Authoritative commit merged, advancing the group epoch.
    CommitMerged {
        /// New group epoch after merge.
        new_epoch: u64,
        /// True if this device was removed from the group by this commit.
        self_removed: bool,
    },
}

impl std::fmt::Debug for MlsIncoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Application {
                plaintext,
                sender_device,
            } => f
                .debug_struct("Application")
                .field("plaintext_len", &plaintext.len())
                .field("plaintext", &"[REDACTED]")
                .field("sender_device", sender_device)
                .finish(),
            Self::CommitMerged {
                new_epoch,
                self_removed,
            } => f
                .debug_struct("CommitMerged")
                .field("new_epoch", new_epoch)
                .field("self_removed", self_removed)
                .finish(),
        }
    }
}

fn encode_credential_identity(account_id: AccountId, device_id: DeviceId) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(account_id.as_bytes());
    out.extend_from_slice(device_id.as_bytes());
    out
}

fn decode_device_from_identity(identity: &[u8]) -> Option<DeviceId> {
    if identity.len() != 32 {
        return None;
    }
    DeviceId::try_from_slice(&identity[16..32]).ok()
}

fn group_id_bytes(conv: ConversationId) -> GroupId {
    GroupId::from_slice(conv.as_bytes())
}

fn create_config(use_ratchet_tree_extension: bool) -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .wire_format_policy(WireFormatPolicy::default())
        .use_ratchet_tree_extension(use_ratchet_tree_extension)
        .build()
}

fn join_config(use_ratchet_tree_extension: bool) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(WireFormatPolicy::default())
        .use_ratchet_tree_extension(use_ratchet_tree_extension)
        .build()
}

/// Headless per-device MLS client wrapping `openmls 0.9.2`.
pub struct MlsClient {
    /// Owning account ID.
    pub account_id: AccountId,
    /// Owning device ID.
    pub device_id: DeviceId,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    groups: HashMap<ConversationId, MlsGroup>,
}

impl MlsClient {
    /// Initialize a new device MLS client with a fresh Ed25519 leaf signing keypair.
    pub fn new(account_id: AccountId, device_id: DeviceId) -> Result<Self, MlsError> {
        let provider = OpenMlsRustCrypto::default();
        let identity = encode_credential_identity(account_id, device_id);
        let credential = BasicCredential::new(identity);
        let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm())
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        signer
            .store(provider.storage())
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            account_id,
            device_id,
            provider,
            signer,
            credential_with_key,
            groups: HashMap::new(),
        })
    }

    /// Generate a single-use TLS-serialized MLS `KeyPackage`.
    pub fn generate_key_package(&self) -> Result<Vec<u8>, MlsError> {
        let bundle = KeyPackage::builder()
            .build(
                DEFAULT_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))
    }

    /// Generate a reusable `last_resort` TLS-serialized MLS `KeyPackage`.
    ///
    /// Clients MUST perform [`Self::self_update`] on wake whenever this fallback is used
    /// so forward secrecy is restored promptly (ADR-0003).
    pub fn generate_last_resort_key_package(&self) -> Result<Vec<u8>, MlsError> {
        let bundle = KeyPackage::builder()
            .mark_as_last_resort()
            .build(
                DEFAULT_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))
    }

    /// Create a new MLS group anchored to `group_id` with the ratchet tree extension enabled.
    pub fn create_group(&mut self, group_id: ConversationId) -> Result<(), MlsError> {
        self.create_group_with_options(group_id, true)
    }

    /// Create a new MLS group anchored to `group_id`.
    ///
    /// Pass `use_ratchet_tree_extension = false` for large groups that deliver
    /// `RatchetTree` snapshots out-of-band alongside compact `Welcome` messages.
    pub fn create_group_with_options(
        &mut self,
        group_id: ConversationId,
        use_ratchet_tree_extension: bool,
    ) -> Result<(), MlsError> {
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &create_config(use_ratchet_tree_extension),
            group_id_bytes(group_id),
            self.credential_with_key.clone(),
        )
        .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        self.groups.insert(group_id, group);
        Ok(())
    }

    /// Validate peer `KeyPackage` bytes and stage an `Add` commit (does NOT merge locally yet).
    pub fn add_members(
        &mut self,
        group_id: ConversationId,
        raw_key_packages: &[Vec<u8>],
    ) -> Result<PendingCommitBundle, MlsError> {
        let mut validated = Vec::with_capacity(raw_key_packages.len());
        for raw in raw_key_packages {
            let kp_in = KeyPackageIn::tls_deserialize(&mut raw.as_slice())
                .map_err(|e| MlsError::Codec(e.to_string()))?;
            let kp = kp_in
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| MlsError::OpenMls(e.to_string()))?;
            validated.push(kp);
        }

        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let (commit_msg, welcome_msg, group_info) = group
            .add_members(&self.provider, &self.signer, &validated)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let welcome_bytes = welcome_msg
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let group_info_bytes = group_info
            .map(|gi| {
                MlsMessageOut::from(gi)
                    .tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;

        Ok(PendingCommitBundle {
            commit_bytes,
            welcome_bytes: Some(welcome_bytes),
            group_info_bytes,
        })
    }

    /// Stage a `Remove` commit for `member_indices` (does NOT merge locally yet).
    pub fn remove_members(
        &mut self,
        group_id: ConversationId,
        member_indices: &[LeafNodeIndex],
    ) -> Result<PendingCommitBundle, MlsError> {
        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let (commit_msg, welcome_opt, group_info) = group
            .remove_members(&self.provider, &self.signer, member_indices)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let welcome_bytes = welcome_opt
            .map(|w| {
                w.tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;
        let group_info_bytes = group_info
            .map(|gi| {
                MlsMessageOut::from(gi)
                    .tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;

        Ok(PendingCommitBundle {
            commit_bytes,
            welcome_bytes,
            group_info_bytes,
        })
    }

    /// Stage a self-update commit rotating this device's leaf keys (PCS / post-`last_resort`).
    pub fn self_update(
        &mut self,
        group_id: ConversationId,
    ) -> Result<PendingCommitBundle, MlsError> {
        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let bundle = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let (commit_msg, welcome_opt, group_info) = bundle.into_contents();
        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let welcome_bytes = welcome_opt
            .map(|w| {
                w.tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;
        let group_info_bytes = group_info
            .map(|gi| {
                MlsMessageOut::from(gi)
                    .tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;
        Ok(PendingCommitBundle {
            commit_bytes,
            welcome_bytes,
            group_info_bytes,
        })
    }

    /// Merge the locally staged pending commit after the DS accepts it.
    pub fn merge_pending_commit(&mut self, group_id: ConversationId) -> Result<u64, MlsError> {
        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        Ok(group.epoch().as_u64())
    }

    /// Discard a locally staged pending commit (e.g. after DS `EPOCH_CONFLICT`).
    pub fn discard_pending_commit(&mut self, group_id: ConversationId) -> Result<(), MlsError> {
        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        Ok(())
    }

    /// Join a group from a TLS-serialized MLS `Welcome` message containing an embedded ratchet tree.
    pub fn join_from_welcome(
        &mut self,
        group_id: ConversationId,
        welcome_bytes: &[u8],
    ) -> Result<u64, MlsError> {
        self.join_from_welcome_inner(group_id, welcome_bytes, None, None, true)
    }

    /// Join a group from a compact MLS `Welcome` message and an out-of-band
    /// TLS-serialized `RatchetTree` snapshot.
    ///
    /// If `expected_tree_hash` is provided, it is verified in constant time against
    /// `SHA-256(ratchet_tree_bytes)` before parsing. OpenMLS additionally verifies
    /// the RFC 9420 tree hash committed inside the `Welcome`'s `GroupInfo`.
    pub fn join_from_welcome_with_tree(
        &mut self,
        group_id: ConversationId,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
        expected_tree_hash: Option<&[u8]>,
    ) -> Result<u64, MlsError> {
        self.join_from_welcome_inner(
            group_id,
            welcome_bytes,
            Some(ratchet_tree_bytes),
            expected_tree_hash,
            false,
        )
    }

    fn join_from_welcome_inner(
        &mut self,
        group_id: ConversationId,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        expected_tree_hash: Option<&[u8]>,
        use_ratchet_tree_extension: bool,
    ) -> Result<u64, MlsError> {
        let ratchet_tree = match ratchet_tree_bytes {
            Some(raw_tree) => {
                if let Some(expected) = expected_tree_hash {
                    let actual = Sha256::digest(raw_tree);
                    if !constant_time_eq(actual.as_slice(), expected) {
                        return Err(MlsError::OpenMls(
                            "out-of-band ratchet tree hash mismatch".to_string(),
                        ));
                    }
                }
                let mut slice = raw_tree;
                let tree = RatchetTreeIn::tls_deserialize(&mut slice)
                    .map_err(|e| MlsError::Codec(e.to_string()))?;
                Some(tree)
            }
            None => None,
        };

        let mut welcome_slice = welcome_bytes;
        let mls_in = MlsMessageIn::tls_deserialize(&mut welcome_slice)
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let welcome = match mls_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(MlsError::UnexpectedMessage("expected Welcome")),
        };
        let staged = StagedWelcome::new_from_welcome(
            &self.provider,
            &join_config(use_ratchet_tree_extension),
            welcome,
            ratchet_tree,
        )
        .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let group = staged
            .into_group(&self.provider)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let epoch = group.epoch().as_u64();
        self.groups.insert(group_id, group);
        Ok(epoch)
    }

    /// Export the current group's `RatchetTree` as TLS bytes alongside its
    /// `SHA-256` digest for out-of-band delivery on compact large-group `Welcome`s.
    pub fn export_ratchet_tree(
        &self,
        group_id: ConversationId,
    ) -> Result<(Vec<u8>, [u8; 32]), MlsError> {
        let group = self
            .groups
            .get(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let tree_bytes = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let digest: [u8; 32] = Sha256::digest(&tree_bytes).into();
        Ok((tree_bytes, digest))
    }

    /// Rejoin or recover past a truncated epoch gap via RFC 9420 **External Commit** (ADR-0013).
    pub fn join_by_external_commit(
        &mut self,
        group_id: ConversationId,
        group_info_bytes: &[u8],
    ) -> Result<PendingCommitBundle, MlsError> {
        let mut group_info_slice = group_info_bytes;
        let mls_in = MlsMessageIn::tls_deserialize(&mut group_info_slice)
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let verifiable: VerifiableGroupInfo = match mls_in.extract() {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            _ => return Err(MlsError::UnexpectedMessage("expected GroupInfo")),
        };
        let (group, commit_bundle) = ExternalCommitBuilder::new()
            .with_config(join_config(true))
            .build_group(&self.provider, verifiable, self.credential_with_key.clone())
            .map_err(|e| MlsError::OpenMls(e.to_string()))?
            .leaf_node_parameters(LeafNodeParameters::default())
            .load_psks(self.provider.storage())
            .map_err(|e| MlsError::OpenMls(e.to_string()))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(|e| MlsError::OpenMls(e.to_string()))?
            .finalize(&self.provider)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        let (commit_msg, welcome_opt, group_info) = commit_bundle.into_contents();
        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let welcome_bytes = welcome_opt
            .map(|w| {
                w.tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;
        let new_gi = group_info
            .map(|gi| {
                MlsMessageOut::from(gi)
                    .tls_serialize_detached()
                    .map_err(|e| MlsError::Codec(e.to_string()))
            })
            .transpose()?;
        self.groups.insert(group_id, group);
        Ok(PendingCommitBundle {
            commit_bytes,
            welcome_bytes,
            group_info_bytes: new_gi,
        })
    }

    /// Export a signed TLS-serialized `GroupInfo` (with ratchet tree) for External Commit recovery.
    pub fn export_group_info(&self, group_id: ConversationId) -> Result<Vec<u8>, MlsError> {
        let group = self
            .groups
            .get(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let msg = group
            .export_group_info(self.provider.crypto(), &self.signer, true)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        msg.tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))
    }

    /// Pad and MLS-encrypt an application payload for `group_id`.
    pub fn encrypt_message(
        &mut self,
        group_id: ConversationId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        let padded = pad_payload(plaintext)?;
        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let msg = group
            .create_message(&self.provider, &self.signer, &padded)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        msg.tls_serialize_detached()
            .map_err(|e| MlsError::Codec(e.to_string()))
    }

    /// Process and decrypt an incoming MLS application message or merge a commit.
    pub fn process_incoming(
        &mut self,
        group_id: ConversationId,
        raw_bytes: &[u8],
    ) -> Result<MlsIncoming, MlsError> {
        let mut raw_slice = raw_bytes;
        let mls_in = MlsMessageIn::tls_deserialize(&mut raw_slice)
            .map_err(|e| MlsError::Codec(e.to_string()))?;
        let proto_msg: ProtocolMessage = mls_in
            .try_into_protocol_message()
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;

        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let processed = group
            .process_message(&self.provider, proto_msg)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;

        let sender_device = match processed.sender() {
            Sender::Member(leaf_idx) => group
                .member_leaf_ind(*leaf_idx)
                .and_then(|c| decode_device_from_identity(c.serialized_content())),
            _ => None,
        };

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let padded = zeroize::Zeroizing::new(app.into_bytes());
                let plaintext = unpad_payload(&padded)?;
                Ok(MlsIncoming::Application {
                    plaintext,
                    sender_device,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let self_removed = staged.self_removed();
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(|e| MlsError::OpenMls(e.to_string()))?;
                Ok(MlsIncoming::CommitMerged {
                    new_epoch: group.epoch().as_u64(),
                    self_removed,
                })
            }
            ProcessedMessageContent::ProposalMessage(_) => {
                Err(MlsError::UnexpectedMessage("standalone proposal"))
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err(MlsError::UnexpectedMessage("external join proposal"))
            }
            ProcessedMessageContent::OwnPendingCommit => {
                Err(MlsError::UnexpectedMessage("own pending commit echo"))
            }
            ProcessedMessageContent::OwnPrivateMessage => {
                Err(MlsError::UnexpectedMessage("own private message echo"))
            }
        }
    }

    /// Return the current MLS epoch for `group_id`.
    #[must_use]
    pub fn group_epoch(&self, group_id: ConversationId) -> Option<u64> {
        self.groups.get(&group_id).map(|g| g.epoch().as_u64())
    }

    /// Derive an epoch-bound secret via RFC 9420 `MLS-Exporter(label, context, key_length)`.
    ///
    /// Used by Phase 7 SFrame (RFC 9605 §5.2) with label `"SFrame 1.0 MLS"` and
    /// context `group_id || epoch_be_u64`.
    pub fn export_secret(
        &self,
        group_id: ConversationId,
        label: &str,
        context: &[u8],
        key_length: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, MlsError> {
        let group = self
            .groups
            .get(&group_id)
            .ok_or(MlsError::UnknownGroup(group_id))?;
        let secret = group
            .export_secret(self.provider.crypto(), label, context, key_length)
            .map_err(|e| MlsError::OpenMls(e.to_string()))?;
        Ok(zeroize::Zeroizing::new(secret))
    }

    /// Return the leaf index of `target_device` inside `group_id`, if present.
    #[must_use]
    pub fn find_member_leaf(
        &self,
        group_id: ConversationId,
        target_device: DeviceId,
    ) -> Option<LeafNodeIndex> {
        let group = self.groups.get(&group_id)?;
        for member in group.members() {
            if decode_device_from_identity(member.credential.serialized_content())
                == Some(target_device)
            {
                return Some(member.index);
            }
        }
        None
    }

    /// Export all MLS state (identity, group membership, ratchets, and keys)
    /// into an `XChaCha20-Poly1305` sealed envelope suitable for persistent storage.
    pub fn export_encrypted_state(
        &self,
        cipher: &KeyStoreCipher,
        rng: &dyn RngSource,
    ) -> Result<Vec<u8>, MlsError> {
        let snapshot = MlsStateSnapshot::capture(
            self.account_id,
            self.device_id,
            &self.signer.to_public_vec(),
            self.groups.keys().copied(),
            self.provider.storage(),
        )?;
        snapshot.seal(cipher, rng)
    }

    /// Restore an [`MlsClient`] from an encrypted envelope produced by
    /// [`Self::export_encrypted_state`].
    pub fn from_encrypted_state(
        cipher: &KeyStoreCipher,
        envelope: &[u8],
    ) -> Result<Self, MlsError> {
        let snapshot = MlsStateSnapshot::open(cipher, envelope)?;
        let account_id = snapshot.decode_account_id()?;
        let device_id = snapshot.decode_device_id()?;
        let group_ids = snapshot.decode_group_ids()?;
        let mut signer_pub_key = snapshot.decode_signer_pub_key()?;

        let provider = OpenMlsRustCrypto::default();
        snapshot.restore_storage(provider.storage())?;

        let identity = encode_credential_identity(account_id, device_id);
        let credential = BasicCredential::new(identity);
        let mut groups = HashMap::with_capacity(group_ids.len());

        for group_id in group_ids {
            let group = MlsGroup::load(provider.storage(), &group_id_bytes(group_id))
                .map_err(|e| MlsError::Storage(format!("failed to load group {group_id}: {e}")))?
                .ok_or_else(|| {
                    MlsError::Storage(format!("missing persisted MLS group {group_id}"))
                })?;
            if signer_pub_key.is_none()
                && let Some(member) = group.members().find(|m| {
                    decode_device_from_identity(m.credential.serialized_content())
                        == Some(device_id)
                })
            {
                signer_pub_key = Some(member.signature_key);
            }
            groups.insert(group_id, group);
        }

        let pub_key_bytes = signer_pub_key.ok_or_else(|| {
            MlsError::Storage("could not locate device signature key in snapshot".to_string())
        })?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &pub_key_bytes,
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| MlsError::Storage("missing persisted signature keypair".to_string()))?;

        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: pub_key_bytes.into(),
        };

        Ok(Self {
            account_id,
            device_id,
            provider,
            signer,
            credential_with_key,
            groups,
        })
    }
}

trait GroupMemberLookup {
    fn member_leaf_ind(&self, index: LeafNodeIndex) -> Option<&openmls::credentials::Credential>;
}

impl GroupMemberLookup for MlsGroup {
    fn member_leaf_ind(&self, index: LeafNodeIndex) -> Option<&openmls::credentials::Credential> {
        self.member(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mls_2_and_3_member_roundtrip_remove_and_external_commit() {
        let conv = ConversationId::new_v7();
        let a_acc = AccountId::new_v7();
        let b_acc = AccountId::new_v7();
        let c_acc = AccountId::new_v7();

        let mut alice = MlsClient::new(a_acc, DeviceId::new_v7()).expect("alice");
        let mut bob = MlsClient::new(b_acc, DeviceId::new_v7()).expect("bob");
        let mut carol = MlsClient::new(c_acc, DeviceId::new_v7()).expect("carol");

        // 1. Alice creates group and adds Bob.
        alice.create_group(conv).expect("create");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let add_bob = alice.add_members(conv, &[bob_kp]).expect("add bob");
        alice.merge_pending_commit(conv).expect("merge add bob");
        bob.join_from_welcome(conv, add_bob.welcome_bytes.as_deref().expect("welcome"))
            .expect("bob join");

        let ct1 = alice.encrypt_message(conv, b"secret-1").expect("enc 1");
        assert!(!ct1.windows(8).any(|w| w == b"secret-1"));
        match bob.process_incoming(conv, &ct1).expect("bob dec 1") {
            MlsIncoming::Application {
                plaintext,
                sender_device,
            } => {
                assert_eq!(plaintext, b"secret-1");
                assert_eq!(sender_device, Some(alice.device_id));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 2. Carol joins via RFC 9420 External Commit using exported GroupInfo.
        let gi = alice.export_group_info(conv).expect("export gi");
        let ext = carol
            .join_by_external_commit(conv, &gi)
            .expect("ext commit");
        alice
            .process_incoming(conv, &ext.commit_bytes)
            .expect("alice merge ext");
        bob.process_incoming(conv, &ext.commit_bytes)
            .expect("bob merge ext");

        let ct2 = carol
            .encrypt_message(conv, b"from-carol")
            .expect("enc carol");
        match alice.process_incoming(conv, &ct2).expect("alice dec carol") {
            MlsIncoming::Application { plaintext, .. } => assert_eq!(plaintext, b"from-carol"),
            other => panic!("unexpected: {other:?}"),
        }

        // 3. Alice removes Carol -> Carol cannot decrypt subsequent epoch messages.
        let carol_leaf = alice
            .find_member_leaf(conv, carol.device_id)
            .expect("carol leaf");
        let rem = alice
            .remove_members(conv, &[carol_leaf])
            .expect("remove carol");
        alice.merge_pending_commit(conv).expect("alice merge rem");
        bob.process_incoming(conv, &rem.commit_bytes)
            .expect("bob merge rem");

        let ct3 = alice.encrypt_message(conv, b"post-removal").expect("enc 3");
        match bob.process_incoming(conv, &ct3).expect("bob dec 3") {
            MlsIncoming::Application { plaintext, .. } => assert_eq!(plaintext, b"post-removal"),
            other => panic!("unexpected: {other:?}"),
        }
        assert!(carol.process_incoming(conv, &ct3).is_err());
    }

    #[test]
    fn mls_concurrent_commit_discard_and_reapply() {
        let conv = ConversationId::new_v7();
        let mut alice = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("a");
        let mut bob = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("b");

        alice.create_group(conv).expect("create");
        let bob_kp = bob.generate_key_package().expect("kp");
        let add = alice.add_members(conv, &[bob_kp]).expect("add");
        alice.merge_pending_commit(conv).expect("merge");
        bob.join_from_welcome(conv, add.welcome_bytes.as_deref().expect("w"))
            .expect("join");

        // Both stage self-update commits concurrently at epoch 1.
        let alice_upd = alice.self_update(conv).expect("a upd");
        let _bob_upd = bob.self_update(conv).expect("b upd");

        // Alice wins CAS at epoch 1; Bob discards pending commit, merges Alice's, re-applies.
        alice.merge_pending_commit(conv).expect("a wins");
        bob.discard_pending_commit(conv).expect("b discard");
        bob.process_incoming(conv, &alice_upd.commit_bytes)
            .expect("b merges a");
        assert_eq!(alice.group_epoch(conv), bob.group_epoch(conv));

        let bob_reapply = bob.self_update(conv).expect("b reapply");
        bob.merge_pending_commit(conv).expect("b merge");
        alice
            .process_incoming(conv, &bob_reapply.commit_bytes)
            .expect("a merges b");
        assert_eq!(alice.group_epoch(conv), bob.group_epoch(conv));
    }

    #[test]
    fn mls_encrypted_state_persistence_roundtrip() {
        use crate::keystore::StorageKey;
        use stentor_core::SeededRng;

        let rng = SeededRng::new(2026);
        let key = StorageKey::generate(&rng).expect("storage key");
        let cipher = KeyStoreCipher::new(&key);

        let conv = ConversationId::new_v7();
        let mut alice = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("alice");
        let mut bob = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("bob");

        // Create group, add Bob, exchange a message at epoch 1.
        alice.create_group(conv).expect("create");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let add_bob = alice.add_members(conv, &[bob_kp]).expect("add bob");
        alice.merge_pending_commit(conv).expect("merge add bob");
        bob.join_from_welcome(conv, add_bob.welcome_bytes.as_deref().expect("welcome"))
            .expect("bob join");

        let ct1 = alice
            .encrypt_message(conv, b"before-restart")
            .expect("enc 1");
        match bob.process_incoming(conv, &ct1).expect("bob dec 1") {
            MlsIncoming::Application { plaintext, .. } => assert_eq!(plaintext, b"before-restart"),
            other => panic!("unexpected: {other:?}"),
        }

        // Export encrypted state for Alice and drop the original client.
        let envelope = alice
            .export_encrypted_state(&cipher, &rng)
            .expect("export alice");
        let alice_device_id = alice.device_id;
        let epoch_before = alice.group_epoch(conv);
        drop(alice);

        // Wrong key and tampered envelopes must fail.
        let wrong_key = StorageKey::generate(&rng).expect("wrong key");
        assert!(
            MlsClient::from_encrypted_state(&KeyStoreCipher::new(&wrong_key), &envelope).is_err()
        );
        let mut tampered = envelope.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x55;
        }
        assert!(MlsClient::from_encrypted_state(&cipher, &tampered).is_err());

        // Reload Alice from encrypted state and verify identity & epoch.
        let mut alice_reloaded =
            MlsClient::from_encrypted_state(&cipher, &envelope).expect("reload alice");
        assert_eq!(alice_reloaded.device_id, alice_device_id);
        assert_eq!(alice_reloaded.group_epoch(conv), epoch_before);

        // Advance epoch with a self-update and continue encrypting/decrypting.
        let upd = alice_reloaded.self_update(conv).expect("self update");
        alice_reloaded
            .merge_pending_commit(conv)
            .expect("merge self update");
        bob.process_incoming(conv, &upd.commit_bytes)
            .expect("bob merge upd");
        assert_eq!(alice_reloaded.group_epoch(conv), bob.group_epoch(conv));
        assert_eq!(alice_reloaded.group_epoch(conv), Some(2));

        let ct2 = alice_reloaded
            .encrypt_message(conv, b"after-restart")
            .expect("enc 2");
        match bob.process_incoming(conv, &ct2).expect("bob dec 2") {
            MlsIncoming::Application {
                plaintext,
                sender_device,
            } => {
                assert_eq!(plaintext, b"after-restart");
                assert_eq!(sender_device, Some(alice_device_id));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Fresh client with 0 groups also survives encrypted export/import.
        let carol = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("carol");
        let carol_id = carol.device_id;
        let carol_env = carol
            .export_encrypted_state(&cipher, &rng)
            .expect("export carol");
        drop(carol);
        let carol_reloaded =
            MlsClient::from_encrypted_state(&cipher, &carol_env).expect("reload carol");
        assert_eq!(carol_reloaded.device_id, carol_id);
        let _kp = carol_reloaded.generate_key_package().expect("carol kp");
    }

    #[test]
    fn mls_out_of_band_ratchet_tree_welcome_and_tamper_rejection() {
        let conv = ConversationId::new_v7();
        let mut alice = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("alice");
        let mut bob = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("bob");
        let mut bob_no_tree =
            MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("bob_no_tree");

        // Create group without embedding the ratchet tree inside Welcome messages.
        alice
            .create_group_with_options(conv, false)
            .expect("create without tree ext");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_no_tree_kp = bob_no_tree.generate_key_package().expect("bob_no_tree kp");
        let add_bob = alice
            .add_members(conv, &[bob_kp, bob_no_tree_kp])
            .expect("add bob");
        alice.merge_pending_commit(conv).expect("merge add bob");

        let welcome = add_bob.welcome_bytes.as_deref().expect("welcome");
        let (tree_bytes, tree_hash) = alice.export_ratchet_tree(conv).expect("export tree");

        // Joining without the out-of-band tree must fail.
        assert!(bob_no_tree.join_from_welcome(conv, welcome).is_err());

        // Joining with a mismatched expected digest must fail before consuming the KeyPackage.
        let mut bad_hash = tree_hash;
        bad_hash[0] ^= 0xFF;
        assert!(
            bob.join_from_welcome_with_tree(conv, welcome, &tree_bytes, Some(&bad_hash))
                .is_err()
        );

        // Joining with the valid out-of-band tree + hash succeeds and decrypts messages.
        let bob_epoch = bob
            .join_from_welcome_with_tree(conv, welcome, &tree_bytes, Some(&tree_hash))
            .expect("bob join with oob tree");
        assert_eq!(alice.group_epoch(conv), Some(bob_epoch));

        let ct = alice.encrypt_message(conv, b"oob-tree-ok").expect("enc");
        match bob.process_incoming(conv, &ct).expect("dec") {
            MlsIncoming::Application { plaintext, .. } => assert_eq!(plaintext, b"oob-tree-ok"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn mls_incoming_debug_redacts_plaintext() {
        let incoming = MlsIncoming::Application {
            plaintext: b"top-secret-message".to_vec(),
            sender_device: Some(DeviceId::new_v7()),
        };
        let dbg = format!("{incoming:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("top-secret-message"));
        assert!(!dbg.contains("116")); // ASCII 't' decimal byte
    }
}
