//! Encrypted group metadata, RBAC permissions, and receipt-amplification cap helpers.
//!
//! Group metadata is serialized and sent inside MLS application messages so the server
//! never sees group names, descriptions, or avatar references in plaintext.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum member count for automatic group read/delivery receipts.
///
/// Above this threshold clients suppress automatic receipts unless explicitly
/// overridden, preventing `O(N^2)` receipt amplification in large groups.
pub const GROUP_RECEIPT_CAP: usize = 64;

/// Errors returned when encoding or decoding [`GroupMetadata`].
#[derive(Debug, Error)]
pub enum GroupError {
    /// Metadata JSON serialization/deserialization failed.
    #[error("group metadata codec error: {0}")]
    Codec(String),
}

/// Returns whether a client should emit a group delivery/read receipt.
///
/// Returns `true` when `force_override` is set or `member_count <= cap`.
#[must_use]
pub const fn should_emit_group_receipt(
    member_count: usize,
    cap: usize,
    force_override: bool,
) -> bool {
    force_override || member_count <= cap
}

/// End-to-end encrypted group metadata carried inside MLS application messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMetadata {
    /// Human-readable group name (plaintext only inside E2EE MLS frames).
    pub name: String,
    /// Optional group description.
    pub description: Option<String>,
    /// Optional opaque blob/attachment reference for the group avatar.
    pub avatar_ref: Option<String>,
    /// Client-supplied timestamp in milliseconds since Unix epoch.
    pub updated_at_ms: i64,
}

impl GroupMetadata {
    /// Serialize metadata to JSON bytes suitable for MLS encryption.
    pub fn to_bytes(&self) -> Result<Vec<u8>, GroupError> {
        serde_json::to_vec(self).map_err(|e| GroupError::Codec(e.to_string()))
    }

    /// Deserialize metadata from decrypted MLS application payload bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GroupError> {
        serde_json::from_slice(bytes).map_err(|e| GroupError::Codec(e.to_string()))
    }
}

/// Member role within a group, ordered from lowest to highest privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRole {
    /// Regular participant.
    Member = 0,
    /// Administrator who can manage members and metadata according to [`GroupPermissions`].
    Admin = 1,
    /// Group owner with full privileges.
    Owner = 2,
}

/// Minimum-role policy controlling who can perform group actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPermissions {
    /// Minimum role required to send messages.
    pub who_can_send: GroupRole,
    /// Minimum role required to edit group metadata.
    pub who_can_edit_info: GroupRole,
    /// Minimum role required to add new members.
    pub who_can_add_members: GroupRole,
}

impl Default for GroupPermissions {
    fn default() -> Self {
        Self {
            who_can_send: GroupRole::Member,
            who_can_edit_info: GroupRole::Admin,
            who_can_add_members: GroupRole::Admin,
        }
    }
}

impl GroupPermissions {
    /// Whether `role` is allowed to send messages in the group.
    #[must_use]
    pub const fn can_send(&self, role: GroupRole) -> bool {
        (role as u8) >= (self.who_can_send as u8)
    }

    /// Whether `role` is allowed to edit group info/metadata.
    #[must_use]
    pub const fn can_edit_info(&self, role: GroupRole) -> bool {
        (role as u8) >= (self.who_can_edit_info as u8)
    }

    /// Whether `role` is allowed to add new members.
    #[must_use]
    pub const fn can_add_members(&self, role: GroupRole) -> bool {
        (role as u8) >= (self.who_can_add_members as u8)
    }

    /// Whether `actor_role` is allowed to remove a member with `target_role`.
    ///
    /// Owners may remove Admins and Members; Admins may remove Members only;
    /// Members cannot remove anyone.
    #[must_use]
    pub const fn can_remove(&self, actor_role: GroupRole, target_role: GroupRole) -> bool {
        match actor_role {
            GroupRole::Owner => !matches!(target_role, GroupRole::Owner),
            GroupRole::Admin => matches!(target_role, GroupRole::Member),
            GroupRole::Member => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_metadata_roundtrip() {
        let meta = GroupMetadata {
            name: "Core Team".to_string(),
            description: Some("End-to-end encrypted group".to_string()),
            avatar_ref: Some("blob:0190...".to_string()),
            updated_at_ms: 1_760_000_000_000,
        };
        let bytes = meta.to_bytes().expect("serialize");
        let decoded = GroupMetadata::from_bytes(&bytes).expect("deserialize");
        assert_eq!(meta, decoded);
    }

    #[test]
    fn group_permissions_matrix() {
        let perms = GroupPermissions::default();

        assert!(perms.can_send(GroupRole::Member));
        assert!(perms.can_send(GroupRole::Admin));
        assert!(perms.can_send(GroupRole::Owner));

        assert!(!perms.can_edit_info(GroupRole::Member));
        assert!(perms.can_edit_info(GroupRole::Admin));
        assert!(perms.can_edit_info(GroupRole::Owner));

        assert!(!perms.can_add_members(GroupRole::Member));
        assert!(perms.can_add_members(GroupRole::Admin));
        assert!(perms.can_add_members(GroupRole::Owner));

        assert!(perms.can_remove(GroupRole::Owner, GroupRole::Admin));
        assert!(perms.can_remove(GroupRole::Owner, GroupRole::Member));
        assert!(!perms.can_remove(GroupRole::Owner, GroupRole::Owner));
        assert!(perms.can_remove(GroupRole::Admin, GroupRole::Member));
        assert!(!perms.can_remove(GroupRole::Admin, GroupRole::Admin));
        assert!(!perms.can_remove(GroupRole::Admin, GroupRole::Owner));
        assert!(!perms.can_remove(GroupRole::Member, GroupRole::Member));

        let locked = GroupPermissions {
            who_can_send: GroupRole::Admin,
            who_can_edit_info: GroupRole::Owner,
            who_can_add_members: GroupRole::Owner,
        };
        assert!(!locked.can_send(GroupRole::Member));
        assert!(locked.can_send(GroupRole::Admin));
        assert!(!locked.can_edit_info(GroupRole::Admin));
        assert!(locked.can_edit_info(GroupRole::Owner));
    }

    #[test]
    fn receipt_cap_behavior() {
        assert_eq!(GROUP_RECEIPT_CAP, 64);
        assert!(should_emit_group_receipt(1, GROUP_RECEIPT_CAP, false));
        assert!(should_emit_group_receipt(64, GROUP_RECEIPT_CAP, false));
        assert!(!should_emit_group_receipt(65, GROUP_RECEIPT_CAP, false));
        assert!(should_emit_group_receipt(1000, GROUP_RECEIPT_CAP, true));
    }
}
