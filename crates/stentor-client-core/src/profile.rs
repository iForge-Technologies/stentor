//! Encrypted user profile, privacy settings, block/report hooks, and
//! privacy-controlled presence/last-seen helpers.
//!
//! Profile payloads and privacy settings are encrypted end-to-end inside
//! self-addressed or contact-scoped envelopes. The server only sees presence
//! timestamps when the user's privacy settings explicitly allow sharing them.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum length in characters for [`EncryptedProfile::display_name`].
pub const MAX_DISPLAY_NAME_CHARS: usize = 64;

/// Maximum length in characters for [`EncryptedProfile::about`].
pub const MAX_ABOUT_CHARS: usize = 512;

/// Audience visibility rule for profile and presence attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Visible to all authenticated users.
    #[default]
    Everyone,
    /// Visible only to saved contacts.
    Contacts,
    /// Hidden from everyone.
    Nobody,
}

impl Visibility {
    /// Evaluate whether a viewer with `is_contact` status satisfies this rule.
    #[must_use]
    pub fn allows(self, is_contact: bool) -> bool {
        match self {
            Self::Everyone => true,
            Self::Contacts => is_contact,
            Self::Nobody => false,
        }
    }
}

/// Errors produced when validating an [`EncryptedProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileError {
    /// Display name exceeded [`MAX_DISPLAY_NAME_CHARS`].
    #[error("display name exceeds {MAX_DISPLAY_NAME_CHARS} characters")]
    DisplayNameTooLong,
    /// About bio exceeded [`MAX_ABOUT_CHARS`].
    #[error("about field exceeds {MAX_ABOUT_CHARS} characters")]
    AboutTooLong,
    /// Avatar blob identifier is empty or contains non-hex characters.
    #[error("invalid avatar blob id")]
    InvalidAvatarBlobId,
}

/// End-to-end encrypted user profile metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedProfile {
    /// Account identifier owning this profile.
    pub account_id: String,
    /// User-chosen display name.
    pub display_name: String,
    /// Optional bio/status line.
    pub about: String,
    /// Optional encrypted avatar blob identifier.
    #[serde(default)]
    pub avatar_blob_id: Option<String>,
    /// Last modification timestamp in milliseconds.
    pub updated_at_ms: u64,
    /// Causal sender sequence number for LWW merging across devices.
    pub sender_seq: u64,
}

impl EncryptedProfile {
    /// Validate length caps and avatar blob ID format.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.display_name.chars().count() > MAX_DISPLAY_NAME_CHARS {
            return Err(ProfileError::DisplayNameTooLong);
        }
        if self.about.chars().count() > MAX_ABOUT_CHARS {
            return Err(ProfileError::AboutTooLong);
        }
        if let Some(blob_id) = &self.avatar_blob_id
            && (blob_id.is_empty()
                || blob_id.len() > 128
                || !blob_id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ProfileError::InvalidAvatarBlobId);
        }
        Ok(())
    }

    /// Replace `self` with `candidate` when its `(sender_seq, updated_at_ms)` is strictly newer.
    pub fn merge_newer(&mut self, candidate: &Self) -> bool {
        if (candidate.sender_seq, candidate.updated_at_ms) > (self.sender_seq, self.updated_at_ms) {
            *self = candidate.clone();
            true
        } else {
            false
        }
    }
}

/// Privacy preferences controlling presence, avatar, receipts, group invites, and calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacySettings {
    /// Who may see the user's `last_seen_ms` timestamp.
    pub last_seen: Visibility,
    /// Who may see the user's encrypted avatar.
    pub avatar: Visibility,
    /// Whether read receipts are sent to peers.
    pub read_receipts: bool,
    /// Who may add this user to groups.
    pub who_can_add_to_groups: Visibility,
    /// Who may initiate 1:1 or group call rings to this user.
    pub who_can_call: Visibility,
    /// Last modification timestamp in milliseconds.
    pub updated_at_ms: u64,
    /// Causal sequence number for LWW merging.
    pub sender_seq: u64,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            last_seen: Visibility::Contacts,
            avatar: Visibility::Everyone,
            read_receipts: true,
            who_can_add_to_groups: Visibility::Everyone,
            who_can_call: Visibility::Everyone,
            updated_at_ms: 0,
            sender_seq: 0,
        }
    }
}

impl PrivacySettings {
    /// Merge a newer privacy settings snapshot using `(sender_seq, updated_at_ms)`.
    pub fn merge_newer(&mut self, candidate: &Self) -> bool {
        if (candidate.sender_seq, candidate.updated_at_ms) > (self.sender_seq, self.updated_at_ms) {
            *self = candidate.clone();
            true
        } else {
            false
        }
    }
}

/// Return `true` when `last_seen_ms` may be shared with a viewer (`is_contact`).
#[must_use]
pub fn should_share_last_seen(settings: &PrivacySettings, is_contact: bool) -> bool {
    settings.last_seen.allows(is_contact)
}

/// Return the privacy-controlled `last_seen_ms` value for wire `Ephemeral.last_seen_ms`.
///
/// Returns `0` (omitted on protobuf wire) whenever the user's privacy settings
/// hide last-seen from the viewer.
#[must_use]
pub fn effective_last_seen_ms(
    settings: &PrivacySettings,
    is_contact: bool,
    actual_last_seen_ms: u64,
) -> u64 {
    if should_share_last_seen(settings, is_contact) {
        actual_last_seen_ms
    } else {
        0
    }
}

/// Return `true` when a viewer may fetch/display this user's encrypted avatar.
#[must_use]
pub fn can_view_avatar(settings: &PrivacySettings, is_contact: bool) -> bool {
    settings.avatar.allows(is_contact)
}

/// Return `true` when `actor` may add this user to a group.
#[must_use]
pub fn can_add_to_group(settings: &PrivacySettings, is_contact: bool) -> bool {
    settings.who_can_add_to_groups.allows(is_contact)
}

/// Return `true` when `caller` may initiate a call ring to this user.
#[must_use]
pub fn can_call(settings: &PrivacySettings, is_contact: bool) -> bool {
    settings.who_can_call.allows(is_contact)
}

/// Client-side block list (mirrored inside E2EE account-data sync).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockList {
    blocked_accounts: BTreeSet<String>,
}

impl BlockList {
    /// Create an empty block list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Block an account ID. Returns `true` if newly added.
    pub fn block(&mut self, account_id: impl Into<String>) -> bool {
        self.blocked_accounts.insert(account_id.into())
    }

    /// Unblock an account ID. Returns `true` if it was blocked.
    pub fn unblock(&mut self, account_id: &str) -> bool {
        self.blocked_accounts.remove(account_id)
    }

    /// Check whether `account_id` is blocked.
    #[must_use]
    pub fn is_blocked(&self, account_id: &str) -> bool {
        self.blocked_accounts.contains(account_id)
    }

    /// Return all blocked account IDs in deterministic sorted order.
    #[must_use]
    pub fn list(&self) -> Vec<String> {
        self.blocked_accounts.iter().cloned().collect()
    }
}

/// Machine-readable abuse report category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportReason {
    /// Unsolicited spam or automated flooding.
    Spam,
    /// Targeted harassment or threats.
    Harassment,
    /// Account impersonation.
    Impersonation,
    /// Illegal content report.
    IllegalContent,
    /// Other reason described in `note`.
    Other,
}

/// User-initiated abuse report payload with optional message-franking commitment.
///
/// **Blind-server note:** The server never sees message plaintext unless the
/// reporting user explicitly chooses to include `franking_revealed_plaintext`
/// together with its cryptographic `franking_commitment_hex`. Disappearing and
/// view-once content is in deliberate tension with message franking.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseReport {
    /// Client-generated report identifier.
    pub report_id: String,
    /// Account being reported.
    pub reported_account: String,
    /// Optional conversation identifier.
    #[serde(default)]
    pub conversation_id: Option<String>,
    /// Optional reported message identifier.
    #[serde(default)]
    pub target_msg_id: Option<String>,
    /// Report category.
    pub reason: ReportReason,
    /// Optional user-written context note.
    #[serde(default)]
    pub note: Option<String>,
    /// Optional hex-encoded HMAC message-franking commitment attached to the reported envelope.
    #[serde(default)]
    pub franking_commitment_hex: Option<String>,
    /// Optional user-consented plaintext revealed strictly inside this report.
    #[serde(default)]
    pub franking_revealed_plaintext: Option<String>,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
}

impl std::fmt::Debug for AbuseReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbuseReport")
            .field("report_id", &self.report_id)
            .field("reported_account", &self.reported_account)
            .field("conversation_id", &self.conversation_id)
            .field("target_msg_id", &self.target_msg_id)
            .field("reason", &self.reason)
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field("franking_commitment_hex", &self.franking_commitment_hex)
            .field(
                "franking_revealed_plaintext",
                &self
                    .franking_revealed_plaintext
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_last_seen_matrix() {
        let mut s = PrivacySettings::default();
        assert_eq!(s.last_seen, Visibility::Contacts);
        assert!(should_share_last_seen(&s, true));
        assert!(!should_share_last_seen(&s, false));
        assert_eq!(effective_last_seen_ms(&s, true, 12345), 12345);
        assert_eq!(effective_last_seen_ms(&s, false, 12345), 0);

        s.last_seen = Visibility::Nobody;
        assert_eq!(effective_last_seen_ms(&s, true, 12345), 0);
        assert_eq!(effective_last_seen_ms(&s, false, 12345), 0);

        s.last_seen = Visibility::Everyone;
        assert_eq!(effective_last_seen_ms(&s, false, 12345), 12345);
    }

    #[test]
    fn profile_validation_and_lww_merge() {
        let mut p = EncryptedProfile {
            account_id: "alice".into(),
            display_name: "Alice".into(),
            about: "Self-hosted".into(),
            avatar_blob_id: Some("0123456789abcdef0123456789abcdef".into()),
            updated_at_ms: 1000,
            sender_seq: 1,
        };
        assert!(p.validate().is_ok());

        let mut bad = p.clone();
        bad.display_name = "x".repeat(MAX_DISPLAY_NAME_CHARS + 1);
        assert_eq!(bad.validate(), Err(ProfileError::DisplayNameTooLong));

        let mut bad_avatar = p.clone();
        bad_avatar.avatar_blob_id = Some("not-hex!".into());
        assert_eq!(
            bad_avatar.validate(),
            Err(ProfileError::InvalidAvatarBlobId)
        );

        let newer = EncryptedProfile {
            display_name: "Alice K.".into(),
            updated_at_ms: 2000,
            sender_seq: 2,
            ..p.clone()
        };
        assert!(p.merge_newer(&newer));
        assert_eq!(p.display_name, "Alice K.");
    }

    #[test]
    fn block_list_and_report_franking_field() {
        let mut blocks = BlockList::new();
        assert!(blocks.block("spammer"));
        assert!(blocks.is_blocked("spammer"));
        assert!(blocks.unblock("spammer"));
        assert!(!blocks.is_blocked("spammer"));

        let report = AbuseReport {
            report_id: "rep-1".into(),
            reported_account: "spammer".into(),
            conversation_id: Some("c1".into()),
            target_msg_id: Some("m1".into()),
            reason: ReportReason::Spam,
            note: Some("unsolicited link".into()),
            franking_commitment_hex: Some("deadbeef".into()),
            franking_revealed_plaintext: None,
            created_at_ms: 5000,
        };
        assert_eq!(report.franking_commitment_hex.as_deref(), Some("deadbeef"));
    }
}
