//! Shareable call links with opaque random tokens stored strictly as SHA-256 hashes.
//!
//! Uses `stentor_crypto::token` (`generate_opaque_token`, `hash_opaque_token`,
//! `verify_opaque_token`) so raw meeting tokens are returned exactly once on creation
//! and never persisted in state or debug logs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use stentor_core::RngSource;
use stentor_crypto::token::{generate_opaque_token, hash_opaque_token, verify_opaque_token};
use thiserror::Error;

/// Maximum participant limit allowed on a shareable call link.
pub const MAX_CALL_LINK_PARTICIPANTS: u32 = 250;

/// Maximum display name length for a guest joining without an account.
pub const MAX_GUEST_DISPLAY_NAME_CHARS: usize = 64;

/// Errors returned by [`CallLinkManager`] operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CallLinkError {
    /// Policy validation failed (e.g. zero or excessive max participants).
    #[error("invalid call link policy: {0}")]
    InvalidPolicy(String),
    /// Referenced call link does not exist.
    #[error("call link not found: {0}")]
    NotFound(String),
    /// Presented token failed constant-time SHA-256 verification.
    #[error("invalid call link token")]
    InvalidToken,
    /// Link was revoked by its creator.
    #[error("call link has been revoked")]
    Revoked,
    /// Link expired before the current timestamp.
    #[error("call link has expired")]
    Expired,
    /// Link policy forbids guest joins without an authenticated account.
    #[error("guests are not permitted on this call link")]
    GuestsDisallowed,
    /// Active participant count has reached `max_participants`.
    #[error("call room is full")]
    RoomFull,
    /// Guest display name was empty or too long.
    #[error("invalid guest display name: {0}")]
    InvalidDisplayName(String),
    /// Actor is not authorized to perform this link operation.
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// CSPRNG failure while minting an opaque call link token.
    #[error("random generator error: {0}")]
    Rng(String),
}

/// Access policy configured for a shareable [`CallLink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallLinkPolicy {
    /// Allow unauthenticated guests to join using display name only.
    pub allow_guests: bool,
    /// Hold guests in a waiting room until host approval.
    pub require_approval: bool,
    /// Optional expiry timestamp in Unix milliseconds (`None` = never expires).
    pub expires_at_ms: Option<u64>,
    /// Maximum concurrent participants permitted in the room.
    pub max_participants: u32,
    /// Whether video is enabled by default (`false` = audio-only).
    pub video: bool,
}

impl CallLinkPolicy {
    /// Validate policy bounds before link creation.
    pub fn validate(&self) -> Result<(), CallLinkError> {
        if self.max_participants == 0 || self.max_participants > MAX_CALL_LINK_PARTICIPANTS {
            return Err(CallLinkError::InvalidPolicy(format!(
                "max_participants must be between 1 and {MAX_CALL_LINK_PARTICIPANTS}"
            )));
        }
        Ok(())
    }
}

/// Stored metadata for a shareable call link. Stores **only** the SHA-256 hash
/// of the opaque token (`token_hash`) — never the raw token secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallLink {
    /// Unique call link identifier.
    pub id: String,
    /// Human-readable meeting title.
    pub label: String,
    /// Non-secret short display code derived from the hash prefix (e.g. `k9f2-x8mq`).
    pub short_code: String,
    /// Domain-separated SHA-256 hex digest of the raw opaque token.
    pub token_hash: String,
    /// Configured access policy.
    pub policy: CallLinkPolicy,
    /// Creator account ID permitted to revoke and approve guests.
    pub creator_account: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Whether the link has been revoked.
    pub revoked: bool,
    /// Currently admitted participant count.
    pub active_participants: u32,
    /// Guest display names awaiting host approval.
    pub waiting_room: Vec<String>,
}

impl CallLink {
    /// Return `true` if this link is revoked or expired at `now_ms`.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.policy.expires_at_ms.is_some_and(|exp| now_ms >= exp)
    }

    /// Return `true` if this link is usable at `now_ms`.
    #[must_use]
    pub fn is_active(&self, now_ms: u64) -> bool {
        !self.revoked && !self.is_expired(now_ms)
    }
}

/// Result returned once when minting a new call link. `Debug` redacts `raw_token`.
#[derive(Clone)]
pub struct GeneratedCallLink {
    /// Persisted call link record containing only the token hash.
    pub link: CallLink,
    /// Opaque secret token to embed in the share URL (never stored by [`CallLinkManager`]).
    raw_token: String,
}

impl GeneratedCallLink {
    /// Borrow the raw opaque token to construct the shareable URL once.
    #[must_use]
    pub fn expose_token(&self) -> &str {
        &self.raw_token
    }
}

impl std::fmt::Debug for GeneratedCallLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedCallLink")
            .field("link", &self.link)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

/// Result of attempting to join a call via shareable link as a guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuestJoinOutcome {
    /// Guest entered the encrypted call room immediately.
    Joined {
        /// Sanitized display name.
        display_name: String,
        /// Call link room identifier.
        room_id: String,
        /// Updated active participant count.
        participant_count: u32,
    },
    /// Guest was placed in the waiting room pending host approval.
    AwaitingApproval {
        /// Sanitized display name.
        display_name: String,
        /// Call link room identifier.
        room_id: String,
    },
}

/// Deterministic manager for shareable call links.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CallLinkManager {
    links: BTreeMap<String, CallLink>,
}

impl CallLinkManager {
    /// Construct an empty call link manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate a new shareable call link backed by a 256-bit opaque token.
    ///
    /// Only the SHA-256 hex hash is stored in the manager.
    pub fn create_link(
        &mut self,
        rng: &dyn RngSource,
        id: impl Into<String>,
        label: impl Into<String>,
        creator: impl Into<String>,
        policy: CallLinkPolicy,
        now_ms: u64,
    ) -> Result<GeneratedCallLink, CallLinkError> {
        policy.validate()?;
        let id = id.into();
        let token =
            generate_opaque_token(rng, "cl").map_err(|e| CallLinkError::Rng(e.to_string()))?;
        let raw_token = token.expose().to_string();
        let token_hash = hash_opaque_token(&raw_token);
        let short_code = format!("{}-{}", &token_hash[0..4], &token_hash[4..8]);
        let link = CallLink {
            id: id.clone(),
            label: label.into(),
            short_code,
            token_hash,
            policy,
            creator_account: creator.into(),
            created_at_ms: now_ms,
            revoked: false,
            active_participants: 0,
            waiting_room: Vec::new(),
        };
        self.links.insert(id, link.clone());
        Ok(GeneratedCallLink { link, raw_token })
    }

    /// Look up a stored link record by ID.
    #[must_use]
    pub fn get_link(&self, link_id: &str) -> Option<&CallLink> {
        self.links.get(link_id)
    }

    /// Verify a presented token against the stored hash in constant time,
    /// enforcing revocation and expiration checks.
    pub fn validate_token(
        &self,
        link_id: &str,
        raw_token: &str,
        now_ms: u64,
    ) -> Result<&CallLink, CallLinkError> {
        let link = self
            .links
            .get(link_id)
            .ok_or_else(|| CallLinkError::NotFound(link_id.to_string()))?;
        if link.revoked {
            return Err(CallLinkError::Revoked);
        }
        if link.is_expired(now_ms) {
            return Err(CallLinkError::Expired);
        }
        if !verify_opaque_token(raw_token, &link.token_hash) {
            return Err(CallLinkError::InvalidToken);
        }
        Ok(link)
    }

    /// Attempt to join a call link as an unauthenticated guest using display name only.
    pub fn join_as_guest(
        &mut self,
        link_id: &str,
        raw_token: &str,
        display_name: &str,
        now_ms: u64,
    ) -> Result<GuestJoinOutcome, CallLinkError> {
        let clean_name = display_name.trim();
        if clean_name.is_empty() || clean_name.chars().count() > MAX_GUEST_DISPLAY_NAME_CHARS {
            return Err(CallLinkError::InvalidDisplayName(format!(
                "display name must be 1-{MAX_GUEST_DISPLAY_NAME_CHARS} characters"
            )));
        }
        let link = self
            .links
            .get_mut(link_id)
            .ok_or_else(|| CallLinkError::NotFound(link_id.to_string()))?;
        if link.revoked {
            return Err(CallLinkError::Revoked);
        }
        if link.is_expired(now_ms) {
            return Err(CallLinkError::Expired);
        }
        if !verify_opaque_token(raw_token, &link.token_hash) {
            return Err(CallLinkError::InvalidToken);
        }
        if !link.policy.allow_guests {
            return Err(CallLinkError::GuestsDisallowed);
        }
        if link.active_participants >= link.policy.max_participants {
            return Err(CallLinkError::RoomFull);
        }
        if link.policy.require_approval {
            link.waiting_room.push(clean_name.to_string());
            return Ok(GuestJoinOutcome::AwaitingApproval {
                display_name: clean_name.to_string(),
                room_id: link.id.clone(),
            });
        }
        link.active_participants = link.active_participants.saturating_add(1);
        Ok(GuestJoinOutcome::Joined {
            display_name: clean_name.to_string(),
            room_id: link.id.clone(),
            participant_count: link.active_participants,
        })
    }

    /// Approve a guest currently waiting in the lobby (creator only).
    pub fn approve_guest(
        &mut self,
        link_id: &str,
        actor: &str,
        display_name: &str,
    ) -> Result<u32, CallLinkError> {
        let link = self
            .links
            .get_mut(link_id)
            .ok_or_else(|| CallLinkError::NotFound(link_id.to_string()))?;
        if link.creator_account != actor {
            return Err(CallLinkError::PermissionDenied(
                "only the link creator may approve guests".to_string(),
            ));
        }
        if link.active_participants >= link.policy.max_participants {
            return Err(CallLinkError::RoomFull);
        }
        let Some(pos) = link.waiting_room.iter().position(|n| n == display_name) else {
            return Err(CallLinkError::InvalidDisplayName(
                "guest not in waiting room".to_string(),
            ));
        };
        link.waiting_room.remove(pos);
        link.active_participants = link.active_participants.saturating_add(1);
        Ok(link.active_participants)
    }

    /// Revoke an active call link (creator only).
    pub fn revoke(&mut self, link_id: &str, actor: &str) -> Result<(), CallLinkError> {
        let link = self
            .links
            .get_mut(link_id)
            .ok_or_else(|| CallLinkError::NotFound(link_id.to_string()))?;
        if link.creator_account != actor {
            return Err(CallLinkError::PermissionDenied(
                "only the link creator may revoke this link".to_string(),
            ));
        }
        link.revoked = true;
        link.waiting_room.clear();
        Ok(())
    }

    /// List all non-revoked, non-expired call links at `now_ms`.
    #[must_use]
    pub fn list_active(&self, now_ms: u64) -> Vec<&CallLink> {
        let mut out: Vec<&CallLink> = self
            .links
            .values()
            .filter(|l| l.is_active(now_ms))
            .collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::SeededRng;

    #[test]
    fn stores_only_token_hash_and_redacts_debug() {
        let rng = SeededRng::new(99);
        let mut mgr = CallLinkManager::new();
        let created = mgr
            .create_link(
                &rng,
                "lk-1",
                "Weekly Architecture Sync",
                "alice",
                CallLinkPolicy {
                    allow_guests: true,
                    require_approval: false,
                    expires_at_ms: Some(10_000),
                    max_participants: 2,
                    video: true,
                },
                1_000,
            )
            .expect("create link");

        let raw = created.expose_token().to_string();
        assert!(raw.starts_with("cl_"));
        let stored_json = serde_json::to_string(&created.link).unwrap();
        assert!(!stored_json.contains(&raw));
        assert!(!format!("{created:?}").contains(&raw));

        // Wrong token rejected.
        assert_eq!(
            mgr.validate_token("lk-1", "cl_wrong", 2_000),
            Err(CallLinkError::InvalidToken)
        );
        // Right token accepted.
        assert!(mgr.validate_token("lk-1", &raw, 2_000).is_ok());
        // Expiry enforced.
        assert_eq!(
            mgr.validate_token("lk-1", &raw, 10_000),
            Err(CallLinkError::Expired)
        );
    }

    #[test]
    fn guest_join_approval_capacity_and_revoke() {
        let rng = SeededRng::new(7);
        let mut mgr = CallLinkManager::new();
        let created = mgr
            .create_link(
                &rng,
                "lk-2",
                "External Audit Review",
                "alice",
                CallLinkPolicy {
                    allow_guests: true,
                    require_approval: true,
                    expires_at_ms: None,
                    max_participants: 1,
                    video: false,
                },
                1_000,
            )
            .expect("create link");
        let raw = created.expose_token().to_string();

        // Guest placed in waiting room.
        let outcome = mgr
            .join_as_guest("lk-2", &raw, "  Guest Auditor  ", 1_500)
            .unwrap();
        assert_eq!(
            outcome,
            GuestJoinOutcome::AwaitingApproval {
                display_name: "Guest Auditor".into(),
                room_id: "lk-2".into(),
            }
        );

        // Non-creator cannot approve or revoke.
        assert!(matches!(
            mgr.approve_guest("lk-2", "mallory", "Guest Auditor"),
            Err(CallLinkError::PermissionDenied(_))
        ));
        assert!(matches!(
            mgr.revoke("lk-2", "mallory"),
            Err(CallLinkError::PermissionDenied(_))
        ));

        // Creator approves -> room now full (1/1).
        assert_eq!(
            mgr.approve_guest("lk-2", "alice", "Guest Auditor").unwrap(),
            1
        );
        assert_eq!(
            mgr.join_as_guest("lk-2", &raw, "Late Guest", 1_600),
            Err(CallLinkError::RoomFull)
        );

        // Revoke disables link immediately.
        mgr.revoke("lk-2", "alice").unwrap();
        assert!(mgr.list_active(2_000).is_empty());
        assert_eq!(
            mgr.validate_token("lk-2", &raw, 2_000),
            Err(CallLinkError::Revoked)
        );
    }
}
