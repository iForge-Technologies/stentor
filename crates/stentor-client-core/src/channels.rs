//! Broadcast channels engine (one-to-many admin-published feeds).
//!
//! All channel state updates execute client-side on deterministic structs so the
//! server only ever relays encrypted envelopes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum length for a channel handle slug (excluding leading `@`).
pub const MIN_CHANNEL_HANDLE_LEN: usize = 3;

/// Maximum length for a channel handle slug (excluding leading `@`).
pub const MAX_CHANNEL_HANDLE_LEN: usize = 32;

/// Maximum reactions allowed per channel post.
pub const MAX_CHANNEL_POST_REACTIONS: usize = 32;

/// Maximum body length accepted for a channel post.
pub const MAX_CHANNEL_POST_BODY_CHARS: usize = 8_192;

/// Errors returned by [`ChannelManager`] operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChannelError {
    /// Channel handle failed slug validation rules.
    #[error(
        "invalid channel handle `{0}`: must be 3-32 lowercase ASCII alphanumeric, `-`, or `_` chars without consecutive separators"
    )]
    InvalidHandle(String),
    /// A channel with the given ID or handle already exists.
    #[error("channel already exists: {0}")]
    AlreadyExists(String),
    /// Referenced channel was not found.
    #[error("channel not found: {0}")]
    NotFound(String),
    /// Referenced post was not found.
    #[error("post not found: {0}")]
    PostNotFound(String),
    /// Caller lacks permission for this operation (e.g. non-admin publish).
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// Post content is empty or exceeds the character cap.
    #[error("invalid post content: {0}")]
    InvalidPost(String),
    /// Too many distinct emoji reactions on one post.
    #[error("reaction limit reached ({MAX_CHANNEL_POST_REACTIONS})")]
    ReactionLimitReached,
}

/// Role assigned to an account inside a broadcast [`Channel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelRole {
    /// Read-only subscriber.
    Subscriber,
    /// Authorized publisher who may post and manage moderators.
    Admin,
    /// Creator with full control over roles and channel metadata.
    Owner,
}

impl ChannelRole {
    /// Return `true` when this role may publish posts to the channel.
    #[must_use]
    pub const fn can_publish(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    /// Return `true` when this role may assign or revoke roles.
    #[must_use]
    pub const fn can_manage_roles(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Broadcast channel metadata and local subscription state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    /// Unique channel identifier.
    pub id: String,
    /// Validated lowercase slug without leading `@`.
    pub handle: String,
    /// Human-readable channel title.
    pub title: String,
    /// Short channel description.
    pub description: String,
    /// Whether the channel carries a verification badge.
    pub verified: bool,
    /// Total known subscriber count.
    pub subscriber_count: u64,
    /// Whether notifications are locally muted.
    pub muted: bool,
    /// Whether the local account follows this channel.
    pub subscribed: bool,
    /// Number of unread posts locally.
    pub unread_count: u32,
    /// Account ID of the channel creator.
    pub creator_account: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Explicit role assignments by account ID.
    pub roles: BTreeMap<String, ChannelRole>,
}

/// Single broadcast post inside a [`Channel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPost {
    /// Unique post identifier.
    pub id: String,
    /// Owning channel identifier.
    pub channel_id: String,
    /// Author account identifier (always an Owner or Admin).
    pub author_account: String,
    /// Post headline.
    pub title: String,
    /// Post body text.
    pub body: String,
    /// Publish timestamp in Unix milliseconds.
    pub published_at_ms: u64,
    /// Local or aggregated view counter.
    pub view_count: u64,
    /// Reactions mapped from emoji to the set of reacting account IDs.
    pub reactions: BTreeMap<String, BTreeSet<String>>,
    /// Whether this post is the newest entry in its channel feed.
    pub is_latest: bool,
}

/// In-memory deterministic manager for broadcast channels and posts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChannelManager {
    channels: BTreeMap<String, Channel>,
    posts: BTreeMap<String, Vec<ChannelPost>>,
    handle_index: BTreeMap<String, String>,
}

/// Validate a channel handle slug (3–32 chars, `[a-z0-9_-]`, starts/ends alnum,
/// no consecutive `-` or `_`). Leading `@` is stripped if present.
pub fn validate_channel_handle(raw: &str) -> Result<String, ChannelError> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let len = trimmed.len();
    if !(MIN_CHANNEL_HANDLE_LEN..=MAX_CHANNEL_HANDLE_LEN).contains(&len) {
        return Err(ChannelError::InvalidHandle(raw.to_string()));
    }
    let bytes = trimmed.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[len - 1]) {
        return Err(ChannelError::InvalidHandle(raw.to_string()));
    }
    let mut prev_sep = false;
    for &b in bytes {
        if is_alnum(b) {
            prev_sep = false;
        } else if b == b'-' || b == b'_' {
            if prev_sep {
                return Err(ChannelError::InvalidHandle(raw.to_string()));
            }
            prev_sep = true;
        } else {
            return Err(ChannelError::InvalidHandle(raw.to_string()));
        }
    }
    Ok(trimmed.to_string())
}

impl ChannelManager {
    /// Construct a new empty channel manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new broadcast channel, validating its handle and assigning `creator` as Owner.
    pub fn create_channel(
        &mut self,
        id: impl Into<String>,
        handle: &str,
        title: impl Into<String>,
        description: impl Into<String>,
        creator: impl Into<String>,
        created_at_ms: u64,
    ) -> Result<Channel, ChannelError> {
        let id = id.into();
        let creator = creator.into();
        let slug = validate_channel_handle(handle)?;
        if self.channels.contains_key(&id) {
            return Err(ChannelError::AlreadyExists(id));
        }
        if self.handle_index.contains_key(&slug) {
            return Err(ChannelError::AlreadyExists(format!("@{slug}")));
        }
        let mut roles = BTreeMap::new();
        roles.insert(creator.clone(), ChannelRole::Owner);
        let channel = Channel {
            id: id.clone(),
            handle: slug.clone(),
            title: title.into(),
            description: description.into(),
            verified: false,
            subscriber_count: 1,
            muted: false,
            subscribed: true,
            unread_count: 0,
            creator_account: creator,
            created_at_ms,
            roles,
        };
        self.handle_index.insert(slug, id.clone());
        self.channels.insert(id.clone(), channel.clone());
        self.posts.entry(id).or_default();
        Ok(channel)
    }

    /// Fetch a channel by ID.
    #[must_use]
    pub fn get_channel(&self, channel_id: &str) -> Option<&Channel> {
        self.channels.get(channel_id)
    }

    /// List all known channels ordered by creation timestamp descending.
    #[must_use]
    pub fn list_channels(&self) -> Vec<&Channel> {
        let mut out: Vec<&Channel> = self.channels.values().collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Subscribe an account to a channel.
    pub fn subscribe(
        &mut self,
        channel_id: &str,
        account_id: &str,
    ) -> Result<&Channel, ChannelError> {
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        if !channel.roles.contains_key(account_id) {
            channel
                .roles
                .insert(account_id.to_string(), ChannelRole::Subscriber);
            channel.subscriber_count = channel.subscriber_count.saturating_add(1);
        }
        channel.subscribed = true;
        Ok(channel)
    }

    /// Unsubscribe an account from a channel (owners cannot unsubscribe without transfer).
    pub fn unsubscribe(
        &mut self,
        channel_id: &str,
        account_id: &str,
    ) -> Result<&Channel, ChannelError> {
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        if channel.roles.get(account_id) == Some(&ChannelRole::Owner) {
            return Err(ChannelError::PermissionDenied(
                "owner cannot unsubscribe from owned channel".to_string(),
            ));
        }
        if channel.roles.remove(account_id).is_some() {
            channel.subscriber_count = channel.subscriber_count.saturating_sub(1);
        }
        channel.subscribed = false;
        Ok(channel)
    }

    /// Toggle local notification muting for a channel.
    pub fn set_muted(&mut self, channel_id: &str, muted: bool) -> Result<bool, ChannelError> {
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        channel.muted = muted;
        Ok(channel.muted)
    }

    /// Assign a role to `target` in `channel_id` (requires Owner or Admin actor).
    pub fn assign_role(
        &mut self,
        channel_id: &str,
        actor: &str,
        target: &str,
        new_role: ChannelRole,
    ) -> Result<ChannelRole, ChannelError> {
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        let actor_role =
            channel.roles.get(actor).copied().ok_or_else(|| {
                ChannelError::PermissionDenied("actor is not a member".to_string())
            })?;
        if !actor_role.can_manage_roles() {
            return Err(ChannelError::PermissionDenied(
                "only owner or admin may assign channel roles".to_string(),
            ));
        }
        if channel.roles.get(target) == Some(&ChannelRole::Owner) {
            return Err(ChannelError::PermissionDenied(
                "cannot change owner role directly".to_string(),
            ));
        }
        if new_role == ChannelRole::Owner && actor_role != ChannelRole::Owner {
            return Err(ChannelError::PermissionDenied(
                "only owner may transfer ownership".to_string(),
            ));
        }
        if !channel.roles.contains_key(target) {
            channel.subscriber_count = channel.subscriber_count.saturating_add(1);
        }
        channel.roles.insert(target.to_string(), new_role);
        Ok(new_role)
    }

    /// Publish a post to `channel_id` — strictly enforced for Owner and Admin roles.
    pub fn publish_post(
        &mut self,
        channel_id: &str,
        post_id: impl Into<String>,
        author: &str,
        title: impl Into<String>,
        body: impl Into<String>,
        published_at_ms: u64,
    ) -> Result<ChannelPost, ChannelError> {
        let title = title.into();
        let body = body.into();
        if title.trim().is_empty() && body.trim().is_empty() {
            return Err(ChannelError::InvalidPost(
                "post title and body cannot both be empty".to_string(),
            ));
        }
        if body.chars().count() > MAX_CHANNEL_POST_BODY_CHARS {
            return Err(ChannelError::InvalidPost(format!(
                "body exceeds {MAX_CHANNEL_POST_BODY_CHARS} characters"
            )));
        }
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        let role = channel
            .roles
            .get(author)
            .copied()
            .unwrap_or(ChannelRole::Subscriber);
        if !role.can_publish() {
            return Err(ChannelError::PermissionDenied(
                "only channel owner or admin may publish posts".to_string(),
            ));
        }

        let feed = self.posts.entry(channel_id.to_string()).or_default();
        for existing in feed.iter_mut() {
            existing.is_latest = false;
        }
        let post = ChannelPost {
            id: post_id.into(),
            channel_id: channel_id.to_string(),
            author_account: author.to_string(),
            title,
            body,
            published_at_ms,
            view_count: 1,
            reactions: BTreeMap::new(),
            is_latest: true,
        };
        feed.push(post.clone());
        Ok(post)
    }

    /// Toggle an emoji reaction on a post for `account_id`. Returns `true` if now active.
    pub fn toggle_reaction(
        &mut self,
        channel_id: &str,
        post_id: &str,
        emoji: &str,
        account_id: &str,
    ) -> Result<bool, ChannelError> {
        let feed = self
            .posts
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        let post = feed
            .iter_mut()
            .find(|p| p.id == post_id)
            .ok_or_else(|| ChannelError::PostNotFound(post_id.to_string()))?;
        if !post.reactions.contains_key(emoji) && post.reactions.len() >= MAX_CHANNEL_POST_REACTIONS
        {
            return Err(ChannelError::ReactionLimitReached);
        }
        let set = post.reactions.entry(emoji.to_string()).or_default();
        let added = if set.contains(account_id) {
            set.remove(account_id);
            false
        } else {
            set.insert(account_id.to_string());
            true
        };
        if set.is_empty() {
            post.reactions.remove(emoji);
        }
        Ok(added)
    }

    /// Increment the local view count of a post and return the updated total.
    pub fn increment_view(&mut self, channel_id: &str, post_id: &str) -> Result<u64, ChannelError> {
        let feed = self
            .posts
            .get_mut(channel_id)
            .ok_or_else(|| ChannelError::NotFound(channel_id.to_string()))?;
        let post = feed
            .iter_mut()
            .find(|p| p.id == post_id)
            .ok_or_else(|| ChannelError::PostNotFound(post_id.to_string()))?;
        post.view_count = post.view_count.saturating_add(1);
        Ok(post.view_count)
    }

    /// List posts belonging to `channel_id` ordered chronologically.
    #[must_use]
    pub fn posts_for(&self, channel_id: &str) -> &[ChannelPost] {
        self.posts.get(channel_id).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_slug_validation_rules() {
        assert_eq!(
            validate_channel_handle("@eng-updates").unwrap(),
            "eng-updates"
        );
        assert_eq!(
            validate_channel_handle("release_notes_2").unwrap(),
            "release_notes_2"
        );
        assert!(validate_channel_handle("ab").is_err());
        assert!(validate_channel_handle("-leading").is_err());
        assert!(validate_channel_handle("trailing-").is_err());
        assert!(validate_channel_handle("bad--slug").is_err());
        assert!(validate_channel_handle("BadCaps").is_err());
        assert!(validate_channel_handle("has space").is_err());
        assert!(validate_channel_handle(&"a".repeat(33)).is_err());
    }

    #[test]
    fn channel_lifecycle_rbac_and_reactions() {
        let mut mgr = ChannelManager::new();
        let ch = mgr
            .create_channel(
                "ch-eng",
                "@eng-updates",
                "Engineering Updates",
                "Release advisories and architecture notes.",
                "owner-1",
                1_000,
            )
            .expect("create channel");
        assert_eq!(ch.handle, "eng-updates");
        assert_eq!(ch.subscriber_count, 1);

        // Subscriber cannot publish.
        mgr.subscribe("ch-eng", "sub-1").expect("subscribe");
        assert_eq!(mgr.get_channel("ch-eng").unwrap().subscriber_count, 2);
        let denied = mgr.publish_post("ch-eng", "p1", "sub-1", "Nope", "Blocked", 1_100);
        assert!(matches!(denied, Err(ChannelError::PermissionDenied(_))));

        // Promote subscriber to admin -> publish succeeds.
        mgr.assign_role("ch-eng", "owner-1", "sub-1", ChannelRole::Admin)
            .expect("promote admin");
        let p1 = mgr
            .publish_post(
                "ch-eng",
                "p1",
                "sub-1",
                "v2.4 Live",
                "Streaming audio shipped.",
                1_200,
            )
            .expect("admin publish");
        assert!(p1.is_latest);
        let p2 = mgr
            .publish_post(
                "ch-eng",
                "p2",
                "owner-1",
                "v4.2 Rollout",
                "PQ ratcheting live.",
                1_300,
            )
            .expect("owner publish");
        assert!(p2.is_latest);
        assert!(!mgr.posts_for("ch-eng")[0].is_latest);

        // Reactions toggle cleanly and views increment.
        assert!(
            mgr.toggle_reaction("ch-eng", "p2", "lock", "sub-1")
                .unwrap()
        );
        assert_eq!(mgr.posts_for("ch-eng")[1].reactions["lock"].len(), 1);
        assert!(
            !mgr.toggle_reaction("ch-eng", "p2", "lock", "sub-1")
                .unwrap()
        );
        assert!(mgr.posts_for("ch-eng")[1].reactions.is_empty());
        assert_eq!(mgr.increment_view("ch-eng", "p2").unwrap(), 2);

        // Mute and unsubscribe.
        assert!(mgr.set_muted("ch-eng", true).unwrap());
        assert!(mgr.get_channel("ch-eng").unwrap().muted);
        assert!(mgr.unsubscribe("ch-eng", "owner-1").is_err());
        mgr.unsubscribe("ch-eng", "sub-1").expect("unsubscribe");
        assert_eq!(mgr.get_channel("ch-eng").unwrap().subscriber_count, 1);
    }
}
