//! Communities engine: grouped rooms, announcement channels, and RBAC roles.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by [`CommunityManager`] operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CommunityError {
    /// Community with the given identifier already exists.
    #[error("community already exists: {0}")]
    AlreadyExists(String),
    /// Referenced community does not exist.
    #[error("community not found: {0}")]
    NotFound(String),
    /// Referenced room already exists inside the community.
    #[error("room already exists in community: {0}")]
    RoomAlreadyExists(String),
    /// Referenced room does not exist inside the community.
    #[error("room not found in community: {0}")]
    RoomNotFound(String),
    /// Actor lacks sufficient role privilege.
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// Invalid community or room name.
    #[error("invalid name: {0}")]
    InvalidName(String),
}

/// Role hierarchy inside a [`Community`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunityRole {
    /// Regular member participating in rooms.
    Member,
    /// Moderator who can manage messages and room hygiene.
    Moderator,
    /// Administrator who can manage rooms, announcement channels, and lower roles.
    Admin,
    /// Community owner with full administrative authority.
    Owner,
}

impl CommunityRole {
    /// Return numeric rank for RBAC hierarchy comparisons.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Member => 0,
            Self::Moderator => 1,
            Self::Admin => 2,
            Self::Owner => 3,
        }
    }

    /// Return `true` if this role may add/remove rooms or set announcement channels.
    #[must_use]
    pub const fn can_manage_rooms(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    /// Return `true` if this role may promote or demote members.
    #[must_use]
    pub const fn can_manage_roles(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Reference to a room or announcement feed grouped under a [`Community`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityRoomRef {
    /// Unique room identifier within the community.
    pub room_id: String,
    /// Display slug (e.g. `general`, `rust-engine`).
    pub name: String,
    /// Short room topic summary.
    pub description: String,
    /// Whether this room is the read-only announcements feed.
    pub is_announcement: bool,
    /// Unread message count badge.
    pub unread_count: u32,
    /// Total room member count.
    pub member_count: u32,
    /// Recently active participant count.
    pub active_count: u32,
    /// Whether end-to-end encryption (MLS) is enabled for this room.
    pub encrypted: bool,
}

/// A top-level community grouping rooms, announcements, and members with roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Community {
    /// Unique community identifier.
    pub id: String,
    /// Community display title.
    pub name: String,
    /// Community description.
    pub description: String,
    /// Account ID of the owner.
    pub owner_account: String,
    /// Optional linked broadcast channel ID used for official announcements.
    pub announcement_channel_id: Option<String>,
    /// Ordered list of rooms inside this community.
    pub rooms: Vec<CommunityRoomRef>,
    /// Member account IDs mapped to their assigned [`CommunityRole`].
    pub members: BTreeMap<String, CommunityRole>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

impl Community {
    /// Return total member count derived from the role map.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }
}

/// Deterministic in-memory manager for communities, rooms, and RBAC roles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommunityManager {
    communities: BTreeMap<String, Community>,
}

impl CommunityManager {
    /// Create a new empty community manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a community with `owner` assigned [`CommunityRole::Owner`].
    pub fn create_community(
        &mut self,
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        owner: impl Into<String>,
        created_at_ms: u64,
    ) -> Result<Community, CommunityError> {
        let id = id.into();
        let name = name.into();
        let owner = owner.into();
        if name.trim().is_empty() {
            return Err(CommunityError::InvalidName(
                "community name cannot be empty".to_string(),
            ));
        }
        if self.communities.contains_key(&id) {
            return Err(CommunityError::AlreadyExists(id));
        }
        let mut members = BTreeMap::new();
        members.insert(owner.clone(), CommunityRole::Owner);
        let community = Community {
            id: id.clone(),
            name,
            description: description.into(),
            owner_account: owner,
            announcement_channel_id: None,
            rooms: Vec::new(),
            members,
            created_at_ms,
        };
        self.communities.insert(id, community.clone());
        Ok(community)
    }

    /// Look up a community by ID.
    #[must_use]
    pub fn get_community(&self, community_id: &str) -> Option<&Community> {
        self.communities.get(community_id)
    }

    /// List all communities ordered by creation timestamp descending.
    #[must_use]
    pub fn list_communities(&self) -> Vec<&Community> {
        let mut out: Vec<&Community> = self.communities.values().collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Add a room reference to a community (Owner or Admin only).
    pub fn add_room(
        &mut self,
        community_id: &str,
        actor: &str,
        room: CommunityRoomRef,
    ) -> Result<(), CommunityError> {
        if room.name.trim().is_empty() {
            return Err(CommunityError::InvalidName(
                "room name cannot be empty".to_string(),
            ));
        }
        let community = self
            .communities
            .get_mut(community_id)
            .ok_or_else(|| CommunityError::NotFound(community_id.to_string()))?;
        let actor_role = community.members.get(actor).copied().ok_or_else(|| {
            CommunityError::PermissionDenied("actor is not a community member".to_string())
        })?;
        if !actor_role.can_manage_rooms() {
            return Err(CommunityError::PermissionDenied(
                "only owner or admin may add rooms".to_string(),
            ));
        }
        if community.rooms.iter().any(|r| r.room_id == room.room_id) {
            return Err(CommunityError::RoomAlreadyExists(room.room_id));
        }
        community.rooms.push(room);
        Ok(())
    }

    /// Remove a room reference from a community (Owner or Admin only).
    pub fn remove_room(
        &mut self,
        community_id: &str,
        actor: &str,
        room_id: &str,
    ) -> Result<CommunityRoomRef, CommunityError> {
        let community = self
            .communities
            .get_mut(community_id)
            .ok_or_else(|| CommunityError::NotFound(community_id.to_string()))?;
        let actor_role = community.members.get(actor).copied().ok_or_else(|| {
            CommunityError::PermissionDenied("actor is not a community member".to_string())
        })?;
        if !actor_role.can_manage_rooms() {
            return Err(CommunityError::PermissionDenied(
                "only owner or admin may remove rooms".to_string(),
            ));
        }
        let pos = community
            .rooms
            .iter()
            .position(|r| r.room_id == room_id)
            .ok_or_else(|| CommunityError::RoomNotFound(room_id.to_string()))?;
        Ok(community.rooms.remove(pos))
    }

    /// Link or replace the official announcement broadcast channel (Owner or Admin only).
    pub fn set_announcement_channel(
        &mut self,
        community_id: &str,
        actor: &str,
        channel_id: Option<String>,
    ) -> Result<(), CommunityError> {
        let community = self
            .communities
            .get_mut(community_id)
            .ok_or_else(|| CommunityError::NotFound(community_id.to_string()))?;
        let actor_role = community.members.get(actor).copied().ok_or_else(|| {
            CommunityError::PermissionDenied("actor is not a community member".to_string())
        })?;
        if !actor_role.can_manage_rooms() {
            return Err(CommunityError::PermissionDenied(
                "only owner or admin may link announcement channels".to_string(),
            ));
        }
        community.announcement_channel_id = channel_id;
        Ok(())
    }

    /// Add a member to the community with the default [`CommunityRole::Member`] role.
    pub fn join_member(
        &mut self,
        community_id: &str,
        account_id: impl Into<String>,
    ) -> Result<CommunityRole, CommunityError> {
        let community = self
            .communities
            .get_mut(community_id)
            .ok_or_else(|| CommunityError::NotFound(community_id.to_string()))?;
        let entry = community
            .members
            .entry(account_id.into())
            .or_insert(CommunityRole::Member);
        Ok(*entry)
    }

    /// Assign or demote a member's role with strict RBAC rank checks.
    ///
    /// - Only Owner and Admin may assign roles.
    /// - Nobody may assign Owner directly or modify the existing Owner.
    /// - An Admin cannot modify another Admin or promote someone to Admin.
    pub fn assign_role(
        &mut self,
        community_id: &str,
        actor: &str,
        target: &str,
        new_role: CommunityRole,
    ) -> Result<CommunityRole, CommunityError> {
        let community = self
            .communities
            .get_mut(community_id)
            .ok_or_else(|| CommunityError::NotFound(community_id.to_string()))?;
        let actor_role = community.members.get(actor).copied().ok_or_else(|| {
            CommunityError::PermissionDenied("actor is not a community member".to_string())
        })?;
        if !actor_role.can_manage_roles() {
            return Err(CommunityError::PermissionDenied(
                "only owner or admin may change roles".to_string(),
            ));
        }
        if new_role == CommunityRole::Owner {
            return Err(CommunityError::PermissionDenied(
                "cannot assign owner role via assign_role".to_string(),
            ));
        }
        let target_current = community
            .members
            .get(target)
            .copied()
            .unwrap_or(CommunityRole::Member);
        if target_current == CommunityRole::Owner {
            return Err(CommunityError::PermissionDenied(
                "cannot demote or alter the community owner".to_string(),
            ));
        }
        if actor_role != CommunityRole::Owner
            && (target_current.rank() >= actor_role.rank() || new_role.rank() >= actor_role.rank())
        {
            return Err(CommunityError::PermissionDenied(
                "admins may only assign roles below their own rank".to_string(),
            ));
        }
        community.members.insert(target.to_string(), new_role);
        Ok(new_role)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_room(id: &str, name: &str) -> CommunityRoomRef {
        CommunityRoomRef {
            room_id: id.to_string(),
            name: name.to_string(),
            description: format!("{name} discussion"),
            is_announcement: false,
            unread_count: 0,
            member_count: 10,
            active_count: 2,
            encrypted: true,
        }
    }

    #[test]
    fn community_rooms_and_rbac_enforcement() {
        let mut mgr = CommunityManager::new();
        let com = mgr
            .create_community(
                "com-os",
                "Stentor Open Source",
                "Core protocol",
                "elena",
                2_000,
            )
            .expect("create community");
        assert_eq!(com.member_count(), 1);

        mgr.join_member("com-os", "aris").unwrap();
        mgr.join_member("com-os", "sofia").unwrap();
        mgr.join_member("com-os", "devon").unwrap();

        // Member cannot add rooms.
        assert!(matches!(
            mgr.add_room("com-os", "devon", sample_room("r1", "general")),
            Err(CommunityError::PermissionDenied(_))
        ));

        // Owner promotes Aris to Admin; Admin promotes Sofia to Moderator.
        mgr.assign_role("com-os", "elena", "aris", CommunityRole::Admin)
            .unwrap();
        mgr.assign_role("com-os", "aris", "sofia", CommunityRole::Moderator)
            .unwrap();

        // Admin cannot promote Devon to Admin or demote Owner.
        assert!(matches!(
            mgr.assign_role("com-os", "aris", "devon", CommunityRole::Admin),
            Err(CommunityError::PermissionDenied(_))
        ));
        assert!(matches!(
            mgr.assign_role("com-os", "aris", "elena", CommunityRole::Member),
            Err(CommunityError::PermissionDenied(_))
        ));

        // Admin adds room and links announcement channel.
        mgr.add_room("com-os", "aris", sample_room("r1", "general"))
            .unwrap();
        mgr.add_room("com-os", "aris", sample_room("r2", "rust-engine"))
            .unwrap();
        mgr.set_announcement_channel("com-os", "aris", Some("ch-eng".into()))
            .unwrap();
        assert_eq!(mgr.get_community("com-os").unwrap().rooms.len(), 2);
        assert_eq!(
            mgr.get_community("com-os")
                .unwrap()
                .announcement_channel_id
                .as_deref(),
            Some("ch-eng")
        );

        // Removing a room returns it and updates count.
        let removed = mgr.remove_room("com-os", "elena", "r2").unwrap();
        assert_eq!(removed.room_id, "r2");
        assert_eq!(mgr.get_community("com-os").unwrap().rooms.len(), 1);
    }
}
