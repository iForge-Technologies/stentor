/**
 * `@stentor/web/communities` — Community types and RBAC helpers.
 */

export type CommunityRole = "member" | "moderator" | "admin" | "owner";

export interface CommunityRoomRef {
  roomId: string;
  name: string;
  description: string;
  isAnnouncement: boolean;
  unreadCount: number;
  memberCount: number;
  activeCount: number;
  encrypted: boolean;
}

export interface CommunityRecord {
  id: string;
  name: string;
  description: string;
  ownerAccount: string;
  announcementChannelId?: string | null;
  rooms: CommunityRoomRef[];
  members: Record<string, CommunityRole>;
  createdAtMs: number;
}

const ROLE_RANK: Record<CommunityRole, number> = {
  member: 0,
  moderator: 1,
  admin: 2,
  owner: 3,
};

/** Return `true` if `role` may add or remove community rooms. */
export function communityRoleCanManageRooms(role: CommunityRole): boolean {
  return role === "owner" || role === "admin";
}

/** Evaluate RBAC rule for changing `targetCurrentRole` to `newRole`. */
export function communityCanAssignRole(
  actorRole: CommunityRole,
  targetCurrentRole: CommunityRole,
  newRole: CommunityRole
): boolean {
  if (actorRole !== "owner" && actorRole !== "admin") return false;
  if (newRole === "owner" || targetCurrentRole === "owner") return false;
  if (
    actorRole !== "owner" &&
    (ROLE_RANK[targetCurrentRole] >= ROLE_RANK[actorRole] ||
      ROLE_RANK[newRole] >= ROLE_RANK[actorRole])
  ) {
    return false;
  }
  return true;
}
