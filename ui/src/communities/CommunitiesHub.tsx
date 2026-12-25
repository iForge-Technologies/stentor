/**
 * `<CommunitiesHub>` — Communities workspace matching the Phase 11 Nano Banana
 * reference mockup: expandable sidebar tree, community header card, Announcements
 * banner, 2×2 encrypted Rooms grid, Members & Roles panel, and floating bottom pill bar.
 */
import { useMemo, useState } from "react";
import {
  IconArrowLeft,
  IconBell,
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconCommunities,
  IconHash,
  IconLock,
  IconMegaphone,
  IconPlus,
  IconPlusSquare,
  IconSearch,
  IconSettings,
  IconShare,
  IconShield,
  IconSliders,
  StentorBrandMark,
} from "../icons";
import { formatMessage, useI18n } from "../i18n";
import {
  Avatar,
  Button,
  EmptyState,
  Input,
  Modal,
  SearchPill,
  ToggleSwitch,
} from "../primitives";
import type { UiCommunity, UiCommunityRole, UiCommunityRoom } from "../types";

export interface CommunitiesHubProps {
  communities: UiCommunity[];
  onAddRoom: (
    communityId: string,
    input: { name: string; description: string; encrypted: boolean }
  ) => void;
  onAssignRole?: (
    communityId: string,
    memberAccountId: string,
    nextRole: UiCommunityRole
  ) => void;
  onSelectRoom?: (community: UiCommunity, room: UiCommunityRoom) => void;
  onCopyInvite?: (community: UiCommunity) => void;
}

const NEXT_ROLE: Record<UiCommunityRole, UiCommunityRole> = {
  owner: "owner",
  admin: "moderator",
  moderator: "member",
  member: "moderator",
};

export function CommunitiesHub({
  communities,
  onAddRoom,
  onAssignRole,
  onSelectRoom,
  onCopyInvite,
}: CommunitiesHubProps) {
  const { t } = useI18n();
  const [selectedId, setSelectedId] = useState<string>(communities[0]?.id ?? "");
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>(() =>
    communities[0] ? { [communities[0].id]: true } : {}
  );
  const [mobileDetail, setMobileDetail] = useState(false);
  const [query, setQuery] = useState("");
  const [copiedInvite, setCopiedInvite] = useState(false);

  const [addRoomOpen, setAddRoomOpen] = useState(false);
  const [roomName, setRoomName] = useState("");
  const [roomDesc, setRoomDesc] = useState("");
  const [roomEncrypted, setRoomEncrypted] = useState(true);

  const roleLabel = (role: UiCommunityRole): string => {
    switch (role) {
      case "owner":
        return t.communities.roleOwner;
      case "admin":
        return t.communities.roleAdmin;
      case "moderator":
        return t.communities.roleModerator;
      case "member":
      default:
        return t.communities.roleMember;
    }
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return communities;
    return communities.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.rooms.some((r) => r.name.toLowerCase().includes(q))
    );
  }, [communities, query]);

  const activeCommunity =
    communities.find((c) => c.id === selectedId) ?? communities[0] ?? null;

  const canManage =
    activeCommunity?.myRole === "owner" || activeCommunity?.myRole === "admin";

  const handleInvite = (community: UiCommunity) => {
    const url = `${window.location.origin}/join/${community.id}`;
    void navigator.clipboard?.writeText(url).catch(() => undefined);
    setCopiedInvite(true);
    onCopyInvite?.(community);
    window.setTimeout(() => setCopiedInvite(false), 1800);
  };

  const submitRoom = () => {
    if (!activeCommunity) return;
    const slug = roomName
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    if (!slug) return;
    onAddRoom(activeCommunity.id, {
      name: slug,
      description: roomDesc.trim() || `${slug} discussion`,
      encrypted: roomEncrypted,
    });
    setRoomName("");
    setRoomDesc("");
    setRoomEncrypted(true);
    setAddRoomOpen(false);
  };

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div
      className="stcm-hub"
      data-mobile-detail={mobileDetail ? "true" : "false"}
    >
      {/* Left Expandable Communities Tree Sidebar */}
      <aside className="stcm-sidebar" aria-label={t.nav.communities}>
        <div className="stcm-sidebar-search">
          <SearchPill
            value={query}
            onChange={setQuery}
            placeholder={t.communities.searchPlaceholder}
            ariaLabel={t.communities.searchPlaceholder}
          />
        </div>

        <div className="stcm-tree-scroll" role="tree" aria-label={t.nav.communities}>
          {filtered.map((com) => {
            const isSelected = activeCommunity?.id === com.id;
            const isExpanded = Boolean(expandedIds[com.id]);
            return (
              <div key={com.id} className="stcm-tree-group" role="treeitem" aria-expanded={isExpanded}>
                <button
                  type="button"
                  aria-current={isSelected ? "true" : undefined}
                  className={`stcm-tree-root${isSelected ? " is-active" : ""}`}
                  onClick={() => {
                    setSelectedId(com.id);
                    setExpandedIds((prev) => ({
                      ...prev,
                      [com.id]: isSelected ? !prev[com.id] : true,
                    }));
                    setMobileDetail(true);
                  }}
                >
                  <span className="stcm-tree-emblem" aria-hidden="true">
                    {isSelected ? (
                      <StentorBrandMark size={18} />
                    ) : (
                      <IconCommunities size={16} />
                    )}
                  </span>
                  <span className="stcm-tree-name st-truncate">{com.name}</span>
                  <span
                    className="stcm-tree-chevron"
                    aria-hidden="true"
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleExpand(com.id);
                    }}
                  >
                    {isExpanded ? (
                      <IconChevronDown size={15} />
                    ) : (
                      <IconChevronRight size={15} />
                    )}
                  </span>
                </button>

                {isExpanded && (
                  <div className="stcm-tree-children" role="group">
                    {com.announcementChannelName && (
                      <button
                        type="button"
                        className="stcm-tree-child"
                        onClick={() => {
                          setSelectedId(com.id);
                          setMobileDetail(true);
                        }}
                      >
                        <IconMegaphone size={14} className="stcm-tree-child-icon" />
                        <span className="st-truncate">{com.announcementChannelName}</span>
                        {(com.announcementUnreadCount ?? 0) > 0 && (
                          <span className="stcm-dot" aria-hidden="true" />
                        )}
                      </button>
                    )}
                    {com.rooms.map((room) => (
                      <button
                        key={room.id}
                        type="button"
                        className="stcm-tree-child"
                        onClick={() => {
                          setSelectedId(com.id);
                          setMobileDetail(true);
                          onSelectRoom?.(com, room);
                        }}
                      >
                        <IconHash size={14} className="stcm-tree-child-icon" />
                        <span className="st-truncate">{room.name}</span>
                        {room.unreadCount > 0 && (
                          <span className="stcm-tree-unread st-tabular">
                            {room.unreadCount}
                          </span>
                        )}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </aside>

      {/* Main Community Detail Canvas */}
      <main className="stcm-main">
        {activeCommunity ? (
          <>
            <div className="stcm-content-scroll">
              <div className="stcm-content-wrap">
                {/* Community Header Card */}
                <header className="stcm-header-card">
                  <div className="stcm-header-left">
                    <Button
                      variant="icon"
                      size="sm"
                      className="stcm-back-btn"
                      aria-label={t.communities.backToCommunities}
                      onClick={() => setMobileDetail(false)}
                    >
                      <IconArrowLeft size={16} />
                    </Button>
                    <span className="stcm-hero-emblem" aria-hidden="true">
                      <StentorBrandMark size={38} />
                    </span>
                    <div className="stcm-hero-copy">
                      <h1 className="stcm-hero-title">{activeCommunity.name}</h1>
                      <p className="stcm-hero-desc">{activeCommunity.description}</p>
                      <div className="stcm-hero-badges">
                        <span className="stcm-meta-badge st-tabular">
                          <IconShield size={13} />
                          <span>
                            {formatMessage(t.communities.membersCount, {
                              count: activeCommunity.memberCount,
                            })}
                          </span>
                        </span>
                        <span className="stcm-role-pill stcm-role-pill--admin">
                          {roleLabel(activeCommunity.myRole)}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="stcm-header-actions">
                    {canManage && (
                      <Button
                        variant="primary"
                        size="md"
                        onClick={() => setAddRoomOpen(true)}
                      >
                        <IconPlus size={15} />
                        <span>{t.communities.addRoom}</span>
                      </Button>
                    )}
                    <Button
                      variant="secondary"
                      size="md"
                      onClick={() => handleInvite(activeCommunity)}
                    >
                      {copiedInvite ? <IconCheck size={15} /> : <IconShare size={15} />}
                      <span>
                        {copiedInvite
                          ? t.communities.inviteCopied
                          : t.communities.inviteLink}
                      </span>
                    </Button>
                  </div>
                </header>

                {/* Interior 2-column grid */}
                <div className="stcm-body-grid">
                  <div className="stcm-left-col">
                    {/* Announcements Section */}
                    <section className="stcm-section" aria-label={t.communities.announcements}>
                      <h2 className="stcm-section-title">{t.communities.announcements}</h2>
                      <div className="stcm-announce-card">
                        <span className="stcm-announce-icon" aria-hidden="true">
                          <IconMegaphone size={20} />
                        </span>
                        <div className="stcm-announce-copy">
                          <div className="stcm-room-title-row">
                            <strong>
                              {activeCommunity.announcementChannelName ??
                                t.communities.announcements}
                            </strong>
                            <IconLock
                              size={13}
                              className="stcm-lock-icon"
                              aria-label={t.communities.encryptedLabel}
                            />
                          </div>
                          <span>
                            {activeCommunity.announcementSubtitle ??
                              t.communities.announcementsSub}
                          </span>
                        </div>
                        <div className="stcm-announce-meta">
                          {(activeCommunity.announcementUnreadCount ?? 0) > 0 && (
                            <span className="stcm-new-pill st-tabular">
                              {formatMessage(t.communities.newBadge, {
                                count: activeCommunity.announcementUnreadCount ?? 0,
                              })}
                            </span>
                          )}
                          {activeCommunity.announcementLastLabel && (
                            <span className="stcm-time-muted st-tabular">
                              {activeCommunity.announcementLastLabel}
                            </span>
                          )}
                        </div>
                      </div>
                    </section>

                    {/* Rooms 2×2 Grid */}
                    <section className="stcm-section" aria-label={t.communities.rooms}>
                      <h2 className="stcm-section-title">{t.communities.rooms}</h2>
                      {activeCommunity.rooms.length === 0 ? (
                        <EmptyState
                          icon={<IconHash size={20} />}
                          title={t.communities.emptyRoomsTitle}
                          description={t.communities.emptyRoomsDesc}
                        />
                      ) : (
                        <div className="stcm-rooms-grid">
                          {activeCommunity.rooms.map((room) => (
                            <button
                              key={room.id}
                              type="button"
                              className="stcm-room-card"
                              onClick={() => onSelectRoom?.(activeCommunity, room)}
                            >
                              <div className="stcm-room-top">
                                <span className="stcm-room-title-row">
                                  <IconHash size={15} className="stcm-hash-icon" />
                                  <strong className="stcm-room-name">{room.name}</strong>
                                  {room.encrypted !== false && (
                                    <IconLock
                                      size={13}
                                      className="stcm-lock-icon"
                                      aria-label={t.communities.encryptedLabel}
                                    />
                                  )}
                                </span>
                                {room.unreadCount > 0 && (
                                  <span className="stcm-room-unread st-tabular">
                                    {room.unreadCount}
                                  </span>
                                )}
                              </div>
                              <p className="stcm-room-desc">{room.description}</p>
                              <span className="stcm-room-stats st-tabular">
                                {formatMessage(t.communities.membersCount, {
                                  count: room.memberCount,
                                })}
                                {room.activeCount
                                  ? ` · ${formatMessage(t.communities.activeCount, {
                                      count: room.activeCount,
                                    })}`
                                  : ""}
                              </span>
                            </button>
                          ))}
                        </div>
                      )}
                    </section>
                  </div>

                  {/* Right Column: Members & Roles Card */}
                  <aside
                    className="stcm-members-card"
                    aria-label={formatMessage(t.communities.membersAndRoles, {
                      count: activeCommunity.memberCount,
                    })}
                  >
                    <header className="stcm-members-head">
                      <h2 className="stcm-members-title st-tabular">
                        {formatMessage(t.communities.membersAndRoles, {
                          count: activeCommunity.memberCount,
                        })}
                      </h2>
                      <Button
                        variant="icon"
                        size="sm"
                        aria-label={t.communities.manageRoles}
                        onClick={() => setAddRoomOpen(true)}
                      >
                        <IconSettings size={15} />
                      </Button>
                    </header>

                    <div className="stcm-members-list">
                      {activeCommunity.members.map((member) => {
                        const editable =
                          canManage &&
                          onAssignRole &&
                          member.role !== "owner" &&
                          !(activeCommunity.myRole === "admin" && member.role === "admin");
                        return (
                          <div key={member.accountId} className="stcm-member-row">
                            <Avatar
                              name={member.displayName}
                              src={member.avatarUrl}
                              size="sm"
                            />
                            <span className="stcm-member-name st-truncate">
                              {member.displayName}
                            </span>
                            {editable ? (
                              <button
                                type="button"
                                className={`stcm-role-pill stcm-role-pill--${member.role} is-interactive`}
                                aria-label={`${member.displayName}: ${roleLabel(member.role)}`}
                                onClick={() =>
                                  onAssignRole(
                                    activeCommunity.id,
                                    member.accountId,
                                    NEXT_ROLE[member.role]
                                  )
                                }
                              >
                                {roleLabel(member.role)}
                              </button>
                            ) : (
                              <span
                                className={`stcm-role-pill stcm-role-pill--${member.role}`}
                              >
                                {roleLabel(member.role)}
                              </span>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </aside>
                </div>
              </div>
            </div>

            {/* Floating Liquid Glass Bottom Action Bar */}
            <div className="stcm-bottom-bar-wrap">
              <div className="stcm-bottom-bar" role="toolbar" aria-label={activeCommunity.name}>
                <button
                  type="button"
                  className="stcm-bar-btn"
                  aria-label={t.communities.bottomSearch}
                >
                  <IconSearch size={17} />
                </button>
                <button
                  type="button"
                  className="stcm-bar-btn"
                  aria-label={t.communities.bottomNewRoom}
                  onClick={() => canManage && setAddRoomOpen(true)}
                >
                  <IconPlusSquare size={17} />
                </button>
                <button
                  type="button"
                  className="stcm-bar-btn"
                  aria-label={t.communities.bottomNotifications}
                >
                  <IconBell size={17} />
                </button>
                <button
                  type="button"
                  className="stcm-bar-btn"
                  aria-label={t.communities.bottomPreferences}
                >
                  <IconSliders size={17} />
                </button>
                <button
                  type="button"
                  className="stcm-bar-btn"
                  aria-label={t.communities.bottomShare}
                  onClick={() => handleInvite(activeCommunity)}
                >
                  <IconShare size={17} />
                </button>
              </div>
            </div>
          </>
        ) : (
          <EmptyState
            icon={<IconCommunities size={24} />}
            title={t.communities.emptyRoomsTitle}
            description={t.communities.emptyRoomsDesc}
          />
        )}
      </main>

      <Modal
        open={addRoomOpen}
        onClose={() => setAddRoomOpen(false)}
        title={t.communities.addRoomModalTitle}
        subtitle={activeCommunity?.name}
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setAddRoomOpen(false)}>
              {t.communities.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!roomName.trim()}
              onClick={submitRoom}
            >
              {t.communities.createRoomSubmit}
            </Button>
          </>
        }
      >
        <div className="st-stack">
          <Input
            label={t.communities.roomNameLabel}
            placeholder="mobile-ios"
            leading={<IconHash size={14} />}
            value={roomName}
            onChange={(e) => setRoomName(e.target.value)}
          />
          <Input
            label={t.communities.roomDescLabel}
            placeholder="Protocol integration & design review"
            value={roomDesc}
            onChange={(e) => setRoomDesc(e.target.value)}
          />
          <ToggleSwitch
            checked={roomEncrypted}
            onChange={setRoomEncrypted}
            label={t.communities.roomEncryptedLabel}
          />
        </div>
      </Modal>
    </div>
  );
}
