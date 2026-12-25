/**
 * Thin Stentor Reference PWA shell composed strictly from `@stentor/ui`.
 *
 * Zero debug chrome: no `call: idle (new)` banner, no `primary tab` pill,
 * no `e·4` epoch stamps on bubbles, no empty black video boxes when idle.
 * Preserves Phase 6/7 Playwright compatibility contract via screen-reader-only
 * `[data-testid="call-status"]` + `window.__stentorCall` / `__stentorGroupCall`.
 */
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AuthGate,
  ChatHeader,
  ChatSidebar,
  ChatTimeline,
  DEFAULT_THEME,
  I18nProvider,
  MessageComposer,
  MobileBottomNav,
  STENTOR_THEMES,
  StentorProvider,
  StoriesViewer,
  WorkspaceRail,
  getNextThemeId,
  type AppSection,
  type AuthSubmitPayload,
  type StentorLocale,
  type StentorThemeId,
  type SyncStatus,
  type TimelineAction,
  type UiCallLink,
  type UiChannel,
  type UiChannelPost,
  type UiCommandItem,
  type UiCommunity,
  type UiConversation,
  type UiDevice,
  type UiGroupMember,
  type UiGroupPermissions,
  type UiMediaAttachment,
  type UiMessage,
  type UiPrivacySettings,
  type UiProfile,
  type UiRemoteVideoTile,
  type UiSession,
  type UiStory,
  type UiUploadProgress,
} from "@stentor/ui";
import { StentorCallSession, type CallUiState } from "@stentor/web/calls";
import {
  GroupCallClient,
  createWebCryptoSframeAdapter,
  type GroupCallState,
  type GroupCallStatsSummary,
  type GroupRoomRoster,
  type RemoteTrackInfo,
  type SframeTransformMode,
} from "@stentor/web/group_calls";
import {
  createSyntheticScreenTrack,
  hexToBytes,
  summarizeRtcStats,
  type RemoteTile,
} from "./callBridge";
import {
  DEFAULT_GROUP_PERMISSIONS,
  DEFAULT_PRIVACY,
  DEFAULT_PROFILE,
  INITIAL_CONTACTS,
  applyPollVote,
  createInitialCallHistory,
  createInitialConversations,
  createInitialMembers,
  createInitialMessages,
  createInitialScheduledCalls,
  createInitialStories,
  createInitialVaultItems,
  deriveSafetyNumber,
  searchLocalMessages,
  stripMarkdownPreview,
  toggleReactionLww,
} from "./messagingState";
import { mediaBridge } from "./mediaBridge";
import { storageBridge } from "./storageBridge";
import {
  createInitialCallLinks,
  createInitialChannelPosts,
  createInitialChannels,
  createInitialCommunities,
} from "./phase11State";

// Lazy-loaded secondary hubs, call stages, drawers & modals to keep initial entry lean.
const CallsHub = lazy(() =>
  import("@stentor/ui/calls/CallsHub").then((m) => ({ default: m.CallsHub }))
);
const ChannelsHub = lazy(() =>
  import("@stentor/ui/channels/ChannelsHub").then((m) => ({ default: m.ChannelsHub }))
);
const CommunitiesHub = lazy(() =>
  import("@stentor/ui/communities/CommunitiesHub").then((m) => ({ default: m.CommunitiesHub }))
);
const SettingsView = lazy(() =>
  import("@stentor/ui/overlays/SettingsView").then((m) => ({ default: m.SettingsView }))
);
const CallOverlay = lazy(() =>
  import("@stentor/ui/calls/CallOverlay").then((m) => ({ default: m.CallOverlay }))
);
const GroupCallGrid = lazy(() =>
  import("@stentor/ui/calls/GroupCallGrid").then((m) => ({ default: m.GroupCallGrid }))
);
const CommandPalette = lazy(() =>
  import("@stentor/ui/overlays/CommandPalette").then((m) => ({ default: m.CommandPalette }))
);
const GroupDrawer = lazy(() =>
  import("@stentor/ui/overlays/GroupDrawer").then((m) => ({ default: m.GroupDrawer }))
);
const LocalSearchPanel = lazy(() =>
  import("@stentor/ui/overlays/LocalSearchPanel").then((m) => ({ default: m.LocalSearchPanel }))
);
const ProfilePrivacyModal = lazy(() =>
  import("@stentor/ui/overlays/ProfilePrivacyModal").then((m) => ({
    default: m.ProfilePrivacyModal,
  }))
);
const NewChatModal = lazy(() =>
  import("@stentor/ui/overlays/NewChatModal").then((m) => ({ default: m.NewChatModal }))
);
const SafetyNumberModal = lazy(() =>
  import("@stentor/ui/auth/SafetyNumberModal").then((m) => ({ default: m.SafetyNumberModal }))
);
const RecoveryVaultModal = lazy(() =>
  import("@stentor/ui/auth/RecoveryVaultModal").then((m) => ({ default: m.RecoveryVaultModal }))
);
const EncryptedMediaViewer = lazy(() =>
  import("@stentor/ui/media/EncryptedMediaViewer").then((m) => ({
    default: m.EncryptedMediaViewer,
  }))
);

type DrawerMode = "none" | "search" | "group";

function StentorAppShell() {
  const [theme, setTheme] = useState<StentorThemeId>(DEFAULT_THEME);
  const [locale, setLocale] = useState<StentorLocale>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get("lang") === "ar" ? "ar" : "en";
  });
  const [reduceGlass, setReduceGlass] = useState(false);
  const [session, setSession] = useState<UiSession | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [syncStatus, setSyncStatus] = useState<SyncStatus>("synced");

  const [section, setSection] = useState<AppSection>("chats");
  const [mobileView, setMobileView] = useState<"list" | "chat">("list");
  const [drawerMode, setDrawerMode] = useState<DrawerMode>("none");

  const [conversations, setConversations] = useState<UiConversation[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messagesByConv, setMessagesByConv] = useState<Record<string, UiMessage[]>>({});
  const [membersByConv, setMembersByConv] = useState<Record<string, UiGroupMember[]>>({});
  const [permissions, setPermissions] = useState<UiGroupPermissions>(DEFAULT_GROUP_PERMISSIONS);
  const draftsRef = useRef<Record<string, string>>({});
  const [uploads, setUploads] = useState<UiUploadProgress[]>([]);
  const [replyTo, setReplyTo] = useState<UiMessage | null>(null);
  const [editing, setEditing] = useState<UiMessage | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [highlightedMsgId, setHighlightedMsgId] = useState<string | null>(null);

  const [stories, setStories] = useState<UiStory[]>([]);
  const [storyViewerIdx, setStoryViewerIdx] = useState<number | null>(null);
  const [channels, setChannels] = useState<UiChannel[]>(createInitialChannels);
  const [channelPosts, setChannelPosts] = useState<Record<string, UiChannelPost[]>>(createInitialChannelPosts);
  const [communities, setCommunities] = useState<UiCommunity[]>(createInitialCommunities);
  const [callLinks, setCallLinks] = useState<UiCallLink[]>(createInitialCallLinks);
  const [callHistory] = useState(createInitialCallHistory);
  const [scheduledCalls] = useState(createInitialScheduledCalls);
  const [vaultItems] = useState(createInitialVaultItems);
  const [devices, setDevices] = useState<UiDevice[]>([]);
  const [profile, setProfile] = useState<UiProfile>(DEFAULT_PROFILE);
  const [privacy, setPrivacy] = useState<UiPrivacySettings>(DEFAULT_PRIVACY);

  // Overlays & modals
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [newChatOpen, setNewChatOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [safetyOpen, setSafetyOpen] = useState(false);
  const [safetyVerified, setSafetyVerified] = useState(false);
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [viewerMedia, setViewerMedia] = useState<{
    attachment: UiMediaAttachment;
    src: string;
  } | null>(null);

  // 1:1 WebRTC call state (Phase 6)
  const [callState, setCallState] = useState<CallUiState>("idle");
  const [connState, setConnState] = useState<RTCPeerConnectionState>("new");
  const [muted, setMuted] = useState(false);
  const [cameraOff, setCameraOff] = useState(false);
  const [callError, setCallError] = useState<string | null>(null);

  const callSessionRef = useRef<StentorCallSession | null>(null);
  const iceQueueRef = useRef<RTCIceCandidateInit[]>([]);
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const remoteVideoRef = useRef<HTMLVideoElement | null>(null);
  const callLocalStreamRef = useRef<MediaStream | null>(null);
  const callRemoteStreamRef = useRef<MediaStream | null>(null);

  // Group SFU call state (Phase 7)
  const [groupRoomId, setGroupRoomId] = useState("infra-015");
  const [groupState, setGroupState] = useState<GroupCallState>("idle");
  const [groupMuted, setGroupMuted] = useState(false);
  const [groupCameraOff, setGroupCameraOff] = useState(false);
  const [screenSharing, setScreenSharing] = useState(false);
  const [groupSframeMode, setGroupSframeMode] = useState<SframeTransformMode>("unsupported");
  const [groupRoster, setGroupRoster] = useState<GroupRoomRoster | null>(null);
  const [groupLocalStream, setGroupLocalStream] = useState<MediaStream | null>(null);
  const [groupScreenStream, setGroupScreenStream] = useState<MediaStream | null>(null);
  const [remoteTiles, setRemoteTiles] = useState<RemoteTile[]>([]);
  const [pinnedTileKey, setPinnedTileKey] = useState<string | null>(null);

  const groupClientRef = useRef<GroupCallClient | null>(null);
  const meshPeersRef = useRef<Map<string, GroupCallClient>>(new Map());
  const meshIceQueuesRef = useRef<Map<string, RTCIceCandidateInit[]>>(new Map());
  const sharedScreenTrackRef = useRef<MediaStreamTrack | null>(null);
  const seqRef = useRef(20);

  const activeConversation = useMemo(
    () => conversations.find((c) => c.id === activeConvId) ?? null,
    [conversations, activeConvId]
  );
  const activeMessages = useMemo(
    () => (activeConvId ? (messagesByConv[activeConvId] ?? []) : []),
    [activeConvId, messagesByConv]
  );
  const activeMembers = useMemo(
    () => (activeConvId ? (membersByConv[activeConvId] ?? []) : []),
    [activeConvId, membersByConv]
  );
  const searchResults = useMemo(
    () => searchLocalMessages(searchQuery, conversations, messagesByConv),
    [searchQuery, conversations, messagesByConv]
  );
  const uiRemoteTiles: UiRemoteVideoTile[] = useMemo(
    () =>
      remoteTiles.map((t) => ({
        ...t,
        speaking: groupRoster?.activeSpeakerAccount === t.peerId,
        pinned: pinnedTileKey === t.key,
      })),
    [remoteTiles, groupRoster?.activeSpeakerAccount, pinnedTileKey]
  );

  const registerRemoteTile = useCallback((peerId: string, info: RemoteTrackInfo) => {
    if (info.track.kind !== "video") return;
    const key = `${peerId}:${info.id}`;
    setRemoteTiles((prev) => [
      ...prev.filter((t) => t.key !== key),
      {
        key,
        peerId,
        kind: info.kind,
        contentHint: info.contentHint,
        stream: info.stream,
        trackId: info.id,
      },
    ]);
  }, []);

  const removeRemoteTile = useCallback((peerId: string, trackId: string) => {
    const key = `${peerId}:${trackId}`;
    setRemoteTiles((prev) => prev.filter((t) => t.key !== key));
  }, []);

  const refreshGroupSframeBadge = useCallback(() => {
    const primaryMode = groupClientRef.current?.sframeMode ?? "unsupported";
    if (primaryMode !== "unsupported") {
      setGroupSframeMode(primaryMode);
      return;
    }
    for (const peer of meshPeersRef.current.values()) {
      if (peer.sframeMode !== "unsupported") {
        setGroupSframeMode(peer.sframeMode);
        return;
      }
    }
    setGroupSframeMode("unsupported");
  }, []);

  const ensureCallSession = useCallback(() => {
    if (callSessionRef.current) return callSessionRef.current;
    const cs = new StentorCallSession({
      onIceCandidate: (c) => iceQueueRef.current.push(c),
      onLocalStream: (s) => {
        callLocalStreamRef.current = s;
        if (localVideoRef.current) localVideoRef.current.srcObject = s;
      },
      onRemoteStream: (s) => {
        callRemoteStreamRef.current = s;
        if (remoteVideoRef.current) remoteVideoRef.current.srcObject = s;
      },
      onConnectionStateChange: (next) => setConnState(next),
      onUiStateChange: (next) => setCallState(next),
    });
    callSessionRef.current = cs;
    return cs;
  }, []);

  // Register SW, initialize off-main-thread OPFS storage worker, online/offline status, Cmd+K shortcut
  useEffect(() => {
    void mediaBridge.registerServiceWorker().catch(() => undefined);
    let cancelled = false;
    void storageBridge
      .init()
      .then(async () => {
        const savedDrafts = await storageBridge.get<Record<string, string>>("drafts");
        if (!cancelled && savedDrafts && typeof savedDrafts === "object") {
          draftsRef.current = { ...savedDrafts, ...draftsRef.current };
        }
      })
      .catch(() => undefined);
    const onOnline = () => setSyncStatus("synced");
    const onOffline = () => setSyncStatus("offline");
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((p) => !p);
      }
    };
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    window.addEventListener("keydown", onKey);
    return () => {
      cancelled = true;
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
      window.removeEventListener("keydown", onKey);
      callSessionRef.current?.hangup();
      groupClientRef.current?.leave("unmount");
      for (const peer of meshPeersRef.current.values()) peer.leave("unmount");
      meshPeersRef.current.clear();
      mediaBridge.dispose();
      storageBridge.dispose();
    };
  }, []);

  // Preserve Phase 6 window.__stentorCall & __stentorCallPc bridge
  useEffect(() => {
    window.__stentorCallPc = () => callSessionRef.current?.peerConnection ?? null;
    window.__stentorCall = {
      start: async (media, iceServers, iceTransportPolicy = "all") => {
        iceQueueRef.current = [];
        setCallError(null);
        setMuted(false);
        setCameraOff(!media.video);
        return ensureCallSession().start(media, iceServers, iceTransportPolicy);
      },
      acceptOffer: async (offerSdp, media, iceServers, iceTransportPolicy = "all") => {
        iceQueueRef.current = [];
        setCallError(null);
        setMuted(false);
        setCameraOff(!media.video);
        return ensureCallSession().acceptOffer(offerSdp, media, iceServers, iceTransportPolicy);
      },
      applyAnswer: async (sdp) => ensureCallSession().applyAnswer(sdp),
      addIceCandidate: async (c) => ensureCallSession().addIceCandidate(c),
      drainIceCandidates: () => {
        const out = iceQueueRef.current;
        iceQueueRef.current = [];
        return out;
      },
      restartIce: async () => ensureCallSession().restartIce(),
      setAudioEnabled: (en) => {
        setMuted(!en);
        ensureCallSession().setAudioEnabled(en);
      },
      setVideoEnabled: (en) => {
        setCameraOff(!en);
        ensureCallSession().setVideoEnabled(en);
      },
      hangup: () => {
        callSessionRef.current?.hangup();
        callLocalStreamRef.current = null;
        callRemoteStreamRef.current = null;
        if (localVideoRef.current) localVideoRef.current.srcObject = null;
        if (remoteVideoRef.current) remoteVideoRef.current.srcObject = null;
        iceQueueRef.current = [];
      },
      getConnectionState: () => callSessionRef.current?.connectionState ?? "new",
      getStatsSummary: async () => {
        const cs = callSessionRef.current;
        const report = await cs?.getStats();
        return summarizeRtcStats(
          report ?? null,
          cs?.connectionState ?? "new",
          cs?.localStream ?? null
        );
      },
    };
    return () => {
      delete window.__stentorCall;
    };
  }, [ensureCallSession]);

  // Re-attach buffered MediaStreams once lazy-loaded <CallOverlay> mounts its <video> tags.
  useEffect(() => {
    if (callState === "idle") return;
    const attach = () => {
      if (localVideoRef.current && callLocalStreamRef.current) {
        localVideoRef.current.srcObject = callLocalStreamRef.current;
      }
      if (remoteVideoRef.current && callRemoteStreamRef.current) {
        remoteVideoRef.current.srcObject = callRemoteStreamRef.current;
      }
    };
    attach();
    const raf = window.requestAnimationFrame(attach);
    return () => window.cancelAnimationFrame(raf);
  }, [callState, connState]);

  // Preserve Phase 7 window.__stentorGroupCall bridge
  useEffect(() => {
    const requirePeer = (peerId: string) => {
      const peer = meshPeersRef.current.get(peerId);
      if (!peer) throw new Error(`group peer "${peerId}" not found`);
      return peer;
    };

    window.__stentorGroupCall = {
      joinRoom: async (opts) => {
        setGroupRoomId(opts.groupId);
        groupClientRef.current?.leave("rejoin");
        const backend = opts.exporterSecretHex
          ? createWebCryptoSframeAdapter({
              senderId: opts.senderId ?? 1,
              epoch: opts.epoch ?? 0,
              exporterSecret: hexToBytes(opts.exporterSecretHex),
            })
          : undefined;
        const client = new GroupCallClient({
          groupId: opts.groupId,
          mlsEpoch: opts.epoch ?? 0,
          sframeBackend: backend,
          callbacks: {
            onStateChange: (s) => setGroupState(s),
            onRosterChange: (r) => setGroupRoster(r),
            onLocalStream: (s) => setGroupLocalStream(s),
            onScreenShareStream: (s) => {
              setGroupScreenStream(s);
              setScreenSharing(s !== null);
            },
            onRemoteTrack: (info) => registerRemoteTile("sfu", info),
            onRemoteTrackEnded: (id) => removeRemoteTile("sfu", id),
          },
        });
        groupClientRef.current = client;
        const offer = await client.join({
          audio: opts.audio ?? true,
          video: opts.video ?? true,
          simulcast: opts.simulcast ?? true,
        });
        refreshGroupSframeBadge();
        return offer;
      },
      leaveRoom: () => {
        groupClientRef.current?.leave("user_leave");
        groupClientRef.current = null;
        for (const p of meshPeersRef.current.values()) p.leave("user_leave");
        meshPeersRef.current.clear();
        meshIceQueuesRef.current.clear();
        sharedScreenTrackRef.current?.stop();
        sharedScreenTrackRef.current = null;
        setGroupLocalStream(null);
        setGroupScreenStream(null);
        setScreenSharing(false);
        setRemoteTiles([]);
        setGroupSframeMode("unsupported");
        setGroupState("idle");
      },
      startScreenShare: async (custom) => {
        const client = groupClientRef.current;
        if (!client) throw new Error("no active group call room");
        await client.startScreenShare(custom);
        setScreenSharing(true);
      },
      stopScreenShare: () => {
        groupClientRef.current?.stopScreenShare();
        setScreenSharing(false);
      },
      setAudioEnabled: (en) => {
        setGroupMuted(!en);
        groupClientRef.current?.setAudioEnabled(en);
        for (const p of meshPeersRef.current.values()) p.setAudioEnabled(en);
      },
      setVideoEnabled: (en) => {
        setGroupCameraOff(!en);
        groupClientRef.current?.setVideoEnabled(en);
        for (const p of meshPeersRef.current.values()) p.setVideoEnabled(en);
      },
      setPinnedParticipant: (id) => groupClientRef.current?.setPinnedParticipant(id),
      setLastN: (n) => groupClientRef.current?.setLastN(n),
      getState: () => groupClientRef.current?.callState ?? groupState,
      getStatsSummary: async () =>
        groupClientRef.current ? groupClientRef.current.getStatsSummary() : null,
      createPeer: (peerId, opts) => {
        meshPeersRef.current.get(peerId)?.leave("replace");
        setGroupRoomId(opts.groupId);
        meshIceQueuesRef.current.set(peerId, []);
        const backend = createWebCryptoSframeAdapter({
          senderId: opts.senderId,
          epoch: opts.epoch ?? 0,
          exporterSecret: hexToBytes(opts.exporterSecretHex),
        });
        const client = new GroupCallClient({
          groupId: opts.groupId,
          mlsEpoch: opts.epoch ?? 0,
          iceServers: opts.iceServers ?? [],
          iceTransportPolicy: opts.iceTransportPolicy ?? "all",
          lastN: opts.lastN ?? 4,
          sframeBackend: backend,
          requireSframe: opts.requireSframe ?? false,
          callbacks: {
            onStateChange: (s) => {
              if (s === "connected") setGroupState("connected");
            },
            onLocalStream: (s) => setGroupLocalStream(s),
            onScreenShareStream: (s) => {
              setGroupScreenStream(s);
              setScreenSharing(s !== null);
            },
            onIceCandidate: (cand) => {
              const q = meshIceQueuesRef.current.get(peerId) ?? [];
              q.push(cand);
              meshIceQueuesRef.current.set(peerId, q);
            },
            onRemoteTrack: (info) => registerRemoteTile(peerId, info),
            onRemoteTrackEnded: (id) => removeRemoteTile(peerId, id),
          },
        });
        meshPeersRef.current.set(peerId, client);
      },
      startPeerOffer: async (peerId, opts) => {
        const offer = await requirePeer(peerId).join({
          audio: opts?.audio ?? true,
          video: opts?.video ?? true,
          simulcast: opts?.simulcast ?? true,
        });
        refreshGroupSframeBadge();
        return offer;
      },
      acceptPeerOffer: async (peerId, offerSdp, opts) => {
        const answer = await requirePeer(peerId).acceptOffer(offerSdp, {
          audio: opts?.audio ?? true,
          video: opts?.video ?? true,
          simulcast: opts?.simulcast ?? true,
        });
        refreshGroupSframeBadge();
        return answer;
      },
      applyPeerAnswer: async (peerId, sdp) => {
        await requirePeer(peerId).applyAnswer(sdp);
        refreshGroupSframeBadge();
      },
      addPeerIceCandidate: async (peerId, c) => requirePeer(peerId).addIceCandidate(c),
      drainPeerIceCandidates: (peerId) => {
        const q = meshIceQueuesRef.current.get(peerId) ?? [];
        meshIceQueuesRef.current.set(peerId, []);
        return q;
      },
      renegotiatePeer: async (peerId) => requirePeer(peerId).createRenegotiationOffer(),
      startPeerScreenShare: async (peerId, custom) => {
        const track = custom ?? createSyntheticScreenTrack();
        sharedScreenTrackRef.current = track;
        await requirePeer(peerId).startScreenShare(track);
        refreshGroupSframeBadge();
        return { contentHint: track.contentHint, trackId: track.id };
      },
      stopPeerScreenShare: (peerId) => requirePeer(peerId).stopScreenShare(),
      getPeerStats: async (peerId) => requirePeer(peerId).getStatsSummary(),
      getAggregatedStats: async () => {
        const peers: Record<string, GroupCallStatsSummary> = {};
        let outboundBytesSent = 0;
        let inboundBytesReceived = 0;
        let outboundPacketsSent = 0;
        let inboundPacketsReceived = 0;
        let activeLocalTracks = 0;
        let activeRemoteTracks = 0;
        let sframeEncryptedFrames = 0;
        let sframeDecryptedFrames = 0;
        let sframeDroppedFrames = 0;
        let sframeEncryptErrors = 0;
        let sframeWireDiffersFromPlaintext = false;
        const modes = new Set<SframeTransformMode>();
        const receivedScreenTracks: {
          peerId: string;
          trackId: string;
          contentHint: string;
          readyState: MediaStreamTrackState;
        }[] = [];

        for (const [pid, client] of meshPeersRef.current.entries()) {
          const st = await client.getStatsSummary();
          peers[pid] = st;
          outboundBytesSent += st.outboundBytesSent;
          inboundBytesReceived += st.inboundBytesReceived;
          outboundPacketsSent += st.outboundPacketsSent;
          inboundPacketsReceived += st.inboundPacketsReceived;
          activeLocalTracks += st.activeLocalTracks;
          activeRemoteTracks += st.activeRemoteTracks;
          sframeEncryptedFrames += st.sframeEncryptedFrames;
          sframeDecryptedFrames += st.sframeDecryptedFrames;
          sframeDroppedFrames += st.sframeDroppedFrames;
          sframeEncryptErrors += st.sframeEncryptErrors;
          if (st.sframeWireDiffersFromPlaintext) sframeWireDiffersFromPlaintext = true;
          modes.add(st.sframeMode);
          for (const tr of st.remoteVideoTracks) {
            if (tr.contentHint === "detail") {
              receivedScreenTracks.push({
                peerId: pid,
                trackId: tr.id,
                contentHint: tr.contentHint,
                readyState: tr.readyState,
              });
            }
          }
        }
        return {
          state: groupState,
          peerCount: meshPeersRef.current.size,
          allClosed: Array.from(meshPeersRef.current.values()).every(
            (p) => p.callState === "idle"
          ),
          outboundBytesSent,
          inboundBytesReceived,
          outboundPacketsSent,
          inboundPacketsReceived,
          activeLocalTracks,
          activeRemoteTracks,
          sframeModes: Array.from(modes),
          sframeEncryptedFrames,
          sframeDecryptedFrames,
          sframeDroppedFrames,
          sframeEncryptErrors,
          sframeWireDiffersFromPlaintext,
          receivedScreenTracks,
          peers,
        };
      },
      leavePeer: (peerId) => {
        meshPeersRef.current.get(peerId)?.leave("peer_leave");
        meshPeersRef.current.delete(peerId);
      },
      leaveAll: () => {
        groupClientRef.current?.leave("leave_all");
        groupClientRef.current = null;
        for (const p of meshPeersRef.current.values()) p.leave("leave_all");
        meshPeersRef.current.clear();
        meshIceQueuesRef.current.clear();
        sharedScreenTrackRef.current?.stop();
        sharedScreenTrackRef.current = null;
        setGroupLocalStream(null);
        setGroupScreenStream(null);
        setScreenSharing(false);
        setRemoteTiles([]);
        setGroupSframeMode("unsupported");
        setGroupState("idle");
      },
    };
    return () => {
      delete window.__stentorGroupCall;
    };
  }, [groupState, refreshGroupSframeBadge, registerRemoteTile, removeRemoteTile]);

  const handleAuth = useCallback(async (payload: AuthSubmitPayload) => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const endpoint = payload.mode === "register" ? "/v1/auth/register" : "/v1/auth/login";
      const base = payload.serverUrl.replace(/\/$/, "");
      const res = await fetch(`${base}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: payload.username,
          password: payload.password,
          device_label: "stentor-pwa",
          invite_code: payload.inviteCode,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || `Authentication failed (${res.status})`);
      }
      const data = (await res.json()) as {
        account_id: string;
        username: string;
        device_id: string;
        device_token: string;
      };
      const next: UiSession = {
        accountId: data.account_id,
        username: data.username,
        deviceId: data.device_id,
        token: data.device_token,
        serverUrl: base,
      };
      setSession(next);
      setConversations(createInitialConversations());
      setActiveConvId("conv-infra");
      setMessagesByConv(createInitialMessages(next.accountId, next.username));
      setMembersByConv(createInitialMembers(next.accountId, next.username));
      setStories(createInitialStories(next.accountId, next.username));
      setProfile({ ...DEFAULT_PROFILE, displayName: payload.displayName || next.username });
      setDevices([
        {
          deviceId: next.deviceId,
          label: "Stentor Desktop PWA",
          createdAtMs: Date.now(),
          lastActiveMs: Date.now(),
          current: true,
          verified: true,
          primary: true,
        },
        {
          deviceId: "dev-mobile-1",
          label: "Stentor Mobile (iOS)",
          createdAtMs: Date.now() - 86_400_000,
          lastActiveMs: Date.now() - 3_600_000,
          current: false,
          verified: true,
        },
      ]);
    } catch (e) {
      setAuthError(e instanceof Error ? e.message : String(e));
    } finally {
      setAuthLoading(false);
    }
  }, []);

  const appendMessage = useCallback((convId: string, msg: UiMessage) => {
    setMessagesByConv((prev) => ({
      ...prev,
      [convId]: [...(prev[convId] ?? []), msg],
    }));
    setConversations((prev) =>
      prev.map((c) =>
        c.id === convId
          ? {
              ...c,
              lastMessagePreview:
                stripMarkdownPreview(msg.text) || msg.media?.fileName || "Attachment",
              lastMessageAtMs: msg.sentAtMs,
            }
          : c
      )
    );
  }, []);

  const handleSend = useCallback(
    (text: string) => {
      if (!session || !activeConvId) return;
      const trimmed = text.trim();
      if (!trimmed) return;
      if (editing) {
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === editing.id
              ? { ...m, text: trimmed, edited: true, editedAtMs: Date.now() }
              : m
          ),
        }));
        setEditing(null);
        return;
      }
      const msg: UiMessage = {
        id: crypto.randomUUID(),
        conversationId: activeConvId,
        senderAccount: session.accountId,
        senderHandle: session.username,
        senderSeq: ++seqRef.current,
        sentAtMs: Date.now(),
        text: trimmed,
        delivery: "delivered",
        reactions: [],
        replyTo: replyTo
          ? {
              messageId: replyTo.id,
              senderHandle: replyTo.senderHandle,
              snippet: stripMarkdownPreview(replyTo.text).slice(0, 80),
            }
          : undefined,
      };
      appendMessage(activeConvId, msg);
      setReplyTo(null);
      draftsRef.current[activeConvId] = "";
      storageBridge.scheduleSet("drafts", { ...draftsRef.current });
    },
    [activeConvId, appendMessage, editing, replyTo, session]
  );

  const handleTimelineAction = useCallback(
    (action: TimelineAction) => {
      if (!session || !activeConvId) return;
      const { message } = action;
      if (action.type === "reply") {
        setReplyTo(message);
        setEditing(null);
      } else if (action.type === "edit") {
        setEditing(message);
        setReplyTo(null);
      } else if (action.type === "react" && action.emoji) {
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === message.id ? toggleReactionLww(m, action.emoji!, session.accountId) : m
          ),
        }));
      } else if (action.type === "delete_everyone") {
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === message.id ? { ...m, deletedForEveryone: true, text: "" } : m
          ),
        }));
      } else if (action.type === "pin") {
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === message.id ? { ...m, pinned: !m.pinned } : m
          ),
        }));
      } else if (action.type === "star") {
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === message.id ? { ...m, starred: !m.starred } : m
          ),
        }));
      } else if (action.type === "vote_poll" && action.optionId) {
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === message.id ? applyPollVote(m, action.optionId!, session.accountId) : m
          ),
        }));
      } else if (action.type === "view_once" && message.media) {
        setViewerMedia({
          attachment: message.media,
          src: message.media.srcUrl ?? "",
        });
        setMessagesByConv((prev) => ({
          ...prev,
          [activeConvId]: (prev[activeConvId] ?? []).map((m) =>
            m.id === message.id && m.media
              ? { ...m, media: { ...m.media, viewed: true } }
              : m
          ),
        }));
      }
    },
    [activeConvId, session]
  );

  const handleInsertRich = useCallback(
    (kind: "poll" | "location" | "contact" | "voice" | "timer") => {
      if (!session || !activeConvId) return;
      const base: UiMessage = {
        id: crypto.randomUUID(),
        conversationId: activeConvId,
        senderAccount: session.accountId,
        senderHandle: session.username,
        senderSeq: ++seqRef.current,
        sentAtMs: Date.now(),
        text: "",
        delivery: "delivered",
        reactions: [],
      };
      if (kind === "poll") {
        appendMessage(activeConvId, {
          ...base,
          poll: {
            question: "Deploy next patch?",
            options: [
              { id: "opt-now", label: "Ship now", voterAccounts: [session.accountId] },
              { id: "opt-later", label: "Hold until morning", voterAccounts: [] },
            ],
          },
        });
      } else if (kind === "location") {
        appendMessage(activeConvId, {
          ...base,
          location: { latitude: 37.7749, longitude: -122.4194, label: "Office hub" },
        });
      } else if (kind === "contact") {
        appendMessage(activeConvId, {
          ...base,
          contactCard: { accountId: "maya", username: "maya", displayName: "Maya Lin" },
        });
      } else if (kind === "voice") {
        appendMessage(activeConvId, {
          ...base,
          media: {
            blobId: `voice-${Date.now()}`,
            kind: "voice_note",
            mimeType: "audio/ogg",
            fileName: "voice-note.ogg",
            plaintextLen: 64_200,
            durationMs: 18_000,
          },
        });
      } else if (kind === "timer") {
        setConversations((prev) =>
          prev.map((c) =>
            c.id === activeConvId ? { ...c, secretMode: !c.secretMode } : c
          )
        );
      }
    },
    [activeConvId, appendMessage, session]
  );

  const handleUploadFiles = useCallback(
    (files: File[]) => {
      if (!session || !activeConvId) return;
      for (const file of files) {
        const id = crypto.randomUUID();
        const url = URL.createObjectURL(file);
        setUploads((prev) => [
          ...prev,
          { id, fileName: file.name, transferredBytes: file.size, totalBytes: file.size, status: "done" },
        ]);
        appendMessage(activeConvId, {
          id: crypto.randomUUID(),
          conversationId: activeConvId,
          senderAccount: session.accountId,
          senderHandle: session.username,
          senderSeq: ++seqRef.current,
          sentAtMs: Date.now(),
          text: "",
          delivery: "delivered",
          reactions: [],
          media: {
            blobId: id,
            kind: file.type.startsWith("image/")
              ? "image"
              : file.type.startsWith("video/")
                ? "video"
                : file.type.startsWith("audio/")
                  ? "audio"
                  : "document",
            mimeType: file.type || "application/octet-stream",
            fileName: file.name,
            plaintextLen: file.size,
            thumbnailUrl: file.type.startsWith("image/") ? url : undefined,
            srcUrl: url,
          },
        });
      }
      window.setTimeout(() => setUploads([]), 1200);
    },
    [activeConvId, appendMessage, session]
  );

  const unreadTotal = useMemo(
    () => conversations.reduce((sum, c) => sum + (c.archived ? 0 : c.unreadCount), 0),
    [conversations]
  );

  const commandItems: UiCommandItem[] = useMemo(
    () => [
      ...conversations.map((c) => ({
        id: `jump-${c.id}`,
        group: "Jump To" as const,
        label: c.title,
        subtitle: c.handle,
        onSelect: () => {
          setSection("chats");
          setActiveConvId(c.id);
          setMobileView("chat");
        },
      })),
      {
        id: "act-calls",
        group: "Actions",
        label: "Open Calls & Rooms",
        shortcut: "Ctrl+G",
        onSelect: () => setSection("calls"),
      },
      {
        id: "act-broadcast",
        group: "Actions",
        label: "Open Broadcast Channels",
        onSelect: () => setSection("broadcast"),
      },
      {
        id: "act-communities",
        group: "Actions",
        label: "Open Communities",
        onSelect: () => setSection("communities"),
      },
      {
        id: "act-locale-toggle",
        group: "Actions",
        label: locale === "en" ? "Switch Language: Arabic (RTL)" : "Switch Language: English (LTR)",
        onSelect: () => setLocale((l) => (l === "en" ? "ar" : "en")),
      },
      {
        id: "act-safety",
        group: "Actions",
        label: "View Safety Numbers",
        onSelect: () => setSafetyOpen(true),
      },
      ...STENTOR_THEMES.map((spec) => ({
        id: `theme-${spec.id}`,
        group: "Actions" as const,
        label: `Theme: ${spec.code} ${spec.name}`,
        subtitle: spec.tagline,
        onSelect: () => setTheme(spec.id),
      })),
      {
        id: "act-settings",
        group: "Actions",
        label: "Open Settings",
        onSelect: () => setSection("settings"),
      },
    ],
    [conversations, locale]
  );

  const handleDraftChange = useCallback((cid: string, d: string) => {
    draftsRef.current[cid] = d;
    storageBridge.scheduleSet("drafts", { ...draftsRef.current });
  }, []);

  const handleCancelContext = useCallback(() => {
    setReplyTo(null);
    setEditing(null);
  }, []);

  const handleOpenMedia = useCallback((attachment: UiMediaAttachment) => {
    setViewerMedia({
      attachment,
      src: attachment.srcUrl ?? "",
    });
  }, []);

  const handleSectionChange = useCallback((next: AppSection) => {
    setSection(next);
    if (next === "chats") setMobileView("list");
  }, []);

  const handleSelectConversation = useCallback((id: string) => {
    setActiveConvId(id);
    setMobileView("chat");
    setReplyTo(null);
    setEditing(null);
  }, []);

  const handleOpenProfile = useCallback(() => setProfileOpen(true), []);
  const handleToggleTheme = useCallback(() => setTheme((t) => getNextThemeId(t)), []);
  const handleOpenNewChat = useCallback(() => setNewChatOpen(true), []);
  const handleOpenPalette = useCallback(() => setPaletteOpen(true), []);
  const handleOpenSafety = useCallback(() => setSafetyOpen(true), []);
  const handleBackToList = useCallback(() => setMobileView("list"), []);
  const handleToggleSearch = useCallback(
    () => setDrawerMode((m) => (m === "search" ? "none" : "search")),
    []
  );
  const handleToggleInfo = useCallback(
    () => setDrawerMode((m) => (m === "group" ? "none" : "group")),
    []
  );
  const handleHeaderAudioCall = useCallback(() => {
    setCallState("connecting");
    void ensureCallSession()
      .start({ audio: true, video: false }, [], privacy.turnRelayOnly ? "relay" : "all")
      .catch((e) => setCallError(String(e)));
  }, [ensureCallSession, privacy.turnRelayOnly]);

  const handleHeaderVideoCall = useCallback(() => {
    setCallState("connecting");
    void ensureCallSession()
      .start({ audio: true, video: true }, [], privacy.turnRelayOnly ? "relay" : "all")
      .catch((e) => setCallError(String(e)));
  }, [ensureCallSession, privacy.turnRelayOnly]);

  const handleViewStory = useCallback(
    (st: UiStory) => {
      const idx = stories.findIndex((s) => s.id === st.id);
      if (idx >= 0) setStoryViewerIdx(idx);
    },
    [stories]
  );

  const signOut = useCallback(() => {
    setSession(null);
    setDrawerMode("none");
    setSection("chats");
  }, []);

  const handlePostStory = useCallback(
    (text: string) => {
      if (!session) return;
      setStories((prev) => [
        {
          id: crypto.randomUUID(),
          authorAccount: session.accountId,
          authorHandle: session.username,
          authorDisplayName: "You",
          text,
          createdAtMs: Date.now(),
          expiresAtMs: Date.now() + 86_400_000,
          viewed: false,
        },
        ...prev,
      ]);
    },
    [session]
  );

  return (
    <I18nProvider locale={locale} onLocaleChange={setLocale}>
    <StentorProvider
      theme={theme}
      onThemeChange={setTheme}
      reduceGlass={reduceGlass}
      onReduceGlassChange={setReduceGlass}
    >
      {/* Hidden compatibility marker for Phase 6/7 Playwright specs (zero visible debug chrome) */}
      <span data-testid="call-status" className="st-sr-only">
        {callState}
      </span>

      {!session ? (
        <AuthGate
          defaultServerUrl={window.location.origin}
          loading={authLoading}
          error={authError}
          onAuthenticated={handleAuth}
          onOpenRecovery={() => setRecoveryOpen(true)}
        />
      ) : (
        <div
          className={`sts-shell${section === "chats" && drawerMode !== "none" ? " has-drawer" : ""}${section !== "chats" ? " is-full-section" : ""}`}
          data-mobile-view={mobileView}
        >
          <WorkspaceRail
            section={section}
            onSectionChange={handleSectionChange}
            onOpenProfile={handleOpenProfile}
            theme={theme}
            onToggleTheme={handleToggleTheme}
            username={session.username}
            syncStatus={syncStatus}
            unreadTotal={unreadTotal}
          />

          {section === "chats" && (
            <>
              <ChatSidebar
                conversations={conversations}
                activeId={activeConvId}
                stories={stories}
                onSelect={handleSelectConversation}
                onCreate={handleOpenNewChat}
                onOpenPalette={handleOpenPalette}
                onPostStory={handlePostStory}
                onViewStory={handleViewStory}
              />

              <main className="stc-viewport">
                {activeConversation && (
                  <>
                    <ChatHeader
                      conversation={activeConversation}
                      onBack={handleBackToList}
                      onAudioCall={handleHeaderAudioCall}
                      onVideoCall={handleHeaderVideoCall}
                      onOpenSearch={handleToggleSearch}
                      onOpenSecurity={handleOpenSafety}
                      onToggleInfo={handleToggleInfo}
                      infoOpen={drawerMode === "group"}
                      searchOpen={drawerMode === "search"}
                    />

                    <ChatTimeline
                      conversation={activeConversation}
                      messages={activeMessages}
                      myAccountId={session.accountId}
                      onAction={handleTimelineAction}
                      onOpenMedia={handleOpenMedia}
                      highlightedMessageId={highlightedMsgId}
                    />

                    <MessageComposer
                      conversationId={activeConversation.id}
                      draft={draftsRef.current[activeConversation.id] ?? ""}
                      replyTo={replyTo}
                      editing={editing}
                      members={activeMembers}
                      uploads={uploads}
                      onSend={handleSend}
                      onDraftChange={handleDraftChange}
                      onCancelContext={handleCancelContext}
                      onUploadFiles={handleUploadFiles}
                      onInsertRich={handleInsertRich}
                    />
                  </>
                )}
              </main>

              {drawerMode === "search" && (
                <div className="sts-drawer-slot">
                  <Suspense fallback={null}>
                    <LocalSearchPanel
                      query={searchQuery}
                      results={searchResults}
                      onQueryChange={setSearchQuery}
                      onJumpToMessage={(r) => {
                        setActiveConvId(r.conversationId);
                        setHighlightedMsgId(r.messageId);
                        window.setTimeout(() => setHighlightedMsgId(null), 2000);
                      }}
                      onClose={() => setDrawerMode("none")}
                    />
                  </Suspense>
                </div>
              )}

              {drawerMode === "group" && activeConversation && (
                <div className="sts-drawer-slot">
                  <Suspense fallback={null}>
                    <GroupDrawer
                      conversation={activeConversation}
                      members={activeMembers}
                      permissions={permissions}
                      onPermissionsChange={setPermissions}
                      onOpenSafetyNumbers={handleOpenSafety}
                      onClose={() => setDrawerMode("none")}
                    />
                  </Suspense>
                </div>
              )}
            </>
          )}

          {section === "calls" && (
            <Suspense fallback={null}>
              <CallsHub
                history={callHistory}
                scheduled={scheduledCalls}
                callLinks={callLinks}
                onGenerateCallLink={(policy) => {
                  const rand = new Uint8Array(6);
                  crypto.getRandomValues(rand);
                  const hex = Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");
                  const shortCode = `${hex.slice(0, 4)}-${hex.slice(4, 8)}`;
                  const created: UiCallLink = {
                    id: `lk-${Date.now()}`,
                    label: policy.label,
                    shortCode,
                    shareUrl: `${window.location.origin}/call/${shortCode}`,
                    video: policy.video,
                    allowGuests: policy.allowGuests,
                    requireApproval: policy.requireApproval,
                    expiry: policy.expiry,
                    expiresLabel:
                      policy.expiry === "24h"
                        ? "24h 00m"
                        : policy.expiry === "7d"
                          ? "7d 00h"
                          : "Never",
                    maxParticipants: policy.maxParticipants,
                    activeParticipants: 0,
                  };
                  setCallLinks((prev) => [created, ...prev]);
                  return created;
                }}
                onRevokeCallLink={(linkId) => {
                  setCallLinks((prev) =>
                    prev.map((lk) => (lk.id === linkId ? { ...lk, revoked: true } : lk))
                  );
                }}
                onJoinAsGuest={() => {
                  setGroupState("connected");
                }}
                onStartAudio={() => setCallState("connecting")}
                onStartVideo={() => setCallState("connecting")}
                onCreateRoom={() => setGroupState("connected")}
                onJoinRoom={() => setGroupState("connected")}
              />
            </Suspense>
          )}

          {section === "broadcast" && (
            <Suspense fallback={null}>
              <ChannelsHub
                channels={channels}
                postsByChannel={channelPosts}
                onCreateChannel={({ title, handle, description }) => {
                  const id = `ch-${Date.now()}`;
                  const next: UiChannel = {
                    id,
                    handle,
                    title,
                    description,
                    verified: false,
                    subscriberCount: 1,
                    unreadCount: 0,
                    muted: false,
                    subscribed: true,
                    lastPostAtLabel: "Now",
                    canPublish: true,
                    iconKind: "release",
                  };
                  setChannels((prev) => [next, ...prev]);
                  setChannelPosts((prev) => ({ ...prev, [id]: [] }));
                }}
                onToggleFollow={(channelId) => {
                  setChannels((prev) =>
                    prev.map((c) =>
                      c.id === channelId
                        ? {
                            ...c,
                            subscribed: c.subscribed === false,
                            subscriberCount:
                              c.subscribed === false
                                ? c.subscriberCount + 1
                                : Math.max(0, c.subscriberCount - 1),
                          }
                        : c
                    )
                  );
                }}
                onToggleMute={(channelId) => {
                  setChannels((prev) =>
                    prev.map((c) =>
                      c.id === channelId ? { ...c, muted: !c.muted } : c
                    )
                  );
                }}
                onToggleReaction={(channelId, postId, label) => {
                  setChannelPosts((prev) => ({
                    ...prev,
                    [channelId]: (prev[channelId] ?? []).map((p) => {
                      if (p.id !== postId) return p;
                      return {
                        ...p,
                        reactions: p.reactions.map((rx) =>
                          rx.label === label
                            ? {
                                ...rx,
                                reactedByMe: !rx.reactedByMe,
                                count: rx.reactedByMe ? rx.count - 1 : rx.count + 1,
                              }
                            : rx
                        ),
                      };
                    }),
                  }));
                }}
                onPublishPost={(channelId, title, body) => {
                  const ch = channels.find((c) => c.id === channelId);
                  if (!ch) return;
                  const post: UiChannelPost = {
                    id: `post-${Date.now()}`,
                    channelId,
                    authorHandle: `@${ch.handle}`,
                    title,
                    body,
                    publishedAtLabel: "Just now",
                    publishedAtMs: Date.now(),
                    viewCount: 1,
                    isLatest: true,
                    reactions: [{ label: "🔒", count: 1, reactedByMe: true }],
                  };
                  setChannelPosts((prev) => ({
                    ...prev,
                    [channelId]: [
                      ...(prev[channelId] ?? []).map((p) => ({ ...p, isLatest: false })),
                      post,
                    ],
                  }));
                }}
              />
            </Suspense>
          )}

          {section === "communities" && (
            <Suspense fallback={null}>
              <CommunitiesHub
                communities={communities}
                onAddRoom={(communityId, input) => {
                  setCommunities((prev) =>
                    prev.map((c) =>
                      c.id === communityId
                        ? {
                            ...c,
                            rooms: [
                              ...c.rooms,
                              {
                                id: `room-${Date.now()}`,
                                name: input.name,
                                description: input.description,
                                unreadCount: 0,
                                memberCount: 1,
                                activeCount: 1,
                                encrypted: input.encrypted,
                              },
                            ],
                          }
                        : c
                    )
                  );
                }}
                onAssignRole={(communityId, memberAccountId, nextRole) => {
                  setCommunities((prev) =>
                    prev.map((c) =>
                      c.id === communityId
                        ? {
                            ...c,
                            members: c.members.map((m) =>
                              m.accountId === memberAccountId ? { ...m, role: nextRole } : m
                            ),
                          }
                        : c
                    )
                  );
                }}
              />
            </Suspense>
          )}

          {section === "settings" && (
            <Suspense fallback={null}>
              <SettingsView
                username={session.username}
                profile={profile}
                onSaveProfile={setProfile}
                theme={theme}
                onThemeChange={setTheme}
                reduceGlass={reduceGlass}
                onReduceGlassChange={setReduceGlass}
                privacy={privacy}
                onPrivacyChange={setPrivacy}
                devices={devices}
                onRevokeDevice={(id) =>
                  setDevices((prev) => prev.filter((d) => d.deviceId !== id))
                }
                vaultItems={vaultItems}
                onOpenRecovery={() => setRecoveryOpen(true)}
                onOpenSafety={handleOpenSafety}
                onSignOut={signOut}
              />
            </Suspense>
          )}

          <MobileBottomNav
            section={section}
            unreadTotal={unreadTotal}
            onSectionChange={handleSectionChange}
          />
        </div>
      )}

      {/* Active Call Stages (mounted & lazy-loaded ONLY when active/ringing) */}
      {callState !== "idle" && (
        <Suspense fallback={null}>
          <CallOverlay
            callState={callState}
            connState={connState}
            peerHandle={activeConversation?.title ?? "Contact"}
            muted={muted}
            cameraOff={cameraOff}
            relayMode={Boolean(privacy.turnRelayOnly)}
            error={callError}
            localVideoRef={localVideoRef}
            remoteVideoRef={remoteVideoRef}
            onToggleMute={() => {
              setMuted((m) => {
                callSessionRef.current?.setAudioEnabled(m);
                return !m;
              });
            }}
            onToggleCamera={() => {
              setCameraOff((c) => {
                callSessionRef.current?.setVideoEnabled(c);
                return !c;
              });
            }}
            onHangup={() => {
              callSessionRef.current?.hangup();
              setCallState("ended");
            }}
          />
        </Suspense>
      )}

      {groupState !== "idle" && (
        <Suspense fallback={null}>
          <GroupCallGrid
            roomId={groupRoomId}
            state={groupState}
            sframeMode={groupSframeMode}
            localStream={groupLocalStream}
            screenStream={groupScreenStream}
            remoteTiles={uiRemoteTiles}
            muted={groupMuted}
            cameraOff={groupCameraOff}
            screenSharing={screenSharing}
            onToggleMute={() => {
              setGroupMuted((m) => {
                groupClientRef.current?.setAudioEnabled(m);
                return !m;
              });
            }}
            onToggleCamera={() => {
              setGroupCameraOff((c) => {
                groupClientRef.current?.setVideoEnabled(c);
                return !c;
              });
            }}
            onToggleScreen={() => setScreenSharing((s) => !s)}
            onPinTile={setPinnedTileKey}
            onLeave={() => {
              groupClientRef.current?.leave("user_leave");
              setGroupState("idle");
            }}
          />
        </Suspense>
      )}

      {/* Global Overlays & Modals (lazy-loaded on first open) */}
      {paletteOpen && (
        <Suspense fallback={null}>
          <CommandPalette
            open={paletteOpen}
            items={commandItems}
            onClose={() => setPaletteOpen(false)}
          />
        </Suspense>
      )}

      {profileOpen && (
        <Suspense fallback={null}>
          <ProfilePrivacyModal
            open={profileOpen}
            profile={profile}
            privacy={privacy}
            blockedAccounts={[]}
            onSaveProfile={setProfile}
            onSavePrivacy={setPrivacy}
            onClose={() => setProfileOpen(false)}
          />
        </Suspense>
      )}

      {newChatOpen && (
        <Suspense fallback={null}>
          <NewChatModal
            open={newChatOpen}
            contacts={INITIAL_CONTACTS}
            onClose={() => setNewChatOpen(false)}
            onNewGroup={() => {
              setSection("chats");
              setPaletteOpen(true);
            }}
            onNewBroadcast={() => setSection("broadcast")}
            onStartDirect={(contact) => {
              const existing = conversations.find(
                (c) => c.handle.replace(/^@/, "") === contact.username
              );
              if (existing) {
                setSection("chats");
                setActiveConvId(existing.id);
                setMobileView("chat");
                return;
              }
              const id = `conv-${contact.username}`;
              setConversations((prev) => [
                {
                  id,
                  kind: "direct",
                  title: contact.displayName || contact.username,
                  handle: `@${contact.username}`,
                  lastMessagePreview: "New encrypted conversation",
                  lastMessageAtMs: Date.now(),
                  unreadCount: 0,
                  online: contact.online,
                  labels: [],
                  memberCount: 2,
                  verified: contact.verified,
                },
                ...prev,
              ]);
              setSection("chats");
              setActiveConvId(id);
              setMobileView("chat");
            }}
          />
        </Suspense>
      )}

      {safetyOpen && (
        <Suspense fallback={null}>
          <SafetyNumberModal
            open={safetyOpen}
            peerHandle={activeConversation?.handle ?? "maya"}
            safetyNumber={deriveSafetyNumber(
              session?.accountId ?? "local",
              activeConversation?.id ?? "peer"
            )}
            verified={safetyVerified}
            mlsEpoch={activeConversation?.mlsEpoch}
            onVerify={setSafetyVerified}
            onClose={() => setSafetyOpen(false)}
          />
        </Suspense>
      )}

      {recoveryOpen && (
        <Suspense fallback={null}>
          <RecoveryVaultModal
            open={recoveryOpen}
            onClose={() => setRecoveryOpen(false)}
          />
        </Suspense>
      )}

      {storyViewerIdx !== null && (
        <StoriesViewer
          stories={stories}
          activeIndex={storyViewerIdx}
          onClose={() => setStoryViewerIdx(null)}
          onChangeIndex={setStoryViewerIdx}
        />
      )}

      {viewerMedia && (
        <Suspense fallback={null}>
          <EncryptedMediaViewer
            attachment={viewerMedia.attachment}
            src={viewerMedia.src}
            onClose={() => setViewerMedia(null)}
          />
        </Suspense>
      )}
    </StentorProvider>
    </I18nProvider>
  );
}

export function App() {
  return <StentorAppShell />;
}
