//! Headless Stentor client engine: durable outbox, sync cursors, deduplication,
//! local storage trait + SQLite store, and native WebSocket transport.

#![forbid(unsafe_code)]

pub mod call_links;
pub mod calls;
pub mod channels;
pub mod communities;
#[cfg(feature = "e2ee")]
pub mod encrypted;
pub mod error;
pub mod group_calls;
pub mod history_sync;
#[cfg(feature = "e2ee")]
pub mod media;
pub mod outbox;
pub mod profile;
pub mod rich_messaging;
pub mod search;
pub mod store;
#[cfg(feature = "native")]
pub mod ws_client;

pub use call_links::{
    CallLink, CallLinkError, CallLinkManager, CallLinkPolicy, GeneratedCallLink, GuestJoinOutcome,
    MAX_CALL_LINK_PARTICIPANTS, MAX_GUEST_DISPLAY_NAME_CHARS,
};
pub use calls::{
    CallAction, CallId, CallState, CallStateMachine, CallWakeEvent, CallWakeNotifier, EndReason,
    EndpointId, GlareDecision, InProcessCallWakeNotifier, NoopPushProvider, PushError, PushKind,
    PushOutcome, PushPayload, PushProvider, PushTarget, resolve_glare,
};
pub use channels::{
    Channel, ChannelError, ChannelManager, ChannelPost, ChannelRole, MAX_CHANNEL_HANDLE_LEN,
    MAX_CHANNEL_POST_BODY_CHARS, MAX_CHANNEL_POST_REACTIONS, MIN_CHANNEL_HANDLE_LEN,
    validate_channel_handle,
};
pub use communities::{
    Community, CommunityError, CommunityManager, CommunityRole, CommunityRoomRef,
};
#[cfg(feature = "e2ee")]
pub use encrypted::{DeviceLinkQueue, EncryptedLocalStore};
pub use error::{ClientError, Result};
pub use group_calls::{
    DEFAULT_LAST_N, GroupCallAction, GroupCallError, GroupCallState, GroupCallStateMachine,
    RoomParticipantInfo, default_camera_simulcast_layers, default_screen_simulcast_layers,
};
pub use history_sync::{
    DEFAULT_MAX_SYNC_TOTAL_BYTES, DEFAULT_SYNC_CHUNK_BYTES, DEFAULT_SYNC_SESSION_TTL_MS,
    HistorySyncError, HistorySyncExporter, HistorySyncReceiver, HistorySyncState, MAX_SYNC_CHUNKS,
    SyncChunk, SyncCursor, SyncProgress,
};
#[cfg(feature = "e2ee")]
pub use media::{
    MediaAttachment, MediaKind, ResumableDownloader, ResumableUploadState, TransferControl,
    TransferProgress,
};
pub use outbox::{OutboxItem, OutboxState};
pub use profile::{
    AbuseReport, BlockList, EncryptedProfile, MAX_ABOUT_CHARS, MAX_DISPLAY_NAME_CHARS,
    PrivacySettings, ProfileError, ReportReason, Visibility, can_add_to_group, can_call,
    can_view_avatar, effective_last_seen_ms, should_share_last_seen,
};
pub use rich_messaging::{
    AccountDataPatch, AccountDataState, ApplyOutcome, BroadcastList, DEFAULT_EDIT_WINDOW_MS,
    GROUP_RECEIPT_CAP, LinkPreview, LwwFlag, MAX_MARKDOWN_INPUT_BYTES, MAX_POLL_OPTIONS,
    MAX_PREVIEW_URL_BYTES, MAX_REACTIONS_PER_MESSAGE, MarkdownNode, MediaRefCountLedger,
    MessageInfo, PollOption, PollOptionTally, ReactionSummary, ReceiptEntry, ReplyQuote,
    ResolvedMessage, RichEnvelope, RichMediaRef, RichPayload, RichTimelineEngine, STORY_TTL_MS,
    SsrfError, StoryEntry, StoryStore, TombstoneRecord, ValidatedUrl, ViewOnceError, ViewOnceState,
    ViewOnceTracker, build_message_info, extract_mentions, extract_plain_text, is_blocked_ip,
    parse_safe_markdown, validate_preview_url, validate_preview_url_with_ports,
    validate_resolved_ip,
};
pub use search::{
    LocalSearchIndex, MAX_SEARCH_RESULTS, MAX_SNIPPET_CHARS, SearchDocument, SearchError,
    SearchHit, tokenize,
};
#[cfg(feature = "native")]
pub use store::SqliteLocalStore;
pub use store::{InMemoryLocalStore, LocalMessage, LocalStore};
#[cfg(feature = "native")]
pub use ws_client::{ClientEvent, StentorWsClient};
