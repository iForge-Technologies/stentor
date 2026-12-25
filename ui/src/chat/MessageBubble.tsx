/**
 * `<MessageBubble>` — Sculpted 2027 Spatial Messenger bubble.
 *
 * ZERO `e·4` epoch stamps on message bubbles (MLS metadata lives in the
 * Group Info / Security drawer). Features: grouped `18px`/`6px` corners,
 * inline `tabular-nums` timestamp + double-check receipt, left-accent quote
 * replies, interactive poll progress cards, crisp voice-note waveform player
 * with `1x`/`1.5x`/`2x` speed toggle, view-once blurred media card, amber
 * ephemeral countdown pills, and hover/click floating Glass Action HUD.
 */
import { memo, useState } from "react";
import {
  IconCheck,
  IconChecks,
  IconEyeOnce,
  IconFile,
  IconForward,
  IconMapPin,
  IconMore,
  IconPause,
  IconPin,
  IconPlay,
  IconReply,
  IconStar,
  IconTimer,
  IconUser,
} from "../icons";
import { Avatar } from "../primitives";
import { SafeMarkdown } from "../SafeMarkdown";
import { formatBytes, formatDuration, formatTimeShort } from "../format";
import { MessageActionHud } from "./MessageActionHud";
import type { UiMediaAttachment, UiMessage } from "../types";

export interface MessageBubbleProps {
  message: UiMessage;
  isOwn: boolean;
  isFirstInGroup?: boolean;
  isLastInGroup?: boolean;
  showSender?: boolean;
  secretMode?: boolean;
  onReply?: (msg: UiMessage) => void;
  onReact?: (msg: UiMessage, emoji: string) => void;
  onEdit?: (msg: UiMessage) => void;
  onDeleteEveryone?: (msg: UiMessage) => void;
  onForward?: (msg: UiMessage) => void;
  onPin?: (msg: UiMessage) => void;
  onStar?: (msg: UiMessage) => void;
  onVotePoll?: (msg: UiMessage, optionId: string) => void;
  onViewOnce?: (msg: UiMessage) => void;
  onOpenMedia?: (media: UiMediaAttachment, msg: UiMessage) => void;
  onJumpToReply?: (msgId: string) => void;
}

const DEFAULT_WAVE = [
  16, 28, 42, 65, 38, 78, 92, 54, 44, 86, 62, 34, 70, 96, 58, 30, 48, 82, 60,
  26, 40, 74, 52, 36, 68, 46, 28, 18,
];

const SPEEDS = [1, 1.5, 2] as const;

const VoiceNoteInline = memo(function VoiceNoteInline({
  media,
  isOwn,
}: {
  media: UiMediaAttachment;
  isOwn: boolean;
}) {
  const [playing, setPlaying] = useState(false);
  const [speedIdx, setSpeedIdx] = useState(0);
  const bars = media.waveform && media.waveform.length >= 8 ? media.waveform : DEFAULT_WAVE;
  const speed = SPEEDS[speedIdx];

  return (
    <div className={`stc-voice${isOwn ? " is-own" : ""}`}>
      <button
        type="button"
        className="stc-voice-play"
        aria-label={playing ? "Pause voice note" : "Play voice note"}
        onClick={() => setPlaying((p) => !p)}
      >
        {playing ? <IconPause size={14} /> : <IconPlay size={14} />}
      </button>
      <div className="stc-voice-track">
        <div className="stc-waveform" aria-hidden="true">
          {bars.slice(0, 28).map((val, i) => (
            <span
              key={i}
              className={`stc-wave-bar${playing && i < 12 ? " is-played" : i < 9 ? " is-played" : ""}`}
              style={{ height: `${Math.max(18, Math.min(100, val))}%` }}
            />
          ))}
        </div>
        <div className="stc-voice-meta st-tabular">
          <span>{formatDuration(media.durationMs ?? 42_000)}</span>
          <button
            type="button"
            className="stc-speed-pill st-tabular"
            aria-label={`Playback speed ${speed}x`}
            onClick={() => setSpeedIdx((i) => (i + 1) % SPEEDS.length)}
          >
            {speed}x
          </button>
        </div>
      </div>
    </div>
  );
});

export const MessageBubble = memo(function MessageBubble({
  message,
  isOwn,
  isFirstInGroup = true,
  isLastInGroup = true,
  showSender = false,
  secretMode = false,
  onReply,
  onReact,
  onEdit,
  onDeleteEveryone,
  onForward,
  onPin,
  onStar,
  onVotePoll,
  onViewOnce,
  onOpenMedia,
  onJumpToReply,
}: MessageBubbleProps) {
  const [hudOpen, setHudOpen] = useState(false);

  const cornerClass = [
    !isFirstInGroup ? "is-stacked-top" : "",
    !isLastInGroup ? "is-stacked-bottom" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const senderLabel =
    message.senderDisplayName || message.senderHandle.replace(/^@/, "");

  const totalPollVotes = message.poll
    ? message.poll.options.reduce((acc, o) => acc + o.voterAccounts.length, 0)
    : 0;

  const remainingLabel =
    message.ephemeralLabel ??
    (message.disappearsAtMs
      ? `${Math.max(1, Math.round((message.disappearsAtMs - Date.now()) / 60_000))}m remaining`
      : undefined);

  const copyText = () => {
    void navigator.clipboard?.writeText(message.text).catch(() => undefined);
  };

  if (message.deletedForEveryone) {
    return (
      <article
        id={`st-msg-${message.id}`}
        className={`stc-row${isOwn ? " is-own" : " is-peer"}`}
        data-message-id={message.id}
      >
        <div className="stc-bubble stc-bubble--tombstone">
          <span>Message deleted</span>
          <time className="stc-meta-time st-tabular">
            {formatTimeShort(message.sentAtMs)}
          </time>
        </div>
      </article>
    );
  }

  return (
    <article
      id={`st-msg-${message.id}`}
      className={`stc-row${isOwn ? " is-own" : " is-peer"}${showSender && !isFirstInGroup ? " is-tight" : ""}`}
      data-message-id={message.id}
      onMouseLeave={() => setHudOpen(false)}
    >
      {!isOwn && showSender && (
        <div className="stc-row-avatar">
          {isLastInGroup ? (
            <Avatar name={senderLabel} size="sm" />
          ) : (
            <span className="stc-avatar-spacer" aria-hidden="true" />
          )}
        </div>
      )}

      <div className={`stc-bubble-col${isOwn ? " is-own" : " is-peer"}`}>
        {!isOwn && showSender && isFirstInGroup && (
          <span className="stc-sender-name">{senderLabel}</span>
        )}

        <div className="stc-bubble-anchor">
          <div
            className={`stc-bubble${isOwn ? " stc-bubble--own" : " stc-bubble--peer"}${secretMode ? " is-secret" : ""} ${cornerClass}`}
            onContextMenu={(e) => {
              e.preventDefault();
              setHudOpen((o) => !o);
            }}
          >
            {message.forwarded && (
              <div className="stc-flag">
                <IconForward size={11} />
                <span>Forwarded</span>
              </div>
            )}

            {message.replyTo && (
              <button
                type="button"
                className="stc-quote"
                onClick={() => onJumpToReply?.(message.replyTo!.messageId)}
              >
                <span className="stc-quote-author">
                  {message.replyTo.senderHandle.replace(/^@/, "")}
                </span>
                <span className="stc-quote-text">{message.replyTo.snippet}</span>
              </button>
            )}

            {message.decryptFailed && (
              <div className="stc-decrypt-err">
                Decrypt failed — ask sender to resend
              </div>
            )}

            {message.media && (
              <div className="stc-media-slot">
                {message.media.viewOnce ? (
                  <button
                    type="button"
                    className={`stc-view-once-card${message.media.viewed ? " is-opened" : ""}`}
                    disabled={message.media.viewed}
                    onClick={() => onViewOnce?.(message)}
                  >
                    <IconEyeOnce size={22} />
                    <strong>
                      {message.media.viewed ? "Opened" : "Tap to View"}
                    </strong>
                    <span>{message.media.viewed ? "View-once media" : "View once"}</span>
                  </button>
                ) : message.media.kind === "voice_note" || message.media.kind === "audio" ? (
                  <VoiceNoteInline media={message.media} isOwn={isOwn} />
                ) : message.media.kind === "image" && message.media.thumbnailUrl ? (
                  <button
                    type="button"
                    className="stc-thumb-btn"
                    aria-label={`Open ${message.media.fileName}`}
                    onClick={() => onOpenMedia?.(message.media!, message)}
                  >
                    <img
                      src={message.media.thumbnailUrl}
                      alt={message.media.fileName}
                      className="stc-thumb-img"
                    />
                  </button>
                ) : (
                  <button
                    type="button"
                    className="stc-doc-card"
                    onClick={() => onOpenMedia?.(message.media!, message)}
                  >
                    <IconFile size={18} />
                    <div className="stc-doc-meta">
                      <strong>{message.media.fileName}</strong>
                      <span className="st-tabular">
                        {formatBytes(message.media.plaintextLen)}
                      </span>
                    </div>
                  </button>
                )}
              </div>
            )}

            {message.location && (
              <div className="stc-info-card">
                <IconMapPin size={16} />
                <div>
                  <strong>{message.location.label ?? "Shared location"}</strong>
                  <span className="st-tabular">
                    {message.location.latitude.toFixed(4)}, {message.location.longitude.toFixed(4)}
                  </span>
                </div>
              </div>
            )}

            {message.contactCard && (
              <div className="stc-info-card">
                <IconUser size={16} />
                <div>
                  <strong>{message.contactCard.displayName}</strong>
                  <span>@{message.contactCard.username.replace(/^@/, "")}</span>
                </div>
              </div>
            )}

            {message.text && (
              <div className="stc-text">
                <SafeMarkdown text={message.text} />
              </div>
            )}

            {message.poll && (
              <div className="stc-poll">
                <div className="stc-poll-q">{message.poll.question}</div>
                <div className="stc-poll-opts">
                  {message.poll.options.map((opt) => {
                    const count = opt.voterAccounts.length;
                    const pct =
                      totalPollVotes > 0
                        ? Math.round((count / totalPollVotes) * 100)
                        : 0;
                    const voted = count > 0;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        className={`stc-poll-opt${voted ? " is-voted" : ""}`}
                        onClick={() => onVotePoll?.(message, opt.id)}
                      >
                        <div className="stc-poll-opt-top">
                          <span className="stc-poll-radio" aria-hidden="true">
                            {voted ? count : ""}
                          </span>
                          <span className="stc-poll-label">{opt.label}</span>
                          <span className="stc-poll-pct st-tabular">
                            {pct}%{count > 0 ? ` · ${count}` : ""}
                          </span>
                        </div>
                        <div className="stc-poll-bar" aria-hidden="true">
                          <span
                            className="stc-poll-fill"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </button>
                    );
                  })}
                </div>
                <div className="stc-poll-foot st-tabular">
                  {totalPollVotes} {totalPollVotes === 1 ? "vote" : "votes"} ·{" "}
                  {message.poll.multiSelect ? "Multiple choice" : "Single choice"}
                  {message.poll.closesInLabel ? ` · ${message.poll.closesInLabel}` : ""}
                </div>
              </div>
            )}

            <div className="stc-meta">
              {remainingLabel && (
                <span className="stc-ephemeral-pill st-tabular">
                  <IconTimer size={10} />
                  {remainingLabel}
                </span>
              )}
              {message.pinned && <IconPin size={10} />}
              {message.starred && <IconStar size={10} />}
              {message.edited && <span>edited</span>}
              <time className="stc-meta-time st-tabular">
                {formatTimeShort(message.sentAtMs)}
              </time>
              {isOwn && (
                <span className="stc-receipt" aria-label={message.delivery}>
                  {message.delivery === "delivered" || message.delivery === "read" ? (
                    <IconChecks size={13} />
                  ) : (
                    <IconCheck size={13} />
                  )}
                </span>
              )}
            </div>
          </div>

          <div className={`stc-hover-trigger${isOwn ? " is-own" : " is-peer"}`}>
            <button
              type="button"
              className="stc-trigger-btn"
              aria-label="Reply"
              onClick={() => onReply?.(message)}
            >
              <IconReply size={13} />
            </button>
            <button
              type="button"
              className="stc-trigger-btn"
              aria-label="Message actions"
              aria-expanded={hudOpen}
              onClick={() => setHudOpen((o) => !o)}
            >
              <IconMore size={13} />
            </button>
          </div>

          <MessageActionHud
            message={message}
            isOwn={isOwn}
            open={hudOpen}
            onClose={() => setHudOpen(false)}
            onReact={(emoji) => onReact?.(message, emoji)}
            onReply={() => onReply?.(message)}
            onCopy={copyText}
            onEdit={onEdit ? () => onEdit(message) : undefined}
            onForward={() => onForward?.(message)}
            onPin={() => onPin?.(message)}
            onStar={() => onStar?.(message)}
            onDeleteEveryone={
              onDeleteEveryone ? () => onDeleteEveryone(message) : undefined
            }
          />
        </div>

        {message.reactions.length > 0 && (
          <div className={`stc-reactions${isOwn ? " is-own" : " is-peer"}`}>
            {message.reactions.map((rx) => (
              <button
                key={rx.emoji}
                type="button"
                aria-pressed={rx.reactedByMe}
                className={`stc-rx-pill st-tabular${rx.reactedByMe ? " is-mine" : ""}`}
                onClick={() => onReact?.(message, rx.emoji)}
              >
                <span>{rx.emoji}</span>
                <span>{rx.senderAccounts.length}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    </article>
  );
});
