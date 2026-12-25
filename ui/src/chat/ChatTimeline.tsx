/**
 * `<ChatTimeline>` — Bottom-anchored scrollable message stream (`margin-top: auto`,
 * `max-width: 860px` centered, `padding-top: 84px; padding-bottom: 100px`).
 *
 * Uses bounded windowing when threads exceed `VIRTUALIZE_THRESHOLD` items so
 * long histories keep DOM size & layout work bounded while short threads render
 * identically with all nodes present.
 */
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { IconLock, IconTimer } from "../icons";
import { EmptyState } from "../primitives";
import { MessageBubble } from "./MessageBubble";
import type { UiConversation, UiMediaAttachment, UiMessage } from "../types";

export const TIMELINE_WINDOW_INITIAL = 120;
const TIMELINE_WINDOW_STEP = 60;

export interface TimelineAction {
  type:
    | "reply"
    | "react"
    | "edit"
    | "delete_everyone"
    | "forward"
    | "pin"
    | "star"
    | "vote_poll"
    | "view_once";
  message: UiMessage;
  emoji?: string;
  optionId?: string;
}

export interface ChatTimelineProps {
  conversation: UiConversation;
  messages: UiMessage[];
  myAccountId: string;
  onAction: (action: TimelineAction) => void;
  onOpenMedia?: (media: UiMediaAttachment, msg: UiMessage) => void;
  highlightedMessageId?: string | null;
}

export function ChatTimeline({
  conversation,
  messages,
  myAccountId,
  onAction,
  onOpenMedia,
  highlightedMessageId = null,
}: ChatTimelineProps) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const onActionRef = useRef(onAction);
  onActionRef.current = onAction;

  const [visibleCount, setVisibleCount] = useState(TIMELINE_WINDOW_INITIAL);
  const pendingScrollAdjustRef = useRef<number | null>(null);
  const prevConvIdRef = useRef(conversation.id);
  const prevLastMsgIdRef = useRef<string | null>(
    messages.length > 0 ? messages[messages.length - 1].id : null
  );

  // Reset window size when switching conversations.
  useEffect(() => {
    if (prevConvIdRef.current !== conversation.id) {
      prevConvIdRef.current = conversation.id;
      setVisibleCount(TIMELINE_WINDOW_INITIAL);
      pendingScrollAdjustRef.current = null;
    }
  }, [conversation.id]);

  // Expand the visible window automatically if a highlighted message is outside it.
  useEffect(() => {
    if (!highlightedMessageId) return;
    const idx = messages.findIndex((m) => m.id === highlightedMessageId);
    if (idx < 0) return;
    const required = messages.length - idx;
    if (required > visibleCount) {
      setVisibleCount(required + 10);
    }
  }, [highlightedMessageId, messages, visibleCount]);

  // Preserve scroll offset after prepending earlier windowed messages.
  useLayoutEffect(() => {
    const el = scrollRef.current;
    const prevHeight = pendingScrollAdjustRef.current;
    if (el && prevHeight !== null) {
      el.scrollTop += el.scrollHeight - prevHeight;
      pendingScrollAdjustRef.current = null;
    }
  }, [visibleCount]);

  const lastMsgId = messages.length > 0 ? messages[messages.length - 1].id : null;

  // Scroll to bottom on conversation change or when a new message is appended at the tail.
  useEffect(() => {
    if (pendingScrollAdjustRef.current !== null) return;
    const isNewTail = lastMsgId !== prevLastMsgIdRef.current;
    prevLastMsgIdRef.current = lastMsgId;
    if (isNewTail || messages.length === 0) {
      bottomRef.current?.scrollIntoView({ behavior: "auto" });
    }
  }, [conversation.id, lastMsgId, messages.length]);

  const hiddenCount =
    messages.length > visibleCount ? messages.length - visibleCount : 0;

  const visibleMessages = useMemo(
    () => (hiddenCount > 0 ? messages.slice(hiddenCount) : messages),
    [hiddenCount, messages]
  );

  const loadEarlier = useCallback(() => {
    if (hiddenCount <= 0) return;
    const el = scrollRef.current;
    if (el) {
      pendingScrollAdjustRef.current = el.scrollHeight;
    }
    setVisibleCount((prev) => prev + TIMELINE_WINDOW_STEP);
  }, [hiddenCount]);

  const handleScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el || hiddenCount <= 0) return;
    if (el.scrollTop < 120) {
      loadEarlier();
    }
  }, [hiddenCount, loadEarlier]);

  // Stable delegated handlers so untouched memoized MessageBubble rows skip re-renders.
  const handleReply = useCallback(
    (message: UiMessage) => onActionRef.current({ type: "reply", message }),
    []
  );
  const handleReact = useCallback(
    (message: UiMessage, emoji: string) =>
      onActionRef.current({ type: "react", message, emoji }),
    []
  );
  const handleEdit = useCallback(
    (message: UiMessage) => onActionRef.current({ type: "edit", message }),
    []
  );
  const handleDeleteEveryone = useCallback(
    (message: UiMessage) =>
      onActionRef.current({ type: "delete_everyone", message }),
    []
  );
  const handleForward = useCallback(
    (message: UiMessage) => onActionRef.current({ type: "forward", message }),
    []
  );
  const handlePin = useCallback(
    (message: UiMessage) => onActionRef.current({ type: "pin", message }),
    []
  );
  const handleStar = useCallback(
    (message: UiMessage) => onActionRef.current({ type: "star", message }),
    []
  );
  const handleVotePoll = useCallback(
    (message: UiMessage, optionId: string) =>
      onActionRef.current({ type: "vote_poll", message, optionId }),
    []
  );
  const handleViewOnce = useCallback(
    (message: UiMessage) => onActionRef.current({ type: "view_once", message }),
    []
  );
  const handleJumpToReply = useCallback(
    (id: string) => {
      const target = document.getElementById(`st-msg-${id}`);
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "center" });
        return;
      }
      const idx = messages.findIndex((m) => m.id === id);
      if (idx >= 0) {
        const required = messages.length - idx;
        if (required > visibleCount) {
          setVisibleCount(required + 10);
          window.requestAnimationFrame(() => {
            document
              .getElementById(`st-msg-${id}`)
              ?.scrollIntoView({ behavior: "smooth", block: "center" });
          });
        }
      }
    },
    [messages, visibleCount]
  );

  const showSender = conversation.kind === "group";

  return (
    <div
      ref={scrollRef}
      className="stc-timeline-scroll"
      role="log"
      aria-label={`${conversation.title} messages`}
      onScroll={handleScroll}
    >
      <div className="stc-timeline-inner">
        {conversation.secretMode && (
          <div className="stc-secret-banner" role="status">
            <IconTimer size={14} />
            <span>
              {conversation.disappearingTtlSecs
                ? `${Math.round(conversation.disappearingTtlSecs / 60)}m Disappearing`
                : "1h Disappearing"}{" "}
              · View-Once Media
            </span>
          </div>
        )}

        {messages.length === 0 ? (
          <EmptyState
            icon={<IconLock size={20} />}
            title="End-to-end encrypted"
            description="Messages stay encrypted between member devices. Say hello to start the thread."
          />
        ) : (
          <>
            {hiddenCount > 0 && (
              <div className="stc-day-divider">
                <button
                  type="button"
                  className="stc-load-earlier-btn"
                  onClick={loadEarlier}
                >
                  Show earlier messages ({hiddenCount})
                </button>
              </div>
            )}

            <div className="stc-day-divider">
              <span>Today</span>
            </div>

            {visibleMessages.map((msg, idx) => {
              const prev = visibleMessages[idx - 1];
              const next = visibleMessages[idx + 1];
              const isOwn = msg.senderAccount === myAccountId;
              const isFirst = !prev || prev.senderAccount !== msg.senderAccount;
              const isLast = !next || next.senderAccount !== msg.senderAccount;

              return (
                <div
                  key={msg.id}
                  className={
                    highlightedMessageId === msg.id ? "stc-msg-highlight" : undefined
                  }
                >
                  <MessageBubble
                    message={msg}
                    isOwn={isOwn}
                    isFirstInGroup={isFirst}
                    isLastInGroup={isLast}
                    showSender={showSender}
                    secretMode={Boolean(conversation.secretMode)}
                    onReply={handleReply}
                    onReact={handleReact}
                    onEdit={handleEdit}
                    onDeleteEveryone={handleDeleteEveryone}
                    onForward={handleForward}
                    onPin={handlePin}
                    onStar={handleStar}
                    onVotePoll={handleVotePoll}
                    onViewOnce={handleViewOnce}
                    onOpenMedia={onOpenMedia}
                    onJumpToReply={handleJumpToReply}
                  />
                </div>
              );
            })}
          </>
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}
