/**
 * `<ChatHeader>` — Floating Liquid Glass chat header with progressive blur fade.
 * Stories NEVER appear inside open chats.
 */
import { memo } from "react";
import {
  IconArrowLeft,
  IconLock,
  IconPanelRight,
  IconPhone,
  IconSearch,
  IconShieldCheck,
  IconUsers,
  IconVideo,
} from "../icons";
import { Avatar, Button } from "../primitives";
import type { UiConversation } from "../types";

export interface ChatHeaderProps {
  conversation: UiConversation;
  onBack?: () => void;
  onAudioCall: () => void;
  onVideoCall: () => void;
  onOpenSearch: () => void;
  onOpenSecurity: () => void;
  onToggleInfo: () => void;
  infoOpen?: boolean;
  searchOpen?: boolean;
}

export const ChatHeader = memo(function ChatHeader({
  conversation,
  onBack,
  onAudioCall,
  onVideoCall,
  onOpenSearch,
  onOpenSecurity,
  onToggleInfo,
  infoOpen = false,
  searchOpen = false,
}: ChatHeaderProps) {
  const subtitle =
    conversation.kind === "group"
      ? `${conversation.memberCount} members`
      : conversation.secretMode
        ? "Secret chat · E2EE"
        : conversation.online
          ? "Online"
          : conversation.handle;

  return (
    <div className="stc-header-wrap">
      <div className="stc-fade-top" aria-hidden="true" />
      <header
        className={`stc-header${conversation.secretMode ? " is-secret" : ""}`}
      >
        <div className="stc-header-left">
          {onBack && (
            <Button
              variant="icon"
              size="sm"
              className="stc-back-btn"
              aria-label="Back to chats"
              onClick={onBack}
            >
              <IconArrowLeft size={17} />
            </Button>
          )}
          <Avatar
            name={conversation.title}
            src={conversation.avatarUrl}
            size="sm"
            online={conversation.online && conversation.kind === "direct"}
            icon={
              conversation.secretMode ? (
                <IconLock size={15} className="sts-icon-ephemeral" />
              ) : conversation.kind === "group" ? (
                <IconUsers size={15} />
              ) : undefined
            }
          />
          <div className="stc-header-meta">
            <span className="stc-header-title">{conversation.title}</span>
            <span className="stc-header-sub">
              <span>{subtitle}</span>
              <span aria-hidden="true">·</span>
              <IconLock
                size={11}
                className={conversation.secretMode ? "sts-icon-ephemeral" : ""}
              />
            </span>
          </div>
        </div>

        <div className="stc-header-actions">
          <div className="stc-call-pill-group">
            <Button
              variant="ghost"
              size="sm"
              aria-label="Start audio call"
              onClick={onAudioCall}
              className="stc-call-pill-btn"
            >
              <IconPhone size={15} />
              <span className="stc-call-pill-label">Audio</span>
            </Button>
            <Button
              variant="ghost"
              size="sm"
              aria-label="Start video call"
              onClick={onVideoCall}
              className="stc-call-pill-btn"
            >
              <IconVideo size={15} />
              <span className="stc-call-pill-label">Video</span>
            </Button>
          </div>
          <Button
            variant="icon"
            size="sm"
            active={searchOpen}
            className="stc-hide-mobile"
            aria-label="Search messages"
            aria-pressed={searchOpen}
            onClick={onOpenSearch}
          >
            <IconSearch size={16} />
          </Button>
          <Button
            variant="icon"
            size="sm"
            className="stc-hide-mobile"
            aria-label="Verify safety number"
            onClick={onOpenSecurity}
          >
            <IconShieldCheck size={16} />
          </Button>
          <Button
            variant="icon"
            size="sm"
            active={infoOpen}
            aria-label="Group details"
            aria-pressed={infoOpen}
            onClick={onToggleInfo}
          >
            <IconPanelRight size={16} />
          </Button>
        </div>
      </header>
    </div>
  );
});
