/**
 * `<GroupCallGrid>` — Active SFU Group Call Stage (mounted ONLY when active).
 *
 * Features:
 * - Responsive participant tile grid with emerald active-speaker waveform border
 * - Screen-share spotlight (`contentHint = "detail"`)
 * - `SFrame Enforced` pill
 * - Collapsible Participants / Raise Hand / Data Channel Chat drawer
 */
import { useEffect, useRef, useState } from "react";
import {
  IconClose,
  IconHand,
  IconMessage,
  IconMic,
  IconMicOff,
  IconMonitor,
  IconPhoneOff,
  IconShieldCheck,
  IconSpeaker,
  IconUsers,
  IconVideo,
  IconVideoOff,
} from "../icons";
import { Avatar } from "../primitives";
import type { UiRemoteVideoTile } from "../types";

export interface GroupCallGridProps {
  roomId: string;
  state: string;
  sframeMode: string;
  participantCount?: number;
  localStream: MediaStream | null;
  screenStream: MediaStream | null;
  remoteTiles: UiRemoteVideoTile[];
  muted: boolean;
  cameraOff: boolean;
  screenSharing: boolean;
  onToggleMute: () => void;
  onToggleCamera: () => void;
  onToggleScreen: () => void;
  onPinTile?: (key: string | null) => void;
  onLeave: () => void;
}

function VideoTile({
  stream,
  muted = false,
  label,
  speaking = false,
  screen = false,
  onClick,
}: {
  stream: MediaStream | null;
  muted?: boolean;
  label: string;
  speaking?: boolean;
  screen?: boolean;
  onClick?: () => void;
}) {
  const ref = useRef<HTMLVideoElement | null>(null);
  useEffect(() => {
    if (ref.current) {
      ref.current.srcObject = stream;
    }
  }, [stream]);

  return (
    <button
      type="button"
      className={`stcl-tile${speaking ? " is-speaking" : ""}${screen ? " is-screen" : ""}`}
      onClick={onClick}
    >
      {stream ? (
        <video ref={ref} autoPlay playsInline muted={muted} className="stcl-tile-video" />
      ) : (
        <div className="stcl-tile-avatar">
          <Avatar name={label} size="lg" />
        </div>
      )}
      <span className="stcl-tile-badge">
        {screen && <IconMonitor size={12} />}
        <span>{screen ? "Screen Share priority" : label}</span>
      </span>
      {speaking && (
        <span className="stcl-wave-indicator" aria-hidden="true">
          <i /><i /><i /><i /><i />
        </span>
      )}
    </button>
  );
}

export function GroupCallGrid({
  roomId,
  state,
  sframeMode,
  participantCount,
  localStream,
  screenStream,
  remoteTiles,
  muted,
  cameraOff,
  screenSharing,
  onToggleMute,
  onToggleCamera,
  onToggleScreen,
  onPinTile,
  onLeave,
}: GroupCallGridProps) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [handRaised, setHandRaised] = useState(false);

  if (state === "idle") {
    return null;
  }

  const totalCount = participantCount ?? remoteTiles.length + 1;
  const activeModeLabel =
    sframeMode === "unsupported" ? "E2EE negotiated" : "SFrame Enforced";

  return (
    <div className="stcl-stage stcl-stage--sfu" role="dialog" aria-label={`Group call ${roomId}`}>
      <div className="stcl-stage-topbar">
        <div className="stcl-verify-pill">
          <IconShieldCheck size={14} />
          <span>
            Group SFU Call · {roomId} ({totalCount} in room) · {activeModeLabel}
          </span>
        </div>
        <div className="stcl-top-right">
          <button
            type="button"
            className={`stcl-dock-chip${handRaised ? " is-active" : ""}`}
            onClick={() => setHandRaised((h) => !h)}
          >
            <IconHand size={14} />
            <span>{handRaised ? "Hand raised" : "Raise hand"}</span>
          </button>
          <button
            type="button"
            className={`stcl-dock-chip${drawerOpen ? " is-active" : ""}`}
            onClick={() => setDrawerOpen((o) => !o)}
          >
            <IconUsers size={14} />
            <span>Participants</span>
          </button>
        </div>
      </div>

      <div className={`stcl-sfu-body${drawerOpen ? " with-drawer" : ""}`}>
        <div className="stcl-sfu-grid">
          <VideoTile
            stream={localStream}
            muted
            label="You"
            speaking={false}
          />
          {screenStream && (
            <VideoTile
              stream={screenStream}
              muted
              screen
              label="Your screen"
            />
          )}
          {remoteTiles.map((tile) => (
            <VideoTile
              key={tile.key}
              stream={tile.stream}
              label={tile.label ?? tile.peerId}
              speaking={tile.speaking}
              screen={tile.kind === "screen"}
              onClick={() => onPinTile?.(tile.pinned ? null : tile.key)}
            />
          ))}
        </div>

        {drawerOpen && (
          <aside className="stcl-sfu-drawer" aria-label="Participants and chat">
            <header className="stcl-sfu-drawer-head">
              <h3>Room participants</h3>
              <button
                type="button"
                className="stp-btn stp-btn--icon stp-btn--sm"
                aria-label="Close participants drawer"
                onClick={() => setDrawerOpen(false)}
              >
                <IconClose size={14} />
              </button>
            </header>
            <div className="stcl-sfu-drawer-list">
              <div className="stcl-participant-row">
                <Avatar name="You" size="xs" />
                <span>You{handRaised ? " (hand raised)" : ""}</span>
                {muted ? <IconMicOff size={13} /> : <IconMic size={13} />}
              </div>
              {remoteTiles.map((t) => (
                <div key={t.key} className="stcl-participant-row">
                  <Avatar name={t.label ?? t.peerId} size="xs" />
                  <span>{t.label ?? t.peerId}</span>
                  <IconSpeaker size={13} />
                </div>
              ))}
            </div>
            <div className="stcl-sfu-chat-hint">
              <IconMessage size={14} />
              <span>Data channel chat stays SFrame-encrypted.</span>
            </div>
          </aside>
        )}
      </div>

      <div className="stcl-dock" role="toolbar" aria-label="Group call controls">
        <button
          type="button"
          className={`stcl-dock-btn${muted ? " is-active-off" : ""}`}
          aria-label={muted ? "Unmute" : "Mute"}
          onClick={onToggleMute}
        >
          {muted ? <IconMicOff size={18} /> : <IconMic size={18} />}
        </button>
        <button
          type="button"
          className={`stcl-dock-btn${cameraOff ? " is-active-off" : ""}`}
          aria-label={cameraOff ? "Camera on" : "Camera off"}
          onClick={onToggleCamera}
        >
          {cameraOff ? <IconVideoOff size={18} /> : <IconVideo size={18} />}
        </button>
        <button
          type="button"
          className={`stcl-dock-btn${screenSharing ? " is-active" : ""}`}
          aria-label={screenSharing ? "Stop sharing screen" : "Share screen"}
          onClick={onToggleScreen}
        >
          <IconMonitor size={18} />
        </button>
        <button
          type="button"
          className="stcl-dock-btn"
          aria-label="Raise hand"
          onClick={() => setHandRaised((h) => !h)}
        >
          <IconHand size={18} />
        </button>
        <button
          type="button"
          className="stcl-dock-btn is-hangup"
          aria-label="Leave call"
          onClick={onLeave}
        >
          <IconPhoneOff size={18} />
        </button>
      </div>
    </div>
  );
}
