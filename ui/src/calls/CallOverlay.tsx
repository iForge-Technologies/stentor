/**
 * `<CallOverlay>` — Active 1:1 DTLS-SRTP Call Stage & Mobile Incoming Call HUD.
 * Mounted ONLY when ringing / connecting / connected.
 */
import { useEffect, useState } from "react";
import type { RefObject } from "react";
import {
  IconMessage,
  IconMic,
  IconMicOff,
  IconMonitor,
  IconPhone,
  IconPhoneOff,
  IconShieldCheck,
  IconSpeaker,
  IconVideo,
  IconVideoOff,
} from "../icons";
import { Avatar } from "../primitives";

export type CallOverlayState =
  | "idle"
  | "calling"
  | "outgoing"
  | "incoming"
  | "ringing"
  | "connecting"
  | "connected"
  | "active"
  | "reconnecting"
  | "ended"
  | string;

export interface CallOverlayProps {
  callState: CallOverlayState;
  connState?: string;
  peerHandle: string;
  muted: boolean;
  cameraOff: boolean;
  relayMode?: boolean;
  answeredElsewhere?: boolean;
  error?: string | null;
  localVideoRef: RefObject<HTMLVideoElement | null>;
  remoteVideoRef: RefObject<HTMLVideoElement | null>;
  onAccept?: () => void;
  onDecline?: () => void;
  onToggleMute: () => void;
  onToggleCamera: () => void;
  onShareScreen?: () => void;
  onHangup: () => void;
}

function formatTimer(secs: number): string {
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function CallOverlay({
  callState,
  connState,
  peerHandle,
  muted,
  cameraOff,
  relayMode = false,
  answeredElsewhere = false,
  error = null,
  localVideoRef,
  remoteVideoRef,
  onAccept,
  onDecline,
  onToggleMute,
  onToggleCamera,
  onShareScreen,
  onHangup,
}: CallOverlayProps) {
  const [elapsed, setElapsed] = useState(0);
  const isIncoming = callState === "incoming" || callState === "ringing";
  const isConnected = callState === "active" || callState === "connected" || connState === "connected";

  useEffect(() => {
    if (!isConnected) {
      setElapsed(0);
      return;
    }
    const timer = window.setInterval(() => setElapsed((n) => n + 1), 1000);
    return () => window.clearInterval(timer);
  }, [isConnected]);

  if (callState === "idle" || callState === "ended") {
    return null;
  }

  const displayName = peerHandle.replace(/^@/, "") || "Contact";

  if (isIncoming && !answeredElsewhere) {
    return (
      <div className="stcl-stage stcl-stage--incoming" role="dialog" aria-label={`Incoming call from ${displayName}`}>
        <div className="stcl-incoming-backdrop" aria-hidden="true" />
        <div className="stcl-incoming-card">
          <div className="stcl-incoming-ring">
            <Avatar name={displayName} size="xl" />
          </div>
          <h2 className="stcl-incoming-name">{displayName}</h2>
          <p className="stcl-incoming-sub">
            <IconShieldCheck size={14} />
            <span>Stentor Encrypted Call · Identity Verified</span>
          </p>
          <div className="stcl-incoming-actions">
            <button
              type="button"
              className="stcl-round-btn is-danger"
              aria-label="Decline call"
              onClick={onDecline ?? onHangup}
            >
              <IconPhoneOff size={20} />
              <span>Decline</span>
            </button>
            <button
              type="button"
              className="stcl-round-btn is-accept"
              aria-label="Accept call"
              onClick={onAccept}
            >
              <IconPhone size={20} />
              <span>Accept</span>
            </button>
            <button
              type="button"
              className="stcl-round-btn is-neutral"
              aria-label="Reply with message"
              onClick={onDecline ?? onHangup}
            >
              <IconMessage size={18} />
              <span>Message</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="stcl-stage" role="dialog" aria-label={`Call with ${displayName}`}>
      <div className="stcl-stage-topbar">
        <div className="stcl-verify-pill">
          <IconShieldCheck size={14} />
          <span>DTLS-SRTP · Identity Verified · {relayMode ? "TURN relay" : "p2p direct"}</span>
        </div>
        <div className="stcl-timer-pill st-tabular">
          {isConnected ? formatTimer(elapsed) : "Connecting…"}
        </div>
      </div>

      {answeredElsewhere && (
        <div className="stcl-banner" role="status">
          Call answered on another linked device.
        </div>
      )}
      {error && (
        <div className="stcl-banner is-danger" role="alert">
          {error}
        </div>
      )}

      <div className="stcl-video-stage">
        <video
          ref={remoteVideoRef}
          autoPlay
          playsInline
          aria-label={`Remote video from ${displayName}`}
          className="stcl-remote-video"
        />
        <div className="stcl-remote-fallback">
          <Avatar name={displayName} size="xl" />
          <span className="stcl-stage-name">{displayName}</span>
        </div>
        <video
          ref={localVideoRef}
          autoPlay
          playsInline
          muted
          aria-label="Local self view"
          className="stcl-pip-video"
        />
      </div>

      <div className="stcl-dock" role="toolbar" aria-label="Call controls">
        <button
          type="button"
          className={`stcl-dock-btn${muted ? " is-active-off" : ""}`}
          aria-label={muted ? "Unmute microphone" : "Mute microphone"}
          onClick={onToggleMute}
        >
          {muted ? <IconMicOff size={18} /> : <IconMic size={18} />}
        </button>
        <button
          type="button"
          className={`stcl-dock-btn${cameraOff ? " is-active-off" : ""}`}
          aria-label={cameraOff ? "Turn camera on" : "Turn camera off"}
          onClick={onToggleCamera}
        >
          {cameraOff ? <IconVideoOff size={18} /> : <IconVideo size={18} />}
        </button>
        {onShareScreen && (
          <button
            type="button"
            className="stcl-dock-btn"
            aria-label="Share screen"
            onClick={onShareScreen}
          >
            <IconMonitor size={18} />
          </button>
        )}
        <button
          type="button"
          className="stcl-dock-btn"
          aria-label="Audio output"
        >
          <IconSpeaker size={18} />
        </button>
        <button
          type="button"
          className="stcl-dock-btn is-hangup"
          aria-label="Hang up"
          onClick={onHangup}
        >
          <IconPhoneOff size={18} />
        </button>
      </div>
    </div>
  );
}
