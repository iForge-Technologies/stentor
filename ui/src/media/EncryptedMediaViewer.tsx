/**
 * `<EncryptedMediaViewer>` — Full-screen lightbox for decrypted photos &
 * seekable Range video/audio (`STREAM · Encrypted` pill, floating glass scrubber,
 * download/forward) + side Shared Media / Docs / Voice gallery.
 */
import { useEffect, useState } from "react";
import {
  IconClose,
  IconDownload,
  IconFile,
  IconForward,
  IconLock,
} from "../icons";
import { Button, FilterChip } from "../primitives";
import { formatBytes } from "../format";
import type { UiMediaAttachment } from "../types";

export interface EncryptedMediaViewerProps {
  attachment: UiMediaAttachment;
  src: string;
  gallery?: UiMediaAttachment[];
  onForward?: (att: UiMediaAttachment) => void;
  onSelectAttachment?: (att: UiMediaAttachment) => void;
  onClose: () => void;
}

export function EncryptedMediaViewer({
  attachment,
  src,
  gallery = [],
  onForward,
  onSelectAttachment,
  onClose,
}: EncryptedMediaViewerProps) {
  const [tab, setTab] = useState<"all" | "media" | "docs" | "voice">("all");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const filtered = gallery.filter((g) => {
    if (tab === "media") return g.kind === "image" || g.kind === "video";
    if (tab === "docs") return g.kind === "document";
    if (tab === "voice") return g.kind === "voice_note" || g.kind === "audio";
    return true;
  });

  return (
    <div className="stm-backdrop" role="dialog" aria-modal="true" aria-label={attachment.fileName}>
      <div className="stm-main">
        <header className="stm-topbar">
          <div className="stm-meta">
            <span className="stm-enc-pill">
              <IconLock size={12} />
              <span>STREAM · Encrypted</span>
            </span>
            <span className="stm-filename">{attachment.fileName}</span>
            <span className="stm-size st-tabular">
              {formatBytes(attachment.plaintextLen)}
            </span>
          </div>
          <div className="stm-actions">
            {onForward && (
              <Button variant="secondary" size="sm" onClick={() => onForward(attachment)}>
                <IconForward size={14} />
                <span>Forward</span>
              </Button>
            )}
            <a className="stp-btn stp-btn--secondary stp-btn--sm" href={src} download={attachment.fileName}>
              <IconDownload size={14} />
              <span>Download</span>
            </a>
            <Button variant="icon" size="sm" aria-label="Close media viewer" onClick={onClose}>
              <IconClose size={16} />
            </Button>
          </div>
        </header>

        {attachment.viewOnce && (
          <div className="stm-viewonce-note" role="status">
            View-once media is client-enforced (honor system). Recipients can still capture screenshots.
          </div>
        )}

        <div className="stm-stage">
          {attachment.kind === "image" ? (
            <img src={src} alt={attachment.fileName} className="stm-img" />
          ) : attachment.kind === "video" ? (
            <video src={src} controls className="stm-video" />
          ) : (
            <div className="stm-audio-card">
              <IconFile size={32} />
              <strong>{attachment.fileName}</strong>
              <audio src={src} controls className="stm-audio" />
            </div>
          )}
        </div>
      </div>

      {gallery.length > 0 && (
        <aside className="stm-gallery" aria-label="Shared media gallery">
          <h3>Shared in chat</h3>
          <div className="stm-gallery-tabs">
            <FilterChip active={tab === "all"} onClick={() => setTab("all")}>All</FilterChip>
            <FilterChip active={tab === "media"} onClick={() => setTab("media")}>Media</FilterChip>
            <FilterChip active={tab === "docs"} onClick={() => setTab("docs")}>Docs</FilterChip>
            <FilterChip active={tab === "voice"} onClick={() => setTab("voice")}>Voice</FilterChip>
          </div>
          <div className="stm-gallery-list">
            {filtered.map((item) => (
              <button
                key={item.blobId}
                type="button"
                className={`stm-gallery-item${item.blobId === attachment.blobId ? " is-active" : ""}`}
                onClick={() => onSelectAttachment?.(item)}
              >
                <IconFile size={15} />
                <div>
                  <strong>{item.fileName}</strong>
                  <span className="st-tabular">{formatBytes(item.plaintextLen)}</span>
                </div>
              </button>
            ))}
          </div>
        </aside>
      )}
    </div>
  );
}
