/**
 * `<CallLinksPanel>` — Shareable Call Links workspace matching the Phase 11
 * Nano Banana reference mockup. Supports Video/Audio policy, guest & approval
 * switches, expiry & participant chips, opaque token generation, active link
 * list (Copy/Revoke), inline deterministic QR preview, and Join as Guest strip.
 */
import { useMemo, useState } from "react";
import {
  IconCheck,
  IconCopy,
  IconLock,
  IconQrCode,
  IconUsers,
  IconVideo,
  IconWaves,
} from "../icons";
import { formatMessage, useI18n } from "../i18n";
import { Button, Input, Modal, ToggleSwitch } from "../primitives";
import type { UiCallLink, UiCallLinkExpiry } from "../types";

export interface CallLinksPanelProps {
  links: UiCallLink[];
  onGenerateLink: (policy: {
    label: string;
    video: boolean;
    allowGuests: boolean;
    requireApproval: boolean;
    expiry: UiCallLinkExpiry;
    maxParticipants: number;
  }) => UiCallLink | void;
  onRevokeLink: (linkId: string) => void;
  onJoinAsGuest: (displayName: string, link: UiCallLink | null) => void;
}

function buildDeterministicQrMatrix(seedText: string, size = 21): boolean[][] {
  let hash = 2166136261;
  for (let i = 0; i < seedText.length; i += 1) {
    hash ^= seedText.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const matrix: boolean[][] = Array.from({ length: size }, () =>
    Array.from({ length: size }, () => false)
  );
  const drawFinder = (r0: number, c0: number) => {
    for (let r = 0; r < 7; r += 1) {
      for (let c = 0; c < 7; c += 1) {
        const edge = r === 0 || r === 6 || c === 0 || c === 6;
        const inner = r >= 2 && r <= 4 && c >= 2 && c <= 4;
        matrix[r0 + r][c0 + c] = edge || inner;
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      const inFinder =
        (r < 8 && c < 8) || (r < 8 && c >= size - 8) || (r >= size - 8 && c < 8);
      if (inFinder) continue;
      hash ^= (r * 31 + c * 17) | 0;
      hash = Math.imul(hash, 16777619);
      matrix[r][c] = (hash & 1) === 1;
    }
  }
  return matrix;
}

export function CallLinksPanel({
  links,
  onGenerateLink,
  onRevokeLink,
  onJoinAsGuest,
}: CallLinksPanelProps) {
  const { t } = useI18n();
  const [video, setVideo] = useState(true);
  const [allowGuests, setAllowGuests] = useState(true);
  const [requireApproval, setRequireApproval] = useState(true);
  const [expiry, setExpiry] = useState<UiCallLinkExpiry>("24h");
  const [maxParticipants, setMaxParticipants] = useState<number>(25);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [qrLink, setQrLink] = useState<UiCallLink | null>(null);
  const [guestName, setGuestName] = useState("");
  const [guestFeedback, setGuestFeedback] = useState<string | null>(null);

  const activeLinks = useMemo(
    () => links.filter((l) => !l.revoked),
    [links]
  );
  const latestLink = activeLinks[0] ?? null;

  const copyText = (key: string, text: string) => {
    void navigator.clipboard?.writeText(text).catch(() => undefined);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
  };

  const handleGenerate = () => {
    const created = onGenerateLink({
      label: t.callLinks.defaultLinkLabel,
      video,
      allowGuests,
      requireApproval,
      expiry,
      maxParticipants,
    });
    if (created) {
      copyText("generated", created.shareUrl);
    }
  };

  const handleGuestJoin = () => {
    const clean = guestName.trim();
    if (!clean) return;
    onJoinAsGuest(clean, latestLink);
    setGuestFeedback(
      latestLink?.requireApproval
        ? formatMessage(t.callLinks.guestPendingMsg, { name: clean })
        : formatMessage(t.callLinks.guestJoinedMsg, { name: clean })
    );
    window.setTimeout(() => setGuestFeedback(null), 3200);
  };

  const qrMatrix = useMemo(
    () => (qrLink ? buildDeterministicQrMatrix(qrLink.shareUrl) : []),
    [qrLink]
  );

  return (
    <div className="stlk-wrap">
      <div className="stlk-grid">
        {/* Create Shareable Call Link Card */}
        <section className="stlk-card" aria-label={t.callLinks.createCardTitle}>
          <header className="stlk-card-head">
            <h2 className="stlk-card-title">{t.callLinks.createCardTitle}</h2>
            <p className="stlk-card-sub">{t.callLinks.createCardSub}</p>
          </header>

          <div className="stlk-field">
            <span className="stlk-label">{t.callLinks.callType}</span>
            <div className="stlk-seg-two" role="group" aria-label={t.callLinks.callType}>
              <button
                type="button"
                aria-pressed={video}
                className={`stlk-seg-btn${video ? " is-active" : ""}`}
                onClick={() => setVideo(true)}
              >
                <IconVideo size={15} />
                <span>{t.callLinks.video}</span>
              </button>
              <button
                type="button"
                aria-pressed={!video}
                className={`stlk-seg-btn${!video ? " is-active" : ""}`}
                onClick={() => setVideo(false)}
              >
                <IconWaves size={15} />
                <span>{t.callLinks.audio}</span>
              </button>
            </div>
          </div>

          <div className="stlk-field">
            <span className="stlk-label">{t.callLinks.permissions}</span>
            <div className="stlk-toggles">
              <ToggleSwitch
                checked={allowGuests}
                onChange={setAllowGuests}
                label={t.callLinks.allowGuests}
              />
              <ToggleSwitch
                checked={requireApproval}
                onChange={setRequireApproval}
                label={t.callLinks.requireApproval}
              />
            </div>
          </div>

          <div className="stlk-field">
            <span className="stlk-label">{t.callLinks.linkExpiry}</span>
            <div className="stlk-seg-three" role="group" aria-label={t.callLinks.linkExpiry}>
              {(
                [
                  ["24h", t.callLinks.expiry24h],
                  ["7d", t.callLinks.expiry7d],
                  ["never", t.callLinks.expiryNever],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={expiry === id}
                  className={`stlk-seg-btn st-tabular${expiry === id ? " is-active" : ""}`}
                  onClick={() => setExpiry(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="stlk-field">
            <span className="stlk-label">{t.callLinks.maxParticipants}</span>
            <div
              className="stlk-seg-three"
              role="group"
              aria-label={t.callLinks.maxParticipants}
            >
              {[8, 25, 50].map((cap) => (
                <button
                  key={cap}
                  type="button"
                  aria-pressed={maxParticipants === cap}
                  className={`stlk-seg-btn st-tabular${maxParticipants === cap ? " is-active" : ""}`}
                  onClick={() => setMaxParticipants(cap)}
                >
                  {cap}
                </button>
              ))}
            </div>
          </div>

          <Button
            variant="primary"
            size="lg"
            fullWidth
            className="stlk-generate-btn"
            onClick={handleGenerate}
          >
            {t.callLinks.generateLink}
          </Button>

          {latestLink && (
            <div className="stlk-generated-row">
              <span className="stlk-generated-url">{latestLink.shareUrl}</span>
              <Button
                variant="primary"
                size="sm"
                className="stlk-icon-square"
                aria-label={
                  copiedKey === "generated" ? t.callLinks.copied : t.callLinks.copy
                }
                onClick={() => copyText("generated", latestLink.shareUrl)}
              >
                {copiedKey === "generated" ? (
                  <IconCheck size={15} />
                ) : (
                  <IconCopy size={15} />
                )}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                className="stlk-icon-square"
                aria-label={t.callLinks.showQr}
                onClick={() => setQrLink(latestLink)}
              >
                <IconQrCode size={15} />
              </Button>
            </div>
          )}
        </section>

        {/* Active Call Links Card */}
        <section className="stlk-card" aria-label={t.callLinks.activeLinksTitle}>
          <header className="stlk-card-head">
            <h2 className="stlk-card-title">{t.callLinks.activeLinksTitle}</h2>
            <p className="stlk-card-sub">{t.callLinks.activeLinksSub}</p>
          </header>

          <div className="stlk-active-list">
            {activeLinks.length === 0 ? (
              <p className="stlk-empty">{t.callLinks.noActiveLinks}</p>
            ) : (
              activeLinks.map((link) => (
                <article key={link.id} className="stlk-link-item">
                  <div className="stlk-link-copy">
                    <h3 className="stlk-link-title">{link.label}</h3>
                    <span className="stlk-link-code">{link.shortCode}</span>
                    <div className="stlk-link-chips">
                      <span className="stlk-chip st-tabular">
                        {link.expiry === "never"
                          ? t.callLinks.neverExpires
                          : formatMessage(t.callLinks.expiresIn, {
                              label: link.expiresLabel,
                            })}
                      </span>
                      {link.allowGuests && (
                        <span className="stlk-chip">{t.callLinks.guestEnabled}</span>
                      )}
                    </div>
                    <span className="stlk-link-count st-tabular">
                      <IconUsers size={13} />
                      <span>
                        {link.activeParticipants} / {link.maxParticipants}
                      </span>
                    </span>
                  </div>

                  <div className="stlk-link-actions">
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => copyText(link.id, link.shareUrl)}
                    >
                      {copiedKey === link.id ? (
                        <IconCheck size={14} />
                      ) : (
                        <IconCopy size={14} />
                      )}
                      <span>
                        {copiedKey === link.id
                          ? t.callLinks.copied
                          : t.callLinks.copy}
                      </span>
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      className="stlk-revoke-btn"
                      onClick={() => onRevokeLink(link.id)}
                    >
                      {t.callLinks.revoke}
                    </Button>
                  </div>
                </article>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Join as Guest Strip */}
      <section className="stlk-guest-strip" aria-label={t.callLinks.joinAsGuestTitle}>
        <div className="stlk-guest-copy">
          <h3>{t.callLinks.joinAsGuestTitle}</h3>
          <p>{guestFeedback ?? t.callLinks.joinAsGuestSub}</p>
        </div>
        <div className="stlk-guest-controls">
          <div className="stlk-guest-input">
            <Input
              aria-label={t.callLinks.displayNamePlaceholder}
              placeholder={t.callLinks.displayNamePlaceholder}
              value={guestName}
              onChange={(e) => setGuestName(e.target.value)}
            />
          </div>
          <Button
            variant="secondary"
            size="md"
            disabled={!guestName.trim()}
            onClick={handleGuestJoin}
          >
            {t.callLinks.joinCall}
          </Button>
          <span className="stlk-sframe-pill">
            <IconLock size={13} />
            <span>{t.callLinks.sframeBadge}</span>
          </span>
        </div>
      </section>

      <Modal
        open={Boolean(qrLink)}
        onClose={() => setQrLink(null)}
        title={t.callLinks.qrModalTitle}
        subtitle={qrLink?.label ?? t.callLinks.qrModalSub}
        size="sm"
        footer={
          <Button variant="primary" onClick={() => setQrLink(null)}>
            {t.callLinks.close}
          </Button>
        }
      >
        {qrLink && (
          <div className="stlk-qr-box">
            <svg
              viewBox="0 0 21 21"
              className="stlk-qr-svg"
              role="img"
              aria-label={qrLink.shareUrl}
            >
              {qrMatrix.map((row, r) =>
                row.map((on, c) =>
                  on ? (
                    <rect key={`${r}-${c}`} x={c} y={r} width={1} height={1} />
                  ) : null
                )
              )}
            </svg>
            <span className="stlk-qr-url">{qrLink.shareUrl}</span>
          </div>
        )}
      </Modal>
    </div>
  );
}
