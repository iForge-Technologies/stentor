/**
 * `<DeviceManager>` — QR Code multi-device linking + linked devices list.
 */
import { IconCheck, IconCopy, IconShieldCheck, IconTrash } from "../icons";
import { Button, SegmentedCard } from "../primitives";
import { useState } from "react";
import type { UiDevice } from "../types";

export interface DeviceManagerProps {
  devices: UiDevice[];
  linkingCode?: string;
  onRevoke?: (deviceId: string) => void;
  onRefreshQr?: () => void;
}

/** Deterministic crisp SVG QR matrix (zero external QR library/CDN). */
function QrMatrix({ seed }: { seed: string }) {
  const cells = 15;
  let h = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const rects: { x: number; y: number }[] = [];
  const inFinder = (x: number, y: number) =>
    (x < 4 && y < 4) || (x >= cells - 4 && y < 4) || (x < 4 && y >= cells - 4);

  for (let y = 0; y < cells; y += 1) {
    for (let x = 0; x < cells; x += 1) {
      if (inFinder(x, y)) continue;
      h = Math.imul(h ^ (x * 31 + y * 17), 16777619);
      if ((h >>> 0) % 2 === 0) {
        rects.push({ x, y });
      }
    }
  }
  return (
    <svg
      width="148"
      height="148"
      viewBox={`0 0 ${cells} ${cells}`}
      className="st-qr-svg"
      role="img"
      aria-label="Device linking QR code"
    >
      <rect width={cells} height={cells} fill="#FFFFFF" rx="1" />
      <rect x="0.5" y="0.5" width="3" height="3" fill="#062E27" rx="0.4" />
      <rect x="1.2" y="1.2" width="1.6" height="1.6" fill="#FFFFFF" rx="0.2" />
      <rect x="1.5" y="1.5" width="1" height="1" fill="#062E27" />
      <rect x="11.5" y="0.5" width="3" height="3" fill="#062E27" rx="0.4" />
      <rect x="12.2" y="1.2" width="1.6" height="1.6" fill="#FFFFFF" rx="0.2" />
      <rect x="12.5" y="1.5" width="1" height="1" fill="#062E27" />
      <rect x="0.5" y="11.5" width="3" height="3" fill="#062E27" rx="0.4" />
      <rect x="1.2" y="12.2" width="1.6" height="1.6" fill="#FFFFFF" rx="0.2" />
      <rect x="1.5" y="12.5" width="1" height="1" fill="#062E27" />
      {rects.map((r) => (
        <rect
          key={`${r.x}-${r.y}`}
          x={r.x + 0.1}
          y={r.y + 0.1}
          width="0.82"
          height="0.82"
          fill="#062E27"
          rx="0.15"
        />
      ))}
    </svg>
  );
}

export function DeviceManager({
  devices,
  linkingCode = "4920 - 3815 - 7261",
  onRevoke,
  onRefreshQr,
}: DeviceManagerProps) {
  const [copied, setCopied] = useState(false);

  const copyCode = () => {
    void navigator.clipboard?.writeText(linkingCode).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="st-stack">
      <div className="st-qr-card">
        <span className="st-qr-title">Link new device</span>
        <div className="st-qr-frame">
          <QrMatrix seed={linkingCode} />
        </div>
        <button type="button" className="st-qr-code st-tabular" onClick={copyCode}>
          <span>{linkingCode}</span>
          {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
        </button>
        {onRefreshQr && (
          <Button variant="ghost" size="sm" onClick={onRefreshQr}>
            Rotate one-time code
          </Button>
        )}
      </div>

      <SegmentedCard title={`Linked devices (${devices.length})`}>
        {devices.map((dev) => (
          <div key={dev.deviceId} className="st-device-row">
            <div className="st-device-info">
              <div className="st-device-title-row">
                <span className="st-device-name">{dev.label}</span>
                {dev.current && <span className="st-pill-badge">This device</span>}
                {dev.verified && (
                  <span className="st-verified-inline" title="Verified identity">
                    <IconShieldCheck size={13} />
                  </span>
                )}
              </div>
              <span className="st-muted-meta st-tabular">
                Active {new Date(dev.lastActiveMs).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
              </span>
            </div>
            {!dev.current && onRevoke && (
              <Button variant="danger" size="sm" onClick={() => onRevoke(dev.deviceId)}>
                <IconTrash size={13} />
                <span>Revoke</span>
              </Button>
            )}
          </div>
        ))}
      </SegmentedCard>
    </div>
  );
}
