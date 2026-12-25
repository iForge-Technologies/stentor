/**
 * `<EncryptedVaultView>` — Local encrypted files manager (Documents, Audio,
 * Keys, Signed PDFs) with storage quota bar.
 */
import { useMemo, useState } from "react";
import {
  IconAudioClip,
  IconDownload,
  IconFile,
  IconKey,
  IconLock,
  IconShieldCheck,
  IconVault,
} from "../icons";
import { Button, EmptyState, FilterChip } from "../primitives";
import { formatBytes, formatRelativeTime } from "../format";
import type { UiVaultItem } from "../types";

export interface EncryptedVaultViewProps {
  items: UiVaultItem[];
  quotaBytes?: number;
  embedded?: boolean;
  onAddFile?: () => void;
  onOpenItem?: (item: UiVaultItem) => void;
}

type VaultFilter = "all" | UiVaultItem["category"];

export function EncryptedVaultView({
  items,
  quotaBytes = 4 * 1024 * 1024 * 1024,
  embedded = false,
  onAddFile,
  onOpenItem,
}: EncryptedVaultViewProps) {
  const [filter, setFilter] = useState<VaultFilter>("all");

  const usedBytes = useMemo(
    () => items.reduce((sum, i) => sum + i.sizeBytes, 0),
    [items]
  );
  const usedPct = Math.min(100, Math.max(1, Math.round((usedBytes / quotaBytes) * 100)));

  const filtered = useMemo(
    () => (filter === "all" ? items : items.filter((i) => i.category === filter)),
    [items, filter]
  );

  const catIcon = (cat: UiVaultItem["category"]) => {
    switch (cat) {
      case "audio":
        return <IconAudioClip size={17} />;
      case "keys":
        return <IconKey size={17} />;
      case "signed_pdfs":
        return <IconShieldCheck size={17} />;
      default:
        return <IconFile size={17} />;
    }
  };

  return (
    <div className={embedded ? "stv-embedded" : "stv-view"}>
      {!embedded && (
        <header className="stv-header">
          <div>
            <h1 className="stv-title">Encrypted Vault</h1>
            <p className="stv-sub">Encrypted files stored locally on this device.</p>
          </div>
          {onAddFile && (
            <Button variant="primary" size="md" onClick={onAddFile}>
              <IconLock size={14} />
              <span>Add file</span>
            </Button>
          )}
        </header>
      )}

      <div className="stv-quota-card">
        <div className="stv-quota-top">
          <span>Encrypted storage usage</span>
          <span className="st-tabular">
            {formatBytes(usedBytes)} / {formatBytes(quotaBytes)}
          </span>
        </div>
        <div className="stv-quota-track" role="progressbar" aria-valuenow={usedPct} aria-valuemin={0} aria-valuemax={100}>
          <span className="stv-quota-fill" style={{ width: `${usedPct}%` }} />
        </div>
      </div>

      <div className="stv-filters">
        <FilterChip active={filter === "all"} onClick={() => setFilter("all")}>All</FilterChip>
        <FilterChip active={filter === "documents"} onClick={() => setFilter("documents")}>Documents</FilterChip>
        <FilterChip active={filter === "audio"} onClick={() => setFilter("audio")}>Audio</FilterChip>
        <FilterChip active={filter === "keys"} onClick={() => setFilter("keys")}>Keys</FilterChip>
        <FilterChip active={filter === "signed_pdfs"} onClick={() => setFilter("signed_pdfs")}>Signed PDFs</FilterChip>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={<IconVault size={22} />}
          title="Vault is empty"
          description="Encrypted documents, audio memos, and signed PDFs saved locally appear here."
        />
      ) : (
        <div className="stv-list">
          {filtered.map((item) => (
            <div key={item.id} className="stv-row">
              <span className="stv-icon">{catIcon(item.category)}</span>
              <div className="stv-copy">
                <strong>{item.name}</strong>
                <span className="st-tabular">
                  {formatBytes(item.sizeBytes)} · {formatRelativeTime(item.updatedAtMs)}
                </span>
              </div>
              {item.verified && (
                <span className="stv-verified">
                  <IconShieldCheck size={13} />
                  <span>Verified</span>
                </span>
              )}
              <Button
                variant="icon"
                size="sm"
                aria-label={`Download ${item.name}`}
                onClick={() => onOpenItem?.(item)}
              >
                <IconDownload size={15} />
              </Button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
