/**
 * `<RecoveryVaultModal>` — 24-word cryptographic recovery seed grid.
 */
import { useState } from "react";
import { IconCheck, IconCopy, IconShieldCheck, IconWarning } from "../icons";
import { Button, Modal } from "../primitives";

export interface RecoveryVaultModalProps {
  open: boolean;
  onClose: () => void;
  words?: string[];
  onConfirm?: () => void;
}

const DEFAULT_SAMPLE_WORDS = [
  "echo", "pulse", "matrix", "shield", "quartz", "timber",
  "token", "river", "cedar", "paper", "anchor", "harbor",
  "prism", "slate", "orbit", "beacon", "forest", "signal",
  "cipher", "copper", "meadow", "silver", "delta", "summit",
];

export function RecoveryVaultModal({
  open,
  onClose,
  words = DEFAULT_SAMPLE_WORDS,
  onConfirm,
}: RecoveryVaultModalProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    void navigator.clipboard?.writeText(words.join(" ")).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Identity Recovery Vault"
      subtitle="24-word key to restore your E2EE identity across devices."
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={handleCopy}>
            {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
            <span>{copied ? "Copied" : "Copy seed"}</span>
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              onConfirm?.();
              onClose();
            }}
          >
            <IconShieldCheck size={14} />
            <span>Verify & confirm key</span>
          </Button>
        </>
      }
    >
      <div className="st-seed-grid" aria-label="24-word recovery seed">
        {words.slice(0, 24).map((word, idx) => (
          <div key={`${idx}-${word}`} className="st-seed-cell">
            <span className="st-seed-num st-tabular">{idx + 1}.</span>
            <span className="st-seed-word">{word}</span>
          </div>
        ))}
      </div>

      <div className="st-amber-banner" style={{ marginTop: 16 }}>
        <IconWarning size={16} />
        <div>
          <strong>Save offline</strong>
          <p>
            This key never leaves your device. It is the only way to recover your E2EE account if all linked devices are lost.
          </p>
        </div>
      </div>
    </Modal>
  );
}
