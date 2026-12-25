/**
 * `<SafetyNumberModal>` — 60-digit tabular-nums verification grid & MLS epoch metadata.
 */
import { IconCheck, IconQrCode, IconShieldCheck } from "../icons";
import { Button, Modal } from "../primitives";

export interface SafetyNumberModalProps {
  open: boolean;
  peerHandle: string;
  safetyNumber: string;
  verified: boolean;
  mlsEpoch?: number;
  onVerify: (verified: boolean) => void;
  onClose: () => void;
}

export function SafetyNumberModal({
  open,
  peerHandle,
  safetyNumber,
  verified,
  mlsEpoch,
  onVerify,
  onClose,
}: SafetyNumberModalProps) {
  const groups = safetyNumber.trim().split(/\s+/).filter(Boolean);
  const cleanHandle = peerHandle.replace(/^@/, "");

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Safety number"
      subtitle={`Compare these 60 digits with @${cleanHandle} out of band.`}
      size="sm"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            <IconQrCode size={14} />
            <span>Scan QR</span>
          </Button>
          <Button
            variant={verified ? "secondary" : "primary"}
            onClick={() => onVerify(!verified)}
          >
            {verified ? <IconCheck size={14} /> : <IconShieldCheck size={14} />}
            <span>{verified ? "Verified" : "Mark as verified"}</span>
          </Button>
        </>
      }
    >
      <div className="st-safety-grid st-tabular" aria-label="60-digit safety number">
        {groups.map((chunk, i) => (
          <span key={`${i}-${chunk}`} className="st-safety-chunk">
            {chunk}
          </span>
        ))}
      </div>

      <div className="st-safety-meta">
        <span>
          Status:{" "}
          <strong className={verified ? "st-text-accent" : ""}>
            {verified ? "Verified contact" : "Unverified"}
          </strong>
        </span>
        {mlsEpoch !== undefined && (
          <span className="st-tabular">MLS epoch {mlsEpoch}</span>
        )}
      </div>
    </Modal>
  );
}
