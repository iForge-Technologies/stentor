/**
 * `<BroadcastListModal>` — Broadcast list management & encrypted fan-out send.
 */
import { useState } from "react";
import { IconSend } from "../icons";
import { Button, Input, Modal, SegmentedCard } from "../primitives";
import type { UiBroadcastList } from "../types";

export interface BroadcastListModalProps {
  open: boolean;
  lists: UiBroadcastList[];
  onCreateList: (name: string) => void;
  onSendBroadcast: (listId: string, text: string) => void;
  onClose: () => void;
}

export function BroadcastListModal({
  open,
  lists,
  onCreateList,
  onSendBroadcast,
  onClose,
}: BroadcastListModalProps) {
  const [name, setName] = useState("");
  const [message, setMessage] = useState("");
  const [selectedId, setSelectedId] = useState<string>(lists[0]?.id ?? "");

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Broadcast lists"
      subtitle="Send one encrypted message to multiple recipients individually."
      size="sm"
    >
      <div className="st-stack">
        <div className="stcl-join-row">
          <Input
            placeholder="New list name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <Button
            variant="secondary"
            disabled={!name.trim()}
            onClick={() => {
              onCreateList(name.trim());
              setName("");
            }}
          >
            Create
          </Button>
        </div>

        <SegmentedCard title="Lists">
          {lists.map((l) => (
            <button
              key={l.id}
              type="button"
              className={`sto-bcast-row${selectedId === l.id ? " is-active" : ""}`}
              onClick={() => setSelectedId(l.id)}
            >
              <strong>{l.name}</strong>
              <span className="st-tabular">{l.recipientAccounts.length} recipients</span>
            </button>
          ))}
        </SegmentedCard>

        <div className="stcl-join-row">
          <Input
            placeholder="Broadcast message…"
            value={message}
            onChange={(e) => setMessage(e.target.value)}
          />
          <Button
            variant="primary"
            disabled={!selectedId || !message.trim()}
            onClick={() => {
              onSendBroadcast(selectedId, message.trim());
              setMessage("");
              onClose();
            }}
          >
            <IconSend size={14} />
            <span>Send</span>
          </Button>
        </div>
      </div>
    </Modal>
  );
}
