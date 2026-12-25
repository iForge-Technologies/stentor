//! Mailbox routing, group-addressed fan-out, receipts, and ephemeral event relay.

use bytes::Bytes;
use std::collections::HashSet;
use stentor_core::{AccountId, ConversationId, DeviceId, MessageId};
use stentor_proto::{
    self as proto, Deliver, Envelope, Ephemeral, Receipt, RetentionClass, SendRequest,
    SendResponse, SyncBatch, SyncRequest, encode_envelope, envelope, make_envelope,
    send_request::Target, validate_uuid_bytes,
};
use stentor_storage::{EnqueueMessage, RetentionKind};

use crate::server::{AppState, hub::PushResult};

fn map_retention(proto_ret: i32) -> RetentionKind {
    match RetentionClass::try_from(proto_ret) {
        Ok(RetentionClass::Handshake) => RetentionKind::Handshake,
        _ => RetentionKind::Application,
    }
}

fn map_retention_to_proto(kind: RetentionKind) -> i32 {
    match kind {
        RetentionKind::Application => RetentionClass::Application as i32,
        RetentionKind::Handshake => RetentionClass::Handshake as i32,
    }
}

/// Process a `SendRequest`: resolve target devices, persist atomically, and push live frames.
pub async fn handle_send(
    state: &AppState,
    sender_account: AccountId,
    sender_device: DeviceId,
    req_id: Bytes,
    req: SendRequest,
) -> Result<Envelope, (proto::ErrorCode, String)> {
    let client_msg_id = MessageId::from_bytes(
        validate_uuid_bytes("client_msg_id", &req.client_msg_id)
            .map_err(|e| (proto::ErrorCode::InvalidFrame, e.to_string()))?,
    );
    let conversation_id = ConversationId::from_bytes(
        validate_uuid_bytes("conversation_id", &req.conversation_id)
            .map_err(|e| (proto::ErrorCode::InvalidFrame, e.to_string()))?,
    );

    if req.ciphertext.is_empty() {
        return Err((
            proto::ErrorCode::InvalidFrame,
            "ciphertext cannot be empty".into(),
        ));
    }

    let now_ms = state.clock.now_ms();
    let retention = map_retention(req.retention);
    let default_ttl_secs = match retention {
        RetentionKind::Application => u64::from(state.config.mailbox.message_ttl_days) * 86_400,
        RetentionKind::Handshake => u64::from(state.config.mailbox.handshake_ttl_days) * 86_400,
    };
    let ttl_secs = if req.ttl_seconds == 0 {
        default_ttl_secs
    } else {
        u64::from(req.ttl_seconds).min(default_ttl_secs)
    };
    let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));

    // Resolve recipient device mailboxes.
    let mut target_set: HashSet<DeviceId> = HashSet::new();
    match req.target {
        Some(Target::GroupId(raw_gid)) => {
            let gid = ConversationId::from_bytes(
                validate_uuid_bytes("group_id", &raw_gid)
                    .map_err(|e| (proto::ErrorCode::InvalidFrame, e.to_string()))?,
            );
            let members = state
                .storage
                .list_conversation_members(gid)
                .await
                .map_err(|e| (proto::ErrorCode::Internal, e.to_string()))?;
            if let Ok(devs) = state
                .storage
                .list_active_devices_for_accounts(&members)
                .await
            {
                target_set.extend(devs);
            }
        }
        Some(Target::DirectDevices(list)) => {
            for raw_dev in list.device_ids {
                let did = DeviceId::from_bytes(
                    validate_uuid_bytes("device_id", &raw_dev)
                        .map_err(|e| (proto::ErrorCode::InvalidFrame, e.to_string()))?,
                );
                target_set.insert(did);
            }
            // Also fan out to the sender's other active devices for multi-device sync.
            if let Ok(devs) = state.storage.list_active_devices(sender_account).await {
                for d in devs {
                    if d != sender_device {
                        target_set.insert(d);
                    }
                }
            }
        }
        None => {
            return Err((
                proto::ErrorCode::InvalidFrame,
                "SendRequest missing target".into(),
            ));
        }
    }

    // Never deliver back to the exact sending device unless explicitly targeted in DirectDevices
    // (avoiding echo duplication on normal sends).
    target_set.remove(&sender_device);

    // Ensure sender is recorded as a member when using conversation routing so future
    // replies route cleanly in Phase 2 walking skeleton.
    let _ = state
        .storage
        .add_conversation_member(conversation_id, sender_account, now_ms)
        .await;

    let target_devices: Vec<DeviceId> = target_set.into_iter().collect();
    let ciphertext_bytes = req.ciphertext;
    let outcome = state
        .storage
        .enqueue_message(&EnqueueMessage {
            client_msg_id,
            conversation_id,
            sender_account,
            sender_device,
            target_devices,
            ciphertext: ciphertext_bytes.to_vec(),
            retention,
            server_ts_ms: now_ms,
            expires_at_ms,
        })
        .await
        .map_err(|e| (proto::ErrorCode::Internal, e.to_string()))?;

    let client_msg_bytes = Bytes::copy_from_slice(client_msg_id.as_bytes());
    if !outcome.deduplicated {
        metrics::counter!("stentor_messages_enqueued_total").increment(1);
        let mut offline_devices = Vec::new();
        let sealed = state.config.privacy.sealed_sender_enabled;
        let conv_bytes = Bytes::copy_from_slice(conversation_id.as_bytes());
        let sender_acc_bytes = Bytes::copy_from_slice(sender_account.as_bytes());
        let sender_dev_bytes = Bytes::copy_from_slice(sender_device.as_bytes());
        let proto_retention = map_retention_to_proto(retention);
        for (dest_dev, seq) in outcome.delivered_to {
            let mut deliver_msg = Deliver {
                mailbox_seq: seq,
                client_msg_id: client_msg_bytes.clone(),
                conversation_id: conv_bytes.clone(),
                sender_account: sender_acc_bytes.clone(),
                sender_device: sender_dev_bytes.clone(),
                ciphertext: ciphertext_bytes.clone(),
                server_ts_ms: now_ms,
                retention: proto_retention,
                franking_tag: Bytes::new(),
            };
            crate::server::privacy::apply_sealed_sender(&mut deliver_msg, sealed, false);
            let deliver = make_envelope(
                client_msg_bytes.clone(),
                envelope::Body::Deliver(deliver_msg),
            );
            if let Ok(frame) = encode_envelope(&deliver, state.config.gateway.max_frame_bytes) {
                if state.hub.try_send(dest_dev, frame) == PushResult::Sent {
                    metrics::counter!("stentor_messages_pushed_live_total").increment(1);
                } else {
                    offline_devices.push(dest_dev);
                }
            }
        }
        if !offline_devices.is_empty() && state.config.push.enabled {
            let _ = state
                .push_dispatcher
                .notify_message_wake(&offline_devices)
                .await;
        }
    }

    Ok(make_envelope(
        req_id,
        envelope::Body::SendResp(SendResponse {
            client_msg_id: client_msg_bytes,
            server_ts_ms: now_ms,
            deduplicated: outcome.deduplicated,
        }),
    ))
}

/// Process a paginated `SyncRequest` for `device_id`.
pub async fn handle_sync(
    state: &AppState,
    device_id: DeviceId,
    req_id: Bytes,
    req: SyncRequest,
) -> Result<Envelope, (proto::ErrorCode, String)> {
    let max_items = if req.max_items == 0 {
        state.config.gateway.max_sync_items
    } else {
        req.max_items.min(state.config.gateway.max_sync_items)
    };
    let max_bytes = if req.max_bytes == 0 {
        state.config.gateway.max_sync_bytes
    } else {
        req.max_bytes.min(state.config.gateway.max_sync_bytes)
    };

    let (items, has_more) = state
        .storage
        .fetch_mailbox(device_id, req.after_seq, max_items, max_bytes)
        .await
        .map_err(|e| (proto::ErrorCode::Internal, e.to_string()))?;

    let next_cursor = items.last().map_or(req.after_seq, |i| i.mailbox_seq);
    let deliver_items = items
        .into_iter()
        .map(|i| Deliver {
            mailbox_seq: i.mailbox_seq,
            client_msg_id: Bytes::from(i.client_msg_id.to_vec()),
            conversation_id: Bytes::from(i.conversation_id.to_vec()),
            sender_account: Bytes::from(i.sender_account.to_vec()),
            sender_device: Bytes::from(i.sender_device.to_vec()),
            ciphertext: Bytes::from(i.ciphertext),
            server_ts_ms: i.server_ts_ms,
            retention: map_retention_to_proto(i.retention),
            franking_tag: Bytes::new(),
        })
        .collect();

    Ok(make_envelope(
        req_id,
        envelope::Body::SyncBatch(SyncBatch {
            items: deliver_items,
            next_cursor,
            has_more,
            truncated_groups: Vec::new(),
        }),
    ))
}

/// Relay a receipt to online members of the conversation.
pub async fn handle_receipt(
    state: &AppState,
    sender_account: AccountId,
    sender_device: DeviceId,
    mut receipt: Receipt,
) {
    let Ok(conv_bytes) = validate_uuid_bytes("conversation_id", &receipt.conversation_id) else {
        return;
    };
    let conv_id = ConversationId::from_bytes(conv_bytes);
    receipt.sender_account = Bytes::from(sender_account.to_vec());
    receipt.sender_device = Bytes::from(sender_device.to_vec());
    receipt.server_ts_ms = state.clock.now_ms();

    let Ok(members) = state.storage.list_conversation_members(conv_id).await else {
        return;
    };
    let env = make_envelope(Bytes::new(), envelope::Body::Receipt(receipt));
    let Ok(frame) = encode_envelope(&env, state.config.gateway.max_frame_bytes) else {
        return;
    };
    for member in members {
        for dev in state.hub.online_devices_for(member) {
            if dev != sender_device {
                let _ = state.hub.try_send(dev, frame.clone());
            }
        }
    }
}

/// Relay a droppable ephemeral event (typing/recording/presence) to online peers.
pub async fn handle_ephemeral(
    state: &AppState,
    sender_account: AccountId,
    sender_device: DeviceId,
    mut eph: Ephemeral,
) {
    let Ok(conv_bytes) = validate_uuid_bytes("conversation_id", &eph.conversation_id) else {
        return;
    };
    let conv_id = ConversationId::from_bytes(conv_bytes);
    eph.sender_account = Bytes::from(sender_account.to_vec());
    eph.sender_device = Bytes::from(sender_device.to_vec());

    let Ok(members) = state.storage.list_conversation_members(conv_id).await else {
        return;
    };
    let env = make_envelope(Bytes::new(), envelope::Body::Ephemeral(eph));
    let Ok(frame) = encode_envelope(&env, state.config.gateway.max_frame_bytes) else {
        return;
    };
    for member in members {
        for dev in state.hub.online_devices_for(member) {
            if dev != sender_device {
                let _ = state.hub.try_send(dev, frame.clone());
            }
        }
    }
}
