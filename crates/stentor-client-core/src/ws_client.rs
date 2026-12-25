//! Native WebSocket transport wrapping `tokio-tungstenite` for CLI, desktop, and tests.

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use stentor_core::{AccountId, ConversationId, DeviceId, MessageId};
use stentor_proto::{
    Ack, Auth, DEFAULT_MAX_FRAME_BYTES, Deliver, Envelope, Hello, Lane, RetentionClass,
    SendRequest, SyncRequest, decode_envelope, encode_envelope, envelope, make_envelope,
    send_request::Target,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message as WsMsg};

use crate::error::{ClientError, Result};
use crate::outbox::{OutboxItem, OutboxState};
use crate::store::{LocalMessage, LocalStore};

/// Events emitted by [`StentorWsClient::next_event`].
#[derive(Debug, Clone)]
pub enum ClientEvent {
    /// Incoming message delivered and persisted locally (bool = true if newly inserted).
    Message {
        /// Stored local message.
        message: LocalMessage,
        /// False if deduplicated against local store.
        is_new: bool,
    },
    /// Server acknowledged a sent message.
    SendAck {
        /// Client message ID acknowledged by the server.
        client_msg_id: MessageId,
        /// True if the server had already seen this ID.
        deduplicated: bool,
    },
    /// Paginated sync batch finished (`has_more = true` means request next page).
    SyncBatch {
        /// Number of items received.
        count: usize,
        /// Next cursor stored locally.
        next_cursor: u64,
        /// True if more pages remain.
        has_more: bool,
    },
    /// Connection closed cleanly or dropped.
    Closed,
}

/// Connected headless Stentor WebSocket client.
pub struct StentorWsClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    store: Arc<dyn LocalStore>,
    /// Authenticated account ID returned in `Ready`.
    pub account_id: AccountId,
    /// Authenticated device ID returned in `Ready`.
    pub device_id: DeviceId,
    /// Highest server mailbox sequence reported in `Ready`.
    pub highest_mailbox_seq: u64,
    /// Maximum frame byte size negotiated in `Ready`.
    pub max_frame_bytes: usize,
}

impl StentorWsClient {
    /// Connect to `ws_url`, perform `Hello` → `Auth` → `Ready` handshake, and bind `store`.
    pub async fn connect(
        ws_url: &str,
        device_token: &str,
        store: Arc<dyn LocalStore>,
    ) -> Result<Self> {
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        let hello = make_envelope(
            Bytes::from(MessageId::new_v7().to_vec()),
            envelope::Body::Hello(Hello {
                client_version: env!("CARGO_PKG_VERSION").into(),
                capabilities: vec!["opaque-v1".into()],
            }),
        );
        Self::write_env(&mut ws, &hello, DEFAULT_MAX_FRAME_BYTES).await?;

        let auth = make_envelope(
            Bytes::from(MessageId::new_v7().to_vec()),
            envelope::Body::Auth(Auth {
                device_token: Bytes::from(device_token.as_bytes().to_vec()),
                resume_token: Bytes::new(),
            }),
        );
        Self::write_env(&mut ws, &auth, DEFAULT_MAX_FRAME_BYTES).await?;

        let raw = ws
            .next()
            .await
            .ok_or_else(|| ClientError::Transport("closed before Ready".into()))?
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let WsMsg::Binary(bin) = raw else {
            return Err(ClientError::Transport("expected binary Ready frame".into()));
        };
        let env = decode_envelope(&bin, DEFAULT_MAX_FRAME_BYTES)?;
        match env.body {
            Some(envelope::Body::Ready(r)) => Ok(Self {
                ws,
                store,
                account_id: AccountId::try_from_slice(&r.account_id)?,
                device_id: DeviceId::try_from_slice(&r.device_id)?,
                highest_mailbox_seq: r.highest_mailbox_seq,
                max_frame_bytes: r.max_frame_bytes as usize,
            }),
            Some(envelope::Body::Error(e)) => Err(ClientError::Rejected(e.message)),
            _ => Err(ClientError::Transport("unexpected handshake reply".into())),
        }
    }

    async fn write_env(
        ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
        env: &Envelope,
        max_bytes: usize,
    ) -> Result<()> {
        let bytes = encode_envelope(env, max_bytes)?;
        ws.send(WsMsg::Binary(bytes.to_vec().into()))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    /// Durably enqueue an opaque message in the local outbox and transmit it.
    pub async fn send_opaque(
        &mut self,
        conversation_id: ConversationId,
        client_msg_id: MessageId,
        ciphertext: Vec<u8>,
        created_at_ms: u64,
    ) -> Result<()> {
        let item = OutboxItem {
            client_msg_id,
            conversation_id,
            ciphertext: ciphertext.clone(),
            attempts: 1,
            created_at_ms,
            state: OutboxState::Pending,
        };
        self.store.outbox_enqueue(&item)?;

        let env = make_envelope(
            Bytes::from(client_msg_id.to_vec()),
            envelope::Body::Send(SendRequest {
                client_msg_id: Bytes::from(client_msg_id.to_vec()),
                conversation_id: Bytes::from(conversation_id.to_vec()),
                target: Some(Target::GroupId(Bytes::from(conversation_id.to_vec()))),
                ciphertext: Bytes::from(ciphertext),
                lane: Lane::Reliable as i32,
                retention: RetentionClass::Application as i32,
                ttl_seconds: 0,
            }),
        );
        Self::write_env(&mut self.ws, &env, self.max_frame_bytes).await
    }

    /// Replay every pending message in the durable outbox (idempotent on the server).
    pub async fn flush_outbox(&mut self) -> Result<usize> {
        let pending = self.store.outbox_pending()?;
        let count = pending.len();
        for item in pending {
            let env = make_envelope(
                Bytes::from(item.client_msg_id.to_vec()),
                envelope::Body::Send(SendRequest {
                    client_msg_id: Bytes::from(item.client_msg_id.to_vec()),
                    conversation_id: Bytes::from(item.conversation_id.to_vec()),
                    target: Some(Target::GroupId(Bytes::from(item.conversation_id.to_vec()))),
                    ciphertext: Bytes::from(item.ciphertext),
                    lane: Lane::Reliable as i32,
                    retention: RetentionClass::Application as i32,
                    ttl_seconds: 0,
                }),
            );
            Self::write_env(&mut self.ws, &env, self.max_frame_bytes).await?;
        }
        Ok(count)
    }

    /// Request a paginated sync starting from the locally persisted cursor.
    pub async fn request_sync(&mut self, max_items: u32, max_bytes: u32) -> Result<()> {
        let after_seq = self.store.get_sync_cursor()?;
        let env = make_envelope(
            Bytes::from(MessageId::new_v7().to_vec()),
            envelope::Body::SyncReq(SyncRequest {
                after_seq,
                max_items,
                max_bytes,
            }),
        );
        Self::write_env(&mut self.ws, &env, self.max_frame_bytes).await
    }

    /// Acknowledge all mailbox entries up to `mailbox_seq`.
    pub async fn send_ack(&mut self, mailbox_seq: u64) -> Result<()> {
        let env = make_envelope(Bytes::new(), envelope::Body::Ack(Ack { mailbox_seq }));
        Self::write_env(&mut self.ws, &env, self.max_frame_bytes).await
    }

    fn ingest_deliver(&self, d: Deliver) -> Result<(LocalMessage, bool)> {
        let msg = LocalMessage {
            client_msg_id: MessageId::try_from_slice(&d.client_msg_id)?,
            conversation_id: ConversationId::try_from_slice(&d.conversation_id)?,
            sender_account: AccountId::try_from_slice(&d.sender_account)?,
            sender_device: DeviceId::try_from_slice(&d.sender_device)?,
            mailbox_seq: d.mailbox_seq,
            payload: d.ciphertext.to_vec(),
            server_ts_ms: d.server_ts_ms,
        };
        let is_new = self.store.put_message(&msg)?;
        self.store.set_sync_cursor(d.mailbox_seq)?;
        Ok((msg, is_new))
    }

    /// Read and process the next server event (automatically answering `Ping` and persisting `Deliver`).
    pub async fn next_event(&mut self) -> Result<ClientEvent> {
        loop {
            let Some(item) = self.ws.next().await else {
                return Ok(ClientEvent::Closed);
            };
            let msg = item.map_err(|e| ClientError::Transport(e.to_string()))?;
            let WsMsg::Binary(bin) = msg else {
                continue;
            };
            let env = decode_envelope(&bin, self.max_frame_bytes)?;
            match env.body {
                Some(envelope::Body::Ping(p)) => {
                    let pong = make_envelope(
                        env.request_id,
                        envelope::Body::Pong(stentor_proto::Pong { nonce: p.nonce }),
                    );
                    Self::write_env(&mut self.ws, &pong, self.max_frame_bytes).await?;
                }
                Some(envelope::Body::SendResp(resp)) => {
                    let mid = MessageId::try_from_slice(&resp.client_msg_id)?;
                    self.store.outbox_mark_sent(mid)?;
                    return Ok(ClientEvent::SendAck {
                        client_msg_id: mid,
                        deduplicated: resp.deduplicated,
                    });
                }
                Some(envelope::Body::Deliver(d)) => {
                    let (message, is_new) = self.ingest_deliver(d)?;
                    self.send_ack(message.mailbox_seq).await?;
                    return Ok(ClientEvent::Message { message, is_new });
                }
                Some(envelope::Body::SyncBatch(batch)) => {
                    let count = batch.items.len();
                    for item in batch.items {
                        let _ = self.ingest_deliver(item)?;
                    }
                    if batch.next_cursor > 0 {
                        self.store.set_sync_cursor(batch.next_cursor)?;
                        self.send_ack(batch.next_cursor).await?;
                    }
                    return Ok(ClientEvent::SyncBatch {
                        count,
                        next_cursor: batch.next_cursor,
                        has_more: batch.has_more,
                    });
                }
                Some(envelope::Body::Error(e)) => {
                    return Err(ClientError::Rejected(e.message));
                }
                _ => {}
            }
        }
    }

    /// Close the WebSocket gracefully.
    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}
