//! WebSocket protobuf gateway: handshake, heartbeats, resume, backpressure, shutdown.

use axum::{
    extract::{
        ConnectInfo, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::IntoResponse,
};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::time::Duration;
use stentor_core::Redacted;
use stentor_proto::{
    self as proto, ErrorCode, Pong, Ready, decode_envelope, encode_envelope, envelope,
    make_envelope,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::server::{AppState, auth::authenticate_token, calls, messaging, sfu};

/// `GET /v1/ws` WebSocket upgrade handler.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> impl IntoResponse {
    if !state.limiter.check(peer.ip()) {
        return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if state.hub.active_count() >= state.config.gateway.max_connections {
        metrics::counter!("stentor_gateway_rejected_max_conn_total").increment(1);
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let max_frame = state.config.gateway.max_frame_bytes;
    let read_buf = state.config.gateway.ws_read_buffer_bytes;
    let write_buf = state.config.gateway.ws_write_buffer_bytes;
    ws.read_buffer_size(read_buf)
        .write_buffer_size(write_buf)
        .max_write_buffer_size(write_buf.saturating_add(max_frame))
        .max_message_size(max_frame)
        .max_frame_size(max_frame)
        .on_upgrade(move |socket| handle_socket(socket, state, peer))
        .into_response()
}

fn error_frame(
    req_id: Bytes,
    code: ErrorCode,
    message: impl Into<String>,
    retryable: bool,
    max_bytes: usize,
) -> Option<Bytes> {
    let env = make_envelope(
        req_id,
        envelope::Body::Error(proto::Error {
            code: code as i32,
            message: message.into(),
            retryable,
            retry_after_ms: if retryable { 500 } else { 0 },
        }),
    );
    encode_envelope(&env, max_bytes).ok()
}

async fn send_ws_bytes(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    bytes: Bytes,
) -> bool {
    sink.send(Message::Binary(bytes)).await.is_ok()
}

async fn handle_socket(socket: WebSocket, state: AppState, peer: SocketAddr) {
    let max_frame = state.config.gateway.max_frame_bytes;
    let (mut sink, mut stream) = socket.split();

    // Handshake deadline prevents half-open connections from pinning memory.
    let handshake_res = tokio::time::timeout(Duration::from_secs(10), async {
        let mut saw_hello = false;
        while let Some(Ok(msg)) = stream.next().await {
            let Message::Binary(bin) = msg else {
                continue;
            };
            let env = match decode_envelope(&bin, max_frame) {
                Ok(e) => e,
                Err(err) => {
                    if let Some(f) = error_frame(
                        Bytes::new(),
                        ErrorCode::InvalidFrame,
                        err.to_string(),
                        false,
                        max_frame,
                    ) {
                        let _ = send_ws_bytes(&mut sink, f).await;
                    }
                    return None;
                }
            };
            match env.body {
                Some(envelope::Body::Hello(hello)) => {
                    debug!(client = %hello.client_version, "ws hello received");
                    saw_hello = true;
                }
                Some(envelope::Body::Auth(auth)) if saw_hello => {
                    let Ok(tok_str) = std::str::from_utf8(&auth.device_token) else {
                        if let Some(f) = error_frame(
                            env.request_id,
                            ErrorCode::Unauthorized,
                            "token must be UTF-8",
                            false,
                            max_frame,
                        ) {
                            let _ = send_ws_bytes(&mut sink, f).await;
                        }
                        return None;
                    };
                    return match authenticate_token(&state, tok_str).await {
                        Ok(ctx) => Some((ctx, env.request_id)),
                        Err(msg) => {
                            if let Some(f) = error_frame(
                                env.request_id,
                                ErrorCode::Unauthorized,
                                msg,
                                false,
                                max_frame,
                            ) {
                                let _ = send_ws_bytes(&mut sink, f).await;
                            }
                            None
                        }
                    };
                }
                _ => {
                    if let Some(f) = error_frame(
                        env.request_id,
                        ErrorCode::Unauthorized,
                        "expected Hello then Auth",
                        false,
                        max_frame,
                    ) {
                        let _ = send_ws_bytes(&mut sink, f).await;
                    }
                    return None;
                }
            }
        }
        None
    })
    .await;

    let Some((ctx, auth_req_id)) = handshake_res.ok().flatten() else {
        let _ = sink.close().await;
        return;
    };

    let highest_seq = state
        .storage
        .highest_mailbox_seq(ctx.device_id)
        .await
        .unwrap_or(0);
    let resume_token = stentor_crypto::generate_opaque_token(state.rng.as_ref(), "rsm")
        .map(|t| Bytes::from(t.expose().as_bytes().to_vec()))
        .unwrap_or_default();

    let ready = make_envelope(
        auth_req_id,
        envelope::Body::Ready(Ready {
            server_time_ms: state.clock.now_ms(),
            resume_token,
            max_frame_bytes: u32::try_from(max_frame).unwrap_or(u32::MAX),
            max_outbound_window: u32::try_from(state.config.gateway.max_outbound_window)
                .unwrap_or(128),
            account_id: Bytes::from(ctx.account_id.to_vec()),
            device_id: Bytes::from(ctx.device_id.to_vec()),
            highest_mailbox_seq: highest_seq,
        }),
    );
    if let Ok(bytes) = encode_envelope(&ready, max_frame)
        && !send_ws_bytes(&mut sink, bytes).await
    {
        return;
    }

    let (tx, mut rx) = mpsc::channel::<Bytes>(state.config.gateway.max_outbound_window);
    let _ = state
        .hub
        .register(ctx.account_id, ctx.device_id, tx.clone());
    info!(
        account = %Redacted(ctx.account_id.as_bytes()),
        device = %Redacted(ctx.device_id.as_bytes()),
        "gateway session ready"
    );

    let shutdown = state.shutdown.clone();
    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if sink.send(Message::Binary(frame)).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let idle_timeout = Duration::from_secs(state.config.gateway.idle_timeout_secs.max(5));
    let mut heartbeat = tokio::time::interval(Duration::from_secs(
        state.config.gateway.heartbeat_interval_secs.max(1),
    ));
    heartbeat.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                debug!("gateway closing connection on shutdown");
                break;
            }
            _ = heartbeat.tick() => {
                let ping = make_envelope(Bytes::new(), envelope::Body::Ping(proto::Ping { nonce: state.clock.now_ms() }));
                if let Ok(frame) = encode_envelope(&ping, max_frame)
                    && tx.try_send(frame).is_err()
                {
                    break;
                }
            }
            incoming = tokio::time::timeout(idle_timeout, stream.next()) => {
                let Ok(Some(Ok(msg))) = incoming else {
                    break;
                };
                match msg {
                    Message::Binary(bin) => {
                        if !state.limiter.check(peer.ip()) {
                            if let Some(f) = error_frame(Bytes::new(), ErrorCode::RateLimited, "rate limit exceeded", true, max_frame) {
                                let _ = tx.try_send(f);
                            }
                            continue;
                        }
                        let env = match decode_envelope(&bin, max_frame) {
                            Ok(e) => e,
                            Err(err) => {
                                if let Some(f) = error_frame(Bytes::new(), ErrorCode::InvalidFrame, err.to_string(), false, max_frame) {
                                    let _ = tx.try_send(f);
                                }
                                continue;
                            }
                        };
                        match env.body {
                            Some(envelope::Body::Ping(p)) => {
                                let pong = make_envelope(env.request_id, envelope::Body::Pong(Pong { nonce: p.nonce }));
                                if let Ok(f) = encode_envelope(&pong, max_frame) {
                                    let _ = tx.try_send(f);
                                }
                            }
                            Some(envelope::Body::Pong(_)) => {}
                            Some(envelope::Body::Send(send_req)) => {
                                match messaging::handle_send(&state, ctx.account_id, ctx.device_id, env.request_id.clone(), send_req).await {
                                    Ok(resp) => {
                                        if let Ok(f) = encode_envelope(&resp, max_frame) {
                                            let _ = tx.try_send(f);
                                        }
                                    }
                                    Err((code, msg)) => {
                                        if let Some(f) = error_frame(env.request_id, code, msg, false, max_frame) {
                                            let _ = tx.try_send(f);
                                        }
                                    }
                                }
                            }
                            Some(envelope::Body::SyncReq(sync_req)) => {
                                match messaging::handle_sync(&state, ctx.device_id, env.request_id.clone(), sync_req).await {
                                    Ok(batch) => {
                                        if let Ok(f) = encode_envelope(&batch, max_frame) {
                                            let _ = tx.try_send(f);
                                        }
                                    }
                                    Err((code, msg)) => {
                                        if let Some(f) = error_frame(env.request_id, code, msg, true, max_frame) {
                                            let _ = tx.try_send(f);
                                        }
                                    }
                                }
                            }
                            Some(envelope::Body::Ack(ack)) => {
                                if let Err(err) = state.storage.ack_mailbox(ctx.device_id, ack.mailbox_seq).await {
                                    warn!(error = %err, "mailbox ack failed");
                                }
                            }
                            Some(envelope::Body::Receipt(receipt)) => {
                                messaging::handle_receipt(&state, ctx.account_id, ctx.device_id, receipt).await;
                            }
                            Some(envelope::Body::Ephemeral(eph)) => {
                                messaging::handle_ephemeral(&state, ctx.account_id, ctx.device_id, eph).await;
                            }
                            Some(envelope::Body::CallSignal(sig)) => {
                                calls::handle_ws_call_signal(&state, ctx.account_id, ctx.device_id, env.request_id, sig).await;
                            }
                            Some(envelope::Body::GroupCallJoin(join)) => {
                                sfu::handle_ws_group_call_join(&state, ctx.account_id, ctx.device_id, env.request_id, join).await;
                            }
                            Some(envelope::Body::GroupCallLeave(leave)) => {
                                sfu::handle_ws_group_call_leave(&state, ctx.account_id, ctx.device_id, env.request_id, leave).await;
                            }
                            Some(envelope::Body::GroupCallSignal(sig)) => {
                                sfu::handle_ws_group_call_signal(&state, ctx.account_id, ctx.device_id, env.request_id, sig).await;
                            }
                            Some(envelope::Body::TrackPublish(track)) => {
                                sfu::handle_ws_track_publish(&state, ctx.account_id, ctx.device_id, env.request_id, track).await;
                            }
                            Some(envelope::Body::SubscriptionUpdate(sub)) => {
                                sfu::handle_ws_subscription_update(&state, ctx.account_id, ctx.device_id, env.request_id, sub).await;
                            }
                            _ => {
                                if let Some(f) = error_frame(env.request_id, ErrorCode::InvalidFrame, "unsupported frame in current phase", false, max_frame) {
                                    let _ = tx.try_send(f);
                                }
                            }
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) | Message::Text(_) => {}
                }
            }
        }
    }

    state
        .sfu
        .evict_device_and_broadcast(&state, ctx.device_id)
        .await;
    state.hub.unregister(ctx.account_id, ctx.device_id, &tx);
    drop(tx);
    let _ = writer.await;
}
