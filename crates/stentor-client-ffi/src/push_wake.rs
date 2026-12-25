//! Background push-wake validation and decryption helper for mobile extensions
//! (Android `FirebaseMessagingService` and iOS `UNNotificationServiceExtension`).

use std::sync::Arc;

use serde_json::Value;
use stentor_core::{CallId, push::PushKind};
use stentor_crypto::MlsIncoming;

use crate::error::StentorFfiError;
use crate::mls::{FfiMlsSession, parse_conversation_id};

const MAX_WAKE_JSON_BYTES: usize = 2048;
const MAX_PREVIEW_CHARS: usize = 180;
const FALLBACK_MESSAGE_PREVIEW: &str = "New encrypted message";

/// Classification of a content-free wake-up push envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiWakeKind {
    /// Generic mailbox wake-up prompting ciphertext fetch over WebSocket/HTTPS.
    MessageWake,
    /// High-priority wake-up for an incoming 1:1 call ring.
    CallRing,
    /// Cancellation wake-up emitted when a call is answered elsewhere, hung up, or timed out.
    CallCancel,
}

/// Safe, validated result returned to mobile push extensions.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPushWakeResult {
    /// Validated wake classification.
    pub kind: FfiWakeKind,
    /// Call session UUID string (present only for `CallRing` and `CallCancel`).
    pub call_id: Option<String>,
    /// Requested TTL in seconds.
    pub expires_in_secs: u32,
    /// Whether the wake should be handled at high/urgent priority.
    pub high_priority: bool,
    /// `true` if `ciphertext_bytes` was successfully MLS-decrypted inside this helper.
    pub decrypted: bool,
    /// Sanitized local notification preview string (never populated from the server wake payload).
    pub notification_preview: Option<String>,
    /// Authenticated sender device UUID string when an application frame was decrypted.
    pub sender_device_id: Option<String>,
}

impl std::fmt::Debug for FfiPushWakeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiPushWakeResult")
            .field("kind", &self.kind)
            .field("call_id", &self.call_id)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("high_priority", &self.high_priority)
            .field("decrypted", &self.decrypted)
            .field(
                "notification_preview",
                &self.notification_preview.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sender_device_id", &self.sender_device_id)
            .finish()
    }
}

/// Validate a strictly content-free push wake JSON payload and, for `message_wake`,
/// optionally decrypt a fetched MLS ciphertext frame into a safe local notification preview.
///
/// Rejects any unexpected field (such as `body`, `text`, `sender`, `preview`, `sdp`, or `ice`)
/// to enforce the Stentor blind-server push invariant at the client boundary as well.
#[uniffi::export]
pub fn process_background_push_wake(
    wake_json: String,
    group_id: Option<String>,
    ciphertext_bytes: Option<Vec<u8>>,
    mls_session: Option<Arc<FfiMlsSession>>,
    show_preview: bool,
) -> Result<FfiPushWakeResult, StentorFfiError> {
    if wake_json.len() > MAX_WAKE_JSON_BYTES {
        return Err(StentorFfiError::InvalidWakePayload(
            "wake payload exceeds maximum allowed size".into(),
        ));
    }

    let value: Value = serde_json::from_str(&wake_json)
        .map_err(|e| StentorFfiError::InvalidWakePayload(format!("invalid JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| StentorFfiError::InvalidWakePayload("expected JSON object".into()))?;

    // Strict allow-list: reject ANY unexpected/plaintext field.
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "type" | "kind" | "call_id" | "expires_in_secs" | "high_priority"
        ) {
            return Err(StentorFfiError::InvalidWakePayload(format!(
                "unexpected field '{key}' violates content-free push invariant"
            )));
        }
    }

    let msg_type = obj.get("type").and_then(Value::as_str).ok_or_else(|| {
        StentorFfiError::InvalidWakePayload("missing or invalid 'type' field".into())
    })?;
    if msg_type != "wake" {
        return Err(StentorFfiError::InvalidWakePayload(
            "wake 'type' must equal 'wake'".into(),
        ));
    }

    let kind_val = obj
        .get("kind")
        .ok_or_else(|| StentorFfiError::InvalidWakePayload("missing 'kind' field".into()))?;
    let push_kind: PushKind = serde_json::from_value(kind_val.clone())
        .map_err(|e| StentorFfiError::InvalidWakePayload(format!("invalid 'kind': {e}")))?;

    let expires_in_secs = obj
        .get("expires_in_secs")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            StentorFfiError::InvalidWakePayload("missing or invalid 'expires_in_secs'".into())
        })?;
    if expires_in_secs == 0 {
        return Err(StentorFfiError::InvalidWakePayload(
            "'expires_in_secs' must be >= 1".into(),
        ));
    }

    let high_priority = obj
        .get("high_priority")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            StentorFfiError::InvalidWakePayload("missing or invalid 'high_priority'".into())
        })?;

    let call_id_opt = match obj.get("call_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let parsed = CallId::parse_str(s).map_err(|e| {
                StentorFfiError::InvalidWakePayload(format!("invalid 'call_id': {e}"))
            })?;
            Some(parsed.to_string())
        }
        Some(_) => {
            return Err(StentorFfiError::InvalidWakePayload(
                "'call_id' must be a UUID string".into(),
            ));
        }
    };

    let ffi_kind = match push_kind {
        PushKind::MessageWake => {
            if call_id_opt.is_some() {
                return Err(StentorFfiError::InvalidWakePayload(
                    "message_wake must not include 'call_id'".into(),
                ));
            }
            FfiWakeKind::MessageWake
        }
        PushKind::CallRing => {
            if call_id_opt.is_none() {
                return Err(StentorFfiError::InvalidWakePayload(
                    "call_ring must include 'call_id'".into(),
                ));
            }
            FfiWakeKind::CallRing
        }
        PushKind::CallCancel => {
            if call_id_opt.is_none() {
                return Err(StentorFfiError::InvalidWakePayload(
                    "call_cancel must include 'call_id'".into(),
                ));
            }
            FfiWakeKind::CallCancel
        }
    };

    let mut decrypted = false;
    let mut notification_preview = None;
    let mut sender_device_id = None;

    if ffi_kind == FfiWakeKind::MessageWake {
        match (group_id, ciphertext_bytes, mls_session) {
            (Some(gid), Some(ct), Some(session)) => {
                let conv = parse_conversation_id(&gid)?;
                let mut guard = session.lock()?;
                match guard
                    .process_incoming(conv, &ct)
                    .map_err(|e| StentorFfiError::Mls(e.to_string()))?
                {
                    MlsIncoming::Application {
                        plaintext,
                        sender_device,
                    } => {
                        let plaintext = zeroize::Zeroizing::new(plaintext);
                        decrypted = true;
                        sender_device_id = sender_device.map(|d| d.to_string());
                        notification_preview = Some(if show_preview {
                            sanitize_preview(&plaintext)
                        } else {
                            FALLBACK_MESSAGE_PREVIEW.into()
                        });
                    }
                    MlsIncoming::CommitMerged { .. } => {
                        decrypted = true;
                        notification_preview = None;
                    }
                }
            }
            _ => {
                notification_preview = Some(FALLBACK_MESSAGE_PREVIEW.into());
            }
        }
    }

    Ok(FfiPushWakeResult {
        kind: ffi_kind,
        call_id: call_id_opt,
        expires_in_secs,
        high_priority,
        decrypted,
        notification_preview,
        sender_device_id,
    })
}

fn sanitize_preview(plaintext: &[u8]) -> String {
    let raw = String::from_utf8_lossy(plaintext);
    let mut out = String::new();
    let mut truncated = false;
    let mut count = 0usize;
    let mut seen_non_ws = false;
    let mut pending_space = false;

    for ch in raw.chars() {
        let mapped = if ch.is_control() && ch != ' ' {
            ' '
        } else {
            ch
        };
        if mapped.is_whitespace() {
            if seen_non_ws {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if count >= MAX_PREVIEW_CHARS {
                truncated = true;
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= MAX_PREVIEW_CHARS {
            truncated = true;
            break;
        }
        out.push(mapped);
        count += 1;
        seen_non_ws = true;
    }

    if out.is_empty() {
        return FALLBACK_MESSAGE_PREVIEW.into();
    }
    if truncated {
        out.push('…');
    }
    out
}
