//! Native OS notification validation, privacy redaction, and Tauri command.
//!
//! # Security contract
//!
//! [`show_decrypted_notification`] MUST only be called by the frontend **after**
//! client-side E2EE decryption completes. Never pass raw ciphertext, server
//! push payloads, or unauthenticated network strings into this command.
//!
//! This module does not log notification titles or bodies.

use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;
use thiserror::Error;

/// Maximum permitted length of a notification title in Unicode scalar values.
pub const MAX_TITLE_CHARS: usize = 128;
/// Maximum permitted length of a notification body in Unicode scalar values.
pub const MAX_BODY_CHARS: usize = 512;
/// Maximum permitted length of a conversation tag in ASCII bytes.
pub const MAX_TAG_BYTES: usize = 128;

/// Fallback body shown when privacy mode disables message previews.
pub const REDACTED_MESSAGE_BODY: &str = "New encrypted message";
/// Fallback body shown for calls when privacy mode disables previews.
pub const REDACTED_CALL_BODY: &str = "Incoming encrypted call";

/// Request payload sent from the webview after client-side E2EE decryption.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DecryptedNotificationRequest {
    /// Display title (sender or conversation label). Must already be decrypted locally.
    pub title: String,
    /// Notification body text. Must already be decrypted locally.
    pub body: String,
    /// Opaque client-local conversation tag used for notification grouping/deduplication.
    pub conversation_tag: String,
    /// Whether this notification represents an incoming call ring.
    #[serde(default)]
    pub is_call: bool,
    /// When `false`, the body preview is replaced with a generic privacy-safe string.
    #[serde(default = "default_show_preview")]
    pub show_preview: bool,
}

const fn default_show_preview() -> bool {
    true
}

/// Validated, control-character-stripped, and privacy-filtered notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedNotification {
    /// Cleaned title ready for the OS notification daemon.
    pub title: String,
    /// Cleaned or privacy-redacted body ready for the OS notification daemon.
    pub body: String,
    /// Validated conversation grouping tag.
    pub conversation_tag: String,
    /// Whether the notification represents a call.
    pub is_call: bool,
}

/// Validation errors returned before invoking the OS notification backend.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NotificationError {
    /// The title was empty after stripping control characters and whitespace.
    #[error("notification title must not be empty")]
    EmptyTitle,
    /// The title exceeded [`MAX_TITLE_CHARS`].
    #[error("notification title exceeds maximum length of {MAX_TITLE_CHARS} characters")]
    TitleTooLong,
    /// The body was empty for a non-call notification with previews enabled.
    #[error("notification body must not be empty when preview is enabled")]
    EmptyBody,
    /// The body exceeded [`MAX_BODY_CHARS`].
    #[error("notification body exceeds maximum length of {MAX_BODY_CHARS} characters")]
    BodyTooLong,
    /// The conversation tag was empty.
    #[error("conversation_tag must not be empty")]
    EmptyTag,
    /// The conversation tag exceeded [`MAX_TAG_BYTES`].
    #[error("conversation_tag exceeds maximum length of {MAX_TAG_BYTES} bytes")]
    TagTooLong,
    /// The conversation tag contained disallowed characters.
    #[error("conversation_tag contains disallowed characters")]
    InvalidTag,
}

/// Strip ASCII control characters, bidi override controls, and collapse runs of whitespace.
fn strip_controls_and_normalize(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_was_space = false;

    for ch in input.chars() {
        let is_bidi_control = matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        );
        if ch.is_whitespace() {
            if !out.is_empty() && !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }
        if ch.is_control() || is_bidi_control {
            continue;
        }
        out.push(ch);
        last_was_space = false;
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Validate a conversation tag (ASCII alphanumeric plus `._:-`).
fn validate_tag(tag: &str) -> Result<String, NotificationError> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return Err(NotificationError::EmptyTag);
    }
    if trimmed.len() > MAX_TAG_BYTES {
        return Err(NotificationError::TagTooLong);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(NotificationError::InvalidTag);
    }
    Ok(trimmed.to_owned())
}

/// Validate, sanitize, and apply privacy redaction to a decrypted notification request.
pub fn sanitize_notification(
    request: &DecryptedNotificationRequest,
) -> Result<SanitizedNotification, NotificationError> {
    let conversation_tag = validate_tag(&request.conversation_tag)?;

    let raw_title_chars = request.title.chars().count();
    if raw_title_chars > MAX_TITLE_CHARS {
        return Err(NotificationError::TitleTooLong);
    }
    let title = strip_controls_and_normalize(&request.title);
    if title.is_empty() {
        return Err(NotificationError::EmptyTitle);
    }

    let body = if !request.show_preview {
        if request.is_call {
            REDACTED_CALL_BODY.to_owned()
        } else {
            REDACTED_MESSAGE_BODY.to_owned()
        }
    } else {
        let raw_body_chars = request.body.chars().count();
        if raw_body_chars > MAX_BODY_CHARS {
            return Err(NotificationError::BodyTooLong);
        }
        let cleaned = strip_controls_and_normalize(&request.body);
        if cleaned.is_empty() {
            if request.is_call {
                REDACTED_CALL_BODY.to_owned()
            } else {
                return Err(NotificationError::EmptyBody);
            }
        } else {
            cleaned
        }
    };

    Ok(SanitizedNotification {
        title,
        body,
        conversation_tag,
        is_call: request.is_call,
    })
}

/// Tauri command to display a native OS notification for locally decrypted content.
///
/// MUST only be invoked after client-side E2EE decryption — never from raw
/// ciphertext or server push payloads. Plaintext fields are never logged.
#[tauri::command]
pub fn show_decrypted_notification(
    app: AppHandle,
    request: DecryptedNotificationRequest,
) -> Result<(), String> {
    let sanitized = sanitize_notification(&request).map_err(|err| err.to_string())?;

    // Blind log: record only non-content metadata.
    tracing::debug!(
        is_call = sanitized.is_call,
        redacted = !request.show_preview,
        "displaying client-decrypted OS notification"
    );

    app.notification()
        .builder()
        .title(sanitized.title)
        .body(sanitized.body)
        .show()
        .map_err(|err| format!("failed to display OS notification: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req() -> DecryptedNotificationRequest {
        DecryptedNotificationRequest {
            title: "Alice".to_owned(),
            body: "Meet at 5pm".to_owned(),
            conversation_tag: "conv:dm_01".to_owned(),
            is_call: false,
            show_preview: true,
        }
    }

    #[test]
    fn sanitizes_control_and_bidi_chars() {
        let mut req = sample_req();
        req.title = "  Alice\x00\u{202E}\n\tSmith  ".to_owned();
        req.body = "Hello\x07\x1b   world\r\n!".to_owned();
        let out = sanitize_notification(&req);
        assert_eq!(
            out,
            Ok(SanitizedNotification {
                title: "Alice Smith".to_owned(),
                body: "Hello world !".to_owned(),
                conversation_tag: "conv:dm_01".to_owned(),
                is_call: false,
            })
        );
    }

    #[test]
    fn privacy_mode_redacts_message_body() {
        let mut req = sample_req();
        req.show_preview = false;
        req.body = "SUPER SECRET PLAINTEXT".to_owned();
        let out = sanitize_notification(&req);
        assert_eq!(
            out.as_ref().map(|n| n.body.as_str()),
            Ok(REDACTED_MESSAGE_BODY)
        );
    }

    #[test]
    fn privacy_mode_redacts_call_body() {
        let mut req = sample_req();
        req.show_preview = false;
        req.is_call = true;
        let out = sanitize_notification(&req);
        assert_eq!(
            out.as_ref().map(|n| n.body.as_str()),
            Ok(REDACTED_CALL_BODY)
        );
    }

    #[test]
    fn rejects_empty_and_oversized_fields() {
        let mut empty_title = sample_req();
        empty_title.title = "\x00  \t".to_owned();
        assert_eq!(
            sanitize_notification(&empty_title),
            Err(NotificationError::EmptyTitle)
        );

        let mut empty_body = sample_req();
        empty_body.body = "   \n ".to_owned();
        assert_eq!(
            sanitize_notification(&empty_body),
            Err(NotificationError::EmptyBody)
        );

        let mut long_title = sample_req();
        long_title.title = "a".repeat(MAX_TITLE_CHARS + 1);
        assert_eq!(
            sanitize_notification(&long_title),
            Err(NotificationError::TitleTooLong)
        );

        let mut long_body = sample_req();
        long_body.body = "b".repeat(MAX_BODY_CHARS + 1);
        assert_eq!(
            sanitize_notification(&long_body),
            Err(NotificationError::BodyTooLong)
        );

        let mut bad_tag = sample_req();
        bad_tag.conversation_tag = "../escape".to_owned();
        assert_eq!(
            sanitize_notification(&bad_tag),
            Err(NotificationError::InvalidTag)
        );
    }

    #[test]
    fn call_allows_empty_body_with_default_label() {
        let mut req = sample_req();
        req.is_call = true;
        req.body = String::new();
        let out = sanitize_notification(&req);
        assert_eq!(
            out.as_ref().map(|n| n.body.as_str()),
            Ok(REDACTED_CALL_BODY)
        );
    }
}
