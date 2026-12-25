//! Optional FCM HTTP v1 adapter (off by default unless `push_fcm_enabled`).
//!
//! Dispatches strictly content-free `data` wake messages with **no**
//! `notification` title or body.

use serde::{Deserialize, Serialize};
use stentor_core::push::{
    PushError, PushFuture, PushOutcome, PushPayload, PushProvider, PushTarget,
};
use zeroize::Zeroizing;

use super::http_client::{HttpPushClient, validate_registration_url};

const MAX_FCM_TOKEN_BYTES: usize = 4_096;

/// FCM HTTP v1 adapter using a bearer token supplied via configuration/environment.
pub struct FcmProvider {
    client: HttpPushClient,
    endpoint_url: String,
    bearer_token: Zeroizing<String>,
}

#[derive(Deserialize)]
struct TokenWrapper {
    token: String,
}

#[derive(Serialize)]
struct FcmEnvelope<'a> {
    message: FcmMessage<'a>,
}

#[derive(Serialize)]
struct FcmMessage<'a> {
    token: &'a str,
    data: FcmWakeData<'a>,
    android: FcmAndroid<'a>,
}

#[derive(Serialize)]
struct FcmWakeData<'a> {
    r#type: &'static str,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_id: Option<String>,
    expires_in_secs: String,
    high_priority: &'static str,
    #[serde(skip)]
    _marker: std::marker::PhantomData<&'a ()>,
}

#[derive(Serialize)]
struct FcmAndroid<'a> {
    priority: &'static str,
    ttl: String,
    #[serde(skip)]
    _marker: std::marker::PhantomData<&'a ()>,
}

impl FcmProvider {
    /// Construct a new [`FcmProvider`].
    ///
    /// Uses `endpoint_url_override` if set, otherwise builds the standard FCM
    /// HTTP v1 endpoint for `project_id`.
    pub fn new(
        client: HttpPushClient,
        project_id: Option<&str>,
        endpoint_url_override: Option<&str>,
        bearer_token: Option<&str>,
        allow_private_endpoints: bool,
    ) -> Result<Self, PushError> {
        let token = bearer_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(PushError::Disabled)?;
        let url = if let Some(override_url) = endpoint_url_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            override_url.to_string()
        } else {
            let proj = project_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    PushError::InvalidTarget(
                        "push_fcm_project_id or push_fcm_endpoint_url is required".into(),
                    )
                })?;
            format!("https://fcm.googleapis.com/v1/projects/{proj}/messages:send")
        };
        validate_registration_url(&url, allow_private_endpoints)?;
        Ok(Self {
            client,
            endpoint_url: url,
            bearer_token: Zeroizing::new(token.to_string()),
        })
    }

    /// Extract and validate an FCM device registration token.
    pub fn extract_token(payload: &[u8]) -> Result<String, PushError> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| PushError::InvalidTarget("FCM token must be UTF-8".into()))?
            .trim();
        let token = if text.starts_with('{') {
            let wrapper: TokenWrapper = serde_json::from_str(text)
                .map_err(|e| PushError::InvalidTarget(format!("invalid FCM token JSON: {e}")))?;
            wrapper.token.trim().to_string()
        } else {
            text.to_string()
        };
        if token.is_empty() || token.len() > MAX_FCM_TOKEN_BYTES {
            return Err(PushError::InvalidTarget(
                "FCM token must be between 1 and 4096 bytes".into(),
            ));
        }
        Ok(token)
    }

    /// Serialize the content-free FCM HTTP v1 request body.
    pub fn build_body(token: &str, payload: &PushPayload) -> Result<String, PushError> {
        payload.validate_content_free()?;
        let kind = match payload.kind {
            stentor_core::push::PushKind::MessageWake => "message_wake",
            stentor_core::push::PushKind::CallRing => "call_ring",
            stentor_core::push::PushKind::CallCancel => "call_cancel",
        };
        let env = FcmEnvelope {
            message: FcmMessage {
                token,
                data: FcmWakeData {
                    r#type: "wake",
                    kind,
                    call_id: payload.call_id.map(|c| c.to_string()),
                    expires_in_secs: payload.expires_in_secs.to_string(),
                    high_priority: if payload.high_priority {
                        "true"
                    } else {
                        "false"
                    },
                    _marker: std::marker::PhantomData,
                },
                android: FcmAndroid {
                    priority: if payload.high_priority {
                        "HIGH"
                    } else {
                        "NORMAL"
                    },
                    ttl: format!("{}s", payload.expires_in_secs),
                    _marker: std::marker::PhantomData,
                },
            },
        };
        serde_json::to_string(&env)
            .map_err(|e| PushError::Transport(format!("FCM JSON serialize failed: {e}")))
    }
}

impl PushProvider for FcmProvider {
    fn name(&self) -> &'static str {
        "fcm"
    }

    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        payload: &'a PushPayload,
    ) -> PushFuture<'a, Result<PushOutcome, PushError>> {
        Box::pin(async move {
            let token = Self::extract_token(&target.endpoint_payload)?;
            let body = Self::build_body(&token, payload)?;
            let headers = vec![(
                "Authorization".to_string(),
                format!("Bearer {}", self.bearer_token.as_str()),
            )];
            self.client
                .post_json(&self.endpoint_url, &headers, body)
                .await?;
            Ok(PushOutcome::Accepted)
        })
    }
}
