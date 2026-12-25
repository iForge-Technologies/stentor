//! Optional Apple Push Notification service (APNs) adapter (off by default).
//!
//! Dispatches strictly content-free background (`content-available: 1`) or VoIP
//! wake payloads with **no** alert text, badge count, or notification sound.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use stentor_core::{
    Clock,
    push::{PushError, PushFuture, PushKind, PushOutcome, PushPayload, PushProvider, PushTarget},
};
use zeroize::Zeroizing;

use super::http_client::{HttpPushClient, validate_registration_url};

const MAX_APNS_TOKEN_BYTES: usize = 512;

enum ApnsAuth {
    BearerToken(Zeroizing<String>),
    SigningKey {
        key: SigningKey,
        team_id: String,
        key_id: String,
    },
}

/// APNs push adapter supporting ES256 provider JWTs or a pre-signed bearer token.
pub struct ApnsProvider {
    client: HttpPushClient,
    clock: Arc<dyn Clock>,
    endpoint_url_override: Option<String>,
    sandbox: bool,
    topic: String,
    auth: ApnsAuth,
}

#[derive(Deserialize)]
struct ApnsTokenWrapper {
    #[serde(alias = "token")]
    device_token: String,
}

#[derive(Serialize)]
struct ApnsJwtHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct ApnsJwtClaims<'a> {
    iss: &'a str,
    iat: u64,
}

#[derive(Serialize)]
struct ApnsEnvelope {
    aps: ApnsAps,
    stentor: ApnsWake,
}

#[derive(Serialize)]
struct ApnsAps {
    #[serde(rename = "content-available")]
    content_available: u8,
}

#[derive(Serialize)]
struct ApnsWake {
    r#type: &'static str,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_id: Option<String>,
    expires_in_secs: u32,
    high_priority: bool,
}

impl ApnsProvider {
    /// Construct a new [`ApnsProvider`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        client: HttpPushClient,
        clock: Arc<dyn Clock>,
        endpoint_url_override: Option<&str>,
        sandbox: bool,
        topic: Option<&str>,
        team_id: Option<&str>,
        key_id: Option<&str>,
        private_key_pem: Option<&str>,
        bearer_token: Option<&str>,
        allow_private_endpoints: bool,
    ) -> Result<Self, PushError> {
        let topic_str = topic
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PushError::InvalidTarget("push_apns_topic is required".into()))?
            .to_string();

        let endpoint_override = endpoint_url_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(ref url) = endpoint_override {
            let sample = url.replace("{token}", "00");
            validate_registration_url(&sample, allow_private_endpoints)?;
        }

        let auth = if let Some(tok) = bearer_token.map(str::trim).filter(|s| !s.is_empty()) {
            ApnsAuth::BearerToken(Zeroizing::new(tok.to_string()))
        } else {
            let pem = private_key_pem
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(PushError::Disabled)?;
            let tid = team_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| PushError::InvalidTarget("push_apns_team_id is required".into()))?;
            let kid = key_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| PushError::InvalidTarget("push_apns_key_id is required".into()))?;
            let key = SigningKey::from_pkcs8_pem(pem).map_err(|e| {
                PushError::InvalidTarget(format!("invalid APNs PKCS#8 PEM key: {e}"))
            })?;
            ApnsAuth::SigningKey {
                key,
                team_id: tid.to_string(),
                key_id: kid.to_string(),
            }
        };

        Ok(Self {
            client,
            clock,
            endpoint_url_override: endpoint_override,
            sandbox,
            topic: topic_str,
            auth,
        })
    }

    /// Extract and validate an APNs device token string.
    pub fn extract_token(payload: &[u8]) -> Result<String, PushError> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| PushError::InvalidTarget("APNs device token must be UTF-8".into()))?
            .trim();
        let token = if text.starts_with('{') {
            let w: ApnsTokenWrapper = serde_json::from_str(text)
                .map_err(|e| PushError::InvalidTarget(format!("invalid APNs token JSON: {e}")))?;
            w.device_token.trim().to_string()
        } else {
            text.to_string()
        };
        if token.is_empty() || token.len() > MAX_APNS_TOKEN_BYTES {
            return Err(PushError::InvalidTarget(
                "APNs device token must be between 1 and 512 bytes".into(),
            ));
        }
        Ok(token)
    }

    fn sign_bearer_jwt(&self) -> Result<String, PushError> {
        match &self.auth {
            ApnsAuth::BearerToken(tok) => Ok(tok.as_str().to_string()),
            ApnsAuth::SigningKey {
                key,
                team_id,
                key_id,
            } => {
                let header = ApnsJwtHeader {
                    alg: "ES256",
                    kid: key_id,
                };
                let claims = ApnsJwtClaims {
                    iss: team_id,
                    iat: self.clock.now_ms() / 1_000,
                };
                let header_json = serde_json::to_string(&header)
                    .map_err(|e| PushError::Transport(format!("APNs JWT header error: {e}")))?;
                let claims_json = serde_json::to_string(&claims)
                    .map_err(|e| PushError::Transport(format!("APNs JWT claims error: {e}")))?;
                let signing_input = format!(
                    "{}.{}",
                    URL_SAFE_NO_PAD.encode(header_json.as_bytes()),
                    URL_SAFE_NO_PAD.encode(claims_json.as_bytes())
                );
                let sig: Signature = key.sign(signing_input.as_bytes());
                Ok(format!(
                    "{signing_input}.{}",
                    URL_SAFE_NO_PAD.encode(sig.to_bytes())
                ))
            }
        }
    }

    fn resolve_url(&self, device_token: &str) -> String {
        if let Some(ref ov) = self.endpoint_url_override {
            if ov.contains("{token}") {
                ov.replace("{token}", device_token)
            } else {
                ov.clone()
            }
        } else if self.sandbox {
            format!("https://api.sandbox.push.apple.com/3/device/{device_token}")
        } else {
            format!("https://api.push.apple.com/3/device/{device_token}")
        }
    }

    /// Serialize the content-free APNs JSON payload.
    pub fn build_body(payload: &PushPayload) -> Result<String, PushError> {
        payload.validate_content_free()?;
        let kind = match payload.kind {
            PushKind::MessageWake => "message_wake",
            PushKind::CallRing => "call_ring",
            PushKind::CallCancel => "call_cancel",
        };
        let env = ApnsEnvelope {
            aps: ApnsAps {
                content_available: 1,
            },
            stentor: ApnsWake {
                r#type: "wake",
                kind,
                call_id: payload.call_id.map(|c| c.to_string()),
                expires_in_secs: payload.expires_in_secs,
                high_priority: payload.high_priority,
            },
        };
        serde_json::to_string(&env)
            .map_err(|e| PushError::Transport(format!("APNs JSON serialize failed: {e}")))
    }
}

impl PushProvider for ApnsProvider {
    fn name(&self) -> &'static str {
        "apns"
    }

    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        payload: &'a PushPayload,
    ) -> PushFuture<'a, Result<PushOutcome, PushError>> {
        Box::pin(async move {
            let token = Self::extract_token(&target.endpoint_payload)?;
            let url = self.resolve_url(&token);
            let jwt = self.sign_bearer_jwt()?;
            let body = Self::build_body(payload)?;
            let now_secs = self.clock.now_ms() / 1_000;
            let expiration = now_secs.saturating_add(u64::from(payload.expires_in_secs));
            let push_type = if payload.kind == PushKind::CallRing {
                "voip"
            } else {
                "background"
            };
            let priority = if payload.high_priority { "10" } else { "5" };
            let headers = vec![
                ("authorization".to_string(), format!("bearer {jwt}")),
                ("apns-topic".to_string(), self.topic.clone()),
                ("apns-push-type".to_string(), push_type.to_string()),
                ("apns-expiration".to_string(), expiration.to_string()),
                ("apns-priority".to_string(), priority.to_string()),
            ];
            self.client.post_json(&url, &headers, body).await?;
            Ok(PushOutcome::Accepted)
        })
    }
}
