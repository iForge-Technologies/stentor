//! Web Push adapter (RFC 8030 / RFC 8292 VAPID ES256 authentication).
//!
//! Dispatches strictly content-free wake JSON to registered Web Push
//! subscriptions with a real ES256-signed `Authorization: vapid t=..., k=...`
//! header using audited `p256::ecdsa`.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer, signature::Verifier};
use serde::{Deserialize, Serialize};
use stentor_core::{
    Clock,
    push::{PushError, PushFuture, PushOutcome, PushPayload, PushProvider, PushTarget},
};

use super::http_client::{HttpPushClient, parse_push_url};
use super::urgency_header;

const MAX_VAPID_EXP_SECS: u64 = 12 * 3_600;

/// Browser Web Push subscription JSON (`{ endpoint, keys: { p256dh, auth } }`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct WebPushSubscription {
    /// Push service endpoint URL.
    pub endpoint: String,
    /// Client subscription key material (validated present; not logged).
    pub keys: WebPushKeys,
}

/// Subscription key pair returned by `PushSubscription.toJSON().keys`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct WebPushKeys {
    /// Base64url P-256 public key.
    pub p256dh: String,
    /// Base64url authentication secret.
    pub auth: String,
}

/// Decoded VAPID JWT claims (RFC 8292).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct VapidClaims {
    /// Origin audience (`scheme://host[:port]`).
    pub aud: String,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
    /// Contact subject URI (e.g. `mailto:admin@example.com`).
    pub sub: String,
}

/// Web Push provider using ES256 VAPID authentication (RFC 8292).
pub struct WebPushProvider {
    client: HttpPushClient,
    clock: Arc<dyn Clock>,
    signing_key: SigningKey,
    public_key_b64: String,
    subject: String,
}

impl WebPushProvider {
    /// Construct a [`WebPushProvider`] from base64url-encoded VAPID key material.
    ///
    /// If `public_key_b64` is `None`, the uncompressed SEC1 public key is derived
    /// from `private_key_b64`.
    pub fn new(
        client: HttpPushClient,
        clock: Arc<dyn Clock>,
        private_key_b64: &str,
        public_key_b64: Option<&str>,
        subject: String,
    ) -> Result<Self, PushError> {
        let priv_bytes =
            zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(private_key_b64.trim()).map_err(
                |e| PushError::InvalidTarget(format!("invalid VAPID private key: {e}")),
            )?);
        let signing_key = SigningKey::from_slice(priv_bytes.as_slice())
            .map_err(|e| PushError::InvalidTarget(format!("invalid P-256 VAPID scalar: {e}")))?;

        let derived_pub = URL_SAFE_NO_PAD.encode(
            signing_key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        );
        let pub_b64 = match public_key_b64 {
            Some(p) if !p.trim().is_empty() => {
                let p_trimmed = p.trim();
                let decoded = URL_SAFE_NO_PAD.decode(p_trimmed).map_err(|e| {
                    PushError::InvalidTarget(format!("invalid VAPID public key: {e}"))
                })?;
                if decoded.len() != 65 {
                    return Err(PushError::InvalidTarget(
                        "VAPID public key must be 65-byte uncompressed P-256 point".into(),
                    ));
                }
                if p_trimmed != derived_pub {
                    return Err(PushError::InvalidTarget(
                        "VAPID public key does not match private key".into(),
                    ));
                }
                p_trimmed.to_string()
            }
            _ => derived_pub,
        };

        if subject.trim().is_empty() {
            return Err(PushError::InvalidTarget(
                "VAPID subject cannot be empty".into(),
            ));
        }

        Ok(Self {
            client,
            clock,
            signing_key,
            public_key_b64: pub_b64,
            subject,
        })
    }

    /// Return the base64url uncompressed P-256 VAPID public key.
    #[must_use]
    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    /// Parse and validate a Web Push subscription registration payload.
    pub fn parse_subscription(payload: &[u8]) -> Result<WebPushSubscription, PushError> {
        let sub: WebPushSubscription = serde_json::from_slice(payload).map_err(|e| {
            PushError::InvalidTarget(format!("invalid Web Push subscription JSON: {e}"))
        })?;
        if sub.endpoint.trim().is_empty() {
            return Err(PushError::InvalidTarget(
                "Web Push subscription endpoint cannot be empty".into(),
            ));
        }
        if sub.keys.p256dh.trim().is_empty() || sub.keys.auth.trim().is_empty() {
            return Err(PushError::InvalidTarget(
                "Web Push subscription keys.p256dh and keys.auth are required".into(),
            ));
        }
        Ok(sub)
    }

    /// Build the RFC 8292 `Authorization: vapid t=<jwt>, k=<pub>` header value.
    pub fn sign_vapid_authorization(
        &self,
        audience: &str,
        expires_in_secs: u32,
    ) -> Result<String, PushError> {
        let now_secs = self.clock.now_ms() / 1_000;
        let ttl = u64::from(expires_in_secs).clamp(60, MAX_VAPID_EXP_SECS);
        let claims = VapidClaims {
            aud: audience.to_string(),
            exp: now_secs.saturating_add(ttl),
            sub: self.subject.clone(),
        };

        let header_json = r#"{"typ":"JWT","alg":"ES256"}"#;
        let claims_json = serde_json::to_string(&claims)
            .map_err(|e| PushError::Transport(format!("VAPID claims serialize failed: {e}")))?;

        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");

        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!(
            "vapid t={signing_input}.{sig_b64}, k={}",
            self.public_key_b64
        ))
    }
}

/// Verify an RFC 8292 `Authorization: vapid t=..., k=...` header's ES256 signature
/// and audience claim.
pub fn verify_vapid_authorization(
    auth_header: &str,
    expected_aud: &str,
) -> Result<VapidClaims, PushError> {
    let body = auth_header
        .trim()
        .strip_prefix("vapid ")
        .ok_or_else(|| PushError::InvalidTarget("missing 'vapid ' prefix".into()))?;
    let mut token = None;
    let mut key_b64 = None;
    for part in body.split(',') {
        let p = part.trim();
        if let Some(t) = p.strip_prefix("t=") {
            token = Some(t);
        } else if let Some(k) = p.strip_prefix("k=") {
            key_b64 = Some(k);
        }
    }
    let jwt = token.ok_or_else(|| PushError::InvalidTarget("missing vapid t= token".into()))?;
    let k_b64 = key_b64.ok_or_else(|| PushError::InvalidTarget("missing vapid k= key".into()))?;

    let mut segs = jwt.split('.');
    let header_b64 = segs
        .next()
        .ok_or_else(|| PushError::InvalidTarget("missing JWT header".into()))?;
    let claims_b64 = segs
        .next()
        .ok_or_else(|| PushError::InvalidTarget("missing JWT claims".into()))?;
    let sig_b64 = segs
        .next()
        .ok_or_else(|| PushError::InvalidTarget("missing JWT signature".into()))?;
    if segs.next().is_some() {
        return Err(PushError::InvalidTarget("extra JWT segments".into()));
    }

    let pub_bytes = URL_SAFE_NO_PAD
        .decode(k_b64)
        .map_err(|e| PushError::InvalidTarget(format!("invalid k= base64: {e}")))?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes)
        .map_err(|e| PushError::InvalidTarget(format!("invalid P-256 public key: {e}")))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| PushError::InvalidTarget(format!("invalid sig base64: {e}")))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| PushError::InvalidTarget(format!("invalid ES256 signature: {e}")))?;

    let signing_input = format!("{header_b64}.{claims_b64}");
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            PushError::InvalidTarget("VAPID ES256 signature verification failed".into())
        })?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|e| PushError::InvalidTarget(format!("invalid claims base64: {e}")))?;
    let claims: VapidClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| PushError::InvalidTarget(format!("invalid VAPID claims JSON: {e}")))?;
    if claims.aud != expected_aud {
        return Err(PushError::InvalidTarget(format!(
            "VAPID aud mismatch: expected {expected_aud}, got {}",
            claims.aud
        )));
    }
    Ok(claims)
}

impl PushProvider for WebPushProvider {
    fn name(&self) -> &'static str {
        "webpush"
    }

    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        payload: &'a PushPayload,
    ) -> PushFuture<'a, Result<PushOutcome, PushError>> {
        Box::pin(async move {
            payload.validate_content_free()?;
            let sub = Self::parse_subscription(&target.endpoint_payload)?;
            let parsed = parse_push_url(&sub.endpoint)?;
            let auth = self.sign_vapid_authorization(&parsed.origin, payload.expires_in_secs)?;
            let headers = vec![
                ("Authorization".to_string(), auth),
                ("TTL".to_string(), payload.expires_in_secs.to_string()),
                (
                    "Urgency".to_string(),
                    urgency_header(payload.high_priority).to_string(),
                ),
            ];
            let body = payload.to_content_free_wake_json();
            self.client.post_json(&sub.endpoint, &headers, body).await?;
            Ok(PushOutcome::Accepted)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use stentor_core::FakeClock;

    #[test]
    fn vapid_jwt_signs_and_verifies_with_p256() {
        let priv_bytes = [7u8; 32];
        let priv_b64 = URL_SAFE_NO_PAD.encode(priv_bytes);
        let client = HttpPushClient::new(Duration::from_secs(2), 0, true);
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let provider = WebPushProvider::new(
            client,
            clock,
            &priv_b64,
            None,
            "mailto:ops@stentor.example".into(),
        )
        .expect("provider");

        let auth = provider
            .sign_vapid_authorization("https://push.example.com", 3600)
            .expect("sign");
        assert!(auth.starts_with("vapid t="));
        assert!(auth.contains(&format!("k={}", provider.public_key_b64())));

        let claims = verify_vapid_authorization(&auth, "https://push.example.com").expect("verify");
        assert_eq!(claims.aud, "https://push.example.com");
        assert_eq!(claims.sub, "mailto:ops@stentor.example");
        assert_eq!(claims.exp, 1_700_000_000 + 3600);

        assert!(verify_vapid_authorization(&auth, "https://evil.example.com").is_err());
    }

    #[test]
    fn subscription_parser_rejects_missing_keys() {
        assert!(
            WebPushProvider::parse_subscription(br#"{"endpoint":"https://push.example/1"}"#)
                .is_err()
        );
        let ok = WebPushProvider::parse_subscription(
            br#"{"endpoint":"https://push.example/1","keys":{"p256dh":"abc","auth":"def"}}"#,
        )
        .expect("valid");
        assert_eq!(ok.endpoint, "https://push.example/1");
    }
}
