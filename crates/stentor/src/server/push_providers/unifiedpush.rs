//! UnifiedPush HTTP POST adapter sending strictly content-free wake JSON.

use serde::Deserialize;
use stentor_core::push::{
    PushError, PushFuture, PushOutcome, PushPayload, PushProvider, PushTarget,
};

use super::http_client::{HttpPushClient, validate_registration_url};
use super::urgency_header;

/// UnifiedPush distributor adapter.
pub struct UnifiedPushProvider {
    client: HttpPushClient,
    max_endpoint_bytes: usize,
    allow_private_endpoints: bool,
}

#[derive(Deserialize)]
struct EndpointWrapper {
    endpoint: String,
}

impl UnifiedPushProvider {
    /// Construct a new [`UnifiedPushProvider`].
    #[must_use]
    pub fn new(
        client: HttpPushClient,
        max_endpoint_bytes: usize,
        allow_private_endpoints: bool,
    ) -> Self {
        Self {
            client,
            max_endpoint_bytes,
            allow_private_endpoints,
        }
    }

    /// Extract and validate the UnifiedPush endpoint URL from raw registration bytes.
    ///
    /// Accepts either a raw URL string or `{"endpoint":"https://..."}`.
    pub fn extract_endpoint(
        payload: &[u8],
        max_endpoint_bytes: usize,
        allow_private_endpoints: bool,
    ) -> Result<String, PushError> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| PushError::InvalidTarget("UnifiedPush endpoint must be UTF-8".into()))?
            .trim();
        let url = if text.starts_with('{') {
            let wrapper: EndpointWrapper = serde_json::from_str(text)
                .map_err(|e| PushError::InvalidTarget(format!("invalid UnifiedPush JSON: {e}")))?;
            wrapper.endpoint.trim().to_string()
        } else {
            text.to_string()
        };
        if url.is_empty() {
            return Err(PushError::InvalidTarget(
                "UnifiedPush endpoint cannot be empty".into(),
            ));
        }
        if url.len() > max_endpoint_bytes {
            return Err(PushError::InvalidTarget(format!(
                "UnifiedPush endpoint exceeds {max_endpoint_bytes} bytes"
            )));
        }
        validate_registration_url(&url, allow_private_endpoints)?;
        Ok(url)
    }
}

impl PushProvider for UnifiedPushProvider {
    fn name(&self) -> &'static str {
        "unifiedpush"
    }

    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        payload: &'a PushPayload,
    ) -> PushFuture<'a, Result<PushOutcome, PushError>> {
        Box::pin(async move {
            payload.validate_content_free()?;
            let endpoint = Self::extract_endpoint(
                &target.endpoint_payload,
                self.max_endpoint_bytes,
                self.allow_private_endpoints,
            )?;
            let headers = vec![
                ("TTL".to_string(), payload.expires_in_secs.to_string()),
                (
                    "Urgency".to_string(),
                    urgency_header(payload.high_priority).to_string(),
                ),
            ];
            let body = payload.to_content_free_wake_json();
            self.client.post_json(&endpoint, &headers, body).await?;
            Ok(PushOutcome::Accepted)
        })
    }
}
