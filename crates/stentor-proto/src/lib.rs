//! Protobuf v1 wire contract and bounded frame encoding/decoding for Stentor.

#![forbid(unsafe_code)]

use bytes::Bytes;
use prost::Message;
use thiserror::Error;

/// Generated types for package `stentor.v1`.
#[allow(missing_docs, clippy::all)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/stentor.v1.rs"));
}

pub use v1::*;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum WebSocket binary frame size (256 KiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;

/// Errors produced when encoding or decoding a wire [`Envelope`].
#[derive(Debug, Error)]
pub enum FrameError {
    /// Incoming frame exceeded the configured byte cap before decoding.
    #[error("frame payload too large: {actual} bytes exceeds cap of {max} bytes")]
    TooLarge {
        /// Actual frame byte length.
        actual: usize,
        /// Configured maximum frame byte length.
        max: usize,
    },
    /// Frame was empty.
    #[error("empty frame payload")]
    Empty,
    /// Protobuf wire decoding failed.
    #[error("invalid protobuf frame: {0}")]
    Decode(#[from] prost::DecodeError),
    /// Envelope protocol version is not supported.
    #[error("unsupported protocol version: {0} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion(u32),
    /// Envelope is missing its `body` oneof.
    #[error("envelope missing body")]
    MissingBody,
    /// Required identifier field had invalid byte length.
    #[error("invalid {field} length: expected {expected} bytes, got {actual}")]
    InvalidIdLength {
        /// Protobuf field name.
        field: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
}

/// Decode a binary WebSocket frame into a validated [`Envelope`].
///
/// Rejects empty frames, oversized frames, unsupported protocol versions, and
/// envelopes missing a `body`. Designed to be fuzzed directly.
pub fn decode_envelope(raw: &[u8], max_bytes: usize) -> Result<Envelope, FrameError> {
    if raw.is_empty() {
        return Err(FrameError::Empty);
    }
    if raw.len() > max_bytes {
        return Err(FrameError::TooLarge {
            actual: raw.len(),
            max: max_bytes,
        });
    }
    let env = Envelope::decode(raw)?;
    if env.version != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(env.version));
    }
    if env.body.is_none() {
        return Err(FrameError::MissingBody);
    }
    Ok(env)
}

/// Encode an [`Envelope`] into a [`Bytes`] buffer, enforcing `max_bytes`.
pub fn encode_envelope(env: &Envelope, max_bytes: usize) -> Result<Bytes, FrameError> {
    let encoded_len = env.encoded_len();
    if encoded_len > max_bytes {
        return Err(FrameError::TooLarge {
            actual: encoded_len,
            max: max_bytes,
        });
    }
    let mut buf = Vec::with_capacity(encoded_len);
    // Encoding into a Vec of exact capacity cannot fail in prost.
    if let Err(err) = env.encode(&mut buf) {
        return Err(FrameError::InvalidIdLength {
            field: "envelope",
            expected: encoded_len,
            actual: err.required_capacity(),
        });
    }
    Ok(Bytes::from(buf))
}

/// Helper to construct an [`Envelope`] with the current [`PROTOCOL_VERSION`].
#[must_use]
pub fn make_envelope(request_id: impl Into<Bytes>, body: envelope::Body) -> Envelope {
    Envelope {
        version: PROTOCOL_VERSION,
        request_id: request_id.into(),
        body: Some(body),
    }
}

/// Validate that a UUID field contains exactly 16 bytes.
pub fn validate_uuid_bytes(field: &'static str, raw: &[u8]) -> Result<[u8; 16], FrameError> {
    raw.try_into().map_err(|_| FrameError::InvalidIdLength {
        field,
        expected: 16,
        actual: raw.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn roundtrip_hello_envelope() {
        let req_id = vec![1u8; 16];
        let env = make_envelope(
            req_id.clone(),
            envelope::Body::Hello(Hello {
                client_version: "0.1.0".into(),
                capabilities: vec!["opaque-v1".into()],
            }),
        );
        let bytes = encode_envelope(&env, DEFAULT_MAX_FRAME_BYTES).expect("encode");
        let decoded = decode_envelope(&bytes, DEFAULT_MAX_FRAME_BYTES).expect("decode");
        assert_eq!(decoded.version, PROTOCOL_VERSION);
        assert_eq!(&decoded.request_id[..], &req_id[..]);
        assert!(matches!(decoded.body, Some(envelope::Body::Hello(_))));
    }

    #[test]
    fn rejects_empty_oversized_wrong_version_and_missing_body() {
        assert!(matches!(decode_envelope(&[], 128), Err(FrameError::Empty)));
        assert!(matches!(
            decode_envelope(&[0u8; 129], 128),
            Err(FrameError::TooLarge {
                actual: 129,
                max: 128
            })
        ));
        let wrong_ver = Envelope {
            version: 99,
            request_id: Bytes::new(),
            body: Some(envelope::Body::Ping(Ping { nonce: 1 })),
        };
        let mut raw = Vec::new();
        wrong_ver.encode(&mut raw).expect("encode");
        assert!(matches!(
            decode_envelope(&raw, 128),
            Err(FrameError::UnsupportedVersion(99))
        ));

        let no_body = Envelope {
            version: PROTOCOL_VERSION,
            request_id: Bytes::new(),
            body: None,
        };
        raw.clear();
        no_body.encode(&mut raw).expect("encode");
        assert!(matches!(
            decode_envelope(&raw, 128),
            Err(FrameError::MissingBody)
        ));
    }

    proptest! {
        #[test]
        fn decode_never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_envelope(&data, 256);
        }
    }
}
