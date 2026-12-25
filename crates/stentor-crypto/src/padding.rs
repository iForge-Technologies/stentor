//! Bucket length padding to reduce message-size metadata leakage before MLS encryption.

use thiserror::Error;

/// Padding error returned when decoding malformed padded payloads.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PaddingError {
    /// Padded buffer was shorter than the 4-byte length prefix.
    #[error("padded payload too short")]
    TooShort,
    /// Embedded plaintext length exceeds available bytes.
    #[error("invalid padded length prefix")]
    InvalidLength,
    /// Non-zero byte detected inside trailing padding region (tamper indicator).
    #[error("non-zero padding byte detected")]
    NonZeroPadding,
    /// Input plaintext exceeds maximum allowed padded frame size.
    #[error("plaintext too large for padding: {0} bytes")]
    TooLarge(usize),
}

/// Default padding bucket boundaries (bytes including the 4-byte length header).
const BUCKETS: &[usize] = &[
    128, 256, 512, 1024, 2048, 4096, 8192, 16_384, 32_768, 65_536, 131_072, 262_144,
];

/// Maximum plaintext length accepted by [`pad_payload`] (256 KiB - 4 byte header).
pub const MAX_PADDED_PLAINTEXT_BYTES: usize = 262_144 - 4;

/// Pad `plaintext` to the smallest bucket size >= `4 + plaintext.len()`.
pub fn pad_payload(plaintext: &[u8]) -> Result<Vec<u8>, PaddingError> {
    if plaintext.len() > MAX_PADDED_PLAINTEXT_BYTES {
        return Err(PaddingError::TooLarge(plaintext.len()));
    }
    let needed = 4 + plaintext.len();
    let target = BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .unwrap_or(needed);
    let mut out = vec![0u8; target];
    let len_u32 =
        u32::try_from(plaintext.len()).map_err(|_| PaddingError::TooLarge(plaintext.len()))?;
    out[..4].copy_from_slice(&len_u32.to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Remove bucket length padding and verify all trailing padding bytes are zero.
pub fn unpad_payload(padded: &[u8]) -> Result<Vec<u8>, PaddingError> {
    if padded.len() < 4 {
        return Err(PaddingError::TooShort);
    }
    let len_bytes: [u8; 4] = padded[..4].try_into().map_err(|_| PaddingError::TooShort)?;
    let plain_len = u32::from_be_bytes(len_bytes) as usize;
    let end = 4usize
        .checked_add(plain_len)
        .ok_or(PaddingError::InvalidLength)?;
    if end > padded.len() {
        return Err(PaddingError::InvalidLength);
    }
    if padded[end..].iter().fold(0u8, |acc, &b| acc | b) != 0 {
        return Err(PaddingError::NonZeroPadding);
    }
    Ok(padded[4..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn padding_buckets_and_tamper_checks() {
        let p = pad_payload(b"hi").expect("pad");
        assert_eq!(p.len(), 128);
        assert_eq!(unpad_payload(&p).expect("unpad"), b"hi");

        let mut tampered = p.clone();
        tampered[127] = 1;
        assert_eq!(unpad_payload(&tampered), Err(PaddingError::NonZeroPadding));
        assert_eq!(unpad_payload(&[0, 1]), Err(PaddingError::TooShort));
        assert_eq!(
            unpad_payload(&[0, 0, 1, 0, 0]),
            Err(PaddingError::InvalidLength)
        );
    }

    proptest! {
        #[test]
        fn pad_unpad_roundtrip(data in prop::collection::vec(any::<u8>(), 0..5000)) {
            let padded = pad_payload(&data).expect("pad");
            prop_assert!(padded.len() >= data.len() + 4);
            let unpadded = unpad_payload(&padded).expect("unpad");
            prop_assert_eq!(unpadded, data);
        }

        #[test]
        fn unpad_never_panics(data in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = unpad_payload(&data);
        }
    }
}
