//! Privacy-preserving identifier redaction helpers for logs and metrics.

use sha2::{Digest, Sha256};
use std::fmt;

/// Wrapper that prints only a short truncated SHA-256 fingerprint instead of a raw identifier.
///
/// Use this whenever logging account IDs, device IDs, usernames, or IP addresses so
/// persistent logs cannot easily correlate raw user identifiers.
#[derive(Clone, Copy)]
pub struct Redacted<'a>(pub &'a [u8]);

impl<'a> Redacted<'a> {
    /// Wrap a UTF-8 string slice.
    #[must_use]
    pub fn str(s: &'a str) -> Self {
        Self(s.as_bytes())
    }
}

impl fmt::Display for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hasher = Sha256::new();
        hasher.update(b"stentor:redact:v1:");
        hasher.update(self.0);
        let digest = hasher.finalize();
        write!(f, "#{}", hex::encode(&digest[..4]))
    }
}

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_never_exposes_input() {
        let secret = "alice_secret_handle";
        let rendered = format!("{}", Redacted::str(secret));
        assert!(rendered.starts_with('#'));
        assert_eq!(rendered.len(), 9);
        assert!(!rendered.contains("alice"));
    }
}
