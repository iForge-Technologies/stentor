//! Strongly typed UUIDv7 identifiers used across wire, storage, and client APIs.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

use crate::error::CoreError;

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generate a new time-ordered UUIDv7 identifier.
            #[must_use]
            pub fn new_v7() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wrap an existing [`Uuid`].
            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            /// Construct from exactly 16 big-endian bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(Uuid::from_bytes(bytes))
            }

            /// Parse from a byte slice (must be 16 bytes).
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, CoreError> {
                let arr: [u8; 16] = bytes.try_into().map_err(|_| CoreError::InvalidId {
                    kind: stringify!($name),
                    reason: format!("expected 16 bytes, got {}", bytes.len()),
                })?;
                Ok(Self::from_bytes(arr))
            }

            /// Parse from a hyphenated UUID string.
            pub fn parse_str(s: &str) -> Result<Self, CoreError> {
                Uuid::parse_str(s)
                    .map(Self)
                    .map_err(|e| CoreError::InvalidId {
                        kind: stringify!($name),
                        reason: e.to_string(),
                    })
            }

            /// Return the underlying [`Uuid`].
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// Return the raw 16-byte representation.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                self.0.as_bytes()
            }

            /// Copy the raw 16-byte representation into a `Vec<u8>`.
            #[must_use]
            pub fn to_vec(&self) -> Vec<u8> {
                self.0.as_bytes().to_vec()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

define_id!(
    /// Unique identifier for a user account.
    AccountId
);
define_id!(
    /// Unique identifier for a registered client device.
    DeviceId
);
define_id!(
    /// Unique identifier for a logical conversation or group.
    ConversationId
);
define_id!(
    /// Client-generated idempotency identifier for a message.
    MessageId
);
define_id!(
    /// Unique identifier for a registration invite code record.
    InviteId
);
define_id!(
    /// Unique identifier for a call signaling session.
    CallId
);
define_id!(
    /// Correlation identifier echoed in wire envelopes.
    RequestId
);

impl ConversationId {
    /// Derive a deterministic 1:1 direct-conversation identifier for two accounts.
    #[must_use]
    pub fn direct(a: AccountId, b: AccountId) -> Self {
        use sha2::{Digest, Sha256};
        let (first, second) = if a <= b { (a, b) } else { (b, a) };
        let mut hasher = Sha256::new();
        hasher.update(b"stentor:dm:v1:");
        hasher.update(first.as_bytes());
        hasher.update(second.as_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        Self::from_bytes(bytes)
    }
}

/// Normalize and validate a user handle (`@alice` or `alice` -> `alice`).
pub fn normalize_username(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let lowered = trimmed.to_ascii_lowercase();
    if !(3..=32).contains(&lowered.len()) {
        return Err(CoreError::InvalidUsername(
            "username must be between 3 and 32 characters".into(),
        ));
    }
    let valid = lowered
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !valid {
        return Err(CoreError::InvalidUsername(
            "username may only contain ASCII letters, digits, '_' and '-'".into(),
        ));
    }
    Ok(lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_conversation_id_is_symmetric() {
        let a = AccountId::new_v7();
        let b = AccountId::new_v7();
        assert_eq!(ConversationId::direct(a, b), ConversationId::direct(b, a));
    }

    #[test]
    fn normalize_username_trims_at_and_rejects_bad_chars() {
        assert_eq!(normalize_username("@Alice_01").expect("valid"), "alice_01");
        assert!(normalize_username("ab").is_err());
        assert!(normalize_username("alice!").is_err());
    }
}
