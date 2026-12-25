//! Injectable randomness source for deterministic testing and CSPRNG production use.

use std::sync::{Arc, Mutex};

/// Random byte generator trait.
pub trait RngSource: Send + Sync {
    /// Fill `dest` with random bytes.
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), crate::error::CoreError>;

    /// Generate a random array of length `N`.
    fn random_array<const N: usize>(&self) -> Result<[u8; N], crate::error::CoreError>
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.fill_bytes(&mut out)?;
        Ok(out)
    }
}

/// Operating-system CSPRNG backed by `getrandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRngSource;

impl RngSource for OsRngSource {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), crate::error::CoreError> {
        getrandom::fill(dest).map_err(|e| crate::error::CoreError::Rng(e.to_string()))
    }
}

/// Deterministic PRNG (SplitMix64) for **tests only** — never for cryptography or tokens.
#[derive(Debug, Clone)]
pub struct SeededRng {
    state: Arc<Mutex<u64>>,
}

impl SeededRng {
    /// Create a deterministic PRNG from a fixed seed.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(seed)),
        }
    }

    fn next_u64(&self) -> u64 {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = guard.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *guard;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl RngSource for SeededRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), crate::error::CoreError> {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        Ok(())
    }
}
