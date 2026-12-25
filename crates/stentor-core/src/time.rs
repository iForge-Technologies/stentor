//! Injectable clock trait for deterministic testing.

use chrono::{DateTime, TimeZone, Utc};
use std::sync::{Arc, Mutex};

/// Source of current wall-clock time.
pub trait Clock: Send + Sync {
    /// Current time in milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;

    /// Current time in seconds since the Unix epoch.
    fn now_secs(&self) -> i64 {
        i64::try_from(self.now_ms() / 1000).unwrap_or(i64::MAX)
    }

    /// Current UTC timestamp.
    fn now_utc(&self) -> DateTime<Utc> {
        let ms = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        Utc.timestamp_millis_opt(ms)
            .single()
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
    }
}

/// Real system wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        let ms = Utc::now().timestamp_millis();
        u64::try_from(ms).unwrap_or(0)
    }
}

/// Deterministic clock controlled by tests.
#[derive(Debug, Clone)]
pub struct FakeClock {
    now_ms: Arc<Mutex<u64>>,
}

impl FakeClock {
    /// Create a clock fixed at `initial_ms`.
    #[must_use]
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(Mutex::new(initial_ms)),
        }
    }

    /// Advance the clock by `delta_ms` milliseconds.
    pub fn advance_ms(&self, delta_ms: u64) {
        if let Ok(mut guard) = self.now_ms.lock() {
            *guard = guard.saturating_add(delta_ms);
        }
    }

    /// Set the clock explicitly to `value_ms`.
    pub fn set_ms(&self, value_ms: u64) {
        if let Ok(mut guard) = self.now_ms.lock() {
            *guard = value_ms;
        }
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.lock().map(|g| *g).unwrap_or(0)
    }
}
