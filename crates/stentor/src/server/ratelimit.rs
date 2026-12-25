//! Per-IP transient rate limiting (in-memory only; never persisted).

use dashmap::DashMap;
use governor::{
    Quota, RateLimiter,
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;
const STALE_ENTRY_AGE: Duration = Duration::from_secs(120);

/// Bounded in-memory per-IP token bucket limiter.
#[derive(Clone)]
pub struct IpRateLimiter {
    limiters: Arc<DashMap<IpAddr, (Arc<DirectLimiter>, Instant)>>,
    quota: Quota,
    max_entries: usize,
}

impl IpRateLimiter {
    /// Create a rate limiter allowing `per_sec` sustained requests with `burst` capacity.
    #[must_use]
    pub fn new(per_sec: u32, burst: u32) -> Self {
        let ps = NonZeroU32::new(per_sec.max(1)).unwrap_or(NonZeroU32::MIN);
        let b = NonZeroU32::new(burst.max(1)).unwrap_or(NonZeroU32::MIN);
        Self {
            limiters: Arc::new(DashMap::new()),
            quota: Quota::per_second(ps).allow_burst(b),
            max_entries: 65_536,
        }
    }

    /// Return `true` if `ip` is permitted right now, `false` if rate limited.
    #[must_use]
    pub fn check(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if self.limiters.len() >= self.max_entries && !self.limiters.contains_key(&ip) {
            // Sweep only stale idle entries so active throttles are never wiped.
            self.limiters.retain(|_, (_, last_seen)| {
                now.saturating_duration_since(*last_seen) < STALE_ENTRY_AGE
            });
            if self.limiters.len() >= self.max_entries {
                metrics::counter!("stentor_rate_limit_rejections_total").increment(1);
                return false;
            }
        }
        let limiter = {
            let mut entry = self
                .limiters
                .entry(ip)
                .or_insert_with(|| (Arc::new(RateLimiter::direct(self.quota)), now));
            entry.1 = now;
            entry.0.clone()
        };
        let allowed = limiter.check().is_ok();
        if !allowed {
            metrics::counter!("stentor_rate_limit_rejections_total").increment(1);
        }
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn cap_sweeps_stale_entries_without_clearing_active_throttle() {
        let limiter = IpRateLimiter {
            limiters: Arc::new(DashMap::new()),
            quota: Quota::per_second(NonZeroU32::MIN).allow_burst(NonZeroU32::MIN),
            max_entries: 2,
        };
        let ip_active = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip_stale = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip_new = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));

        assert!(limiter.check(ip_active));
        assert!(!limiter.check(ip_active));
        assert!(limiter.check(ip_stale));

        // Age only ip_stale past STALE_ENTRY_AGE.
        if let Some(mut e) = limiter.limiters.get_mut(&ip_stale) {
            e.1 = Instant::now() - STALE_ENTRY_AGE - Duration::from_secs(1);
        }

        assert!(limiter.check(ip_new));
        // Active IP remains throttled (was not cleared).
        assert!(!limiter.check(ip_active));
        assert!(limiter.limiters.contains_key(&ip_active));
        assert!(!limiter.limiters.contains_key(&ip_stale));
    }
}
