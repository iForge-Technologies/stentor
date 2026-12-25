//! In-process pub/sub bus and ephemeral presence tracker.

use bytes::Bytes;
use dashmap::DashMap;
use std::sync::Arc;
use stentor_core::{AccountId, DeviceId};
use tokio::sync::mpsc;

/// Bounded outbound delivery channel sender for an active device connection.
pub type DeviceSender = mpsc::Sender<Bytes>;

/// Outcome of attempting to push a frame onto a connected device's bounded queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushResult {
    /// Frame queued for immediate socket write.
    Sent,
    /// Target device is not currently connected.
    Offline,
    /// Target device's bounded queue is full (explicit backpressure).
    Backpressure,
}

/// Active connection registry and in-process wake-up bus.
#[derive(Clone, Default)]
pub struct ConnectionHub {
    connections: Arc<DashMap<DeviceId, (AccountId, DeviceSender)>>,
    account_devices: Arc<DashMap<AccountId, Vec<DeviceId>>>,
}

impl ConnectionHub {
    /// Create an empty connection hub.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an active WebSocket connection for `(account_id, device_id)`.
    /// Returns any previous sender that was replaced so the caller can close it cleanly.
    pub fn register(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        tx: DeviceSender,
    ) -> Option<DeviceSender> {
        let prev = self
            .connections
            .insert(device_id, (account_id, tx))
            .map(|(_, s)| s);
        let mut list = self.account_devices.entry(account_id).or_default();
        if !list.contains(&device_id) {
            list.push(device_id);
        }
        metrics::gauge!("stentor_gateway_connections_active").set(self.connections.len() as f64);
        prev
    }

    /// Unregister a device connection (only if the channel matches to avoid racing a reconnect).
    pub fn unregister(&self, account_id: AccountId, device_id: DeviceId, tx: &DeviceSender) {
        let removed = self
            .connections
            .remove_if(&device_id, |_, (_, cur)| cur.same_channel(tx))
            .is_some();
        if removed {
            let empty = if let Some(mut list) = self.account_devices.get_mut(&account_id) {
                list.retain(|d| *d != device_id);
                list.is_empty()
            } else {
                false
            };
            if empty {
                self.account_devices
                    .remove_if(&account_id, |_, list| list.is_empty());
            }
            metrics::gauge!("stentor_gateway_connections_active")
                .set(self.connections.len() as f64);
        }
    }

    /// Check whether any device for `account_id` is currently online.
    #[must_use]
    pub fn is_account_online(&self, account_id: AccountId) -> bool {
        self.account_devices
            .get(&account_id)
            .is_some_and(|v| !v.is_empty())
    }

    /// Return the current number of active connections.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.connections.len()
    }

    /// Non-blockingly enqueue a binary frame onto `device_id`'s bounded outbound channel.
    #[must_use]
    pub fn try_send(&self, device_id: DeviceId, frame: Bytes) -> PushResult {
        let Some(entry) = self.connections.get(&device_id) else {
            return PushResult::Offline;
        };
        match entry.1.try_send(frame) {
            Ok(()) => PushResult::Sent,
            Err(mpsc::error::TrySendError::Full(_)) => {
                metrics::counter!("stentor_gateway_backpressure_drops_total").increment(1);
                PushResult::Backpressure
            }
            Err(mpsc::error::TrySendError::Closed(_)) => PushResult::Offline,
        }
    }

    /// Return all currently connected device IDs for `account_id`.
    #[must_use]
    pub fn online_devices_for(&self, account_id: AccountId) -> Vec<DeviceId> {
        self.account_devices
            .get(&account_id)
            .map(|v| v.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unregister_prunes_empty_account_entries() {
        let hub = ConnectionHub::new();
        let acc = AccountId::new_v7();
        let dev1 = DeviceId::new_v7();
        let dev2 = DeviceId::new_v7();
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);

        hub.register(acc, dev1, tx1.clone());
        hub.register(acc, dev2, tx2.clone());
        assert_eq!(hub.active_count(), 2);
        assert!(hub.is_account_online(acc));

        hub.unregister(acc, dev1, &tx1);
        assert_eq!(hub.active_count(), 1);
        assert!(hub.account_devices.contains_key(&acc));

        hub.unregister(acc, dev2, &tx2);
        assert_eq!(hub.active_count(), 0);
        assert!(!hub.is_account_online(acc));
        assert!(!hub.account_devices.contains_key(&acc));
    }
}
