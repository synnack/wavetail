use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod api;
pub mod auth;
pub mod bench;
pub mod bindings;
pub mod config;
pub mod dataplane;
pub mod eap_relay;
pub mod evpn;
pub mod fleet;
pub mod floorplan_import;
pub mod ha;
pub mod metrics;
pub mod proxy;
pub mod proxy_io;
#[cfg(test)]
mod proxy_integration_tests;
pub mod ptk;
pub mod peer;
pub mod oidc;
pub mod persist;
pub mod radius;
pub mod radius_proxy;
pub mod remote;
pub mod rf;
pub mod splitmac;
pub mod syslog;
pub mod transport;
pub mod telemetry;
pub mod tunnel_state;
pub mod ui;
pub mod ui_server;
pub mod users;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub timestamp_ms: u64,
    pub controller_id: String,
    pub seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateKey {
    UserField { client: String, field: String },
    Pmk { client: String, pmkid: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateUpdate {
    pub key: StateKey,
    pub value: serde_json::Value,
    pub version: Version,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredValue {
    value: serde_json::Value,
    version: Version,
    expires_at_ms: Option<u64>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn client_relevant_key(key: &StateKey) -> bool {
    match key {
        StateKey::UserField { client, field } => {
            if client == "ha" || client == "ra" || client.starts_with("controller:") {
                return true;
            }
            if client.starts_with("ap:") {
                return matches!(field.as_str(), "endpoint" | "fleet" | "pair")
                    || field.starts_with("profile:")
                    || field.starts_with("bfd:");
            }
            let is_mac = client.split(':').count() == 6
                && client.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
            is_mac
                && matches!(
                    field.as_str(),
                    "ipv4" | "ipv6" | "ap" | "owner" | "owner_epoch" | "vlan" | "band" | "ssid" | "first_ipv4" | "first_ipv6" | "last_seen" | "tk"
                )
        }
        StateKey::Pmk { .. } => false,
    }
}

/// In-memory live state. Updates are LWW per key (timestamp, controller id,
/// sequence) and queued for the peer publisher. No consensus / no persistence.
pub struct StateStore {
    controller_id: String,
    map: DashMap<StateKey, StoredValue>,
    seq: AtomicU64,
    pending: Mutex<VecDeque<StateUpdate>>,
    dirty: AtomicBool,
    mutation_seq: AtomicU64,
    client_mutation_seq: AtomicU64,
    client_entries: DashMap<StateKey, StoredValue>,
}

impl StateStore {
    pub fn new(controller_id: impl Into<String>) -> Self {
        Self {
            controller_id: controller_id.into(),
            map: DashMap::new(),
            seq: AtomicU64::new(0),
            pending: Mutex::new(VecDeque::new()),
            dirty: AtomicBool::new(false),
            mutation_seq: AtomicU64::new(0),
            client_mutation_seq: AtomicU64::new(0),
            client_entries: DashMap::new(),
        }
    }

    pub fn controller_id(&self) -> &str {
        &self.controller_id
    }

    /// Apply a local mutation, queue it for the peer, and return the update.
    pub fn set_local(
        &self,
        key: StateKey,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) -> StateUpdate {
        let update = StateUpdate {
            key,
            value,
            version: Version {
                timestamp_ms: now_ms(),
                controller_id: self.controller_id.clone(),
                seq: self.seq.fetch_add(1, Ordering::SeqCst) + 1,
            },
            expires_at_ms,
        };
        self.apply_update(&update, true);
        update
    }

    /// Apply an update received from the peer. Does not re-queue it.
    pub fn apply_remote(&self, update: StateUpdate) -> bool {
        self.apply_update(&update, false)
    }

    fn apply_update(&self, update: &StateUpdate, queue: bool) -> bool {
        let should_apply = match self.map.get(&update.key) {
            Some(existing) => update.version > existing.version,
            None => true,
        };
        if should_apply {
            self.map.insert(
                update.key.clone(),
                StoredValue {
                    value: update.value.clone(),
                    version: update.version.clone(),
                    expires_at_ms: update.expires_at_ms,
                },
            );
            if queue {
                self.pending.lock().unwrap().push_back(update.clone());
            }
            self.dirty.store(true, Ordering::SeqCst);
            self.mutation_seq.fetch_add(1, Ordering::SeqCst);
            if client_relevant_key(&update.key) {
                self.client_entries.insert(
                    update.key.clone(),
                    StoredValue {
                        value: update.value.clone(),
                        version: update.version.clone(),
                        expires_at_ms: update.expires_at_ms,
                    },
                );
                self.client_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
        }
        should_apply
    }

    /// Monotonic counter incremented whenever a state entry changes.
    pub fn mutation_seq(&self) -> u64 {
        self.mutation_seq.load(Ordering::SeqCst)
    }

    /// Counter for proxy/client-table relevant updates only (excludes PMKs,
    /// RADIUS accounting chatter, telemetry, etc.).
    pub fn client_mutation_seq(&self) -> u64 {
        self.client_mutation_seq.load(Ordering::SeqCst)
    }

    pub fn get(&self, key: &StateKey, at_ms: u64) -> Option<serde_json::Value> {
        let entry = self.map.get(key)?;
        if let Some(exp) = entry.expires_at_ms {
            if exp <= at_ms {
                return None;
            }
        }
        Some(entry.value.clone())
    }

    /// Like `get`, but also returns the transport version that produced the
    /// value (used for audit metadata, not for config revisioning).
    pub fn get_update(&self, key: &StateKey, at_ms: u64) -> Option<StateUpdate> {
        let entry = self.map.get(key)?;
        if let Some(exp) = entry.expires_at_ms {
            if exp <= at_ms {
                return None;
            }
        }
        Some(StateUpdate {
            key: key.clone(),
            value: entry.value.clone(),
            version: entry.version.clone(),
            expires_at_ms: entry.expires_at_ms,
        })
    }

    /// Snapshot only client/proxy/AP relevant entries. This keeps the proxy
    /// slow path off the full telemetry/PMK state map at fleet scale.
    pub fn client_snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for entry in self.client_entries.iter() {
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            out.push(StateUpdate {
                key: entry.key().clone(),
                value: entry.value.clone(),
                version: entry.version.clone(),
                expires_at_ms: entry.expires_at_ms,
            });
        }
        out
    }

    /// Return and remove expired entries. Called periodically by the controller.
    pub fn expire(&self, at_ms: u64) -> usize {
        let keys: Vec<StateKey> = self
            .map
            .iter()
            .filter(|e| e.expires_at_ms.map(|x| x <= at_ms).unwrap_or(false))
            .map(|e| e.key().clone())
            .collect();
        for k in &keys {
            self.map.remove(k);
            if client_relevant_key(k) {
                self.client_entries.remove(k);
                self.client_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
        }
        keys.len()
    }

    /// Drain up to `limit` queued updates for transmission to the peer.
    pub fn drain_pending(&self, limit: usize) -> Vec<StateUpdate> {
        let mut q = self.pending.lock().unwrap();
        let n = q.len().min(limit);
        q.drain(..n).collect()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    /// Queue every live record for re-transmission to the peer. Called after
    /// loading state from ClickHouse at startup so a restarted controller
    /// re-publishes anything the peer may have missed while it was down.
    /// Harmless for records the peer already has: LWW makes re-delivery a no-op.
    pub fn requeue_all(&self) -> usize {
        let snap = self.snapshot(now_ms());
        let mut q = self.pending.lock().unwrap();
        for u in snap {
            q.push_back(u);
        }
        q.len()
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::SeqCst)
    }

    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    pub fn mark_clean(&self) {
        self.dirty.store(false, Ordering::SeqCst);
    }

    /// Snapshot for reconnect anti-entropy (all non-expired entries).
    pub fn snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        self.map
            .iter()
            .filter(|e| e.expires_at_ms.map(|x| x > at_ms).unwrap_or(true))
            .map(|e| StateUpdate {
                key: e.key().clone(),
                value: e.value.clone(),
                version: e.version.clone(),
                expires_at_ms: e.expires_at_ms,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn field(client: &str, field: &str) -> StateKey {
        StateKey::UserField {
            client: client.into(),
            field: field.into(),
        }
    }

    #[test]
    fn latest_timestamp_wins() {
        let a = StateStore::new("a");
        let b = StateStore::new("b");
        let k = field("aa:bb", "ap");
        let old = StateUpdate {
            key: k.clone(),
            value: json!("ap1"),
            version: Version { timestamp_ms: 10, controller_id: "a".into(), seq: 1 },
            expires_at_ms: None,
        };
        let new = StateUpdate {
            key: k.clone(),
            value: json!("ap2"),
            version: Version { timestamp_ms: 20, controller_id: "b".into(), seq: 1 },
            expires_at_ms: None,
        };
        a.apply_remote(old);
        a.apply_remote(new);
        assert_eq!(a.get(&k, 0), Some(json!("ap2")));
        let _ = b;
    }

    #[test]
    fn pmk_latest_wins_one_per_client() {
        let s = StateStore::new("a");
        // Same key (client only) — new auth replaces old PMK via LWW
        let k = StateKey::Pmk { client: "aa:bb".into(), pmkid: "current".into() };
        s.set_local(k.clone(), json!("pmk-old"), Some(100));
        assert_eq!(s.get(&k, 0), Some(json!("pmk-old")));
        // A new capture (or peer update) replaces the old PMK
        let update = StateUpdate {
            key: k.clone(),
            value: json!("pmk-new"),
            version: Version { timestamp_ms: now_ms() + 1, controller_id: "b".into(), seq: 1 },
            expires_at_ms: Some(200),
        };
        assert!(s.apply_remote(update));
        assert_eq!(s.get(&k, 0), Some(json!("pmk-new")));
    }

    #[test]
    fn expires_and_queues_local_updates() {
        let s = StateStore::new("a");
        let k = field("aa:bb", "ipv4");
        s.set_local(k.clone(), json!("10.0.0.2"), Some(5));
        assert_eq!(s.pending_len(), 1);
        assert_eq!(s.get(&k, 4), Some(json!("10.0.0.2")));
        assert_eq!(s.get(&k, 5), None);
        assert_eq!(s.expire(5), 1);
        assert_eq!(s.snapshot(0).len(), 0);
    }
}

#[cfg(test)]
mod state_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshot_excludes_expired() {
        let s = StateStore::new("a");
        let k1 = StateKey::UserField { client: "x".into(), field: "alive".into() };
        let k2 = StateKey::UserField { client: "x".into(), field: "dead".into() };
        s.set_local(k1.clone(), json!("v"), Some(now_ms() + 60_000));
        s.set_local(k2.clone(), json!("v"), Some(now_ms() - 1));
        let snap = s.snapshot(now_ms());
        let keys: Vec<_> = snap.iter().map(|u| &u.key).collect();
        assert!(keys.contains(&&k1));
        assert!(!keys.contains(&&k2));
    }

    #[test]
    fn drain_pending_clears_queue() {
        let s = StateStore::new("a");
        let k = StateKey::UserField { client: "x".into(), field: "f".into() };
        s.set_local(k.clone(), json!("1"), None);
        s.set_local(k.clone(), json!("2"), None);
        assert_eq!(s.pending_len(), 2);
        let drained = s.drain_pending(10);
        assert_eq!(drained.len(), 2);
        assert_eq!(s.pending_len(), 0);
    }

    #[test]
    fn owner_epoch_is_client_relevant() {
        let s = StateStore::new("a");
        let before = s.client_mutation_seq();
        s.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "owner_epoch".into() },
            json!(3),
            None,
        );
        assert!(s.client_mutation_seq() > before);
        assert!(s.client_snapshot(now_ms()).iter().any(|u| {
            matches!(&u.key, StateKey::UserField { field, .. } if field == "owner_epoch")
        }));
    }

    #[test]
    fn lww_tiebreaks_by_controller_id_then_seq() {
        let s = StateStore::new("z"); // "z" > "a" alphabetically
        let k = StateKey::UserField { client: "x".into(), field: "f".into() };
        let old = StateUpdate {
            key: k.clone(),
            value: json!("from-a"),
            version: Version { timestamp_ms: 100, controller_id: "a".into(), seq: 99 },
            expires_at_ms: None,
        };
        let new = StateUpdate {
            key: k.clone(),
            value: json!("from-z"),
            version: Version { timestamp_ms: 100, controller_id: "z".into(), seq: 1 },
            expires_at_ms: None,
        };
        s.apply_remote(old);
        s.apply_remote(new);
        assert_eq!(s.get(&k, 0), Some(json!("from-z")));
    }

    #[test]
    fn multiple_clients_dont_interfere() {
        let s = StateStore::new("a");
        let k1 = StateKey::UserField { client: "aa".into(), field: "ap".into() };
        let k2 = StateKey::UserField { client: "bb".into(), field: "ap".into() };
        s.set_local(k1.clone(), json!("ap-aa"), None);
        s.set_local(k2.clone(), json!("ap-bb"), None);
        assert_eq!(s.get(&k1, 0), Some(json!("ap-aa")));
        assert_eq!(s.get(&k2, 0), Some(json!("ap-bb")));
    }
}
