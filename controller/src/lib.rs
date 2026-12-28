use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod sae;
pub mod api;
pub mod agent_bus;
#[cfg(test)]
mod agent_bus_tests;
pub mod auth;
pub mod bench;
pub mod bindings;
pub mod acl;
pub mod config;
pub mod dataplane;
pub mod dp_worker;
pub mod dp_supervisor;
pub mod dp_protocol;
pub mod eap_relay;
pub mod encryption;
pub mod evpn;
pub mod fingerprint;
pub mod fleet;
pub mod floorplan_import;
pub mod ft;
pub mod ft_keys;
pub mod ha;
pub mod issues;

pub mod locate;
pub mod mcp;
pub mod managed_dhcp;
pub mod mdns;
pub mod metrics;
pub mod neighbor;
pub mod proxy;
pub mod proxy_io;
#[cfg(test)]
pub(crate) mod proxy_integration_tests;
pub mod ptk;
pub mod peer;
pub mod oidc;
pub mod okc;
pub mod ops;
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
mod ap_transport;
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

/// Coarse wall-clock milliseconds for per-packet expiry checks in the
/// dataplane. On Linux this uses the vDSO coarse realtime clock (~1-4ms
/// resolution) which is much cheaper than `SystemTime::now()`.
#[inline]
pub fn now_ms_coarse() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) };
        if rc == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add((ts.tv_nsec as u64) / 1_000_000);
        }
    }
    now_ms()
}

/// Clients with no state activity for this long are considered gone: their
/// client entries and PMKs are withdrawn entirely (see
/// [`StateStore::expire_stale_clients`]). `crate::users::build_users` uses
/// the same window to keep the client table limited to active associations.
pub const CLIENT_STALE_MS: u64 = 15 * 60 * 1000;

pub(crate) fn is_client_mac(s: &str) -> bool {
    s.split(':').count() == 6
        && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Per-client association activity. RADIUS accounting records (`acct` and
/// `radius_session`) are written by the controller's accounting sweep while a
/// keyed session is open; they must not keep an otherwise-gone client alive
/// past the association idle window. If a client has only accounting state,
/// `radius_session` (proxied AP accounting) still counts, but a client with an
/// `acct` record is keyed and its association is tracked by the other fields.
#[derive(Default)]
pub(crate) struct ClientActivity {
    all: u64,
    non_acct: u64,
    has_non_acct: bool,
    has_acct: bool,
    radius: u64,
}

impl ClientActivity {
    pub(crate) fn record(&mut self, field: &str, value: &serde_json::Value, version_ts: u64) {
        match field {
            "acct" => {
                self.has_acct = true;
                return;
            }
            "radius_session" => {
                self.radius = self.radius.max(version_ts);
                self.all = self.all.max(version_ts);
                return;
            }
            _ => {}
        }
        let mut act = version_ts;
        if field == "last_seen" {
            if let Some(v) = value.as_u64() {
                act = act.max(v);
            }
        }
        self.all = self.all.max(act);
        self.non_acct = self.non_acct.max(act);
        self.has_non_acct = true;
    }

    pub(crate) fn record_pmk(&mut self, version_ts: u64) {
        self.all = self.all.max(version_ts);
        self.non_acct = self.non_acct.max(version_ts);
        self.has_non_acct = true;
    }

    pub(crate) fn activity_ms(&self) -> u64 {
        if self.has_non_acct {
            self.non_acct
        } else if self.has_acct {
            // A keyed session with only accounting records left: no
            // association activity, so let stale withdrawal finish it.
            0
        } else {
            self.all.max(self.radius)
        }
    }
}

fn client_relevant_key(key: &StateKey) -> bool {
    match key {
        StateKey::UserField { client, field } => {
            if client == "ha" || client == "ra" || client.starts_with("controller:") {
                return true;
            }
            if client.starts_with("ap:") {
                return matches!(field.as_str(), "endpoint" | "fleet" | "pair" | "bss_map")
                    || field.starts_with("profile:")
                    || field.starts_with("bfd:")
                    || field.starts_with("ft_peer:")
                    || field.starts_with("pmksa:");
            }
            let is_mac = client.split(':').count() == 6
                && client.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
            is_mac
                && matches!(
                    field.as_str(),
                    "ipv4" | "ipv6" | "ap" | "iface" | "owner" | "owner_epoch" | "vlan" | "band" | "ssid" | "first_ipv4" | "first_ipv6" | "last_seen" | "tk" | "ft_xxkey" | "assoc_ft" | "assoc_akm"
                    | "assoc_at" | "assoc_clock" | "authorized_at_ms" | "pending_auth"
                    | "dhcpv4_xid" | "dhcpv4_start" | "dhcpv4_offer" | "dhcpv4_ack" | "dhcpv4_nak" | "dhcpv4_requests"
                    | "dhcpv6_xid" | "dhcpv6_start" | "dhcpv6_adv" | "dhcpv6_reply" | "dhcpv6_nolease" | "dhcpv6_requests"
                    | "rs" | "ra" | "rs_count" | "local_rs"
                    | "eap_start_at" | "eap_auth_at" | "auth_method" | "auth_at_ms" | "auth_failures"
                    | "first_arp_at" | "first_nd_at"
                    | "last_disconnect" | "disconnect_count" | "fast_reconnects"
                    | "session_reset" | "client_role"
                    | "oui_vendor" | "mac_randomized" | "dhcp_fingerprint" | "dhcpv6_fingerprint" | "mdns_fingerprint"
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
    config_mutation_seq: AtomicU64,
    client_mutation_seq: AtomicU64,
    /// Incremented only when a client's `tk` state changes (local or remote),
    /// so dataplane caches keyed by client MAC can invalidate immediately on
    /// rekey/reassociation instead of serving the previous session's TK.
    tk_mutation_seq: AtomicU64,
    /// Incremented when either `tk` or `open_bss` changes; the dataplane's
    /// unified crypto cache (kind + TK) invalidates on this counter.
    crypto_mutation_seq: AtomicU64,
    /// Incremented when a client role assignment or role definition changes.
    acl_mutation_seq: AtomicU64,
    client_entries: DashMap<StateKey, StoredValue>,
    /// Index of AP-scoped fields (profiles/bss maps/PMKSA lists) so key
    /// lookups on the roaming fast path do not scan all client state.
    ap_entries: DashMap<StateKey, StoredValue>,
    /// Index of managed DHCPv4 leases (client "dhcp4:<vlan>").
    dhcp_entries: DashMap<StateKey, StoredValue>,
    /// Index of floorplan configuration entries (client "floorplan:<floor>").
    floorplan_entries: DashMap<StateKey, StoredValue>,
    /// Index of PMK records for client-only fallback lookup at fleet scale.
    pmk_entries: DashMap<StateKey, StoredValue>,
    /// Client MAC -> PMKID set, so per-client PMK lookups/clears do not scan
    /// every PMK record in the store.
    pmk_ids_by_client: DashMap<String, std::collections::HashSet<String>>,
    /// Cached floorplan neighbor topology (invalidated by config mutations,
    /// expiry, and time-based entry expiry).
    pub(crate) topology_cache: Mutex<Option<crate::ft::TopologyCache>>,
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
            config_mutation_seq: AtomicU64::new(0),
            client_mutation_seq: AtomicU64::new(0),
            tk_mutation_seq: AtomicU64::new(0),
            crypto_mutation_seq: AtomicU64::new(0),
            acl_mutation_seq: AtomicU64::new(0),
            client_entries: DashMap::new(),
            ap_entries: DashMap::new(),
            dhcp_entries: DashMap::new(),
            floorplan_entries: DashMap::new(),
            pmk_entries: DashMap::new(),
            pmk_ids_by_client: DashMap::new(),
            topology_cache: Mutex::new(None),
        }
    }

    pub fn controller_id(&self) -> &str {
        &self.controller_id
    }

    /// Incremented only when floorplan or AP position state changes.
    pub fn config_mutation_seq(&self) -> u64 {
        self.config_mutation_seq.load(Ordering::SeqCst)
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

    /// Local replacement that does not queue the update for peer sync. Used
    /// by dataplane worker processes to mirror their shard's crypto snapshot
    /// into a process-local StateStore without growing a pending queue.
    pub fn replace_local(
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
        self.apply_update(&update, false);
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
            if matches!(&update.key, StateKey::UserField { field, .. } if field == "tk") {
                self.tk_mutation_seq.fetch_add(1, Ordering::SeqCst);
                self.crypto_mutation_seq.fetch_add(1, Ordering::SeqCst);
            } else if matches!(&update.key, StateKey::UserField { field, .. }
                if field == "open_bss" || field == "vlan" || field == "raw_chunk_size")
            {
                self.crypto_mutation_seq.fetch_add(1, Ordering::SeqCst);
            } else if matches!(&update.key, StateKey::UserField { client, field }
                if client.starts_with("ap:")
                    && (field == "fleet" || field == "endpoint" || field.starts_with("profile:")))
            {
                self.crypto_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
            if matches!(&update.key, StateKey::UserField { client, field }
                if field == "client_role" || (client.starts_with("client-role:") && field == "config"))
            {
                self.acl_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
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
            if let StateKey::UserField { client, .. } = &update.key {
                if client.starts_with("ap:") {
                    self.ap_entries.insert(
                        update.key.clone(),
                        StoredValue {
                            value: update.value.clone(),
                            version: update.version.clone(),
                            expires_at_ms: update.expires_at_ms,
                        },
                    );
                }
                if client.starts_with("dhcp4:") {
                    self.dhcp_entries.insert(
                        update.key.clone(),
                        StoredValue {
                            value: update.value.clone(),
                            version: update.version.clone(),
                            expires_at_ms: update.expires_at_ms,
                        },
                    );
                }
                if client.starts_with("floorplan:") {
                    self.floorplan_entries.insert(
                        update.key.clone(),
                        StoredValue {
                            value: update.value.clone(),
                            version: update.version.clone(),
                            expires_at_ms: update.expires_at_ms,
                        },
                    );
                }
            }
            if let StateKey::Pmk { client, pmkid } = &update.key {
                // Hold the per-client index shard across both inserts so
                // pmk_keys_for_client sees a consistent key set.
                let mut ids = self.pmk_ids_by_client.entry(client.clone()).or_default();
                ids.insert(pmkid.clone());
                self.pmk_entries.insert(
                    update.key.clone(),
                    StoredValue {
                        value: update.value.clone(),
                        version: update.version.clone(),
                        expires_at_ms: update.expires_at_ms,
                    },
                );
            }
            // Publish topology changes only after all map/index updates are
            // visible, so a cache rebuild cannot capture old indexed state
            // under the new sequence.
            if matches!(&update.key, StateKey::UserField { client, field }
                if client.starts_with("floorplan:")
                    || (client.starts_with("ap:") && field == "fleet"))
            {
                self.config_mutation_seq.fetch_add(1, Ordering::SeqCst);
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

    /// Monotonic counter incremented whenever any client `tk` entry changes.
    pub fn tk_mutation_seq(&self) -> u64 {
        self.tk_mutation_seq.load(Ordering::SeqCst)
    }

    /// Monotonic counter incremented whenever a client's dataplane crypto
    /// state (`tk` or `open_bss`) changes.
    pub fn crypto_mutation_seq(&self) -> u64 {
        self.crypto_mutation_seq.load(Ordering::SeqCst)
    }

    pub fn acl_mutation_seq(&self) -> u64 {
        self.acl_mutation_seq.load(Ordering::SeqCst)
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

    /// AP-scoped user fields with a given prefix (profiles, bss_map, etc).
    pub fn ap_user_fields(
        &self,
        ap_cn: &str,
        field_prefix: &str,
        at_ms: u64,
    ) -> Vec<(String, serde_json::Value)> {
        let want = format!("ap:{ap_cn}");
        let mut out = Vec::new();
        for entry in self.ap_entries.iter() {
            let StateKey::UserField { client, field } = entry.key() else {
                continue;
            };
            if client != &want || !field.starts_with(field_prefix) {
                continue;
            }
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            out.push((field.clone(), entry.value.clone()));
        }
        out
    }

    /// AP-scoped field keys whose field name starts with `field_prefix`.
    /// Iterates only the AP index, never the full client state.
    pub fn ap_user_field_keys(&self, field_prefix: &str, at_ms: u64) -> Vec<StateKey> {
        let mut out = Vec::new();
        for entry in self.ap_entries.iter() {
            let StateKey::UserField { client, field } = entry.key() else {
                continue;
            };
            if !client.starts_with("ap:") || !field.starts_with(field_prefix) {
                continue;
            }
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            out.push(entry.key().clone());
        }
        out
    }

    /// Distinct AP names present in AP-scoped state.
    pub fn ap_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        for entry in self.ap_entries.iter() {
            if let StateKey::UserField { client, .. } = entry.key() {
                if let Some(ap) = client.strip_prefix("ap:") {
                    out.push(ap.to_string());
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn remove_pmk(&self, key: &StateKey) {
        let StateKey::Pmk { client, pmkid } = key else {
            return;
        };
        if let Some(mut ids) = self.pmk_ids_by_client.get_mut(client) {
            self.pmk_entries.remove(key);
            ids.remove(pmkid);
            let empty = ids.is_empty();
            drop(ids);
            if empty {
                self.pmk_ids_by_client.remove_if(client, |_, set| set.is_empty());
            }
        } else {
            self.pmk_entries.remove(key);
        }
    }

    /// State keys of all live PMK records for one client.
    pub fn pmk_keys_for_client(&self, client: &str, at_ms: u64) -> Vec<StateKey> {
        let Some(ids) = self.pmk_ids_by_client.get(client) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for pmkid in ids.iter() {
            let key = StateKey::Pmk { client: client.to_string(), pmkid: pmkid.clone() };
            if let Some(entry) = self.pmk_entries.get(&key) {
                if entry.expires_at_ms.map(|exp| exp <= at_ms).unwrap_or(false) {
                    continue;
                }
                out.push(key);
            }
        }
        out
    }

    /// Earliest expiry among floorplan and AP fleet-position entries that
    /// feed the neighbor topology cache. None means all are non-expiring.
    pub(crate) fn topology_min_expiry(&self, at_ms: u64) -> Option<u64> {
        let mut min: Option<u64> = None;
        let mut note = |exp: u64| {
            if exp > at_ms {
                min = Some(min.map_or(exp, |m| m.min(exp)));
            }
        };
        for entry in self.floorplan_entries.iter() {
            if let Some(exp) = entry.expires_at_ms {
                note(exp);
            }
        }
        for entry in self.ap_entries.iter() {
            if let StateKey::UserField { client, field } = entry.key() {
                if client.starts_with("ap:") && field == "fleet" {
                    if let Some(exp) = entry.expires_at_ms {
                        note(exp);
                    }
                }
            }
        }
        min
    }

    /// PMK records for one client (fallback lookup without scanning all state).
    pub fn pmk_updates_for_client(&self, client: &str, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for key in self.pmk_keys_for_client(client, at_ms) {
            if let Some(entry) = self.pmk_entries.get(&key) {
                out.push(StateUpdate {
                    key,
                    value: entry.value.clone(),
                    version: entry.version.clone(),
                    expires_at_ms: entry.expires_at_ms,
                });
            }
        }
        out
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

    /// Snapshot floorplan configuration entries only.
    pub fn floorplan_snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for entry in self.floorplan_entries.iter() {
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms { continue; }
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

    /// Snapshot managed DHCPv4 lease records only.
    pub fn dhcp_snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for entry in self.dhcp_entries.iter() {
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms { continue; }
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
        let keys: Vec<(StateKey, Version)> = self
            .map
            .iter()
            .filter(|e| e.expires_at_ms.map(|x| x <= at_ms).unwrap_or(false))
            .map(|e| (e.key().clone(), e.version.clone()))
            .collect();
        let mut removed = 0usize;
        for (k, version) in &keys {
            let entry = match self.map.entry(k.clone()) {
                dashmap::Entry::Occupied(e) => e,
                dashmap::Entry::Vacant(_) => continue,
            };
            // Only remove the exact expired version; a concurrent refresh
            // must survive. Holding the map shard guard across index updates
            // serializes against apply_update's map.insert.
            if entry.get().version != *version {
                continue;
            }
            self.ap_entries.remove(k);
            self.dhcp_entries.remove(k);
            self.floorplan_entries.remove(k);
            if matches!(k, StateKey::Pmk { .. }) {
                self.remove_pmk(k);
            } else {
                self.pmk_entries.remove(k);
            }
            if client_relevant_key(k) {
                self.client_entries.remove(k);
                self.client_mutation_seq.fetch_add(1, Ordering::SeqCst);
                if matches!(k, StateKey::UserField { field, .. } if field == "client_role") {
                    self.acl_mutation_seq.fetch_add(1, Ordering::SeqCst);
                }
            }
            if matches!(k, StateKey::UserField { client, field }
                if client.starts_with("floorplan:")
                    || (client.starts_with("ap:") && field == "fleet"))
            {
                self.config_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
            entry.remove();
            removed += 1;
        }
        removed
    }

    /// Withdraw all state for client MACs whose last activity is older than
    /// `stale_ms`. Activity is the newest write to any of the client's
    /// association entries: a refreshed `last_seen` value where present, else
    /// the entry version timestamp. RADIUS accounting refreshes (`acct`,
    /// `radius_session`) do not extend the window. Removes the client's
    /// `UserField` entries (bindings, TK, identity, sessions — everything),
    /// its PMKs, its `eapol:` handshake state and the AP-scoped `pmksa:`
    /// entries targeting it. Orphaned AP PMKSA/EAPOL entries and GTKs for
    /// BSSIDs no longer present on any AP are pruned as well.
    /// Returns the number of keys removed.
    pub fn expire_stale_clients(&self, at_ms: u64, stale_ms: u64) -> usize {
        let mut activities: std::collections::HashMap<String, ClientActivity> = std::collections::HashMap::new();
        let mut assoc_at: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        let mut last_disconnect: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for e in self.map.iter() {
            match e.key() {
                StateKey::UserField { client, field } if is_client_mac(client) => {
                    let lc = client.to_ascii_lowercase();
                    activities
                        .entry(lc.clone())
                        .or_default()
                        .record(field, &e.value, e.version.timestamp_ms);
                    if field == "assoc_at" {
                        if let Some(v) = e.value.as_u64() {
                            assoc_at.insert(lc.clone(), v);
                        }
                    } else if field == "last_disconnect" {
                        if let Some(v) = e.value.get("at_ms").and_then(|v| v.as_u64()) {
                            last_disconnect.insert(lc, v);
                        }
                    }
                }
                StateKey::Pmk { client, .. } if is_client_mac(client) => {
                    activities
                        .entry(client.to_ascii_lowercase())
                        .or_default()
                        .record_pmk(e.version.timestamp_ms);
                }
                _ => {}
            }
        }
        let known: std::collections::HashSet<String> = activities.keys().cloned().collect();
        let stale: std::collections::HashSet<String> = activities
            .iter()
            .filter(|(mac, act)| {
                let associated = assoc_at
                    .get(*mac)
                    .is_some_and(|a| *a > last_disconnect.get(*mac).copied().unwrap_or(0));
                !associated && at_ms.saturating_sub(act.activity_ms()) > stale_ms
            })
            .map(|(k, _)| k.clone())
            .collect();

        // Preserve an open accounting session until the accounting sweep
        // sends its Stop; otherwise the RADIUS session would never close.
        let mut open_acct: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in self.map.iter() {
            if let StateKey::UserField { client, field } = e.key() {
                if field == "acct"
                    && is_client_mac(client)
                    && stale.contains(&client.to_ascii_lowercase())
                    && e.value.get("open").and_then(|b| b.as_bool()).unwrap_or(false)
                {
                    open_acct.insert(client.to_ascii_lowercase());
                }
            }
        }

        // BSSIDs still present on an AP; GTKs for any other BSSID are stale.
        let mut live_bssids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in self.map.iter() {
            if let Some(exp) = e.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            if let StateKey::UserField { client, field } = e.key() {
                if client.starts_with("ap:") && matches!(field.as_str(), "bss_map" | "keyed_bss") {
                    if let Some(obj) = e.value.as_object() {
                        for v in obj.values() {
                            if let Some(mac) = v.as_str() {
                                live_bssids.insert(mac.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }

        let keys: Vec<(StateKey, Version)> = self
            .map
            .iter()
            .filter_map(|e| {
                let k = e.key();
                let selected = match k {
                    StateKey::UserField { client, field } => {
                        let lc = client.to_ascii_lowercase();
                        if is_client_mac(client) {
                            if stale.contains(&lc)
                                && !(field == "acct" && open_acct.contains(&lc))
                            {
                                Some(k.clone())
                            } else {
                                None
                            }
                        } else if let Some(mac) = client.strip_prefix("eapol:") {
                            if is_client_mac(mac) {
                                let lm = mac.to_ascii_lowercase();
                                if stale.contains(&lm)
                                    || (!known.contains(&lm)
                                        && at_ms.saturating_sub(e.version.timestamp_ms) > stale_ms)
                                {
                                    Some(k.clone())
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else if client.starts_with("ap:") {
                            let mut hit = false;
                            if let Some(rest) = field.strip_prefix("pmksa:") {
                                if rest.len() > 17 && rest.as_bytes().get(17) == Some(&b':') {
                                    let mac = &rest[..17];
                                    if is_client_mac(mac) {
                                        let lm = mac.to_ascii_lowercase();
                                        if stale.contains(&lm)
                                            || (!known.contains(&lm)
                                                && at_ms.saturating_sub(e.version.timestamp_ms) > stale_ms)
                                        {
                                            hit = true;
                                        }
                                    }
                                }
                            }
                            if hit { Some(k.clone()) } else { None }
                        } else if let Some(bssid) = client.strip_prefix("gtk:") {
                            if is_client_mac(bssid)
                                && !live_bssids.contains(&bssid.to_ascii_lowercase())
                                && at_ms.saturating_sub(e.version.timestamp_ms) > stale_ms
                            {
                                Some(k.clone())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    StateKey::Pmk { client, .. } if is_client_mac(client) => {
                        if stale.contains(&client.to_ascii_lowercase()) {
                            Some(k.clone())
                        } else {
                            None
                        }
                    }
                    StateKey::Pmk { .. } => None,
                };
                selected.map(|k| (k, e.version.clone()))
            })
            .collect();
        let mut removed = 0usize;
        for (k, version) in &keys {
            let entry = match self.map.entry(k.clone()) {
                dashmap::Entry::Occupied(e) => e,
                dashmap::Entry::Vacant(_) => continue,
            };
            if entry.get().version != *version {
                continue;
            }
            self.ap_entries.remove(k);
            self.floorplan_entries.remove(k);
            if matches!(k, StateKey::Pmk { .. }) {
                self.remove_pmk(k);
            } else {
                self.pmk_entries.remove(k);
            }
            if client_relevant_key(k) {
                self.client_entries.remove(k);
                self.client_mutation_seq.fetch_add(1, Ordering::SeqCst);
                if matches!(k, StateKey::UserField { field, .. } if field == "client_role") {
                    self.acl_mutation_seq.fetch_add(1, Ordering::SeqCst);
                }
            }
            if matches!(k, StateKey::UserField { client, field }
                if client.starts_with("floorplan:")
                    || (client.starts_with("ap:") && field == "fleet"))
            {
                self.config_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
            entry.remove();
            removed += 1;
        }
        removed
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
mod roaming_tests;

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
    fn stale_clients_are_fully_withdrawn_including_pmks() {
        let s = StateStore::new("a");
        let now = now_ms();
        let mac_old = "02:00:00:00:00:01";
        let mac_new = "02:00:00:00:00:02";
        let set = |store: &StateStore, client: &str, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: client.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        // Old client: bindings, TK, never-expiring identity/session, PMKs —
        // its newest write is 16 minutes back, beyond the 15-min window.
        set(&s, mac_old, "ap", json!("ap1"), now - 20 * 60 * 1000);
        set(&s, mac_old, "last_seen", json!(now - 20 * 60 * 1000), now - 20 * 60 * 1000);
        set(&s, mac_old, "tk", json!({"tk": "aa"}), now - 16 * 60 * 1000);
        set(&s, mac_old, "identity", json!({"radius_user": "alice"}), now - 30 * 60 * 1000);
        set(&s, mac_old, "radius_session", json!({"status": "Start"}), now - 30 * 60 * 1000);
        s.apply_remote(StateUpdate {
            key: StateKey::Pmk { client: mac_old.into(), pmkid: String::new() },
            value: json!({"pmk": "00"}), version: Version { timestamp_ms: now - 30 * 60 * 1000, controller_id: "a".into(), seq: 1 }, expires_at_ms: None,
        });
        // AP-scoped PMKSA and EAPOL handshake state for the old client.
        set(&s, "ap:ap1", &format!("pmksa:{mac_old}:w5"), json!({"mac": mac_old}), now - 30 * 60 * 1000);
        set(&s, &format!("eapol:{mac_old}"), "m1", json!({"at_ms": 0}), now - 30 * 60 * 1000);
        // Orphan AP PMKSA (no client state at all) and stale GTK for a BSSID
        // no longer present on any AP.
        let mac_gone = "02:00:00:00:00:99";
        let bss_orphan = "02:00:00:00:00:a1";
        let bss_live = "02:00:00:00:00:a2";
        set(&s, "ap:ap1", &format!("pmksa:{mac_gone}:w5"), json!({"mac": mac_gone}), now - 20 * 60 * 1000);
        set(&s, &format!("gtk:{bss_orphan}"), "gtk", json!({"gtk": "aa"}), now - 20 * 60 * 1000);
        set(&s, &format!("gtk:{bss_live}"), "gtk", json!({"gtk": "bb"}), now - 20 * 60 * 1000);
        set(&s, "ap:ap1", "bss_map", json!({"w5": bss_live}), now);
        // Fresh client: nothing of it may be touched.
        set(&s, mac_new, "ap", json!("ap1"), now);
        // Non-MAC clients (APs, controllers) must never be withdrawn.
        let ap_key = StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() };
        s.apply_remote(StateUpdate {
            key: ap_key.clone(), value: json!("10.0.0.1"),
            version: Version { timestamp_ms: now - 90 * 60 * 1000, controller_id: "a".into(), seq: 1 }, expires_at_ms: None,
        });

        let removed = s.expire_stale_clients(now, crate::CLIENT_STALE_MS);

        assert_eq!(removed, 10, "old client state plus orphaned PMKSA/EAPOL/GTK must go: {removed}");
        for field in ["ap", "last_seen", "tk", "identity", "radius_session"] {
            let k = StateKey::UserField { client: mac_old.into(), field: field.into() };
            assert_eq!(s.get(&k, now), None, "{field} must be withdrawn");
        }
        assert_eq!(s.get(&StateKey::Pmk { client: mac_old.into(), pmkid: String::new() }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: "ap:ap1".into(), field: format!("pmksa:{mac_old}:w5") }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: format!("eapol:{mac_old}"), field: "m1".into() }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: "ap:ap1".into(), field: format!("pmksa:{mac_gone}:w5") }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: format!("gtk:{bss_orphan}"), field: "gtk".into() }, now), None);
        assert!(s.get(&StateKey::UserField { client: format!("gtk:{bss_live}"), field: "gtk".into() }, now).is_some(),
            "GTK for a BSS still present on an AP must survive");
        assert!(s.get(&StateKey::UserField { client: mac_new.into(), field: "ap".into() }, now).is_some());
        assert_eq!(s.get(&ap_key, now).as_ref().and_then(|v| v.as_str()), Some("10.0.0.1"), "AP state must survive");
        // The withdrawn client's rows vanish from the user table.
        let rows = crate::users::build_users(&s, now);
        assert!(rows.iter().all(|u| u.mac != mac_old));
        assert!(rows.iter().any(|u| u.mac == mac_new));
    }

    #[test]
    fn associated_idle_client_survives_expiry_until_disconnect() {
        let s = StateStore::new("a");
        let now = now_ms();
        let mac = "02:00:00:00:00:11";
        let set = |store: &StateStore, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: mac.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        let old = now - 20 * 60 * 1000;
        set(&s, "ap", json!("ap1"), old);
        set(&s, "assoc_at", json!(old), old);
        set(&s, "last_seen", json!(old), old);
        set(&s, "tk", json!({"tk": "aa", "kck_verified": true}), old);
        assert_eq!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS), 0,
            "an idle but associated client must not expire without a disconnect event");
        let rows = crate::users::build_users(&s, now);
        assert!(rows.iter().any(|u| u.mac == mac),
            "an idle associated client must remain visible without poll refresh");

        // A real-time disconnect event ends the association; the row stays
        // briefly as recently disconnected, then expires normally.
        set(&s, "last_disconnect", json!({"at_ms": now - 1000, "reason": 3}), now - 1000);
        assert!(crate::users::build_users(&s, now).iter().any(|u| u.mac == mac));
        let later = now + crate::CLIENT_STALE_MS + 60_000;
        assert!(s.expire_stale_clients(later, crate::CLIENT_STALE_MS) >= 5,
            "disconnected client state must expire after the stale window");
        assert!(crate::users::build_users(&s, later).iter().all(|u| u.mac != mac));
    }

    #[test]
    fn accounting_refreshes_do_not_keep_stale_client_alive() {
        let s = StateStore::new("a");
        let now = now_ms();
        let mac = "02:00:00:00:00:07";
        let set = |store: &StateStore, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: mac.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        set(&s, "tk", json!({"tk": "aa", "kck_verified": true}), now - 20 * 60 * 1000);
        set(&s, "identity", json!({"radius_user": "alice"}), now - 20 * 60 * 1000);
        // Controller accounting keeps refreshing these for the still-open
        // session, but the association has been idle past the window.
        set(&s, "acct", json!({"open": true, "session_id": "s1"}), now);
        set(&s, "radius_session", json!({"status": "Start"}), now);

        assert_eq!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS), 3);
        assert_eq!(s.get(&StateKey::UserField { client: mac.into(), field: "tk".into() }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: mac.into(), field: "radius_session".into() }, now), None);
        // The open accounting record is kept so the sweep can send Stop.
        assert!(s.get(&StateKey::UserField { client: mac.into(), field: "acct".into() }, now).is_some());
        assert!(crate::users::build_users(&s, now).iter().all(|u| u.mac != mac),
            "accounting-only state must not resurrect a ghost user row");

        // Once Stop has been recorded, the accounting record is withdrawn too.
        set(&s, "acct", json!({"open": false, "session_id": "s1"}), now + 1);
        assert_eq!(s.expire_stale_clients(now + 1, crate::CLIENT_STALE_MS), 1);
        assert_eq!(s.get(&StateKey::UserField { client: mac.into(), field: "acct".into() }, now + 1), None);
    }

    #[test]
    fn stale_client_window_matches_active_table_window() {
        // A client whose only activity is an old-but-not-stale write stays
        // visible: the table and the withdrawer must agree on the boundary.
        let s = StateStore::new("a");
        let now = now_ms();
        s.apply_remote(StateUpdate {
            key: StateKey::UserField { client: "02:00:00:00:00:03".into(), field: "identity".into() },
            value: json!({"radius_user": "bob"}),
            version: Version { timestamp_ms: now - crate::CLIENT_STALE_MS + 1000, controller_id: "a".into(), seq: 1 },
            expires_at_ms: None,
        });
        assert_eq!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS), 0);
        let rows = crate::users::build_users(&s, now);
        assert_eq!(rows.len(), 1, "recent-but-idle client stays in the table");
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
    fn timing_telemetry_fields_are_client_relevant() {
        let s = StateStore::new("a");
        for field in [
            "assoc_clock", "authorized_at_ms", "pending_auth",
            "dhcpv4_xid", "dhcpv6_xid", "local_rs",
            "eap_start_at", "eap_auth_at", "first_arp_at", "first_nd_at",
        ] {
            let before = s.client_mutation_seq();
            s.set_local(
                StateKey::UserField { client: "02:00:00:00:00:01".into(), field: field.into() },
                json!(1),
                None,
            );
            assert!(s.client_mutation_seq() > before, "{field}");
            assert!(s.client_snapshot(now_ms()).iter().any(|u| {
                matches!(&u.key, StateKey::UserField { field: f, .. } if f == field)
            }), "{field}");
        }
    }

    #[test]
    fn tk_mutation_seq_tracks_only_tk_updates() {
        let s = StateStore::new("a");
        let before = s.tk_mutation_seq();
        let crypto_before = s.crypto_mutation_seq();
        let tk_key = StateKey::UserField { client: "c1".into(), field: "tk".into() };
        s.set_local(
            StateKey::UserField { client: "c1".into(), field: "identity".into() },
            json!({"radius_user": "x"}),
            None,
        );
        assert_eq!(s.tk_mutation_seq(), before, "unrelated fields must not invalidate TK caches");
        assert_eq!(s.crypto_mutation_seq(), crypto_before);
        s.set_local(tk_key.clone(), json!({"tk": "00"}), None);
        assert_eq!(s.tk_mutation_seq(), before + 1);
        assert_eq!(s.crypto_mutation_seq(), crypto_before + 1);
        let mut upd = s.get_update(&tk_key, now_ms()).unwrap();
        upd.version.seq += 1;
        upd.value = json!({"tk": "11"});
        assert!(s.apply_remote(upd));
        assert_eq!(s.tk_mutation_seq(), before + 2, "remote TK updates must invalidate too");
        assert_eq!(s.crypto_mutation_seq(), crypto_before + 2);
        s.set_local(
            StateKey::UserField { client: "c1".into(), field: "open_bss".into() },
            json!({"bssid": "02:00:00:00:00:02"}),
            None,
        );
        assert_eq!(s.crypto_mutation_seq(), crypto_before + 3,
                   "open_bss updates must invalidate the unified crypto cache");
        assert_eq!(s.tk_mutation_seq(), before + 2);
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

    #[test]
    fn pmk_client_index_tracks_updates_expiry_and_stale_cleanup() {
        let s = StateStore::new("a");
        let mac = "02:00:00:00:00:01";
        let k1 = StateKey::Pmk { client: mac.into(), pmkid: "ssid1".into() };
        let k2 = StateKey::Pmk { client: mac.into(), pmkid: "ssid2".into() };
        let now = crate::now_ms();
        s.set_local(k1.clone(), json!({"pmk": "aa"}), Some(now + 500));
        s.set_local(k2.clone(), json!({"pmk": "bb"}), None);
        assert_eq!(s.pmk_keys_for_client(mac, now).len(), 2);
        assert_eq!(s.pmk_updates_for_client(mac, now).len(), 2);
        // Expiry removes the entry from both the value map and the index.
        s.expire(now + 500);
        let keys = s.pmk_keys_for_client(mac, now);
        assert_eq!(keys, vec![k2.clone()]);
        assert_eq!(s.pmk_updates_for_client(mac, now).len(), 1);
        // Updating an existing key keeps it indexed.
        s.set_local(k2.clone(), json!({"pmk": "cc"}), None);
        assert_eq!(s.pmk_keys_for_client(mac, now), vec![k2.clone()]);
        // Stale-client sweep removes the last key and its index entry.
        s.set_local(
            StateKey::UserField { client: mac.into(), field: "last_seen".into() },
            json!(1),
            None,
        );
        s.expire_stale_clients(now + 1000, 10);
        assert!(s.pmk_keys_for_client(mac, now + 1000).is_empty());
        assert!(s.pmk_ids_by_client.get(mac).is_none());
    }

    #[test]
    fn expire_does_not_drop_concurrently_refreshed_entries() {
        let s = std::sync::Arc::new(StateStore::new("a"));
        let mac = "02:00:00:00:00:01";
        let fp = StateKey::UserField { client: "floorplan:1".into(), field: "config".into() };
        let pmk = StateKey::Pmk { client: mac.into(), pmkid: "ssid".into() };
        s.set_local(fp.clone(), json!({"v": 0}), Some(1));
        s.set_local(pmk.clone(), json!({"pmk": "00"}), Some(1));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = s.clone();
        let stop2 = stop.clone();
        let fp2 = fp.clone();
        let pmk2 = pmk.clone();
        let writer = std::thread::spawn(move || {
            for i in 1..3000u64 {
                let exp = crate::now_ms() + 3_600_000;
                s2.set_local(fp2.clone(), json!({"v": i}), Some(exp));
                s2.set_local(pmk2.clone(), json!({"pmk": "aa"}), Some(exp));
            }
            stop2.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = s.expire(crate::now_ms());
        }
        writer.join().unwrap();
        let now = crate::now_ms();
        assert!(s.get(&fp, now).is_some(), "fresh floorplan update must survive expire");
        assert_eq!(s.floorplan_snapshot(now).len(), 1);
        assert_eq!(s.pmk_keys_for_client(mac, now), vec![pmk.clone()]);
        assert_eq!(s.pmk_updates_for_client(mac, now).len(), 1);
    }

    #[test]
    fn topology_expiry_and_removal_bump_config_seq() {
        let s = StateStore::new("a");
        let fp = StateKey::UserField { client: "floorplan:1".into(), field: "config".into() };
        s.set_local(fp.clone(), json!({}), Some(1000));
        let fleet = StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() };
        s.set_local(fleet.clone(), json!({}), Some(2000));
        assert_eq!(s.topology_min_expiry(0), Some(1000));
        let seq = s.config_mutation_seq();
        s.expire(1000);
        assert!(s.config_mutation_seq() > seq, "floorplan expiry invalidates topology");
        assert_eq!(s.topology_min_expiry(1000), Some(2000));
        let seq = s.config_mutation_seq();
        s.expire(2000);
        assert!(s.config_mutation_seq() > seq, "fleet position expiry invalidates topology");
        assert_eq!(s.topology_min_expiry(2000), None);
    }
}
