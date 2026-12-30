//! Central client table aggregation for `wavetail show clients`.
//!
//! Combines synced state records into one row per client MAC:
//! - IP bindings / AP / owner
//! - TK / SSID / suite (TK hex optional at presentation time)
//! - RADIUS username / session
//! - assigned VLAN from the AP profile matching the SSID
//! - association / first-IPv4 / first-IPv6 timing telemetry

use crate::StateKey;
use crate::StateStore;
use serde::Serialize;
use std::collections::HashMap;

/// How long after its last state write a client still counts as associated.
/// Same threshold as `crate::CLIENT_STALE_MS`, after which entries are
/// withdrawn entirely — the client table only ever shows active clients.
pub const ACTIVE_WINDOW_MS: u64 = crate::CLIENT_STALE_MS;

/// Match the no-IP grace period. Keep slow joins visible, but never fill an
/// empty milestone with traffic minutes into an established session.
pub const CONNECT_WINDOW_MS: u64 = 30_000;

/// Lifetime of counters that span multiple associations.
const TIMING_TTL_MS: u64 = crate::DAY_MS;

/// Diagnostic fields reset on a fresh association. Kept as a list so the
/// proxy, API and EAP paths agree on what belongs to one session.
pub const SESSION_TIMING_FIELDS: &[&str] = &[
    "assoc_at", "assoc_clock", "authorized_at_ms",
    "dhcpv4_xid", "dhcpv6_xid",
    "dhcpv4_start", "dhcpv4_offer", "dhcpv4_ack", "dhcpv4_nak", "dhcpv4_requests",
    "dhcpv6_start", "dhcpv6_adv", "dhcpv6_reply", "dhcpv6_nolease", "dhcpv6_requests",
    "rs", "ra", "rs_count", "local_rs",
    "eap_start_at", "eap_auth_at", "auth_method", "auth_at_ms",
    "first_arp_at", "first_nd_at",
    "first_ipv4", "first_ipv6",
    // Set by kick/reauth/blacklist so the client leaves the active user table
    // immediately; cleared when a fresh association resets session telemetry.
    "session_reset",
];

fn key(mac: &str, field: &str) -> StateKey {
    StateKey::UserField { client: mac.into(), field: field.into() }
}

/// The AP timestamps ubus events and local-breakout packets on the same
/// monotonic clock. Map that clock to controller time once per association.
/// Never use an AP clock reading as an epoch, TTL or authorization decision.
pub(crate) fn ap_event_time(
    store: &StateStore, mac: &str, ap: &str, observed_ms: u64, now: u64,
) -> Option<u64> {
    let clock = store.get_hot_user_field("assoc_clock", mac, now)?;
    let assoc = store.get_hot_user_field("assoc_at", mac, now)?.as_u64()?;
    if clock["ap"].as_str()? != ap || clock["at_ms"] != assoc {
        return None;
    }
    let elapsed = observed_ms.checked_sub(clock["mono_ms"].as_u64()?)?;
    let at = assoc.checked_add(elapsed)?;
    // The association POST can have a longer transit time than a later
    // report. Keep the AP delta intact across small transport variations.
    (elapsed <= CONNECT_WINDOW_MS && at <= now.saturating_add(1000)).then_some(at)
}

pub(crate) fn record_association(
    store: &StateStore, mac: &str, ap: &str, now: u64, clock: Option<(u64, u64)>,
    boot_id: Option<&str>,
) {
    let boot = boot_id.filter(|b| {
        !b.is_empty() && b.len() <= 64 && b.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
    });
    let previous = store.get(&key(mac, "assoc_at"), now).and_then(|v| v.as_u64());
    let at = if let Some((observed, sent)) = clock {
        let Some(age) = sent.checked_sub(observed).filter(|v| *v <= CONNECT_WINDOW_MS) else {
            return;
        };
        let Some(at) = now.checked_sub(age) else { return };
        if let Some(prev) = previous {
            if at < prev {
                return;
            }
            // AP uptime restarts on reboot. A matching boot id must have
            // monotonically increasing uptime; otherwise reject reordered
            // association reports from an older join.
            if let Some(old) = store.get(&key(mac, "assoc_clock"), now) {
                if old["ap"] == ap {
                    let same_boot = match (old["boot"].as_str(), boot) {
                        (Some(a), Some(b)) => a == b,
                        (None, None) => true,
                        _ => false,
                    };
                    if old["mono_ms"].as_u64().is_some_and(|t| {
                        observed == t || (same_boot && observed < t)
                    }) {
                        return;
                    }
                }
            }
        }
        at
    } else {
        now
    };
    if store.get(&key(mac, "session_reset"), now).and_then(|v| v.as_u64()).is_some_and(|t| at < t) {
        return;
    }
    reset_session_telemetry(store, mac, at);
    // Keep the anchor as long as the client is active. A poll an hour later
    // must not start a new timeline when the ordinary client fields expire.
    store.set_local(key(mac, "assoc_at"), serde_json::json!(at), None);
    if let Some((observed, _)) = clock {
        store.set_local(key(mac, "assoc_clock"), serde_json::json!({
            "ap": ap, "mono_ms": observed, "at_ms": at, "boot": boot,
        }), None);
    }
    // FT and controller-handshake exchanges may finish before the delayed
    // association report, while the previous join's timestamps are frozen.
    if let Some(auth) = store.get_hot_user_field("pending_auth", mac, now) {
        if auth["ap"] == ap {
            if let Some(t) = auth["at_ms"].as_u64().filter(|&t| t >= at && t <= now) {
                record_first_ts(store, mac, "auth_at_ms", t);
                store.set_user_field_json_if_changed(
                    mac,
                    "auth_method",
                    auth["method"].clone(),
                    Some(now.saturating_add(TIMING_TTL_MS)),
                );
            }
        }
    }
}

pub(crate) fn record_auth(store: &StateStore, mac: &str, ap: &str, method: &str, at: u64) {
    // The current method is also used by the AP's authorize action. Only
    // the diagnostic timestamp freezes when the port has opened.
    store.set_local(key(mac, "auth_method"), serde_json::json!(method), Some(at.saturating_add(TIMING_TTL_MS)));
    if let Some(mut timing) = ConnectTiming::new(store, mac, at) {
        if timing.assoc != 0 && timing.current("authorized_at_ms").is_none_or(|t| at <= t)
            && store.get(&key(mac, "assoc_clock"), at).is_none_or(|v| v["ap"] == ap)
        {
            timing.first("auth_at_ms");
        }
    }
    // Keep at most one early completion, only for the reporting delay.
    store.set_local(key(mac, "pending_auth"), serde_json::json!({
        "ap": ap, "method": method, "at_ms": at,
    }), Some(at.saturating_add(CONNECT_WINDOW_MS)));
}

/// Packets and key events can race the delayed association notification.
/// Provisional observations are retained only if they belong to the join
/// when its timestamp arrives. No association is inferred from traffic.
struct ConnectTiming<'a, 'm> {
    store: &'a StateStore,
    mac: &'m str,
    assoc: u64,
    at: u64,
    now: u64,
}

impl<'a, 'm> ConnectTiming<'a, 'm> {
    fn new(store: &'a StateStore, mac: &'m str, at: u64) -> Option<Self> {
        let now = crate::now_ms();
        let assoc = store.user_field_u64(mac, "assoc_at", "", now);
        if let Some(start) = assoc {
            if at.checked_sub(start)? > CONNECT_WINDOW_MS {
                return None;
            }
        }
        Some(Self { store, mac, assoc: assoc.unwrap_or(0), at, now })
    }

    fn value(&self, field: &str) -> Option<u64> {
        self.store.user_field_u64(self.mac, field, "", self.now)
    }

    fn packet(store: &'a StateStore, mac: &'m str, vlan: u16, at: u64) -> Option<Self> {
        let timing = Self::new(store, mac, at)?;
        // A tunnel packet can precede the association report. Where an
        // assigned VLAN is known, ignore copies from other networks.
        if timing.value("vlan").is_some_and(|v| v != 0 && v != u64::from(vlan)) {
            return None;
        }
        Some(timing)
    }

    fn current(&self, field: &str) -> Option<u64> {
        self.value(field).filter(|&t| t >= self.assoc)
    }

    fn set(&mut self, field: &str, value: u64) {
        // expire_stale_clients withdraws these with the association.
        let expires = (self.assoc == 0).then(|| self.at.saturating_add(CONNECT_WINDOW_MS));
        self.store.set_user_field_state_if_changed_refresh(
            self.mac,
            field,
            crate::StateValue::U64(value),
            expires,
        );
    }

    fn first(&mut self, field: &str) {
        if self.current(field).is_none() {
            self.set(field, self.at);
        }
    }

    fn request(&mut self, start: &str, count: &str) {
        self.first(start);
        let next = self.value(count).unwrap_or(0).saturating_add(1);
        self.set(count, next);
    }

    /// Return true only on the first successful, matching ACK or Reply.
    fn dhcp(&mut self, v6: bool, xid: u32, kind: u8, no_addrs: bool) -> bool {
        let (start, count, transaction, offer, done, failed) = if v6 {
            ("dhcpv6_start", "dhcpv6_requests", "dhcpv6_xid", "dhcpv6_adv", "dhcpv6_reply", "dhcpv6_nolease")
        } else {
            ("dhcpv4_start", "dhcpv4_requests", "dhcpv4_xid", "dhcpv4_offer", "dhcpv4_ack", "dhcpv4_nak")
        };
        if self.current(done).is_some() {
            return false;
        }
        let xid = u64::from(xid);
        if matches!(kind, 1 | 3) || (v6 && matches!(kind, 4 | 11)) {
            self.request(start, count);
            // DHCPv6 Request can have a different ID from Solicit.
            if self.value(transaction) != Some(xid) {
                self.set(transaction, xid);
            }
        } else if self.current(start).is_some_and(|t| t <= self.at)
            && self.value(transaction) == Some(xid)
        {
            match (v6, kind) {
                (_, 2) => self.first(offer),
                (false, 6) => self.first(failed),
                (true, 7) if no_addrs => self.first(failed),
                (false, 5) | (true, 7) => {
                    self.first(done);
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

const DHCP_TIMING_FIELDS: [&str; 13] = [
    "dhcpv4_start", "dhcpv4_requests", "dhcpv4_xid", "dhcpv4_offer", "dhcpv4_ack", "dhcpv4_nak",
    "dhcpv6_start", "dhcpv6_requests", "dhcpv6_xid", "dhcpv6_adv", "dhcpv6_reply", "dhcpv6_nolease",
    "first_ipv4",
];
const V4_START: usize = 0;
const V4_REQUESTS: usize = 1;
const V4_XID: usize = 2;
const V4_OFFER: usize = 3;
const V4_ACK: usize = 4;
const V4_NAK: usize = 5;
const V6_START: usize = 6;
const V6_REQUESTS: usize = 7;
const V6_XID: usize = 8;
const V6_ADV: usize = 9;
const V6_REPLY: usize = 10;
const V6_NOLEASE: usize = 11;
const FIRST_IPV4: usize = 12;

struct DhcpTimingEntry {
    mac: String,
    assoc: Option<u64>,
    vlan: Option<u64>,
    loaded: [bool; DHCP_TIMING_FIELDS.len()],
    values: [Option<u64>; DHCP_TIMING_FIELDS.len()],
    dirty: [bool; DHCP_TIMING_FIELDS.len()],
    expires: [Option<u64>; DHCP_TIMING_FIELDS.len()],
}

impl DhcpTimingEntry {
    fn load(batch: &crate::StateBatch<'_>, mac: &str, now: u64) -> Self {
        Self {
            mac: mac.to_string(),
            assoc: batch.get_user_field_u64(mac, "assoc_at", now),
            vlan: batch.get_user_field_u64(mac, "vlan", now),
            loaded: [false; DHCP_TIMING_FIELDS.len()],
            values: [None; DHCP_TIMING_FIELDS.len()],
            dirty: [false; DHCP_TIMING_FIELDS.len()],
            expires: [None; DHCP_TIMING_FIELDS.len()],
        }
    }

    fn event_ok(&self, at: u64) -> bool {
        if let Some(start) = self.assoc {
            if at.checked_sub(start).is_none_or(|d| d > CONNECT_WINDOW_MS) {
                return false;
            }
        }
        true
    }

    fn vlan_ok(&self, vlan: u16) -> bool {
        self.vlan.is_none_or(|v| v == 0 || v == u64::from(vlan))
    }

    fn value(&mut self, store: &StateStore, now: u64, idx: usize) -> Option<u64> {
        if !self.loaded[idx] {
            self.loaded[idx] = true;
            self.values[idx] = store.user_field_u64(&self.mac, DHCP_TIMING_FIELDS[idx], "", now);
        }
        self.values[idx]
    }

    fn current(&mut self, store: &StateStore, now: u64, idx: usize) -> Option<u64> {
        let assoc = self.assoc.unwrap_or(0);
        self.value(store, now, idx).filter(|&t| t >= assoc)
    }

    fn set(&mut self, idx: usize, value: u64, at: u64) {
        self.loaded[idx] = true;
        self.values[idx] = Some(value);
        self.dirty[idx] = true;
        self.expires[idx] = (self.assoc.unwrap_or(0) == 0)
            .then(|| at.saturating_add(CONNECT_WINDOW_MS));
    }

    fn first(&mut self, store: &StateStore, now: u64, idx: usize, at: u64) {
        if self.current(store, now, idx).is_none() {
            self.set(idx, at, at);
        }
    }

    fn request(&mut self, store: &StateStore, now: u64, start: usize, count: usize, at: u64) {
        self.first(store, now, start, at);
        let next = self.value(store, now, count).unwrap_or(0).saturating_add(1);
        self.set(count, next, at);
    }

    fn dhcp(&mut self, store: &StateStore, now: u64, v6: bool, xid: u32, kind: u8, no_addrs: bool, at: u64) -> bool {
        let (start, count, transaction, offer, done, failed) = if v6 {
            (V6_START, V6_REQUESTS, V6_XID, V6_ADV, V6_REPLY, V6_NOLEASE)
        } else {
            (V4_START, V4_REQUESTS, V4_XID, V4_OFFER, V4_ACK, V4_NAK)
        };
        if self.current(store, now, done).is_some() {
            return false;
        }
        let xid = u64::from(xid);
        if matches!(kind, 1 | 3) || (v6 && matches!(kind, 4 | 11)) {
            self.request(store, now, start, count, at);
            if self.value(store, now, transaction) != Some(xid) {
                self.set(transaction, xid, at);
            }
        } else if self.current(store, now, start).is_some_and(|t| t <= at)
            && self.value(store, now, transaction) == Some(xid)
        {
            match (v6, kind) {
                (_, 2) => self.first(store, now, offer, at),
                (false, 6) => self.first(store, now, failed, at),
                (true, 7) if no_addrs => self.first(store, now, failed, at),
                (false, 5) | (true, 7) => {
                    self.first(store, now, done, at);
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

/// Per-report DHCP timing accumulator. Loads each timing field once instead
/// of re-scanning staged updates for every packet in a DORA/SARR burst.
pub(crate) struct DhcpTimingBatch {
    entries: HashMap<[u8; 6], DhcpTimingEntry>,
}

impl DhcpTimingBatch {
    pub(crate) fn new() -> Self {
        Self { entries: HashMap::new() }
    }

    fn entry<'a>(&'a mut self, batch: &crate::StateBatch<'_>, mac: &str, raw: [u8; 6], now: u64) -> &'a mut DhcpTimingEntry {
        self.entries
            .entry(raw)
            .or_insert_with(|| DhcpTimingEntry::load(batch, mac, now))
    }

    pub(crate) fn record_dhcpv4(
        &mut self,
        store: &StateStore,
        batch: &crate::StateBatch<'_>,
        mac: &str,
        raw: [u8; 6],
        vlan: u16,
        msg: &crate::ha::DhcpV4Message,
        at: u64,
    ) {
        let Some(kind) = msg.msg_type else { return };
        if !matches!((msg.op, kind), (1, 1 | 3) | (2, 2 | 5 | 6))
            || (msg.op == 1 && msg.ciaddr != [0; 4])
        {
            return;
        }
        let now = crate::now_ms();
        let entry = self.entry(batch, mac, raw, now);
        if !entry.event_ok(at) || !entry.vlan_ok(vlan) {
            return;
        }
        let done = entry.dhcp(store, now, false, msg.xid, kind, false, at);
        if done && msg.yiaddr != [0; 4] {
            entry.first(store, now, FIRST_IPV4, at);
        }
    }

    pub(crate) fn record_dhcpv6(
        &mut self,
        store: &StateStore,
        batch: &crate::StateBatch<'_>,
        mac: &str,
        raw: [u8; 6],
        vlan: u16,
        msg: &crate::ha::DhcpV6Message,
        at: u64,
    ) {
        let now = crate::now_ms();
        let entry = self.entry(batch, mac, raw, now);
        if !entry.event_ok(at) || !entry.vlan_ok(vlan) {
            return;
        }
        let [a, b, c] = msg.xid;
        entry.dhcp(
            store,
            now,
            true,
            u32::from_be_bytes([0, a, b, c]),
            msg.msg_type,
            msg.no_addrs_avail,
            at,
        );
    }

    pub(crate) fn flush(self, batch: &mut crate::StateBatch<'_>) {
        for entry in self.entries.into_values() {
            let v4_done = entry.dirty[V4_ACK] && entry.values[V4_ACK].is_some();
            let v6_done = entry.dirty[V6_REPLY] && entry.values[V6_REPLY].is_some();
            for (idx, field) in DHCP_TIMING_FIELDS.iter().enumerate() {
                if !entry.dirty[idx] {
                    continue;
                }
                // A completed handshake in this batch no longer needs the
                // transaction id for matching follow-up packets.
                if (v4_done && idx == V4_XID) || (v6_done && idx == V6_XID) {
                    continue;
                }
                if let Some(value) = entry.values[idx] {
                    batch.set_user_field_state_if_changed(
                        &entry.mac,
                        field,
                        crate::StateValue::U64(value),
                        entry.expires[idx],
                    );
                }
            }
        }
    }
}

pub(crate) fn record_dhcpv4_timing(
    store: &StateStore, mac: &str, vlan: u16, msg: &crate::ha::DhcpV4Message, at: u64,
) {
    let Some(kind) = msg.msg_type else { return };
    // DISCOVER or INIT-REBOOT/SELECTING REQUEST; renew/rebind have ciaddr.
    if !matches!((msg.op, kind), (1, 1 | 3) | (2, 2 | 5 | 6))
        || (msg.op == 1 && msg.ciaddr != [0; 4])
    {
        return;
    }
    if let Some(mut timing) = ConnectTiming::packet(store, mac, vlan, at) {
        if timing.dhcp(false, msg.xid, kind, false) && msg.yiaddr != [0; 4] {
            record_first_addr(store, mac, "first_ipv4", at);
        }
    }
}

pub(crate) fn record_dhcpv6_timing(
    store: &StateStore, mac: &str, vlan: u16, msg: &crate::ha::DhcpV6Message, at: u64,
) {
    if let Some(mut timing) = ConnectTiming::packet(store, mac, vlan, at) {
        let [a, b, c] = msg.xid;
        timing.dhcp(true, u32::from_be_bytes([0, a, b, c]), msg.msg_type, msg.no_addrs_avail);
    }
}
pub(crate) fn record_rs(store: &StateStore, mac: &str, vlan: u16, at: u64, answered: bool) {
    if let Some(mut timing) = ConnectTiming::packet(store, mac, vlan, at) {
        if timing.current("ra").is_none() {
            timing.request("rs", "rs_count");
            if answered {
                timing.first("ra");
            }
        }
    }
}

/// Local breakout observes the request and a directed response separately.
/// The upstream router may answer by multicast, which cannot be attributed
/// to an individual station and must not imply a timeout.
pub(crate) fn record_local_nd(store: &StateStore, mac: &str, vlan: u16, at: u64, reply: bool) {
    let Some(mut timing) = ConnectTiming::packet(store, mac, vlan, at) else { return };
    if timing.current("ra").is_some() {
        return;
    }
    if !reply {
        timing.first("local_rs");
        timing.request("rs", "rs_count");
    } else if timing.current("local_rs").is_some_and(|t| t <= at) {
        timing.first("ra");
    }
}

/// A retained address belongs to the network session, even across a roam.
pub(crate) fn record_first_addr(store: &StateStore, mac: &str, field: &str, at: u64) {
    if let Some(mut timing) = ConnectTiming::new(store, mac, at) {
        if timing.value(field).is_none() {
            timing.set(field, at);
        }
    }
}

pub(crate) fn record_first_ts(store: &StateStore, mac: &str, field: &str, at: u64) {
    if let Some(mut timing) = ConnectTiming::new(store, mac, at) {
        timing.first(field);
    }
}

/// Increment a per-session diagnostic counter.
pub(crate) fn bump_counter(store: &StateStore, mac: &str, field: &str) {
    let now = crate::now_ms();
    let key = StateKey::UserField { client: mac.to_string(), field: field.to_string() };
    let cur = store.get(&key, now).and_then(|v| v.as_u64()).unwrap_or(0);
    store.set_local(
        key,
        serde_json::json!(cur.saturating_add(1)),
        Some(now.saturating_add(TIMING_TTL_MS)),
    );
}

/// Preserve first addresses and completed phases as history across roams.
/// Events observed during the AP reporting delay belong to the new join.
pub(crate) fn reset_session_telemetry(store: &StateStore, mac: &str, assoc: u64) {
    let now = crate::now_ms();
    // Most timing fields are numeric; read them without materializing JSON.
    let values: [Option<u64>; SESSION_TIMING_FIELDS.len()] =
        std::array::from_fn(|i| {
            let field = SESSION_TIMING_FIELDS[i];
            if matches!(field, "assoc_at" | "assoc_clock" | "auth_method") {
                None
            } else {
                store.user_field_u64(mac, field, "", now)
            }
        });
    let current = |field: &str| {
        SESSION_TIMING_FIELDS
            .iter()
            .position(|&f| f == field)
            .and_then(|i| values[i])
            .is_some_and(|t| t >= assoc)
    };
    let provisional = store.user_field_u64(mac, "assoc_at", "", now).is_none();
    for (i, &field) in SESSION_TIMING_FIELDS.iter().enumerate() {
        let keep = match field {
            "assoc_at" => continue,
            "assoc_clock" | "session_reset" => false,
            "first_ipv4" | "first_ipv6" | "dhcpv4_ack" | "dhcpv6_reply" | "ra" | "auth_at_ms" => {
                !provisional || current(field)
            }
            "dhcpv4_requests" | "dhcpv4_xid" => current("dhcpv4_start"),
            "dhcpv6_requests" | "dhcpv6_xid" => current("dhcpv6_start"),
            "rs_count" => current("rs"),
            "auth_method" => current("auth_at_ms"),
            _ => current(field),
        };
        if !keep {
            // Persist the tombstone as a normal LWW record. An expires_at in
            // the past would be filtered out of snapshot() and never reach
            // ClickHouse, letting an older non-null row resurrect on restart.
            // Skip absent fields: there is no stale row to suppress.
            let present = if matches!(field, "auth_method" | "assoc_clock") {
                store.get_hot_user_field(field, mac, now).is_some_and(|v| !v.is_null())
            } else {
                values[i].is_some()
            };
            if present {
                store.set_user_field_state_if_changed(mac, field, crate::StateValue::Null, None);
            }
        } else if provisional && !matches!(field, "auth_method" | "eap_auth_at") {
            if let Some(value) = values[i] {
                store.set_user_field_state_if_changed(
                    mac,
                    field,
                    crate::StateValue::U64(value),
                    None,
                );
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRow {
    pub mac: String,
    pub user: Option<String>,
    /// EAP outer identity from the Access-Request (RFC 3748 §5.1) — often
    /// the anonymous identity (`anon@example.org`), distinct from the
    /// User-Name the RADIUS server returned in Access-Accept.
    pub outer_identity: Option<String>,
    pub ssid: Option<String>,
    pub band: Option<String>,
    pub area: Option<String>,
    pub channel: Option<u32>,
    pub channel_width_mhz: Option<u32>,
    pub vlan: Option<u32>,
    pub client_role: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub ap: Option<String>,
    pub owner: Option<String>,
    pub suite: Option<String>,
    pub tk: Option<String>,
    pub assoc_ms: Option<u64>,
    pub first_ipv4_ms: Option<u64>,
    pub first_ipv6_ms: Option<u64>,
    pub ipv4_ms: Option<u64>,
    pub ipv6_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub auth_method: Option<String>,
    pub auth_at_ms: Option<u64>,
    pub eap_start_ms: Option<u64>,
    pub eap_auth_ms: Option<u64>,
    pub first_arp_ms: Option<u64>,
    pub first_nd_ms: Option<u64>,
    /// Actual hostapd port transition, distinct from controller key verification.
    pub authorized_at_ms: Option<u64>,
    pub auth_latency_ms: Option<u64>,
    pub last_disconnect_ms: Option<u64>,
    pub last_disconnect_reason: Option<u64>,
    pub disconnect_count: Option<u64>,
    pub fast_reconnects: Option<u64>,
    pub dhcpv4_start_ms: Option<u64>,
    pub dhcpv4_offer_ms: Option<u64>,
    pub dhcpv4_ack_ms: Option<u64>,
    pub dhcpv4_nak_ms: Option<u64>,
    pub dhcpv4_requests: Option<u64>,
    pub dhcpv4_start_delay_ms: Option<u64>,
    pub dhcpv4_done_delay_ms: Option<u64>,
    pub dhcpv4_handshake_ms: Option<u64>,
    pub dhcpv6_start_ms: Option<u64>,
    pub dhcpv6_adv_ms: Option<u64>,
    pub dhcpv6_reply_ms: Option<u64>,
    pub dhcpv6_nolease_ms: Option<u64>,
    pub dhcpv6_requests: Option<u64>,
    pub dhcpv6_start_delay_ms: Option<u64>,
    pub dhcpv6_done_delay_ms: Option<u64>,
    pub dhcpv6_handshake_ms: Option<u64>,
    pub rs_ms: Option<u64>,
    pub ra_ms: Option<u64>,
    pub rs_count: Option<u64>,
    pub rs_delay_ms: Option<u64>,
    pub ra_delay_ms: Option<u64>,
    pub rs_to_ra_ms: Option<u64>,
    pub auth_failures: Option<u64>,
    pub trouble: Vec<String>,
    pub vendor: Option<String>,
    pub device_vendor: Option<String>,
    pub mac_randomized: Option<bool>,
    pub device_type: Option<String>,
    pub device_model: Option<String>,
    pub device_model_name: Option<String>,
    pub device_os: Option<String>,
    pub device_db: Option<String>,
    pub device_confidence: Option<String>,
    pub device_evidence: Vec<String>,
    pub device_conflicts: Vec<String>,
    pub fingerprints: crate::fingerprint::FingerprintData,
    /// Operator MAC blacklist state (see `blacklist_entries`).
    pub blacklisted: bool,
}

fn is_mac(s: &str) -> bool {
    s.split(':').count() == 6
        && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

pub fn build_users(store: &StateStore, at_ms: u64) -> Vec<UserRow> {
    let snap = store.snapshot(at_ms);
    let blacklisted: std::collections::HashSet<String> = snap
        .iter()
        .filter_map(|u| match &u.key {
            StateKey::UserField { client, field } if client == "blacklist" && !u.value.is_null() => {
                normalize_mac(field).ok()
            }
            _ => None,
        })
        .collect();
    // AP -> area, from the per-AP fleet entries (committed config).
    let ap_area: HashMap<String, String> = snap
        .iter()
        .filter_map(|u| match &u.key {
            StateKey::UserField { client: c, field } if field == "fleet" => c
                .strip_prefix("ap:")
                .and_then(|n| {
                    u.value.get("area").and_then(|a| a.as_str()).map(|a| (n.to_string(), a.to_string()))
                }),
            _ => None,
        })
        .collect();
    let mut fields: HashMap<String, HashMap<String, serde_json::Value>> = HashMap::new();
    type ProfileRow = (String, Option<u32>, Option<String>, bool, bool);
    let mut profiles: HashMap<String, Vec<ProfileRow>> = HashMap::new();
    let mut pairs: HashMap<String, Vec<String>> = HashMap::new();
    // Last activity per client: a refreshed last_seen value where present,
    // else the newest write to any of its association entries. Accounting
    // refreshes must not keep a gone client visible (same rule as the
    // withdrawer). Rows older than ACTIVE_WINDOW_MS are dropped so the table
    // only shows active associations.
    let mut activities: HashMap<String, crate::ClientActivity> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(ap) = client.strip_prefix("ap:") {
                if field == "pair" {
                    if let Ok(p) = serde_json::from_value::<Vec<String>>(u.value.clone()) {
                        pairs.insert(ap.to_string(), p);
                    }
                }
                if field.starts_with("profile:") {
                    let ssid = u.value.get("ssid").and_then(|v| v.as_str()).map(String::from);
                    let vlan = u.value.get("vlan").and_then(serde_json::Value::as_u64).map(|v| v as u32);
                    let band = u.value.get("band").and_then(|v| v.as_str()).map(String::from);
                    let open = u
                        .value
                        .get("encryption")
                        .and_then(|v| v.as_str())
                        .is_some_and(crate::encryption::is_open);
                    let splitmac = u.value.get("splitmac").and_then(serde_json::Value::as_bool).unwrap_or(false)
                        || u.value.get("controller_handshake").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    if let Some(ssid) = ssid {
                        profiles.entry(ap.to_string()).or_default().push((ssid, vlan, band, open, splitmac));
                    }
                }
                continue;
            }
            if !is_mac(client) {
                continue;
            }
            activities
                .entry(client.clone())
                .or_default()
                .record(field, u.value.as_u64(), u.version.timestamp_ms);
            fields
                .entry(client.clone())
                .or_default()
                .insert(field.clone(), u.value.clone());
        }
    }
    let mut rows = Vec::new();
    for (mac, f) in fields {
        // Kick/reauth/blacklist mark the session withdrawn so the client
        // disappears from the active table immediately, until a newer valid
        // association invalidates the marker. A stale marker older than the
        // current association must not hide a live session after restart.
        let reset_at = f.get("session_reset").and_then(serde_json::Value::as_u64);
        let assoc_at = f.get("assoc_at").and_then(serde_json::Value::as_u64);
        if reset_at.is_some_and(|reset| assoc_at.is_none_or(|assoc| assoc <= reset)) {
            continue;
        }
        let activity = activities.get(&mac).map_or(0, super::ClientActivity::activity_ms);
        // 802.11-2020 11.3.1: association is per STA-AP pair. State 3/4 is
        // inferred (assoc_at vs last_disconnect, plus tk/open_bss), not stored
        // explicitly. The AP poll refreshes client liveness every 30 s;
        // without any activity for a full window the row is stale even if no
        // disconnect event arrived or the serving AP disappeared.
        if at_ms.saturating_sub(activity) > ACTIVE_WINDOW_MS {
            continue;
        }
        let has_any = [
            "ipv4", "ipv6", "ap", "owner", "tk", "radius_session", "identity",
        ]
        .iter()
        .any(|k| f.contains_key(*k));
        if !has_any {
            continue;
        }
        let str_field = |k: &str| f.get(k).and_then(|v| v.as_str()).map(String::from);
        let num_field = |k: &str| f.get(k).and_then(serde_json::Value::as_u64);
        let tk_obj = f.get("tk");
        let tk_hex = tk_obj.and_then(|v| v.get("tk")).and_then(|v| v.as_str()).map(String::from);
        let tk_ssid = tk_obj.and_then(|v| v.get("ssid")).and_then(|v| v.as_str()).map(String::from);
        let ssid = tk_ssid.clone().or_else(|| str_field("ssid"));
        let suite = tk_obj.and_then(|v| v.get("suite")).and_then(|v| v.as_str()).map(String::from);
        // A key timestamp can be a rekey or an invalidation tombstone.
        let assoc_ms = num_field("assoc_at");
        let radius = f.get("radius_session");
        let identity = f.get("identity");
        let user = identity
            .and_then(|v| v.get("radius_user"))
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| {
                radius
                    .and_then(|v| v.get("user"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });
        let outer_identity = identity
            .and_then(|v| v.get("outer_identity"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let mut ap = str_field("ap");
        if ap.is_none() {
            if let Some(ssid) = &ssid {
                let matches: Vec<&String> = profiles
                    .iter()
                    .filter(|(_, list)| list.iter().any(|(s, _, _, _, _)| s == ssid))
                    .map(|(ap, _)| ap)
                    .collect();
                if matches.len() == 1 {
                    ap = Some(matches[0].clone());
                }
            }
        }
        let mut band = str_field("band");
        let channel = num_field("channel").map(|v| v as u32);
        let channel_width_mhz = num_field("channel_width_mhz").map(|v| v as u32);
        let mut vlan = radius.and_then(|v| v.get("vlan")).and_then(serde_json::Value::as_u64).map(|v| v as u32);
        let mut open_profile = false;
        let mut splitmac_profile = false;
        if let (Some(ap), Some(ssid)) = (&ap, &ssid) {
            if let Some(list) = profiles.get(ap) {
                if let Some((_, v, b, open, splitmac)) = list.iter().find(|(s, _, _, _, _)| s == ssid) {
                    if vlan.is_none() { vlan = *v; }
                    band.clone_from(b);
                    open_profile = *open;
                    splitmac_profile = *splitmac;
                }
            }
        }
        let first_ipv4_ms = num_field("first_ipv4");
        let first_ipv6_ms = num_field("first_ipv6");
        let delay = |start: Option<u64>, end: Option<u64>| {
            end?.checked_sub(start?).filter(|&d| d <= CONNECT_WINDOW_MS)
        };
        let ipv4_ms = delay(assoc_ms, first_ipv4_ms);
        let ipv6_ms = delay(assoc_ms, first_ipv6_ms);
        let auth_failures = num_field("auth_failures");
        // Apply the same rules to legacy and peer state. Keep a previous
        // completion as history until the new association starts that phase;
        // it must never satisfy or suppress a new request.
        let current = |field| num_field(field).filter(|&t| delay(assoc_ms, Some(t)).is_some());
        let response = |start: Option<u64>, field| {
            num_field(field).filter(|&t| match (assoc_ms, start) {
                (Some(a), None) => t < a,
                (Some(a), Some(s)) => t >= s && t - a <= CONNECT_WINDOW_MS,
                _ => false,
            })
        };
        let dhcpv4_start_ms = current("dhcpv4_start");
        let dhcpv4_offer_ms = dhcpv4_start_ms.and(response(dhcpv4_start_ms, "dhcpv4_offer"));
        let dhcpv4_ack_ms = response(dhcpv4_start_ms, "dhcpv4_ack");
        let dhcpv4_nak_ms = dhcpv4_start_ms.and(response(dhcpv4_start_ms, "dhcpv4_nak"));
        let dhcpv6_start_ms = current("dhcpv6_start");
        let dhcpv6_adv_ms = dhcpv6_start_ms.and(response(dhcpv6_start_ms, "dhcpv6_adv"));
        let dhcpv6_reply_ms = response(dhcpv6_start_ms, "dhcpv6_reply");
        let dhcpv6_nolease_ms = dhcpv6_start_ms.and(response(dhcpv6_start_ms, "dhcpv6_nolease"));
        let rs_ms = current("rs");
        let ra_ms = response(rs_ms, "ra");
        let auth_at_ms = current("auth_at_ms");
        let eap_start_ms = current("eap_start_at");
        let eap_auth_ms = current("eap_auth_at");
        let first_arp_ms = current("first_arp_at");
        let first_nd_ms = current("first_nd_at");
        let authorized_at_ms = current("authorized_at_ms");
        let dhcpv4_requests = dhcpv4_start_ms.and(num_field("dhcpv4_requests"));
        let dhcpv6_requests = dhcpv6_start_ms.and(num_field("dhcpv6_requests"));
        let rs_count = rs_ms.and(num_field("rs_count"));
        let auth_latency_ms = delay(assoc_ms, auth_at_ms.or(authorized_at_ms));
        let last_disconnect = f.get("last_disconnect");
        let last_disconnect_ms = last_disconnect
            .and_then(|v| v.get("at_ms"))
            .and_then(serde_json::Value::as_u64);
        let last_disconnect_reason = last_disconnect
            .and_then(|v| v.get("reason"))
            .and_then(serde_json::Value::as_u64);
        let disconnect_count = num_field("disconnect_count");
        let fast_reconnects = num_field("fast_reconnects");
        let mut trouble = Vec::new();
        if auth_failures.unwrap_or(0) > 0 {
            trouble.push("auth_failures".to_string());
        }
        if dhcpv4_requests.unwrap_or(0) > 2 {
            trouble.push("dhcpv4_retries".to_string());
        }
        if dhcpv6_requests.unwrap_or(0) > 2 {
            trouble.push("dhcpv6_retries".to_string());
        }
        if rs_count.unwrap_or(0) > 2 {
            trouble.push("rs_retries".to_string());
        }
        if dhcpv4_nak_ms.is_some() && dhcpv4_ack_ms.is_none() {
            trouble.push("dhcpv4_no_lease".to_string());
        }
        if dhcpv6_nolease_ms.is_some() && dhcpv6_reply_ms.is_none() {
            trouble.push("dhcpv6_no_lease".to_string());
        }
        if let Some(start) = dhcpv4_start_ms {
            if dhcpv4_ack_ms.is_none()
                && dhcpv4_nak_ms.is_none()
                && at_ms.saturating_sub(start) > 10_000
            {
                trouble.push("dhcpv4_timeout".to_string());
            }
        }
        if let Some(start) = dhcpv6_start_ms {
            if dhcpv6_reply_ms.is_none() && dhcpv6_nolease_ms.is_none() && at_ms.saturating_sub(start) > 10_000 {
                trouble.push("dhcpv6_timeout".to_string());
            }
        }
        if let Some(start) = rs_ms {
            if ra_ms.is_none() && current("local_rs").is_none() && at_ms.saturating_sub(start) > 5_000 {
                trouble.push("rs_timeout".to_string());
            }
        }
        if let Some(assoc) = assoc_ms {
            if !f.contains_key("ipv4")
                && !f.contains_key("ipv6")
                && dhcpv4_start_ms.is_none()
                && dhcpv6_start_ms.is_none()
                && at_ms.saturating_sub(assoc) > CONNECT_WINDOW_MS
            {
                trouble.push("no_ip".to_string());
            }
        }
        if auth_latency_ms.unwrap_or(0) > 10_000 {
            trouble.push("slow_auth".to_string());
        }
        if let Some(assoc) = assoc_ms {
            if auth_latency_ms.is_none()
                && splitmac_profile
                && !open_profile
                && tk_hex.is_none()
                && at_ms.saturating_sub(assoc) > 15_000
            {
                trouble.push("auth_pending".to_string());
            }
        }
        if matches!(last_disconnect_reason, Some(15 | 16)) {
            trouble.push("auth_timeout_disconnect".to_string());
        }
        if matches!(last_disconnect_reason, Some(14 | 23)) {
            trouble.push("mic_failure_disconnect".to_string());
        }
        if fast_reconnects.unwrap_or(0) >= 2 {
            trouble.push("roam_flap".to_string());
        }
        if disconnect_count.unwrap_or(0) >= 3 {
            trouble.push("repeated_disconnects".to_string());
        }
        let owner = str_field("owner").or_else(|| {
            let ap = ap.as_ref()?;
            let pair = pairs.get(ap)?;
            crate::ha::select_owner(pair, &mac).ok().map(std::string::ToString::to_string)
        });
        let cls = crate::fingerprint::classify_from_state(&f);
        let fingerprints = crate::fingerprint::from_state(&f);
        let row_mac = mac.clone();
        rows.push(UserRow {
            mac,
            user,
            outer_identity,
            ssid,
            band,
            area: ap.as_ref().and_then(|a| ap_area.get(a).cloned()),
            channel,
            channel_width_mhz,
            vlan,
            client_role: str_field("client_role"),
            // Address lists (see bindings::record_client_addr): display the
            // primary (first) address; the full list lives in state.
            ipv4: crate::bindings::first_client_addr(f.get("ipv4")),
            ipv6: crate::bindings::first_client_addr(f.get("ipv6")),
            ap,
            owner,
            suite,
            tk: tk_hex,
            assoc_ms,
            first_ipv4_ms,
            first_ipv6_ms,
            ipv4_ms,
            ipv6_ms,
            last_seen_ms: num_field("last_seen"),
            auth_method: str_field("auth_method"),
            auth_at_ms,
            eap_start_ms,
            eap_auth_ms,
            first_arp_ms,
            first_nd_ms,
            authorized_at_ms,
            auth_latency_ms,
            last_disconnect_ms,
            last_disconnect_reason,
            disconnect_count,
            fast_reconnects,
            dhcpv4_start_ms,
            dhcpv4_offer_ms,
            dhcpv4_ack_ms,
            dhcpv4_nak_ms,
            dhcpv4_requests,
            dhcpv4_start_delay_ms: delay(assoc_ms, dhcpv4_start_ms),
            dhcpv4_done_delay_ms: delay(assoc_ms, dhcpv4_ack_ms),
            dhcpv4_handshake_ms: delay(dhcpv4_start_ms, dhcpv4_ack_ms),
            dhcpv6_start_ms,
            dhcpv6_adv_ms,
            dhcpv6_reply_ms,
            dhcpv6_nolease_ms,
            dhcpv6_requests,
            dhcpv6_start_delay_ms: delay(assoc_ms, dhcpv6_start_ms),
            dhcpv6_done_delay_ms: delay(assoc_ms, dhcpv6_reply_ms),
            dhcpv6_handshake_ms: delay(dhcpv6_start_ms, dhcpv6_reply_ms),
            rs_ms,
            ra_ms,
            rs_count,
            rs_delay_ms: delay(assoc_ms, rs_ms),
            ra_delay_ms: delay(assoc_ms, ra_ms),
            rs_to_ra_ms: delay(rs_ms, ra_ms),
            auth_failures,
            trouble,
            vendor: cls.vendor,
            device_vendor: cls.device_vendor,
            mac_randomized: f.contains_key("mac_randomized").then_some(cls.mac_randomized),
            device_type: cls.device_type,
            device_model: cls.device_model,
            device_model_name: cls.device_model_name,
            device_os: cls.device_os,
            device_db: cls.device_db,
            device_confidence: cls.confidence,
            device_evidence: cls.evidence,
            device_conflicts: cls.conflicts,
            fingerprints,
            blacklisted: blacklisted.contains(&row_mac.to_ascii_lowercase()),
        });
    }
    rows.sort_by(|a, b| a.mac.cmp(&b.mac));
    rows
}

pub fn users_json(store: &StateStore, at_ms: u64) -> serde_json::Value {
    // now_ms tops the envelope so CLI renderers can age timestamps relative
    // to the controller's clock instead of their own.
    serde_json::json!({ "users": build_users(store, at_ms), "now_ms": at_ms })
}

/// Canonical lowercase MAC, or an error for malformed input. Used by the
/// blacklist and admin client-action API so a MAC can only ever be stored
/// and matched in one form.
pub(crate) fn normalize_mac(mac: &str) -> Result<String, String> {
    let m = crate::ha::parse_mac(mac.trim())?;
    Ok(crate::splitmac::mac_str(&m))
}

#[derive(Debug, Clone, Serialize)]
pub struct BlacklistEntry {
    pub mac: String,
    pub reason: Option<String>,
    pub added_by: Option<String>,
    pub added_at_ms: Option<u64>,
}

fn blacklist_key(mac: &str) -> StateKey {
    StateKey::UserField { client: "blacklist".into(), field: mac.to_string() }
}

/// State key for an already-canonical lowercase MAC (hot-path callers can
/// build it once and reuse it without re-normalizing).
fn is_lower_canonical_mac(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 17 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if i % 3 == 2 {
            if *c != b':' { return false; }
        } else if !matches!(*c, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

pub(crate) fn is_client_blacklisted(store: &StateStore, mac: &str, at_ms: u64) -> bool {
    if is_lower_canonical_mac(mac) {
        return store
            .control_field("blacklist", mac, at_ms)
            .is_some_and(|v| !v.is_null());
    }
    let Ok(mac) = normalize_mac(mac) else { return false };
    store
        .control_field("blacklist", &mac, at_ms)
        .is_some_and(|v| !v.is_null())
}

pub(crate) fn blacklist_entry_for(store: &StateStore, mac: &str, at_ms: u64) -> Option<BlacklistEntry> {
    let mac = normalize_mac(mac).ok()?;
    let v = store.get(&blacklist_key(&mac), at_ms)?;
    if v.is_null() {
        return None;
    }
    Some(BlacklistEntry {
        mac,
        reason: v.get("reason").and_then(|x| x.as_str()).map(String::from),
        added_by: v.get("added_by").and_then(|x| x.as_str()).map(String::from),
        added_at_ms: v.get("added_at_ms").and_then(serde_json::Value::as_u64),
    })
}

/// All current blacklist entries, sorted by MAC. Entries live under
/// `client: "blacklist"` (not the client MAC) so the stale-client withdrawer
/// does not delete a block for a client that is currently offline.
pub(crate) fn blacklist_entries(store: &StateStore, at_ms: u64) -> Vec<BlacklistEntry> {
    let mut out = Vec::new();
    for (field, value) in store.user_field_entries("blacklist", at_ms) {
        if value.is_null() {
            continue;
        }
        let Ok(mac) = normalize_mac(&field) else { continue };
        out.push(BlacklistEntry {
            mac,
            reason: value.get("reason").and_then(|x| x.as_str()).map(String::from),
            added_by: value.get("added_by").and_then(|x| x.as_str()).map(String::from),
            added_at_ms: value.get("added_at_ms").and_then(serde_json::Value::as_u64),
        });
    }
    out.sort_by(|a, b| a.mac.cmp(&b.mac));
    out
}

/// Drop cached session material for a client so a kick/blacklist/forced
/// reauthentication cannot be bypassed by the controller's old PTK, EAP
/// session, PMK/XXKey or an AP-preloaded PMKSA.
pub(crate) fn radius_vlan_for(store: &StateStore, mac: &str, at_ms: u64) -> Option<u16> {
    store
        .user_field_u64(mac, "radius_vlan", "", at_ms)
        .filter(|n| (1..=4094).contains(n))
        .map(|n| n as u16)
}

/// Record a RADIUS-assigned client role (Filter-Id). None clears it.
pub(crate) fn apply_client_role(store: &StateStore, mac: &str, role: Option<&str>, _at_ms: u64) {
    let value = match role {
        Some(r) if !r.is_empty() => crate::StateValue::Json(serde_json::json!(r)),
        _ => crate::StateValue::Null,
    };
    store.set_user_field_state_if_changed(mac, "client_role", value, None);
}

pub(crate) fn stage_client_role(
    batch: &mut crate::StateBatch<'_>,
    mac: &str,
    role: Option<&str>,
) {
    let value = match role {
        Some(r) if !r.is_empty() => crate::StateValue::Json(serde_json::json!(r)),
        _ => crate::StateValue::Null,
    };
    batch.set_user_field_state_if_changed(mac, "client_role", value, None);
}

pub(crate) fn client_role_for(store: &StateStore, mac: &str, at_ms: u64) -> Option<String> {
    store
        .get_hot_user_field("client_role", mac, at_ms)
        .and_then(|v| v.as_str().map(String::from))
}

pub(crate) fn clear_client_role(store: &StateStore, mac: &str) {
    store.set_user_field_state_if_changed(mac, "client_role", crate::StateValue::Null, None);
}

/// Apply the role/VLAN policy of a matched private PSK, mirroring RADIUS
/// Filter-Id/Tunnel-Password handling. The matched name is kept for display
/// and for later SAE handshakes that only carry the agent-reported name.
pub(crate) fn apply_private_psk(
    store: &StateStore,
    ap_cn: &str,
    iface: Option<&str>,
    mac: &str,
    psk: &crate::fleet::PrivatePskConfig,
    at_ms: u64,
) {
    let ttl = Some(at_ms.saturating_add(crate::DAY_MS));
    let policy = iface.and_then(|i| {
        crate::fleet::dynamic_vlan_policy_for_profile(store, ap_cn, i, at_ms)
    });
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "psk_name".into() },
        serde_json::json!(psk.name),
        ttl,
    );
    apply_client_role(store, mac, psk.client_role.as_deref(), at_ms);
    apply_radius_vlan(store, mac, policy.as_ref(), psk.vlan, at_ms);
}

pub(crate) fn clear_private_psk(store: &StateStore, mac: &str) {
    store.set_local_if_changed(
        StateKey::UserField { client: mac.to_string(), field: "psk_name".into() },
        serde_json::Value::Null,
        None,
    );
}

/// Record the RADIUS-assigned dynamic VLAN as the client's effective VLAN.
/// A configured client-role VLAN overrides the RADIUS/profile VLAN. With no
/// override the profile's static fallback VLAN is restored.
pub(crate) fn apply_radius_vlan(
    store: &StateStore,
    mac: &str,
    policy: Option<&crate::fleet::DynamicVlanPolicy>,
    assigned: Option<u16>,
    at_ms: u64,
) {
    let ttl = Some(at_ms.saturating_add(crate::DAY_MS));
    let role_vlan = client_role_for(store, mac, at_ms)
        .and_then(|r| crate::acl::role_config(store, &r, at_ms))
        .and_then(|c| c.vlan);
    let assigned = role_vlan.or(assigned);
    if let Some(vid) = assigned {
        store.set_local_if_changed(
            StateKey::UserField { client: mac.to_string(), field: "radius_vlan".into() },
            serde_json::json!(vid),
            ttl,
        );
        store.set_local_if_changed(
            StateKey::UserField { client: mac.to_string(), field: "vlan".into() },
            serde_json::json!(vid),
            ttl,
        );
    } else {
        store.set_local_if_changed(
            StateKey::UserField { client: mac.to_string(), field: "radius_vlan".into() },
            serde_json::Value::Null,
            None,
        );
        match policy.and_then(|p| p.static_vlan) {
            Some(static_vid) => {
                store.set_local_if_changed(
                    StateKey::UserField { client: mac.to_string(), field: "vlan".into() },
                    serde_json::json!(static_vid),
                    ttl,
                );
            }
            None => {
                store.set_local_if_changed(
                    StateKey::UserField { client: mac.to_string(), field: "vlan".into() },
                    serde_json::Value::Null,
                    None,
                );
            }
        }
    }
}

/// Staged variant of `apply_radius_vlan` where the caller already resolved the
/// role/assigned VLAN override. Writes into the accept batch instead of
/// committing each field separately.
pub(crate) fn stage_radius_vlan(
    batch: &mut crate::StateBatch<'_>,
    mac: &str,
    policy: Option<&crate::fleet::DynamicVlanPolicy>,
    assigned: Option<u16>,
    at_ms: u64,
) {
    let ttl = Some(at_ms.saturating_add(crate::DAY_MS));
    if let Some(vid) = assigned {
        batch.set_user_field_state_if_changed(
            mac,
            "radius_vlan",
            crate::StateValue::U64(u64::from(vid)),
            ttl,
        );
        batch.set_user_field_state_if_changed(
            mac,
            "vlan",
            crate::StateValue::U64(u64::from(vid)),
            ttl,
        );
    } else {
        batch.set_user_field_state_if_changed(
            mac,
            "radius_vlan",
            crate::StateValue::Null,
            None,
        );
        match policy.and_then(|p| p.static_vlan) {
            Some(static_vid) => {
                batch.set_user_field_state_if_changed(
                    mac,
                    "vlan",
                    crate::StateValue::U64(u64::from(static_vid)),
                    ttl,
                );
            }
            None => {
                batch.set_user_field_state_if_changed(
                    mac,
                    "vlan",
                    crate::StateValue::Null,
                    None,
                );
            }
        }
    }
}

pub(crate) fn clear_radius_vlan(store: &StateStore, mac: &str) {
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "radius_vlan".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "client_role".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "psk_name".into() },
        serde_json::Value::Null,
        None,
    );
}

/// Hostapd/agent-reported disconnect (including CoA/DAS-driven disconnect):
/// drop the PTKSA, dynamic role/VLAN and open-BSS marker while preserving the
/// PMK/PMKSA cache for a fast reconnect (802.11-2020 11.3.5.2/11.3.5.3).
pub(crate) fn client_disconnected(store: &StateStore, mac: &str, at_ms: u64) {
    crate::ptk::invalidate_client_tk(store, mac);
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "radius_vlan".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "vlan".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "client_role".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "open_bss".into() },
        serde_json::Value::Null,
        None,
    );
    if let Ok(m) = crate::ha::parse_mac(mac) {
        crate::eap_relay::reset_session(&m);
    }
    mark_client_withdrawn(store, mac, at_ms);
}

pub(crate) fn invalidate_client_sessions(store: &StateStore, mac: &str, at_ms: u64) {
    crate::ptk::invalidate_client_handshake(store, mac);
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "radius_vlan".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "vlan".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "client_role".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "psk_name".into() },
        serde_json::Value::Null,
        None,
    );
    if let Ok(m) = crate::ha::parse_mac(mac) {
        crate::eap_relay::reset_session(&m);
    }
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "open_bss".into() },
        serde_json::Value::Null,
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "ft_xxkey".into() },
        serde_json::Value::Null,
        None,
    );
    for key in store.pmksa_keys_for_client(mac, at_ms) {
        store.set_local(key, serde_json::Value::Null, None);
    }
}

const MAX_BLACKLIST_ENTRIES: usize = 1024;

/// Mark the client withdrawn from the active user table until it associates
/// again. The marker is cleared by `reset_session_telemetry` on `new_assoc`.
fn mark_client_withdrawn(store: &StateStore, mac: &str, at_ms: u64) {
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "session_reset".into() },
        serde_json::json!(at_ms),
        None,
    );
}

/// 802.11-2020 Table 9-49 reason codes used by the controller-initiated
/// protected deauthentication path.
const DEAUTH_REASON_PREV_AUTH_NOT_VALID: u16 = 2;
const DEAUTH_REASON_STA_LEAVING: u16 = 3;

/// Send a PMF-protected Deauthentication frame to a controller-handshake
/// client before its PTKSA is cleared. The AP holds no PTK, so an AP-side
/// deauth is unprotected and ignored by 802.11w clients while their PTKSA is
/// valid (802.11-2020 §12.5.3.1/§12.5.5.1).
fn send_protected_deauth(store: &StateStore, mac: &str, reason: u16, at_ms: u64) {
    let Some(tk_v) = store.get(
        &StateKey::UserField { client: mac.to_string(), field: "tk".into() },
        at_ms,
    ) else {
        return;
    };
    if !tk_v.get("kck_verified").and_then(serde_json::Value::as_bool).unwrap_or(false)
        || !tk_v.get("pmf").and_then(serde_json::Value::as_bool).unwrap_or(false)
    {
        return;
    }
    let Some(tk_hex) = tk_v.get("tk").and_then(serde_json::Value::as_str) else { return };
    let Some(aa) = tk_v.get("aa").and_then(serde_json::Value::as_str) else { return };
    let suite = tk_v.get("suite").and_then(serde_json::Value::as_str).unwrap_or("ccmp");
    let Some(tk_vec) = crate::dp_protocol::hex_decode(tk_hex) else { return };
    let Ok(tk) = <[u8; 16]>::try_from(tk_vec.as_slice()) else { return };
    let Ok(sta) = normalize_mac(mac) else { return };
    let Ok(sta) = crate::ha::parse_mac(&sta) else { return };
    let Ok(bssid) = crate::ha::parse_mac(aa) else { return };
    let pn = crate::ptk::protected_deauth_pn(at_ms);
    if let Ok(frame) = crate::ptk::build_protected_deauth(&tk, pn, &bssid, &sta, reason, suite) {
        crate::dataplane::send_raw_client_frame(frame);
    }
}

pub(crate) fn blacklist_client(
    store: &StateStore,
    mac: &str,
    reason: Option<&str>,
    by: &str,
    at_ms: u64,
) -> Result<BlacklistEntry, String> {
    let mac = normalize_mac(mac)?;
    let reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(256).collect::<String>());
    let key = blacklist_key(&mac);
    let already = store.get(&key, at_ms).is_some_and(|v| !v.is_null());
    if !already && blacklist_entries(store, at_ms).len() >= MAX_BLACKLIST_ENTRIES {
        return Err(format!("blacklist limit reached ({MAX_BLACKLIST_ENTRIES})"));
    }
    let value = serde_json::json!({
        "mac": mac,
        "reason": reason,
        "added_by": by,
        "added_at_ms": at_ms,
    });
    store.set_local(key, value, None);
    send_protected_deauth(store, &mac, DEAUTH_REASON_STA_LEAVING, at_ms);
    invalidate_client_sessions(store, &mac, at_ms);
    mark_client_withdrawn(store, &mac, at_ms);
    let msg = crate::agent_bus_pb::BlacklistPush { mac: mac.clone(), banned: true };
    crate::agent_bus::push_pb_to_agents(
        store,
        "/v1/agent/blacklist",
        prost::Message::encode_to_vec(&msg),
    );
    Ok(BlacklistEntry {
        mac,
        reason,
        added_by: Some(by.to_string()),
        added_at_ms: Some(at_ms),
    })
}

pub(crate) fn unblacklist_client(store: &StateStore, mac: &str, at_ms: u64) -> Result<bool, String> {
    let mac = normalize_mac(mac)?;
    let key = blacklist_key(&mac);
    let existed = store.get(&key, at_ms).is_some_and(|v| !v.is_null());
    store.set_local(key, serde_json::Value::Null, None);
    // Drop any still-pending kick so unblacklisting is not immediately
    // followed by a stale action delivered to a late-reconnecting AP.
    store.set_local(action_key(&mac), serde_json::Value::Null, None);
    // A client that remained associated (or whose kick was not delivered)
    // must become visible again immediately; waiting for another association
    // would leave the active table empty after unblacklisting.
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "session_reset".into() },
        serde_json::Value::Null,
        None,
    );
    let msg = crate::agent_bus_pb::BlacklistPush { mac: mac.clone(), banned: false };
    crate::agent_bus::push_pb_to_agents(
        store,
        "/v1/agent/blacklist",
        prost::Message::encode_to_vec(&msg),
    );
    Ok(existed)
}

const CLIENT_ACTION_TTL_MS: u64 = 120_000;

fn action_key(mac: &str) -> StateKey {
    StateKey::UserField { client: "client_action".into(), field: mac.to_string() }
}

/// Queue a one-shot AP action (kick or force-reauth) in shared state. The
/// desired-state poll delivers it to every AP; agents de-duplicate by `seq`.
pub(crate) fn queue_client_action(
    store: &StateStore,
    mac: &str,
    action: &str,
    by: &str,
    at_ms: u64,
) -> Result<(), String> {
    let mac = normalize_mac(mac)?;
    let key = action_key(&mac);
    let prev_seq = store
        .get(&key, at_ms)
        .and_then(|v| v.get("seq").and_then(serde_json::Value::as_u64))
        .unwrap_or(0);
    let seq = at_ms.max(prev_seq.saturating_add(1));
    store.set_local(
        key,
        serde_json::json!({
            "mac": mac,
            "action": action,
            "seq": seq,
            "by": by,
            "at_ms": at_ms,
        }),
        Some(at_ms.saturating_add(CLIENT_ACTION_TTL_MS)),
    );
    let msg = crate::agent_bus_pb::ClientActionPush {
        mac: mac.clone(),
        action: action.to_string(),
        seq,
    };
    crate::agent_bus::push_pb_to_agents(
        store,
        "/v1/agent/client_action",
        prost::Message::encode_to_vec(&msg),
    );
    Ok(())
}

pub(crate) fn kick_client(store: &StateStore, mac: &str, by: &str, at_ms: u64) -> Result<(), String> {
    let mac = normalize_mac(mac)?;
    send_protected_deauth(store, &mac, DEAUTH_REASON_STA_LEAVING, at_ms);
    invalidate_client_sessions(store, &mac, at_ms);
    mark_client_withdrawn(store, &mac, at_ms);
    queue_client_action(store, &mac, "kick", by, at_ms)
}

/// Client-initiated EAPOL-Logoff (802.1X-2004 §7.5.3): tear down cached
/// session/key material, hide the client until it re-associates, and mark the
/// accounting Stop cause as User Request (RFC 2866 §5.10).
pub(crate) fn logoff_client(store: &StateStore, mac: &str, at_ms: u64) {
    invalidate_client_sessions(store, mac, at_ms);
    mark_client_withdrawn(store, mac, at_ms);
    store.set_local(
        StateKey::UserField { client: mac.to_string(), field: "acct_terminate_cause".into() },
        serde_json::json!(1u32),
        Some(at_ms.saturating_add(crate::DAY_MS)),
    );
}

pub(crate) fn force_reauth_client(store: &StateStore, mac: &str, by: &str, at_ms: u64) -> Result<(), String> {
    let mac = normalize_mac(mac)?;
    send_protected_deauth(store, &mac, DEAUTH_REASON_PREV_AUTH_NOT_VALID, at_ms);
    invalidate_client_sessions(store, &mac, at_ms);
    mark_client_withdrawn(store, &mac, at_ms);
    queue_client_action(store, &mac, "reauth", by, at_ms)
}

/// Reconcile the operator blacklist state with the declarative `blacklist`
/// section in fleet.kdl. Config entries are authoritative: entries removed
/// from config are unblacklisted, new entries are enforced immediately, and
/// existing entries are kept (preserving their `added_at` metadata) while their
/// `reason/added_by` are refreshed from config.
pub(crate) fn sync_config_blacklist(
    store: &StateStore,
    desired: &HashMap<String, Option<String>>,
    at_ms: u64,
) -> Result<(), String> {
    let existing = blacklist_entries(store, at_ms);
    for entry in existing {
        if !desired.contains_key(&entry.mac) {
            let _ = unblacklist_client(store, &entry.mac, at_ms);
        }
    }
    for (mac, reason) in desired {
        let key = blacklist_key(mac);
        let current = store.get(&key, at_ms).filter(|v| !v.is_null());
        if let Some(value) = current {
            let current_reason = value.get("reason").and_then(|v| v.as_str()).map(String::from);
            if current_reason.as_deref() != reason.as_deref() {
                let added_at = value
                    .get("added_at_ms")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(at_ms);
                let added_by = value
                    .get("added_by")
                    .and_then(|v| v.as_str())
                    .unwrap_or("config");
                store.set_local(
                    key,
                    serde_json::json!({
                        "mac": mac,
                        "reason": reason,
                        "added_by": added_by,
                        "added_at_ms": added_at,
                    }),
                    None,
                );
            }
            mark_client_withdrawn(store, mac, at_ms);
        } else {
            blacklist_client(store, mac, reason.as_deref(), "config", at_ms)?;
        }
    }
    Ok(())
}

pub(crate) fn pending_client_actions(store: &StateStore, at_ms: u64) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for (field, value) in store.user_field_entries("client_action", at_ms) {
        let Some(action) = value.get("action").and_then(|v| v.as_str()) else { continue };
        if !matches!(action, "kick" | "reauth") {
            continue;
        }
        let Ok(mac) = normalize_mac(&field) else { continue };
        let Some(seq) = value.get("seq").and_then(serde_json::Value::as_u64) else { continue };
        out.push(serde_json::json!({
            "mac": mac,
            "action": action,
            "seq": seq,
        }));
    }
    out.sort_by(|a, b| {
        a.get("mac").and_then(|v| v.as_str()).unwrap_or("")
            .cmp(b.get("mac").and_then(|v| v.as_str()).unwrap_or(""))
    });
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct ControllerRow {
    pub id: String,
    /// Management IPs: the recorded `local_ip` plus every distinct
    /// `local_endpoint:<id>` APs have reported (covers IPv4 and IPv6 forms).
    pub mgmt_ips: Vec<String>,
    /// EVPN VTEP source IP (`local_ip`; the tunnels' outer source). Same
    /// address as the management IP by construction.
    pub vtep_ip: Option<String>,
    /// Uplink/BFD health; None when never reported.
    pub uplink_healthy: Option<bool>,
    /// Distinct APs that have reported a tunnel source IP for this controller.
    pub aps_served: u64,
    /// IPs assigned on br100.<vid> subinterfaces: gateway (shared) and this
    /// controller's internal address, per routed interface.
    pub routed_interfaces: Vec<RoutedInterfaceIp>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RoutedInterfaceIp {
    pub vid: u16,
    /// Gateway (network + 1) — shared by all controllers on the segment.
    pub gateway_v4: Option<String>,
    /// This controller's internal address (network + index + 2).
    pub internal_v4: Option<String>,
    /// Gateway (network + 1, anycast) — shared.
    pub gateway_v6: Option<String>,
    /// This controller's internal IPv6 address.
    pub internal_v6: Option<String>,
}

/// Enumerate controllers and their addresses. The canonical controller list
/// comes from `ha.controllers`; state keys `controller:<id>.{local_ip,uplink}`
/// and `ap:<ap>.local_endpoint:<id>` supply addresses and health. Routed-
/// interface IPs are derived from `vlan:<vid>.config` exactly as
/// `tunnel_state` assigns them (gateway = network+1 shared, internal =
/// network + index + 2, index = position in ha.controllers).
pub fn build_controllers(store: &StateStore, at_ms: u64) -> Vec<ControllerRow> {
    let snap = store.snapshot(at_ms);
    let mut ids: Vec<String> = Vec::new();
    let mut local_ip: HashMap<String, String> = HashMap::new();
    let mut uplink: HashMap<String, bool> = HashMap::new();
    let mut endpoints: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
    // vlan id → (subnet_ipv4, subnet_ipv6) for routed interfaces.
    let mut routed: HashMap<u16, (Option<String>, Option<String>)> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(cid) = client.strip_prefix("controller:") {
                if field == "local_ip" {
                    if let Some(ip) = u.value.as_str() {
                        local_ip.insert(cid.to_string(), ip.to_string());
                    }
                } else if field == "uplink" {
                    if let Some(h) = u.value.as_bool() {
                        uplink.insert(cid.to_string(), h);
                    }
                }
            } else if field.starts_with("local_endpoint:") {
                if let Some(ip) = u.value.as_str() {
                    if let Some(cid) = field.strip_prefix("local_endpoint:") {
                        endpoints.entry(cid.to_string()).or_default().insert(ip.to_string());
                    }
                }
            } else if client == "ha" && field == "controllers" {
                if let Some(list) = u.value.as_array() {
                    for v in list {
                        if let Some(id) = v.as_str() {
                            ids.push(id.to_string());
                        }
                    }
                }
            } else if let Some(vid) = client.strip_prefix("vlan:") {
                if field == "config" {
                    if let Ok(vid) = vid.parse::<u16>() {
                        if let Some(ri) = u.value.get("routed_interface").and_then(|v| v.as_object()) {
                            let v4 = ri.get("subnet_ipv4").and_then(|v| v.as_str()).map(String::from);
                            let v6 = ri.get("subnet_ipv6").and_then(|v| v.as_str()).map(String::from);
                            if v4.is_some() || v6.is_some() {
                                routed.insert(vid, (v4, v6));
                            }
                        }
                    }
                }
            }
        }
    }
    for cid in local_ip.keys() {
        ids.push(cid.clone());
    }
    for cid in endpoints.keys() {
        ids.push(cid.clone());
    }
    ids.sort();
    ids.dedup();
    // Internal offsets are index-based over the canonical list.
    let mut index_of: HashMap<&str, u32> = HashMap::new();
    for (i, id) in ids.iter().enumerate() {
        index_of.insert(id.as_str(), i as u32);
    }
    let mut out = Vec::new();
    for id in &ids {
        let vtep = local_ip.get(id).cloned();
        let mut mgmt: std::collections::BTreeSet<String> = endpoints.get(id).cloned().unwrap_or_default();
        if let Some(v) = &vtep {
            mgmt.insert(v.clone());
        }
        let internal_off = (*index_of.get(id.as_str()).unwrap_or(&0)).saturating_add(2);
        let mut rifs: Vec<RoutedInterfaceIp> = Vec::new();
        let mut rids: Vec<u16> = routed.keys().copied().collect();
        rids.sort_unstable();
        for vid in rids {
            let (v4, v6) = &routed[&vid];
            let (gw4, int4) = v4
                .as_deref()
                .and_then(|s| {
                    let (addr, prefix) = s.split_once('/')?;
                    let net: std::net::Ipv4Addr = addr.parse().ok()?;
                    let prefix: u8 = prefix.parse().ok()?;
                    let base = u32::from(net);
                    Some((
                        std::net::Ipv4Addr::from(base + 1).to_string(),
                        std::net::Ipv4Addr::from(base + internal_off).to_string() + &format!("/{prefix}"),
                    ))
                })
                .map_or((None, None), |(a, b)| (Some(a), Some(b)));
            let (gw6, int6) = v6
                .as_deref()
                .and_then(|s| {
                    let (addr, prefix) = s.split_once('/')?;
                    let net: std::net::Ipv6Addr = addr.parse().ok()?;
                    let prefix: u8 = prefix.parse().ok()?;
                    let base = u128::from(net);
                    let gw = base.saturating_add(1);
                    let int = base.saturating_add(u128::from(internal_off));
                    Some((
                        std::net::Ipv6Addr::from(gw).to_string() + &format!("/{prefix}"),
                        std::net::Ipv6Addr::from(int).to_string() + &format!("/{prefix}"),
                    ))
                })
                .map_or((None, None), |(a, b)| (Some(a), Some(b)));
            rifs.push(RoutedInterfaceIp {
                vid,
                gateway_v4: gw4,
                internal_v4: int4,
                gateway_v6: gw6,
                internal_v6: int6,
            });
        }
        out.push(ControllerRow {
            id: id.clone(),
            mgmt_ips: mgmt.into_iter().collect(),
            vtep_ip: vtep,
            uplink_healthy: uplink.get(id).copied(),
            aps_served: endpoints.get(id).map_or(0, std::collections::BTreeSet::len) as u64,
            routed_interfaces: rifs,
        });
    }
    out
}

pub fn controllers_json(store: &StateStore, at_ms: u64) -> serde_json::Value {
    serde_json::json!({ "controllers": build_controllers(store, at_ms) })
}

#[derive(Debug, Clone, Serialize)]
pub struct ApRow {
    pub name: String,
    pub model: Option<String>,
    pub endpoint: Option<String>,
    /// Heartbeat-derived liveness; `endpoint` alone is sticky and never expires.
    pub status: String,
    pub clients_2g: u32,
    pub clients_5g: u32,
    pub clients_6g: u32,
    pub total_clients: u32,
}

type ApInventoryInfo = (Option<String>, Option<String>, bool, bool, Option<u64>);

pub fn build_aps(store: &StateStore, at_ms: u64) -> Vec<ApRow> {
    let snap = store.snapshot(at_ms);
    let mut info: HashMap<String, ApInventoryInfo> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            let Some(name) = client.strip_prefix("ap:") else { continue };
            let ent = info.entry(name.to_string()).or_insert((None, None, false, false, None));
            match field.as_str() {
                "endpoint" => ent.1 = u.value.as_str().map(String::from),
                "fleet" => ent.2 = true,
                "last_contact" => ent.4 = u.value.as_u64(),
                "ap_info" => {
                    if let Some(m) = u.value.get("model").and_then(|v| v.as_str()) {
                        ent.0 = Some(m.to_string());
                    }
                    if u.value.get("radios").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty()) {
                        ent.3 = true;
                    }
                }
                _ => {}
            }
        }
    }
    let users = build_users(store, at_ms);
    let mut out = Vec::new();
    for (name, (model, endpoint, has_fleet, has_radios, last_contact)) in info {
        if !(has_fleet || endpoint.is_some() || has_radios) {
            continue;
        }
        let mut c2 = 0;
        let mut c5 = 0;
        let mut c6 = 0;
        let mut total = 0;
        for u in &users {
            if u.tk.is_none() || u.ap.as_deref() != Some(name.as_str()) {
                continue;
            }
            total += 1;
            match u.band.as_deref() {
                Some("2g") => c2 += 1,
                Some("5g") => c5 += 1,
                Some("6g") => c6 += 1,
                _ => {}
            }
        }
        out.push(ApRow {
            name,
            model,
            endpoint,
            status: if crate::ops::ap_contact_fresh(last_contact, at_ms) {
                "online".into()
            } else {
                "offline".into()
            },
            clients_2g: c2,
            clients_5g: c5,
            clients_6g: c6,
            total_clients: total,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn aps_json(store: &StateStore, at_ms: u64) -> serde_json::Value {
    serde_json::json!({ "aps": build_aps(store, at_ms) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn putf(store: &StateStore, mac: &str, field: &str, v: serde_json::Value, now: u64) {
        store.set_local(
            StateKey::UserField { client: mac.into(), field: field.into() },
            v,
            Some(now.saturating_add(TIMING_TTL_MS)),
        );
    }

    fn getf(store: &StateStore, mac: &str, field: &str, now: u64) -> Option<serde_json::Value> {
        store
            .get(&StateKey::UserField { client: mac.into(), field: field.into() }, now)
            .filter(|v| !v.is_null())
    }

    #[test]
    fn staged_dhcp_timing_accumulates_dora_and_sarr_once() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:88";
        let raw = [2, 0, 0, 0, 0, 0x88];
        let now = crate::now_ms();
        let assoc = now - 500;
        put(&store, mac, "assoc_at", json!(assoc));
        put(&store, mac, "vlan", json!(100));
        let v4 = |op: u8, kind: u8, xid: u32, yiaddr: [u8; 4]| crate::ha::DhcpV4Message {
            op, xid, client_mac: raw, ciaddr: [0; 4], yiaddr, msg_type: Some(kind),
            option55: vec![], vendor_class: None, hostname: None, client_id_type: None,
            max_msg_size: None, option_order: vec![],
        };
        let v6 = |kind: u8, xid: [u8; 3]| crate::ha::DhcpV6Message {
            msg_type: kind, xid, client_id: None, duid_type: None, oro: vec![],
            user_class: None, vendor_class: None, fqdn: None, option_order: vec![],
            no_addrs_avail: false,
        };
        let mut timings = DhcpTimingBatch::new();
        let mut batch = store.batch();
        let t = assoc + 10;
        timings.record_dhcpv4(&store, &batch, mac, raw, 100, &v4(1, 1, 0x1234, [0; 4]), t);
        timings.record_dhcpv4(&store, &batch, mac, raw, 100, &v4(2, 2, 0x1234, [0; 4]), t + 1);
        timings.record_dhcpv4(&store, &batch, mac, raw, 100, &v4(1, 3, 0x1234, [0; 4]), t + 2);
        timings.record_dhcpv4(&store, &batch, mac, raw, 100, &v4(2, 5, 0x1234, [10, 0, 0, 5]), t + 3);
        timings.record_dhcpv6(&store, &batch, mac, raw, 100, &v6(1, [0, 0, 1]), t + 4);
        timings.record_dhcpv6(&store, &batch, mac, raw, 100, &v6(2, [0, 0, 1]), t + 5);
        timings.record_dhcpv6(&store, &batch, mac, raw, 100, &v6(3, [0, 0, 1]), t + 6);
        timings.record_dhcpv6(&store, &batch, mac, raw, 100, &v6(7, [0, 0, 1]), t + 7);
        // Wrong VLAN must not update timing.
        timings.record_dhcpv6(&store, &batch, mac, raw, 200, &v6(3, [0, 0, 1]), t + 8);
        timings.flush(&mut batch);
        let _ = batch.commit();
        assert_eq!(getf(&store, mac, "dhcpv4_start", now), Some(json!(t)));
        assert_eq!(getf(&store, mac, "dhcpv4_requests", now), Some(json!(2)));
        assert_eq!(getf(&store, mac, "dhcpv4_xid", now), None);
        assert_eq!(getf(&store, mac, "dhcpv4_offer", now), Some(json!(t + 1)));
        assert_eq!(getf(&store, mac, "dhcpv4_ack", now), Some(json!(t + 3)));
        assert_eq!(getf(&store, mac, "first_ipv4", now), Some(json!(t + 3)));
        assert_eq!(getf(&store, mac, "dhcpv6_start", now), Some(json!(t + 4)));
        assert_eq!(getf(&store, mac, "dhcpv6_requests", now), Some(json!(2)));
        assert_eq!(getf(&store, mac, "dhcpv6_adv", now), Some(json!(t + 5)));
        assert_eq!(getf(&store, mac, "dhcpv6_reply", now), Some(json!(t + 7)));
    }

    #[test]
    fn timing_promotes_only_recent_observations_from_the_join() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:77";
        let now = crate::now_ms();
        let assoc = now - 300;
        put(&store, mac, "ap", json!("ap1"));
        record_rs(&store, mac, 100, assoc + 70, true);
        record_first_addr(&store, mac, "first_ipv6", assoc + 120);
        assert_eq!(getf(&store, mac, "rs", now + CONNECT_WINDOW_MS), None);
        assert_eq!(build_users(&store, now)[0].rs_ms, None);
        record_association(&store, mac, "ap1", now, Some((4_000, 4_300)), None);
        let row = &build_users(&store, now)[0];
        assert_eq!(row.assoc_ms, Some(assoc));
        assert_eq!(row.rs_delay_ms, Some(70));
        assert_eq!(row.rs_count, Some(1));
        assert_eq!(row.ipv6_ms, Some(120));
        assert_eq!(getf(&store, mac, "rs", now + CONNECT_WINDOW_MS), Some(json!(assoc + 70)));
        // FT key reports may precede the association report on the target AP.
        let roam = now + 60_000;
        record_auth(&store, mac, "ap2", "11r", roam + 14);
        record_association(&store, mac, "ap2", roam + 300, Some((7_000, 7_300)), None);
        let row = &build_users(&store, roam + 300)[0];
        assert_eq!(row.assoc_ms, Some(roam));
        assert_eq!(row.auth_latency_ms, Some(14));
        assert_eq!(row.auth_method.as_deref(), Some("11r"));
        assert_eq!(row.ra_delay_ms, None);
        assert_eq!(row.ipv6_ms, None);
        record_auth(&store, mac, "ap1", "4wh", roam + 420);
        record_association(&store, mac, "ap2", roam + 600, Some((7_350, 7_600)), None);
        assert_eq!(build_users(&store, roam + 600)[0].auth_latency_ms, None);
    }

    #[test]
    fn timing_records_eap_start_and_first_l3_once() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:77";
        let now = crate::now_ms();
        let assoc = now - 1_000;
        put(&store, mac, "ap", json!("ap1"));
        put(&store, mac, "assoc_at", json!(assoc));
        record_first_ts(&store, mac, "eap_start_at", assoc + 100);
        record_first_ts(&store, mac, "eap_start_at", assoc + 200);
        record_first_ts(&store, mac, "eap_auth_at", assoc + 400);
        record_first_ts(&store, mac, "first_arp_at", assoc + 450);
        record_first_ts(&store, mac, "first_arp_at", assoc + 460);
        record_first_ts(&store, mac, "first_nd_at", assoc + 500);
        let row = &build_users(&store, now)[0];
        assert_eq!(row.eap_start_ms, Some(assoc + 100));
        assert_eq!(row.eap_auth_ms, Some(assoc + 400));
        assert_eq!(row.first_arp_ms, Some(assoc + 450));
        assert_eq!(row.first_nd_ms, Some(assoc + 500));
        let next = now + 2_000;
        reset_session_telemetry(&store, mac, next);
        put(&store, mac, "assoc_at", json!(next));
        let row = &build_users(&store, next)[0];
        assert_eq!(row.eap_start_ms, None);
        assert_eq!(row.eap_auth_ms, None);
        assert_eq!(row.first_arp_ms, None);
        assert_eq!(row.first_nd_ms, None);
    }

    #[test]
    fn timing_rejects_replayed_or_malformed_clocks_and_keeps_withdrawals() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:77";
        let now = crate::now_ms();
        record_association(&store, mac, "ap1", now, Some((7_000, 7_300)), Some("aaaa"));
        mark_client_withdrawn(&store, mac, now + 20);
        for clock in [(7_000, 7_020), (6_000, 6_020), (7_200, 7_190), (0, u64::MAX), (7_100, 7_400)] {
            record_association(&store, mac, "ap1", now + 100, Some(clock), Some("aaaa"));
            assert_eq!(getf(&store, mac, "assoc_at", now), Some(json!(now - 300)));
            assert_eq!(getf(&store, mac, "session_reset", now), Some(json!(now + 20)));
        }
        assert_eq!(ap_event_time(&store, mac, "ap1", 6_999, now), None);
        assert_eq!(ap_event_time(&store, mac, "ap1", u64::MAX, now), None);
        assert_eq!(ap_event_time(&store, mac, "ap2", 7_050, now), None);
        // A rebooted AP has lower uptime than the elapsed wall time.
        record_association(&store, mac, "ap1", now + 60_000, Some((2_000, 2_250)), Some("bbbb"));
        assert_eq!(getf(&store, mac, "assoc_at", now + 60_000), Some(json!(now + 59_750)));
        assert_eq!(getf(&store, mac, "session_reset", now + 60_000), None);
    }

    #[test]
    fn cleared_session_reset_tombstone_survives_snapshot_and_restart_reload() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:79";
        let now = crate::now_ms();
        for (field, value) in [
            ("ap", json!("ap1")),
            ("last_seen", json!(now)),
            ("tk", json!({"tk": "aa", "kck_verified": true, "at_ms": now})),
        ] {
            store.set_local(
                StateKey::UserField { client: mac.into(), field: field.into() },
                value,
                None,
            );
        }
        mark_client_withdrawn(&store, mac, now);
        assert!(build_users(&store, now).is_empty(), "withdrawn client is hidden");

        // A fresh association clears the marker with a newer LWW tombstone
        // that must remain visible to snapshot()/ClickHouse persistence.
        reset_session_telemetry(&store, mac, now + 1_000);
        let key = StateKey::UserField { client: mac.into(), field: "session_reset".into() };
        let old_ver = crate::Version {
            timestamp_ms: now,
            controller_id: "controller0".into(),
            seq: 0,
        };
        let tombstone = store.get_update(&key, now + 1_000).expect("session_reset tombstone");
        assert_eq!(tombstone.value, serde_json::Value::Null);
        assert!(tombstone.expires_at_ms.is_none(),
                "tombstone must not expire before it is persisted");
        assert!(tombstone.version > old_ver);
        let snap = store.snapshot(now + 1_000);
        assert!(snap.iter().any(|u| u.key == key && u.value.is_null()),
                "snapshot must include the cleared session_reset marker");

        // Simulate a restart loading the latest ClickHouse snapshot: the
        // newer null row must beat the old non-null session_reset row.
        let reloaded = StateStore::new("controller0");
        for u in snap {
            reloaded.apply_remote(u);
        }
        assert!(build_users(&reloaded, now + 1_001).iter().any(|r| r.mac == mac),
                "restarted controller must not resurrect stale session_reset");
    }

    #[test]
    fn newer_association_invalidates_stale_withdrawal_marker() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:7a";
        let now = crate::now_ms();
        for (field, value) in [
            ("ap", json!("ap1")),
            ("assoc_at", json!(now + 1_000)),
            ("tk", json!({"tk": "aa", "kck_verified": true, "at_ms": now + 1_000})),
            ("session_reset", json!(now)),
        ] {
            store.set_local(
                StateKey::UserField { client: mac.into(), field: field.into() },
                value,
                None,
            );
        }
        assert!(build_users(&store, now + 1_000).iter().any(|r| r.mac == mac),
                "a session newer than the withdrawal marker must be visible");
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "session_reset".into() },
            json!(now + 2_000),
            None,
        );
        assert!(build_users(&store, now + 2_000).iter().all(|r| r.mac != mac),
                "a newer withdrawal marker hides the session again");
    }

    #[test]
    fn reassoc_keeps_completed_handshakes_and_first_addrs() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:77";
        let t0 = crate::now_ms() - 60_000;
        // Session 1: assoc, completed DHCPv4 + RS, pending dhcpv6 (no reply),
        // an address, counters mid-flight.
        putf(&store, mac, "assoc_at", json!(t0), t0);
        putf(&store, mac, "dhcpv4_start", json!(t0 + 10), t0);
        putf(&store, mac, "dhcpv4_ack", json!(t0 + 120), t0);
        putf(&store, mac, "rs", json!(t0 + 30), t0);
        putf(&store, mac, "ra", json!(t0 + 90), t0);
        putf(&store, mac, "dhcpv6_start", json!(t0 + 40), t0);
        putf(&store, mac, "dhcpv6_requests", json!(3), t0);
        putf(&store, mac, "first_ipv4", json!(t0 + 120), t0);
        putf(&store, mac, "first_ipv6", json!(t0 + 200), t0);
        // Roam: new association without dropping the lease.
        let t1 = t0 + 500;
        reset_session_telemetry(&store, mac, t1);
        putf(&store, mac, "assoc_at", json!(t1), t1);
        // First-address markers survive — the lease and RA state did.
        assert_eq!(getf(&store, mac, "first_ipv4", t1), Some(json!(t0 + 120)));
        assert_eq!(getf(&store, mac, "first_ipv6", t1), Some(json!(t0 + 200)));
        // Completed handshakes keep their terminal markers (the last full
        // exchange), but reopen the start markers so a fresh exchange can
        // update the pair.
        assert_eq!(getf(&store, mac, "dhcpv4_ack", t1), Some(json!(t0 + 120)));
        assert_eq!(getf(&store, mac, "dhcpv4_start", t1), None);
        assert_eq!(getf(&store, mac, "ra", t1), Some(json!(t0 + 90)));
        assert_eq!(getf(&store, mac, "rs", t1), None);
        // The pending dhcpv6 exchange (start, no reply) and its in-flight
        // counter are gone.
        assert_eq!(getf(&store, mac, "dhcpv6_start", t1), None);
        assert_eq!(getf(&store, mac, "dhcpv6_requests", t1), None);
        // A fresh DHCPv4 exchange after the roam replaces the kept pair.
        record_first_ts(&store, mac, "dhcpv4_start", t1 + 5);
        record_first_ts(&store, mac, "dhcpv4_ack", t1 + 125);
        let now2 = crate::now_ms();
        assert_eq!(getf(&store, mac, "dhcpv4_start", now2), Some(json!(t1 + 5)));
        assert_eq!(getf(&store, mac, "dhcpv4_ack", now2), Some(json!(t1 + 125)));
    }

    #[test]
    fn row_anchors_completed_handshake_before_assoc() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "02:00:00:00:00:88";
        // Assoc 10s ago; a DHCPv4 ack recorded 30s ago (kept from before the
        // roam, plus a live ipv4 so the row is built).
        putf(&store, mac, "assoc_at", json!(now - 10_000), now);
        putf(&store, mac, "dhcpv4_ack", json!(now - 30_000), now);
        putf(&store, mac, "ipv4", json!("10.0.100.9"), now);
        let rows = build_users(&store, now);
        let row = rows.iter().find(|r| r.mac == mac).unwrap();
        // History only, never a duration for the new association.
        assert_eq!(row.dhcpv4_ack_ms, Some(now - 30_000));
        assert_eq!(row.dhcpv4_start_ms, None);
        assert_eq!(row.dhcpv4_done_delay_ms, None);
        assert_eq!(row.dhcpv4_handshake_ms, None);
    }

    #[test]
    fn controllers_row_merges_mgmt_vtep_and_routed_ips() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let put = |client: &str, field: &str, v: serde_json::Value| {
            store.set_local(
                StateKey::UserField { client: client.into(), field: field.into() },
                v,
                None,
            );
        };
        put("ha", "controllers", json!(["controller0", "controller1"]));
        put("controller:controller0", "local_ip", json!("10.255.5.44"));
        put("controller:controller1", "local_ip", json!("10.255.5.45"));
        put("controller:controller0", "uplink", json!(false));
        // APs report their per-controller tunnel source: controller1 seen
        // from two APs via the same IPv6 (dedup to one), controller0 from one.
        put("ap:ap1", "local_endpoint:controller1", json!("fe80::45"));
        put("ap:ap2", "local_endpoint:controller1", json!("fe80::45"));
        put("ap:ap1", "local_endpoint:controller0", json!("10.255.5.44"));
        // A routed interface on vlan 100: 10.0.100.0/24 and fd00:100::/64.
        put("vlan:100", "config", json!({"vlan": 100, "routed_interface": {
            "subnet_ipv4": "10.0.100.0/24", "subnet_ipv6": "fd00:100::/64"}}));
        let rows = build_controllers(&store, now);
        assert_eq!(rows.len(), 2);
        let c0 = rows.iter().find(|r| r.id == "controller0").unwrap();
        let c1 = rows.iter().find(|r| r.id == "controller1").unwrap();
        // index 0 -> internal offset 2; index 1 -> 3.
        assert_eq!(c0.routed_interfaces[0].gateway_v4.as_deref(), Some("10.0.100.1"));
        assert_eq!(c0.routed_interfaces[0].internal_v4.as_deref(), Some("10.0.100.2/24"));
        assert_eq!(c0.routed_interfaces[0].gateway_v6.as_deref(), Some("fd00:100::1/64"));
        assert_eq!(c0.routed_interfaces[0].internal_v6.as_deref(), Some("fd00:100::2/64"));
        assert_eq!(c1.routed_interfaces[0].internal_v4.as_deref(), Some("10.0.100.3/24"));
        // mgmt IPs include both local_ip and AP-reported endpoints.
        assert!(c0.mgmt_ips.contains(&"10.255.5.44".to_string()));
        assert!(c0.mgmt_ips.contains(&"10.255.5.44".to_string()) && c0.mgmt_ips.len() == 1);
        assert!(c1.mgmt_ips.contains(&"10.255.5.45".to_string()));
        assert!(c1.mgmt_ips.contains(&"fe80::45".to_string()));
        // AP counts: distinct endpoint IPs per controller.
        assert_eq!(c0.aps_served, 1);
        assert_eq!(c1.aps_served, 1);
        assert_eq!(c0.uplink_healthy, Some(false));
        assert_eq!(c1.uplink_healthy, None);
    }

    fn put(store: &StateStore, client: &str, field: &str, value: serde_json::Value) {
        store.set_local(
            StateKey::UserField { client: client.into(), field: field.into() },
            value,
            None,
        );
    }

    #[test]
    fn user_table_aggregates_binding_radius_tk_vlan_and_timings() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:11";
        put(&store, "ap:ap1", "profile:wavetail_5g_102", json!({"ssid": "wavetail-gre-5g", "vlan": 102}));
        put(&store, mac, "ap", json!("ap1"));
        put(&store, mac, "owner", json!("controller0"));
        put(&store, mac, "ipv4", json!("10.0.100.10"));
        put(&store, mac, "assoc_at", json!(1_000u64));
        put(&store, mac, "first_ipv4", json!(1_250u64));
        put(&store, mac, "first_ipv6", json!(1_600u64));
        put(&store, mac, "last_seen", json!(2_000u64));
        put(&store, mac, "radius_session", json!({"user": "alice", "status": "Start"}));
        put(&store, mac, "tk", json!({
            "tk": "aabbccddeeff00112233445566778899",
            "ssid": "wavetail-gre-5g",
            "suite": "ccmp",
            "at_ms": 1_000u64,
        }));
        let rows = build_users(&store, crate::now_ms());
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.mac, mac);
        assert_eq!(r.user.as_deref(), Some("alice"));
        assert_eq!(r.ssid.as_deref(), Some("wavetail-gre-5g"));
        assert_eq!(r.vlan, Some(102));
        assert_eq!(r.ipv4.as_deref(), Some("10.0.100.10"));
        assert_eq!(r.ap.as_deref(), Some("ap1"));
        assert_eq!(r.owner.as_deref(), Some("controller0"));
        assert_eq!(r.suite.as_deref(), Some("ccmp"));
        assert_eq!(r.ipv4_ms, Some(250));
        assert_eq!(r.ipv6_ms, Some(600));
        assert_eq!(r.tk.as_deref(), Some("aabbccddeeff00112233445566778899"));
    }

    #[test]
    fn user_table_omits_non_clients_and_handles_missing_timing() {
        let store = StateStore::new("controller0");
        put(&store, "ap:ap1", "ap_info", json!({"radios": []}));
        put(&store, "02:00:00:00:00:22", "ipv6", json!("2001:db8::22"));
        let rows = build_users(&store, crate::now_ms());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ipv4_ms, None);
        assert_eq!(rows[0].ipv6_ms, None);
        assert!(rows[0].user.is_none());
    }

    #[test]
    fn user_table_flags_timing_timeouts_and_auth_failures() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "02:00:00:00:00:33";
        put(&store, mac, "ap", json!("ap1"));
        put(&store, mac, "last_seen", json!(now));
        put(&store, mac, "assoc_at", json!(now - 20_000));
        put(&store, mac, "dhcpv4_start", json!(now - 19_000));
        put(&store, mac, "rs", json!(now - 15_000));
        put(&store, mac, "auth_failures", json!(1u64));
        let rows = build_users(&store, now);
        assert_eq!(rows.len(), 1);
        let t = &rows[0].trouble;
        assert!(t.contains(&"auth_failures".to_string()), "{t:?}");
        assert!(t.contains(&"dhcpv4_timeout".to_string()), "{t:?}");
        assert!(t.contains(&"rs_timeout".to_string()), "{t:?}");
        assert_eq!(rows[0].dhcpv4_start_delay_ms, Some(1_000));
        assert_eq!(rows[0].rs_delay_ms, Some(5_000));
    }

    #[test]
    fn user_table_flags_slow_auth_pending_auth_and_disconnect_history() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "02:00:00:00:00:44";
        put(&store, mac, "ap", json!("ap1"));
        put(&store, mac, "last_seen", json!(now));
        put(&store, mac, "assoc_at", json!(now - 20_000));
        put(&store, mac, "auth_at_ms", json!(now - 5_000));
        put(&store, mac, "last_disconnect", json!({"at_ms": now - 18_000, "reason": 15}));
        put(&store, mac, "disconnect_count", json!(3u64));
        put(&store, mac, "fast_reconnects", json!(2u64));
        let rows = build_users(&store, now);
        let row = rows.iter().find(|r| r.mac == mac).unwrap();
        assert_eq!(row.auth_latency_ms, Some(15_000));
        let t = &row.trouble;
        assert!(t.contains(&"slow_auth".to_string()), "{t:?}");
        assert!(t.contains(&"auth_timeout_disconnect".to_string()), "{t:?}");
        assert!(t.contains(&"roam_flap".to_string()), "{t:?}");
        assert!(t.contains(&"repeated_disconnects".to_string()), "{t:?}");

        let mac2 = "02:00:00:00:00:45";
        put(&store, "ap:ap1", "profile:test", json!({"ssid": "test", "encryption": "psk2", "splitmac": true}));
        put(&store, mac2, "ap", json!("ap1"));
        put(&store, mac2, "ssid", json!("test"));
        put(&store, mac2, "last_seen", json!(now));
        put(&store, mac2, "assoc_at", json!(now - 20_000));
        let rows = build_users(&store, now);
        let row = rows.iter().find(|r| r.mac == mac2).unwrap();
        assert!(row.trouble.contains(&"auth_pending".to_string()), "{:?}", row.trouble);
    }

    #[test]
    fn aps_table_lists_ap_model_endpoint_and_per_radio_clients() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        put(&store, "ap:ap1", "endpoint", json!("10.0.0.43"));
        put(&store, "ap:ap1", "last_contact", json!(now));
        put(&store, "ap:ap1", "pair", json!(["controller0", "controller1"]));
        put(&store, "ap:ap1", "fleet", json!({"groups": ["dev-multimode"]}));
        put(&store, "ap:ap1", "ap_info", json!({"model": "Test AP", "radios": [{"phy": "phy0"}]}));
        put(&store, "ap:ap1", "profile:wavetail_2g_102", json!({"ssid": "wavetail-gre-2g", "band": "2g", "vlan": 102}));
        put(&store, "ap:ap1", "profile:wavetail_5g_102", json!({"ssid": "wavetail-gre-5g", "band": "5g", "vlan": 102}));
        let m1 = "02:00:00:00:00:01";
        put(&store, m1, "tk", json!({"tk": "aa", "ssid": "wavetail-gre-2g", "suite": "ccmp", "at_ms": 1000u64}));
        let m2 = "02:00:00:00:00:02";
        put(&store, m2, "tk", json!({"tk": "bb", "ssid": "wavetail-gre-5g", "suite": "ccmp", "at_ms": 1000u64}));
        let rows = build_aps(&store, now);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "ap1");
        assert_eq!(rows[0].model.as_deref(), Some("Test AP"));
        assert_eq!(rows[0].endpoint.as_deref(), Some("10.0.0.43"));
        assert_eq!(rows[0].status, "online");
        assert_eq!(rows[0].clients_2g, 1);
        assert_eq!(rows[0].clients_5g, 1);
        assert_eq!(rows[0].total_clients, 2);
        let users = build_users(&store, now);
        assert!(users.iter().all(|u| u.owner.is_some()));

        // Stale heartbeat overrides a sticky endpoint.
        put(&store, "ap:ap1", "last_contact", json!(now - crate::ops::AP_DOWN_MS - 1));
        assert_eq!(build_aps(&store, now)[0].status, "offline");
    }

    #[test]
    fn user_table_shows_only_active_associations() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        // Active client: binding refreshed well inside the window.
        put_at(&store, "02:00:00:00:00:31", "ap", json!("ap1"), now - 60_000);
        // Idle client: last write older than the window -> hidden from the
        // table (its state is withdrawn by the expire loop separately).
        put_at(&store, "02:00:00:00:00:32", "ap", json!("ap1"), now - ACTIVE_WINDOW_MS - 60_000);
        let rows = build_users(&store, now);
        let macs: Vec<&str> = rows.iter().map(|u| u.mac.as_str()).collect();
        assert!(macs.contains(&"02:00:00:00:00:31"), "active client shown: {macs:?}");
        assert!(!macs.contains(&"02:00:00:00:00:32"), "idle client hidden: {macs:?}");
    }

    #[test]
    fn blacklist_persists_and_reauth_invalidates_session_material() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "AA:BB:CC:DD:EE:FF";
        let lower = "aa:bb:cc:dd:ee:ff";
        let entry = blacklist_client(&store, mac, Some("  rogue  "), "tester", now).unwrap();
        assert_eq!(entry.mac, lower);
        assert_eq!(entry.reason.as_deref(), Some("rogue"));
        assert!(is_client_blacklisted(&store, mac, now));
        assert_eq!(blacklist_entries(&store, now).len(), 1);
        assert_eq!(blacklist_entry_for(&store, mac, now).unwrap().mac, lower);
        // The blacklist key is not a MAC-scoped client key, so stale-client
        // withdrawal must keep a block for an offline client.
        let _ = store.expire_stale_clients(now + crate::CLIENT_STALE_MS + 1, crate::CLIENT_STALE_MS);
        assert!(is_client_blacklisted(&store, mac, now + crate::CLIENT_STALE_MS + 1));

        put(&store, lower, "tk", json!({
            "tk": "00112233445566778899aabbccddeeff",
            "kck_verified": true,
            "at_ms": now,
        }));
        put(&store, lower, "ft_xxkey", json!({"ssid": "s", "xxkey": "aa"}));
        put(&store, "ap:ap1", &format!("pmksa:{lower}:w5"), json!({"mac": lower, "pmk": "aa"}));
        store.set_local(
            StateKey::Pmk { client: lower.into(), pmkid: "s".into() },
            json!({"pmk": "11".repeat(32)}),
            None,
        );

        kick_client(&store, mac, "tester", now).unwrap();
        let acts = pending_client_actions(&store, now);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0]["action"], "kick");
        let seq1 = acts[0]["seq"].as_u64().unwrap();

        force_reauth_client(&store, mac, "tester", now).unwrap();
        let acts = pending_client_actions(&store, now);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0]["action"], "reauth");
        assert!(acts[0]["seq"].as_u64().unwrap() > seq1);
        let tk = store
            .get(&StateKey::UserField { client: lower.into(), field: "tk".into() }, now + 1)
            .unwrap();
        assert_eq!(tk["kck_verified"], false, "reauth must invalidate TK: {tk}");
        assert!(matches!(
            store.get(&StateKey::UserField { client: lower.into(), field: "ft_xxkey".into() }, now + 1),
            Some(serde_json::Value::Null)
        ), "reauth must write a durable XXKey tombstone");
        assert!(matches!(
            store.get(&StateKey::UserField { client: "ap:ap1".into(), field: format!("pmksa:{lower}:w5") }, now + 1),
            Some(serde_json::Value::Null)
        ), "reauth must write durable AP PMKSA tombstones");
        assert!(matches!(
            store.get(&StateKey::UserField { client: lower.into(), field: "open_bss".into() }, now + 1),
            Some(serde_json::Value::Null)
        ), "reauth must write a durable open-BSS tombstone");

        assert!(unblacklist_client(&store, mac, now + 1).unwrap());
        assert!(!is_client_blacklisted(&store, mac, now + 2));
        assert!(blacklist_entries(&store, now + 2).is_empty());
        assert!(matches!(
            store.get(&StateKey::UserField { client: "blacklist".into(), field: lower.into() }, now + 3),
            Some(serde_json::Value::Null)
        ), "unblacklist tombstone must persist for HA/persistence");
        // All session tombstones must still be present in a snapshot well
        // after the old 60s expiry, so HA/ClickHouse cannot resurrect keys.
        let future = now + 300_000;
        let snap = store.snapshot(future);
        let has_null = |client: &str, field: &str| snap.iter().any(|u| {
            matches!(&u.key, StateKey::UserField { client: c, field: f } if c == client && f == field)
                && u.value.is_null()
        });
        assert!(has_null("blacklist", lower));
        assert!(has_null(lower, "ft_xxkey"));
        assert!(has_null(lower, "open_bss"));
        assert!(snap.iter().any(|u| {
            matches!(&u.key, StateKey::UserField { client, field } if client == lower && field == "tk")
                && u.value.get("kck_verified").and_then(serde_json::Value::as_bool) == Some(false)
        }), "TK tombstone must survive snapshot/HA");
        assert!(snap.iter().any(|u| {
            matches!(&u.key, StateKey::UserField { client, field }
                if client == &format!("eapol:{lower}") && field == "m1")
                && u.value.get("at_ms").and_then(serde_json::Value::as_u64) == Some(0)
        }), "M1 tombstone must survive snapshot/HA");
        assert!(has_null("ap:ap1", &format!("pmksa:{lower}:w5")));
        assert!(snap.iter().any(|u| {
            matches!(&u.key, StateKey::Pmk { client, pmkid } if client == lower && pmkid == "s")
                && u.value.get("pmk").and_then(|v| v.as_str()) == Some("")
        }), "PMK tombstone must survive snapshot/HA");
        assert!(blacklist_client(&store, "not-a-mac", None, "tester", now).is_err());

        // kick also clears controller-side session material
        put(&store, lower, "tk", json!({"kck_verified": true, "at_ms": now}));
        put(&store, lower, "open_bss", json!({"bssid": "02:00:00:00:00:01"}));
        kick_client(&store, mac, "tester", now).unwrap();
        let tk = store
            .get(&StateKey::UserField { client: lower.into(), field: "tk".into() }, now + 1)
            .unwrap();
        assert_eq!(tk["kck_verified"], false, "kick must invalidate TK: {tk}");
        assert!(matches!(
            store.get(&StateKey::UserField { client: lower.into(), field: "open_bss".into() }, now + 1),
            Some(serde_json::Value::Null)
        ), "kick must write a durable open-BSS tombstone");

        // blacklist capacity is enforced at the same 1024-entry limit as the agent
        let store2 = StateStore::new("controller0");
        for i in 0..1024u32 {
            let m = format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}", (i >> 24) & 0xff, (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);
            put(&store2, "blacklist", &m, json!({"mac": m}));
        }
        assert!(blacklist_client(&store2, "02:00:00:00:04:00", None, "tester", now).is_err());
    }

    /// Like `put`, but backdates the entry's write timestamp.
    fn put_at(store: &StateStore, client: &str, field: &str, value: serde_json::Value, ts_ms: u64) {
        store.apply_remote(crate::StateUpdate {
            key: StateKey::UserField { client: client.into(), field: field.into() },
            value,
            version: crate::Version { timestamp_ms: ts_ms, controller_id: "t".into(), seq: 1 },
            expires_at_ms: None,
        });
    }
}


#[cfg(test)]
mod session_withdrawal_tests {
    use super::*;
    use serde_json::json;

    fn seed_active(store: &StateStore, mac: &str, now: u64) {
        for (field, value) in [
            ("ap", json!("ap1")),
            ("ssid", json!("lab")),
            ("ipv4", json!("10.0.0.5")),
            ("last_seen", json!(now)),
            ("tk", json!({"tk": "aa", "kck_verified": true, "at_ms": now})),
        ] {
            store.set_local(
                StateKey::UserField { client: mac.into(), field: field.into() },
                value,
                None,
            );
        }
    }

    #[test]
    fn kick_reauth_and_blacklist_hide_client_until_new_association() {
        for action in ["kick", "reauth", "blacklist"] {
            let store = StateStore::new("controller0");
            let now = crate::now_ms();
            let mac = "02:00:00:00:00:a1";
            seed_active(&store, mac, now);
            assert_eq!(build_users(&store, now).len(), 1, "{action}: seeded row");
            match action {
                "kick" => kick_client(&store, mac, "tester", now).unwrap(),
                "reauth" => force_reauth_client(&store, mac, "tester", now).unwrap(),
                _ => { blacklist_client(&store, mac, Some("test"), "tester", now).unwrap(); }
            }
            assert!(build_users(&store, now).is_empty(), "{action}: row must disappear immediately");
            // A fresh association clears the withdrawal marker.
            reset_session_telemetry(&store, mac, now + 1000);
            store.set_local(
                StateKey::UserField { client: mac.into(), field: "ap".into() },
                json!("ap2"),
                None,
            );
            store.set_local(
                StateKey::UserField { client: mac.into(), field: "last_seen".into() },
                json!(now + 1000),
                None,
            );
            let rows = build_users(&store, now + 1000);
            assert!(rows.iter().any(|r| r.mac == mac), "{action}: row must return after reassociation");
        }
    }

    #[test]
    fn kick_sends_pmf_protected_deauth_before_clearing_ptksa() {
        let _ = crate::dataplane::take_test_raw_frames();
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "02:00:00:00:00:a3";
        let tk = [0x42u8; 16];
        seed_active(&store, mac, now);
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "tk".into() },
            json!({
                "tk": crate::dp_protocol::hex_encode(&tk),
                "aa": "02:00:00:00:00:22",
                "kck_verified": true,
                "suite": "ccmp",
                "pmf": true,
                "at_ms": now,
            }),
            None,
        );
        kick_client(&store, mac, "tester", now).unwrap();
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "PMF kick sends one protected deauth");
        assert_eq!(&frames[0][..2], &0x40c0u16.to_le_bytes());
        let (plain, pn) = crate::ptk::ccmp_decrypt_pn(&tk, &frames[0]).unwrap();
        assert_eq!(plain, 3u16.to_le_bytes(), "STA leaving reason code");
        assert_eq!(pn, crate::ptk::protected_deauth_pn(now));

        // A non-PMF client has no protected deauth to send; the agent's
        // unprotected del_client path handles it.
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:a4";
        seed_active(&store, mac, now);
        let _ = crate::dataplane::take_test_raw_frames();
        kick_client(&store, mac, "tester", now).unwrap();
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
    }

    #[test]
    fn unblacklist_restores_active_client_visibility() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "02:00:00:00:00:a2";
        seed_active(&store, mac, now);
        blacklist_client(&store, mac, Some("test"), "tester", now).unwrap();
        assert!(build_users(&store, now).is_empty(), "blacklist hides the active client");
        assert!(unblacklist_client(&store, mac, now + 1).unwrap());
        let rows = build_users(&store, now + 2);
        assert!(rows.iter().any(|r| r.mac == mac && !r.blacklisted),
                "unblacklisting must make a still-active client visible again");
        assert!(matches!(
            store.get(
                &StateKey::UserField { client: mac.into(), field: "session_reset".into() },
                now + 3,
            ),
            Some(serde_json::Value::Null)
        ), "unblacklist must tombstone session_reset for HA/persistence");
    }

    #[test]
    fn config_blacklist_syncs_and_removes_entries() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        let mac = "02:00:00:00:00:b1";
        let mut desired = HashMap::new();
        desired.insert(mac.to_string(), Some("stolen".to_string()));
        sync_config_blacklist(&store, &desired, now).unwrap();
        let entry = blacklist_entry_for(&store, mac, now).unwrap();
        assert_eq!(entry.reason.as_deref(), Some("stolen"));
        assert_eq!(entry.added_by.as_deref(), Some("config"));
        assert!(is_client_blacklisted(&store, mac, now));
        // Reapplying config keeps the entry and its timestamp.
        let added_at = entry.added_at_ms;
        sync_config_blacklist(&store, &desired, now + 1000).unwrap();
        assert_eq!(blacklist_entry_for(&store, mac, now + 1000).unwrap().added_at_ms, added_at);
        // Removing it from config removes the runtime blacklist.
        sync_config_blacklist(&store, &HashMap::new(), now + 2000).unwrap();
        assert!(!is_client_blacklisted(&store, mac, now + 2000));
    }
}
