//! Controller-side proxy/ownership engine for the locked HA design.
//!
//! Pure packet/decision engine used by the controller dataplane:
//! - per-client owner lookup (AP source-MAC hash)
//! - `ProxyARP` / `ProxyND` replies only from the active owner or healthy upstream proxy
//! - genuine RA cache + exact-copy per-client unicast RA scheduling
//! - DHCPv4/DHCPv6 proxy classification for owned clients
//! - unknown-unicast / BUM drop policy
//!
//! Protocol references: RFC 826 (ARP), RFC 4861 §4.2/§4.3/§4.4/§7.2.8
//! (Router Advertisement, Neighbor Solicitation/Advertisement, Proxy NA),
//! RFC 6106 §5.1 (RDNSS in RAs), RFC 2131 §3/§4.3 (`DHCPv4` message types),
//! RFC 8415 §7.3/§8 (`DHCPv6` message types), and RFC 6762/6763 (mDNS/DNS-SD
//! service filtering).

use crate::ha::{
    self, build_arp_reply, build_nd_na, dhcpv6_client_mac, parse_arp_request, parse_dhcpv4,
    parse_dhcpv6, parse_nd_ns, parse_ra_frame, NdNeighborSolicitation, RaCache, RaCacheEntry,
    RaRelayScheduler, UpstreamDecision,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

const BAND_COUNT: usize = 3;
const BAND_NAMES: [&str; BAND_COUNT] = ["2g", "5g", "6g"];
const CLIENT_FIELDS: [&str; 6] = ["ipv4", "ipv6", "ap", "owner", "vlan", "band"];
const CLIENT_ADDR_FIELDS: [&str; 2] = ["ipv4", "ipv6"];
const DHCPV4_DISCOVER: u8 = 1;
const DHCPV4_REQUEST: u8 = 3;
const DHCPV6_CLIENT_MESSAGE_TYPES: [u8; 6] = [1, 3, 4, 5, 6, 11];
const ETHERNET_ADDR_LEN: usize = 6;
const ETHERNET_SRC_MAC_START: usize = 6;
const ETHERNET_SRC_MAC_END: usize = ETHERNET_SRC_MAC_START + ETHERNET_ADDR_LEN;
const IPV6_ADDR_LEN: usize = 16;
const IPV6_UNSPECIFIED: [u8; IPV6_ADDR_LEN] = [0; IPV6_ADDR_LEN];
const IPV6_ALL_NODES_MULTICAST: [u8; IPV6_ADDR_LEN] = [
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

fn nd_requester_mac(frame: &[u8], ns: &NdNeighborSolicitation) -> Option<[u8; ETHERNET_ADDR_LEN]> {
    ns.src_mac.or_else(|| {
        frame
            .get(ETHERNET_SRC_MAC_START..ETHERNET_SRC_MAC_END)
            .and_then(|bytes| bytes.try_into().ok())
    })
}

fn nd_reply_destination(ns: &NdNeighborSolicitation) -> [u8; IPV6_ADDR_LEN] {
    if ns.src_ipv6 == IPV6_UNSPECIFIED {
        IPV6_ALL_NODES_MULTICAST
    } else {
        ns.src_ipv6
    }
}

fn is_self_request(requester_mac: impl std::borrow::Borrow<[u8; ETHERNET_ADDR_LEN]>, owner_mac: impl std::borrow::Borrow<[u8; ETHERNET_ADDR_LEN]>) -> bool {
        let owner_mac = std::borrow::Borrow::<[u8; ETHERNET_ADDR_LEN]>::borrow(&owner_mac);
        let requester_mac = std::borrow::Borrow::<[u8; ETHERNET_ADDR_LEN]>::borrow(&requester_mac);
    requester_mac == owner_mac
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBinding {
    pub mac: [u8; 6],
    pub ip: IpAddr,
    pub ap: String,
    pub owner: String,
    pub vlan: Option<u16>,
    pub band: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOwnership {
    pub mac: [u8; 6],
    pub ap: String,
    pub owner: String,
    pub vlan: Option<u16>,
    pub band: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdnsPolicy {
    pub wireless_to_wired: bool,
    pub wired_to_wireless: [bool; BAND_COUNT],
    pub wireless_to_wireless: [bool; BAND_COUNT],
    pub whitelist_active: bool,
    /// Allowed service types per (MAC, VLAN) — the same MAC on two VLANs
    /// is two separate mDNS identities with isolated entries. VLAN None is
    /// a legacy unrestricted entry. One hash lookup on the hot path.
    pub devices: HashMap<([u8; 6], Option<u16>), HashSet<String>>,
}

impl MdnsPolicy {
    fn band_idx(band: Option<&str>) -> Option<usize> {
        let band = band?;
        BAND_NAMES.iter().position(|b| *b == band)
    }
    #[must_use] pub fn wired_allows(&self, band: Option<&str>) -> bool {
        Self::band_idx(band).is_some_and(|i| self.wired_to_wireless[i])
    }
    #[must_use] pub fn wireless_allows(&self, band: Option<&str>) -> bool {
        Self::band_idx(band).is_some_and(|i| self.wireless_to_wireless[i])
    }
}

/// Wired-side announcement to emit when this controller becomes the active
/// owner for a client binding (GARP for IPv4, unsolicited NA for IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipAnnouncement {
    pub mac: [u8; 6],
    pub ip: IpAddr,
    pub vlan: Option<u16>,
}

#[derive(Debug)]
pub struct ProxyEngine {
    pub local_controller: String,
    pub controllers: Vec<String>,
    by_ip: HashMap<IpAddr, ClientBinding>,
    by_mac: HashMap<[u8; 6], ClientBinding>,
    ips_by_mac: HashMap<[u8; 6], Vec<IpAddr>>,
    owners: HashMap<[u8; 6], ClientOwnership>,
    known_macs: HashSet<[u8; 6]>,
    pairs: HashMap<String, Vec<String>>,
    upstream_healthy: HashMap<String, bool>,
    tunnel_healthy: HashMap<String, HashMap<String, bool>>,
    pub ra_cache: RaCache,
    pub ra_scheduler: RaRelayScheduler,
    mdns_policies: HashMap<String, MdnsPolicy>,
    mdns_known_devices: HashSet<[u8; 6]>,
    pending_announcements: Vec<OwnershipAnnouncement>,
}

impl ProxyEngine {
    pub fn new(local_controller: impl Into<String>, controllers: Vec<String>, ra_interval_ms: u64) -> Self {
        Self {
            local_controller: local_controller.into(),
            controllers,
            by_ip: HashMap::new(),
            by_mac: HashMap::new(),
            ips_by_mac: HashMap::new(),
            owners: HashMap::new(),
            known_macs: HashSet::new(),
            pairs: HashMap::new(),
            upstream_healthy: HashMap::new(),
            tunnel_healthy: HashMap::new(),
            ra_cache: RaCache::default(),
            ra_scheduler: RaRelayScheduler::new(ra_interval_ms),
            mdns_policies: HashMap::new(),
            mdns_known_devices: HashSet::new(),
            pending_announcements: Vec::new(),
        }
    }

    /// Refresh bindings, controller topology, client ownership, and upstream
    /// Full resync from targeted field indexes (startup / rare topology change).
    pub fn sync_from_store(&mut self, store: &crate::StateStore) {
        let now = crate::now_ms();
        if let Some(v) = store.get(
            &crate::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            now,
        ) {
            if let Ok(list) = serde_json::from_value::<Vec<String>>(v) {
                if !list.is_empty() {
                    self.controllers = list;
                }
            }
        }
        let mut upstream = HashMap::new();
        for cid in &self.controllers {
            if let Some(h) = store
                .get(
                    &crate::StateKey::UserField {
                        client: format!("controller:{cid}"),
                        field: "uplink".into(),
                    },
                    now,
                )
                .and_then(|v| v.as_bool())
            {
                upstream.insert(cid.clone(), h);
            }
        }
        let mut tunnel: HashMap<String, HashMap<String, bool>> = HashMap::new();
        let mut pairs: HashMap<String, Vec<String>> = HashMap::new();
        let mut mdns_policies: HashMap<String, MdnsPolicy> = HashMap::new();
        let mut mdns_known_devices: HashSet<[u8; 6]> = HashSet::new();
        for ap in store.ap_names() {
            if let Some(v) = store.get(
                &crate::StateKey::UserField { client: format!("ap:{ap}"), field: "pair".into() },
                now,
            ) {
                if let Ok(p) = serde_json::from_value::<Vec<String>>(v) {
                    pairs.insert(ap.clone(), p);
                }
            }
            for (field, value) in store.ap_user_fields(&ap, "bfd:", now) {
                if let Some(ctl) = field.strip_prefix("bfd:") {
                    if let Some(h) = value.as_bool() {
                        tunnel.entry(ap.clone()).or_default().insert(ctl.to_string(), h);
                    }
                }
            }
            if let Some(value) = store.get(
                &crate::StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                now,
            ) {
                let mut pol = MdnsPolicy {
                    wireless_to_wired: value.get("mdns_wireless_to_wired")
                        .and_then(serde_json::Value::as_bool).unwrap_or(false),
                    ..Default::default()
                };
                for (i, b) in BAND_NAMES.iter().enumerate() {
                    pol.wired_to_wireless[i] = value
                        .get("mdns_wired_to_wireless")
                        .and_then(|v| v.get(*b))
                        .and_then(serde_json::Value::as_bool).unwrap_or(false);
                    pol.wireless_to_wireless[i] = value
                        .get("mdns_wireless_to_wireless")
                        .and_then(|v| v.get(*b))
                        .and_then(serde_json::Value::as_bool).unwrap_or(false);
                }
                pol.whitelist_active = value.get("mdns_whitelist_active")
                    .and_then(serde_json::Value::as_bool).unwrap_or(false);
                if let Some(devs) = value.get("mdns_devices").and_then(|v| v.as_array()) {
                    for d in devs {
                        let Some(mac_s) = d.get("mac").and_then(|v| v.as_str()) else { continue };
                        let Ok(mac) = ha::parse_mac(mac_s) else { continue };
                        let mut services = HashSet::new();
                        if let Some(svcs) = d.get("services").and_then(|v| v.as_array()) {
                            for s in svcs.iter().filter_map(|x| x.as_str()) {
                                if let Ok(c) = crate::mdns::canonical_service(s) {
                                    services.insert(c);
                                }
                            }
                        }
                        // The entry's single VLAN, or None for a legacy
                        // unrestricted entry.
                        let vlan = d.get("vlans").and_then(|v| v.as_array())
                            .and_then(|vs| vs.first())
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|v| u16::try_from(v).ok());
                        pol.devices.insert((mac, vlan), services);
                    }
                }
                if let Some(macs) = value.get("mdns_device_macs").and_then(|v| v.as_array()) {
                    for m in macs.iter().filter_map(|x| x.as_str()) {
                        if let Ok(mac) = ha::parse_mac(m) { mdns_known_devices.insert(mac); }
                    }
                }
                mdns_policies.insert(ap.clone(), pol);
            }
        }
        let mut synced_ra: Vec<RaCacheEntry> = Vec::new();
        for (_field, value) in store.user_field_entries("ra", now) {
            if let Ok(entry) = serde_json::from_value::<RaCacheEntry>(value) {
                if !entry.is_expired(now) {
                    synced_ra.push(entry);
                }
            }
        }
        let mut clients: HashMap<String, HashMap<String, serde_json::Value>> = HashMap::new();
        for field in CLIENT_FIELDS {
            for update in store.client_field_snapshot(field, now) {
                let crate::StateKey::UserField { client, .. } = update.key else { continue };
                clients.entry(client).or_default().insert(field.to_string(), update.value);
            }
        }
        let old_by_ip_snapshot = self.by_ip.clone();
        let mut old_effective: HashMap<([u8; 6], IpAddr), bool> = HashMap::new();
        for (ip, b) in &old_by_ip_snapshot {
            old_effective.insert((b.mac, *ip), self.should_proxy_client(b));
        }
        self.upstream_healthy = upstream;
        self.tunnel_healthy = tunnel;
        self.pairs = pairs;
        self.mdns_policies = mdns_policies;
        self.mdns_known_devices = mdns_known_devices;

        let mut new_by_ip = HashMap::new();
        let mut new_by_mac = HashMap::new();
        let mut new_ips_by_mac = HashMap::new();
        let mut new_owners = HashMap::new();
        let mut new_known = HashSet::new();
        let mut ra_regs = Vec::new();
        for (mac_s, fields) in clients {
            let Some((own, bindings, ips)) = self.binding_from_fields(&mac_s, &fields) else {
                continue;
            };
            let mac = own.mac;
            let vlan = own.vlan;
            new_owners.insert(mac, own);
            new_known.insert(mac);
            for b in bindings {
                new_by_ip.insert(b.ip, b.clone());
                new_by_mac.insert(mac, b);
            }
            new_ips_by_mac.insert(mac, ips);
            if let Some(vlan) = vlan {
                ra_regs.push((mac, vlan));
            }
        }
        // Detect ownership takeovers, failover proxy acquisition, and new
        // client bindings for which this controller is now the active proxy;
        // emit GARP/unsolicited NA on the wired side so upstream switches and
        // hosts relearn the client's MAC on this controller port.
        for (ip, b) in &new_by_ip {
            if !self.should_proxy_client(b) {
                continue;
            }
            let old_eff = old_effective
                .get(&(b.mac, *ip))
                .copied()
                .unwrap_or(false);
            let identity_changed = old_by_ip_snapshot
                .get(ip).is_none_or(|old| old.owner != b.owner || old.mac != b.mac);
            if !old_eff || identity_changed {
                self.pending_announcements.push(OwnershipAnnouncement {
                    mac: b.mac,
                    ip: *ip,
                    vlan: b.vlan,
                });
            }
        }
        // Remove RA scheduler entries for clients that disappeared, and
        // ensure still-known clients stay registered without resetting timers.
        let old_owners: Vec<[u8; 6]> = self.owners.keys().copied().collect();
        for mac in old_owners {
            if !new_owners.contains_key(&mac) {
                self.ra_scheduler.remove(&mac);
            }
        }
        self.by_ip = new_by_ip;
        self.by_mac = new_by_mac;
        self.ips_by_mac = new_ips_by_mac;
        self.owners = new_owners;
        self.known_macs = new_known;
        for entry in synced_ra {
            self.ra_cache.update(entry);
        }
        for (mac, vlan) in ra_regs {
            self.ra_scheduler.ensure_registered(mac, vlan, now);
        }
    }

    fn binding_from_fields(
        &self,
        mac_s: &str,
        fields: &HashMap<String, serde_json::Value>,
    ) -> Option<(ClientOwnership, Vec<ClientBinding>, Vec<IpAddr>)> {
        let mac = ha::parse_mac(mac_s).ok()?;
        let ap = fields.get("ap").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let owner = fields
            .get("owner")
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string)
            .or_else(|| {
                self.pairs
                    .get(&ap)
                    .and_then(|p| ha::select_owner(p, mac_s).ok().map(std::string::ToString::to_string))
            })?;
        let vlan = fields
            .get("vlan")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok());
        let band = fields.get("band").and_then(|v| v.as_str()).map(std::string::ToString::to_string);
        let own = ClientOwnership { mac, ap: ap.clone(), owner: owner.clone(), vlan, band: band.clone() };
        let mut ips = Vec::new();
        for f in CLIENT_ADDR_FIELDS {
            let Some(v) = fields.get(f) else { continue };
            match v {
                serde_json::Value::String(s) => {
                    if let Ok(ip) = s.parse::<IpAddr>() { ips.push(ip); }
                }
                serde_json::Value::Array(a) => {
                    for item in a {
                        if let Some(ip) = item.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                            ips.push(ip);
                        }
                    }
                }
                _ => {}
            }
        }
        let bindings = ips
            .iter()
            .map(|ip| ClientBinding {
                mac,
                ip: *ip,
                ap: ap.clone(),
                owner: owner.clone(),
                vlan,
                band: band.clone(),
            })
            .collect();
        Some((own, bindings, ips))
    }

    fn get_client_fields(
        store: &crate::StateStore,
        mac_s: &str,
        now: u64,
    ) -> HashMap<String, serde_json::Value> {
        let mut fields = HashMap::with_capacity(CLIENT_FIELDS.len());
        for field in CLIENT_FIELDS {
            if let Some(v) = store.get(
                &crate::StateKey::UserField {
                    client: mac_s.to_string(),
                    field: field.to_string(),
                },
                now,
            ) {
                fields.insert(field.to_string(), v);
            }
        }
        fields
    }

    /// Apply coalesced per-client state changes (no full-state snapshot).
    pub fn apply_client_changes(
        &mut self,
        store: &crate::StateStore,
        changed: &[String],
        ra_keys: &[crate::StateKey],
        now: u64,
    ) {
        for key in ra_keys {
            if let Some(v) = store.get(key, now) {
                if let Ok(entry) = serde_json::from_value::<RaCacheEntry>(v) {
                    if !entry.is_expired(now) {
                        self.ra_cache.update(entry);
                    }
                }
            }
        }
        for mac_s in changed {
            let Ok(mac) = ha::parse_mac(mac_s) else { continue };
            let old_binding = self.by_mac.get(&mac).cloned();
            let old_ips = self.ips_by_mac.remove(&mac).unwrap_or_default();
            let old_effective: HashMap<IpAddr, bool> = old_binding
                .as_ref()
                .map(|b| {
                    let eff = self.should_proxy_client(b);
                    old_ips.iter().map(|ip| (*ip, eff)).collect()
                })
                .unwrap_or_default();
            for ip in &old_ips {
                self.by_ip.remove(ip);
            }
            self.by_mac.remove(&mac);
            self.owners.remove(&mac);
            self.known_macs.remove(&mac);
            let fields = Self::get_client_fields(store, mac_s, now);
            let Some((own, bindings, ips)) = self.binding_from_fields(mac_s, &fields) else {
                self.ra_scheduler.remove(&mac);
                continue;
            };
            let vlan = own.vlan;
            self.owners.insert(mac, own);
            self.known_macs.insert(mac);
            for b in bindings {
                if self.should_proxy_client(&b) {
                    let old_eff = old_effective.get(&b.ip).copied().unwrap_or(false);
                    let identity_changed = old_binding
                        .as_ref().is_none_or(|old| old.owner != b.owner || old.mac != b.mac);
                    if !old_eff || identity_changed {
                        self.pending_announcements.push(OwnershipAnnouncement {
                            mac,
                            ip: b.ip,
                            vlan: b.vlan,
                        });
                    }
                }
                self.by_ip.insert(b.ip, b.clone());
                self.by_mac.insert(mac, b);
            }
            self.ips_by_mac.insert(mac, ips);
            if let Some(vlan) = vlan {
                self.ra_scheduler.ensure_registered(mac, vlan, now);
            }
        }
    }

    pub fn set_upstream_health(&mut self, controller: &str, healthy: bool) {
        self.upstream_healthy.insert(controller.to_string(), healthy);
    }

    pub fn set_tunnel_health(&mut self, ap: &str, controller: &str, healthy: bool) {
        self.tunnel_healthy
            .entry(ap.to_string())
            .or_default()
            .insert(controller.to_string(), healthy);
    }

    pub fn register_client(&mut self, binding: impl std::borrow::Borrow<ClientBinding>) {
        let binding = binding.borrow();
        let own = ClientOwnership {
            mac: binding.mac,
            ap: binding.ap.clone(),
            owner: binding.owner.clone(),
            vlan: binding.vlan,
            band: binding.band.clone(),
        };
        self.known_macs.insert(binding.mac);
        self.owners.insert(binding.mac, own);
        self.by_mac.insert(binding.mac, binding.clone());
        self.by_ip.insert(binding.ip, binding.clone());
        self.ips_by_mac.entry(binding.mac).or_default().push(binding.ip);
    }

    pub fn remove_client(&mut self, mac: &[u8; 6]) {
        if let Some(ips) = self.ips_by_mac.remove(mac) {
            for ip in ips {
                self.by_ip.remove(&ip);
            }
        } else if let Some(b) = self.by_mac.get(mac) {
            self.by_ip.remove(&b.ip);
        }
        self.by_mac.remove(mac);
        self.owners.remove(mac);
        self.known_macs.remove(mac);
        self.ra_scheduler.remove(mac);
    }

    #[must_use] pub fn client_for_ip(&self, ip: IpAddr) -> Option<&ClientBinding> {
        self.by_ip.get(&ip)
    }

    #[must_use] pub fn client_for_mac(&self, mac: &[u8; 6]) -> Option<&ClientBinding> {
        self.by_mac.get(mac)
    }

    #[must_use] pub fn owner_for_mac(&self, mac: &[u8; 6]) -> Option<&ClientOwnership> {
        self.owners.get(mac)
    }

    pub fn take_ownership_announcements(&mut self) -> Vec<OwnershipAnnouncement> {
        std::mem::take(&mut self.pending_announcements)
    }

    #[must_use] pub fn is_known_unicast(&self, dst: [u8; 6]) -> bool {
        ha::should_deliver_l2(dst, &self.known_macs)
    }

    fn controller_healthy_for_ap(&self, controller: &str, ap: &str) -> bool {
        self.upstream_healthy.get(controller).copied().unwrap_or(true)
            && self
                .tunnel_healthy
                .get(ap)
                .and_then(|m| m.get(controller))
                .copied()
                .unwrap_or(true)
    }

    #[must_use] pub fn upstream_decision(&self, owner: &str) -> UpstreamDecision {
        ha::choose_upstream_proxy(owner, &self.controllers, &self.upstream_healthy)
    }

    #[must_use] pub fn upstream_decision_for_ap(&self, owner: &str, ap: &str) -> UpstreamDecision {
        if self.controller_healthy_for_ap(owner, ap) {
            return UpstreamDecision::Local;
        }
        self.controllers
            .iter()
            .filter(|c| c.as_str() != owner && self.controller_healthy_for_ap(c, ap))
            .min()
            .map_or(UpstreamDecision::Unavailable, |c| UpstreamDecision::ForwardVia(c.clone()))
    }

    /// True when this controller is responsible for answering wired
    /// ProxyARP/ND requests for the client: either the client owner with a
    /// healthy uplink and AP tunnel, or a healthy upstream proxy taking over
    /// during an owner-uplink/tunnel outage.
    fn should_proxy(&self, owner: &str, ap: &str) -> bool {
        if !self
            .tunnel_healthy
            .get(ap)
            .and_then(|m| m.get(self.local_controller.as_str()))
            .copied()
            .unwrap_or(true)
        {
            return false;
        }
        match self.upstream_decision_for_ap(owner, ap) {
            UpstreamDecision::Local => owner == self.local_controller,
            UpstreamDecision::ForwardVia(c) => c == self.local_controller,
            UpstreamDecision::Unavailable => false,
        }
    }

    #[must_use] pub fn should_proxy_client(&self, client: &ClientBinding) -> bool {
        self.should_proxy(&client.owner, &client.ap)
    }

    fn should_proxy_owner(&self, own: &ClientOwnership) -> bool {
        self.should_proxy(&own.owner, &own.ap)
    }

    /// Ownership decision for a MAC, or None when the client is not in the
    /// association/binding table yet.
    #[must_use] pub fn should_proxy_mac(&self, mac: &[u8; 6]) -> Option<bool> {
        self.owners.get(mac).map(|o| self.should_proxy_owner(o))
    }
    fn mdns_device_allows(
        pol: &MdnsPolicy, mac: impl std::borrow::Borrow<[u8; 6]>, vlan: Option<u16>, services: &[String],
    ) -> bool {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
        if services.is_empty() { return false; }
        // Exact (MAC, VLAN) entry first; a legacy unrestricted entry (None)
        // is the fallback for any VLAN.
        if let Some(allowed) = pol.devices.get(&(*mac, vlan)) {
            return services.iter().any(|s| allowed.contains(s));
        }
        if let Some(allowed) = pol.devices.get(&(*mac, None)) {
            return services.iter().any(|s| allowed.contains(s));
        }
        false
    }

    fn mdns_any_device_allows(pol: &MdnsPolicy, services: &[String]) -> bool {
        if services.is_empty() { return false; }
        pol.devices.values().any(|allowed| services.iter().any(|s| allowed.contains(s)))
    }

    #[must_use] pub fn mdns_is_known_device(&self, mac: &[u8; 6]) -> bool {
        self.mdns_known_devices.contains(mac)
    }

    /// mDNS policy: wireless client -> wired uplink allowed for its AP/group.
    /// Service-name matching follows DNS-SD service types (RFC 6763 §4.1.2);
    /// transport is mDNS (RFC 6762).
    #[must_use] pub fn mdns_wireless_to_wired(&self, mac: &[u8; 6], services: &[String]) -> bool {
        let Some(b) = self.by_mac.get(mac) else { return false };
        if !self.should_proxy_client(b) { return false; }
        let Some(pol) = self.mdns_policies.get(&b.ap) else { return false };
        if pol.whitelist_active {
            return Self::mdns_any_device_allows(pol, services);
        }
        pol.wireless_to_wired
    }

    /// mDNS policy: announcements/responses from a wireless whitelisted
    /// device to wireless clients in areas that allow looking it up. The
    /// device entry must match the source's VLAN (they share it by the
    /// filter above).
    #[must_use] pub fn mdns_wireless_device_targets(&self, src_mac: &[u8; 6], services: &[String]) -> Vec<[u8; 6]> {
        let Some(src) = self.by_mac.get(src_mac) else { return Vec::new() };
        if !self.should_proxy_client(src) { return Vec::new(); }
        self.by_mac.values()
            .filter(|b| b.mac != src.mac && b.vlan == src.vlan && self.should_proxy_client(b))
            .filter(|b| self.mdns_policies.get(&b.ap)
                .is_some_and(|p| p.whitelist_active && Self::mdns_device_allows(p, src_mac, src.vlan, services)))
            .map(|b| b.mac)
            .collect()
    }

    /// mDNS policy: wireless -> wireless targets on the same AP/VLAN for the
    /// source client's radio whitelist (legacy direction policy).
    #[must_use] pub fn mdns_wireless_to_wireless_targets(&self, src_mac: &[u8; 6], _services: &[String]) -> Vec<[u8; 6]> {
        let Some(src) = self.by_mac.get(src_mac) else { return Vec::new() };
        if !self.should_proxy_client(src) { return Vec::new(); }
        let Some(pol) = self.mdns_policies.get(&src.ap) else { return Vec::new() };
        if pol.whitelist_active { return Vec::new(); }
        if !pol.wireless_allows(src.band.as_deref()) { return Vec::new(); }
        self.by_mac.values()
            .filter(|b| b.mac != src.mac && b.ap == src.ap && b.vlan == src.vlan &&
                    self.should_proxy_client(b))
            .map(|b| b.mac)
            .collect()
    }

    /// mDNS policy: wired -> wireless targets on a VLAN, per target radio or
    /// per whitelisted device/service/area. The device entry must be bound
    /// to this VLAN (or be a legacy unrestricted entry).
    #[must_use] pub fn mdns_wired_to_wireless_targets(&self, vlan: u16, src_mac: &[u8; 6], services: &[String]) -> Vec<[u8; 6]> {
        self.by_mac.values()
            .filter(|b| b.mac != *src_mac && b.vlan == Some(vlan) && self.should_proxy_client(b))
            .filter(|b| self.mdns_policies.get(&b.ap)
                .is_some_and(|p| if p.whitelist_active {
                    Self::mdns_device_allows(p, src_mac, Some(vlan), services)
                } else {
                    p.wired_allows(b.band.as_deref())
                }))
            .map(|b| b.mac)
            .collect()
    }

    /// Handle an incoming Ethernet ARP request and optionally return a
    /// unicast `ProxyARP` reply. RFC 826 packet format/operation: a proxy
    /// answers a request for a target IP with the target's real MAC.
    #[must_use] pub fn handle_arp(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let req = parse_arp_request(frame)?;
        let target = IpAddr::from(req.target_ip);
        let client = self.client_for_ip(target)?;
        if !self.should_proxy_client(client) || is_self_request(req.sender_mac, client.mac) {
            return None;
        }
        // Preserve the target's real MAC in the reply.
        Some(build_arp_reply(&req, client.mac))
    }

    /// Handle an incoming IPv6 Neighbor Solicitation and optionally return a
    /// unicast `ProxyNA` preserving the target's real MAC/IPv6.
    /// RFC 4861 §4.3/§4.4/§7.2.3/§7.2.8: parse NS, answer for a known
    /// client or the genuine cached router, and suppress self-loop replies.
    #[must_use] pub fn handle_nd_ns(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let ns = parse_nd_ns(frame)?;
        let requester_mac = nd_requester_mac(frame, &ns)?;
        let target = IpAddr::V6(Ipv6Addr::from(ns.target_ipv6));
        let reply_dst = nd_reply_destination(&ns);
        if let Some(client) = self.client_for_ip(target) {
            if !self.should_proxy_client(client) || is_self_request(requester_mac, client.mac) {
                return None;
            }
            return Some(build_nd_na(&ns.target_ipv6, client.mac, &reply_dst, requester_mac));
        }
        // Proxy ND for the genuine upstream router's cached link-local
        // address so clients can resolve their default router without
        // link-local multicast flooding.
        if self.should_proxy_mac(&requester_mac) == Some(false) {
            return None;
        }
        let now = crate::now_ms();
        let router = self.ra_cache.router_by_ipv6(&ns.target_ipv6, now)?;
        if is_self_request(requester_mac, router.router_mac) {
            return None;
        }
        Some(build_nd_na(&ns.target_ipv6, router.router_mac, &reply_dst, requester_mac))
    }

    /// Snoop a genuine RA from the upstream side; returns the cached entry
    /// so the caller can synchronize it to peer controllers.
    /// RFC 4861 §4.2/§6.1.2/§6.2.3; RDNSS options are preserved per RFC 6106 §5.1.
    pub fn observe_ra_entry(&mut self, frame: &[u8], vlan: u16, now_ms: u64) -> Option<RaCacheEntry> {
        let entry = parse_ra_frame(frame, vlan, now_ms)?;
        self.ra_cache.update(entry.clone());
        Some(entry)
    }

    /// Snoop a genuine RA from the upstream side; returns true if cached.
    pub fn observe_ra(&mut self, frame: &[u8], vlan: u16, now_ms: u64) -> bool {
        self.observe_ra_entry(frame, vlan, now_ms).is_some()
    }

    /// Register a wireless client for exact-copy unicast RA delivery on its
    /// per-client timer (RFC 4861 §6.2.3/§6.2.4; RA payload/checksum kept
    /// byte-for-byte so RDNSS per RFC 6106 §5.1 stays intact).
    pub fn schedule_ra_for_client(&mut self, mac: [u8; 6], vlan: u16, now_ms: u64) {
        self.ra_scheduler.register(mac, vlan, now_ms);
    }

    pub fn ensure_ra_for_client(&mut self, mac: [u8; 6], vlan: u16, now_ms: u64) {
        self.ra_scheduler.ensure_registered(mac, vlan, now_ms);
    }

    /// Emit due exact-copy unicast RA frames (client MAC, Ethernet frame).
    pub fn poll_ra(&mut self, now_ms: u64) -> Vec<([u8; 6], u16, Vec<u8>)> {
        self.ra_cache.prune(now_ms);
        self.ra_scheduler.poll(now_ms, &self.ra_cache)
    }

    /// True if a `DHCPv4` DISCOVER/REQUEST is from a known client that this
    /// controller owns/should proxy. Message types per RFC 2131 §3/§4.3.
    #[must_use] pub fn is_owned_dhcpv4(&self, frame: &[u8]) -> bool {
        let Some(msg) = parse_dhcpv4(frame) else { return false };
        if !matches!(msg.msg_type, Some(DHCPV4_DISCOVER | DHCPV4_REQUEST)) {
            return false;
        }
        self.should_proxy_mac(&msg.client_mac).unwrap_or(false)
    }

    /// True if a `DHCPv6` client message (RFC 8415 §7.3/§8) belongs to a
    /// known client this controller owns/should proxy.
    #[must_use] pub fn is_owned_dhcpv6(&self, frame: &[u8]) -> bool {
        let Some(msg) = parse_dhcpv6(frame) else { return false };
        if !DHCPV6_CLIENT_MESSAGE_TYPES.contains(&msg.msg_type) {
            return false;
        }
        let Some(cid) = msg.client_id else { return false };
        let Some(mac) = dhcpv6_client_mac(&cid) else { return false };
        self.should_proxy_mac(&mac).unwrap_or(false)
    }
}

/// Whether `local_controller` is the active split-MAC downlink/proxy owner
/// for `mac` according to replicated state. This mirrors `ProxyEngine`'s
/// owner/upstream-failover decision so the dataplane crypto snapshot only
/// includes clients this controller may transmit for: two controllers using
/// the same PTK must never run independent downlink PN spaces.
#[must_use]
pub fn controller_should_proxy_mac(
    store: &crate::StateStore,
    local_controller: &str,
    mac: &str,
    at: u64,
) -> bool {
    let Some(ap) = store
        .get_hot_user_field("ap", mac, at)
        .and_then(|v| v.as_str().map(String::from))
    else {
        return true;
    };
    let pair: Option<Vec<String>> = store
        .ap_field_get(&ap, "pair", at)
        .and_then(|v| serde_json::from_value(v).ok());
    let owner = store
        .get_hot_user_field("owner", mac, at)
        .and_then(|v| v.as_str().map(String::from))
        .or_else(|| {
            pair.as_ref()
                .and_then(|p| ha::select_owner(p, mac).ok().map(String::from))
        });
    let Some(owner) = owner else {
        return true;
    };
    let tunnel_healthy = |cid: &str| {
        store
            .ap_field_get(&ap, &format!("bfd:{cid}"), at)
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    };
    let upstream_healthy = |cid: &str| {
        store
            .get(
                &crate::StateKey::UserField {
                    client: format!("controller:{cid}"),
                    field: "uplink".into(),
                },
                at,
            )
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    };
    let healthy_for_ap = |cid: &str| upstream_healthy(cid) && tunnel_healthy(cid);
    if !tunnel_healthy(local_controller) {
        return false;
    }
    if healthy_for_ap(&owner) {
        return owner == local_controller;
    }
    let controllers: Vec<String> = store
        .get(
            &crate::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            at,
        )
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    controllers
        .iter()
        .filter(|c| c.as_str() != owner && healthy_for_ap(c))
        .min()
        .is_some_and(|c| c == local_controller)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::parse_mac;

    fn binding(mac: &str, ip: &str, ap: &str, owner: &str) -> ClientBinding {
        ClientBinding {
            mac: parse_mac(mac).unwrap(),
            ip: ip.parse().unwrap(),
            ap: ap.into(),
            owner: owner.into(),
            vlan: None,
            band: None,
        }
    }

    fn arp_req(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
        let mut req = vec![0u8; 42];
        req[0..6].copy_from_slice(&[0xff; 6]);
        req[6..12].copy_from_slice(&sender_mac);
        req[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        req[14..16].copy_from_slice(&1u16.to_be_bytes());
        req[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        req[18] = 6;
        req[19] = 4;
        req[20..22].copy_from_slice(&1u16.to_be_bytes());
        req[22..28].copy_from_slice(&sender_mac);
        req[28..32].copy_from_slice(&sender_ip);
        req[38..42].copy_from_slice(&target_ip);
        req
    }

    fn finish_icmpv6(f: &mut [u8]) {
        let ip = &mut f[14..];
        let src: [u8; 16] = ip[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip[24..40].try_into().unwrap();
        let len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        let icmp = &mut ip[40..40 + len];
        icmp[2] = 0; icmp[3] = 0;
        let csum = crate::ha::icmpv6_checksum(&src, &dst, icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    }

    fn make_ra(router_lifetime: u16) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 40 + 16];
        f[0..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
        f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xbb]);
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip = &mut f[14..];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&16u16.to_be_bytes());
        ip[6] = 58;
        ip[7] = 255;
        ip[8..24].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip[24..40].copy_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let icmp = &mut ip[40..];
        icmp[0] = 134;
        icmp[4] = 64;
        icmp[6..8].copy_from_slice(&router_lifetime.to_be_bytes());
        finish_icmpv6(&mut f);
        f
    }

    fn make_ns(src_mac: [u8; 6], src_ip: [u8; 16], target: [u8; 16]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x33, 0x33, 0xff, target[13], target[14], target[15]]);
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&0x86ddu16.to_be_bytes());
        f.extend_from_slice(&[0x60, 0, 0, 0]);
        let dad = src_ip == [0u8; 16];
        let plen: u16 = if dad { 24 } else { 32 };
        f.extend_from_slice(&plen.to_be_bytes());
        f.push(58);
        f.push(255);
        f.extend_from_slice(&src_ip);
        f.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target[13], target[14], target[15]]);
        f.push(135);
        f.push(0);
        f.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&target);
        if !dad {
            f.extend_from_slice(&[1, 1]);
            f.extend_from_slice(&src_mac);
        }
        finish_icmpv6(&mut f);
        f
    }

    #[test]
    fn proxyarp_only_owner_or_healthy_proxy_answers() {
        let mut e = ProxyEngine::new("controller0", vec!["controller0".into(), "controller1".into()], 1000);
        e.register_client(binding("02:00:00:00:00:01", "10.0.0.10", "ap1", "controller0"));
        e.set_upstream_health("controller0", true);
        e.set_upstream_health("controller1", true);
        let wired = [0x02, 0, 0, 0, 0, 0xaa];
        let req = arp_req(wired, [10, 0, 0, 1], [10, 0, 0, 10]);
        let reply = e.handle_arp(&req).expect("owner should answer");
        assert_eq!(&reply[6..12], &[0x02, 0, 0, 0, 0, 1]);
        // ARP probe/self-request from the client itself must not be proxied
        // back to that same client.
        assert!(e.handle_arp(&arp_req(
            [0x02, 0, 0, 0, 0, 1], [10, 0, 0, 10], [10, 0, 0, 10]
        )).is_none(), "self-ARP must not loop back");
        // Unknown target: no proxy reply.
        let req_unknown = arp_req(wired, [10, 0, 0, 1], [10, 0, 0, 99]);
        assert!(e.handle_arp(&req_unknown).is_none());
        // Owner uplink down: healthy peer takes proxy ownership.
        e.set_upstream_health("controller0", false);
        assert!(e.handle_arp(&req).is_none());
        let mut peer = ProxyEngine::new("controller1", vec!["controller0".into(), "controller1".into()], 1000);
        peer.register_client(binding("02:00:00:00:00:01", "10.0.0.10", "ap1", "controller0"));
        peer.set_upstream_health("controller0", false);
        peer.set_upstream_health("controller1", true);
        assert!(peer.handle_arp(&req).is_some());
    }

    #[test]
    fn proxynd_only_for_known_ipv6_client() {
        let mut e = ProxyEngine::new("controller0", vec!["controller0".into(), "controller1".into()], 1000);
        let ip6 = "2001:db8::99".parse().unwrap();
        e.register_client(ClientBinding {
            mac: [0x02, 0, 0, 0, 0, 0x99],
            ip: ip6,
            ap: "ap1".into(),
            owner: "controller0".into(),
            vlan: None,
            band: None,
        });
        e.set_upstream_health("controller0", true);
        let target = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let req_mac = [0x02, 0, 0, 0, 0, 1];
        let ns = make_ns(req_mac, src, target);
        let na = e.handle_nd_ns(&ns).expect("owner should answer NS");
        assert_eq!(&na[0..6], &req_mac);
        assert_eq!(&na[6..12], &[0x02, 0, 0, 0, 0, 0x99]);
        let target_unknown = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x98];
        assert!(e.handle_nd_ns(&make_ns(req_mac, src, target_unknown)).is_none());
        // DAD NS (unspecified source) must not be answered by the proxy.
        assert!(e.handle_nd_ns(&make_ns([0x02, 0, 0, 0, 0, 0x99], [0u8; 16], target)).is_none(),
                "DAD NS must not trigger a ProxyNA carrying the target's own MAC");
        // A different host's DAD probe for the client's address is answered.
        let dad_other = e.handle_nd_ns(&make_ns(req_mac, [0u8; 16], target))
            .expect("other host DAD probe should be proxied");
        assert_eq!(&dad_other[6..12], &[0x02, 0, 0, 0, 0, 0x99]);
    }

    #[test]
    fn proxyarp_and_proxynd_do_not_loop_back_to_sender() {
        let mut e = ProxyEngine::new("controller0", vec!["controller0".into()], 1000);
        let client_mac = [0x02, 0, 0, 0, 0, 0x99];
        e.register_client(ClientBinding {
            mac: client_mac,
            ip: "10.0.0.10".parse().unwrap(),
            ap: "ap1".into(),
            owner: "controller0".into(),
            vlan: None,
            band: None,
        });
        e.register_client(ClientBinding {
            mac: client_mac,
            ip: "2001:db8::99".parse().unwrap(),
            ap: "ap1".into(),
            owner: "controller0".into(),
            vlan: None,
            band: None,
        });
        e.set_upstream_health("controller0", true);
        // Client ARP probe/self-request: no ProxyARP reply to itself.
        assert!(e.handle_arp(&arp_req(client_mac, [10, 0, 0, 10], [10, 0, 0, 10])).is_none());
        // Client NS for its own IPv6 (including DAD source ::): no ProxyNA.
        let target = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
        let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert!(e.handle_nd_ns(&make_ns(client_mac, ll, target)).is_none());
        assert!(e.handle_nd_ns(&make_ns(client_mac, [0u8; 16], target)).is_none());
        // Another requester still gets the proxy replies.
        let other = [0x02, 0, 0, 0, 0, 0xaa];
        assert!(e.handle_arp(&arp_req(other, [10, 0, 0, 1], [10, 0, 0, 10])).is_some());
        assert!(e.handle_nd_ns(&make_ns(other, ll, target)).is_some());
    }

    #[test]
    fn ra_relay_is_exact_unicast_copy_and_expires() {
        let mut e = ProxyEngine::new("controller0", vec!["controller0".into()], 1000);
        let ra = make_ra(1800);
        assert!(e.observe_ra(&ra, 100, 1000));
        e.schedule_ra_for_client([0x02, 0, 0, 0, 0, 1], 100, 1000);
        let due = e.poll_ra(1000);
        assert_eq!(due.len(), 1);
        assert_eq!(&due[0].2[0..6], &[0x02, 0, 0, 0, 0, 1]);
        assert_eq!(&due[0].2[6..14], &ra[6..14]);
        assert_eq!(&due[0].2[14..], &ra[14..]);
        // Not due again immediately; expired cache emits no frame.
        assert!(e.poll_ra(1001).is_empty());
        assert!(e.poll_ra(1000 + 1800 * 1000 + 1).is_empty());
    }

    #[test]
    fn unknown_unicast_and_dhcp_ownership_policy() {
        let mut e = ProxyEngine::new("controller0", vec!["controller0".into(), "controller1".into()], 1000);
        e.register_client(binding("02:00:00:00:00:01", "10.0.0.10", "ap1", "controller0"));
        assert!(e.is_known_unicast([0x02, 0, 0, 0, 0, 1]));
        assert!(!e.is_known_unicast([0x02, 0, 0, 0, 0, 2]));
        assert!(!e.is_known_unicast([0xff; 6]));
        assert!(!e.is_known_unicast([0x33, 0x33, 0, 0, 0, 1]));
        // Minimal DHCPv4 DISCOVER for owned client MAC.
        let mut f = vec![0u8; 14 + 20 + 8 + 240 + 4];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x45;
        f[14 + 9] = 17;
        let udp = &mut f[14 + 20..];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 1;
        bootp[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240] = 53;
        bootp[241] = 1;
        bootp[242] = 1;
        bootp[243] = 255;
        let mut f2 = f.clone();
        f2[14 + 20 + 8 + 28..14 + 20 + 8 + 34].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        assert!(e.is_owned_dhcpv4(&f));
        assert!(!e.is_owned_dhcpv4(&f2));
    }

    #[test]
    fn sync_from_store_loads_bindings_owners_and_uplink_health() {
        let store = crate::StateStore::new("controller0");
        store.set_local(
            crate::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() },
            serde_json::json!(false),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "controller:controller1".into(), field: "uplink".into() },
            serde_json::json!(true),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ipv4".into() },
            serde_json::json!("10.0.0.20"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        let mut e = ProxyEngine::new("controller1", vec![], 1000);
        e.sync_from_store(&store);
        let b = e.client_for_ip("10.0.0.20".parse().unwrap()).unwrap();
        assert_eq!(b.owner, "controller1");
        assert!(e.should_proxy_client(b));
        assert!(e.handle_arp(&arp_req([0x02, 0, 0, 0, 0, 0xaa], [10, 0, 0, 1], [10, 0, 0, 20])).is_some());
        assert_eq!(e.upstream_decision("controller0"), UpstreamDecision::ForwardVia("controller1".into()));
    }

    #[test]
    fn sync_from_store_loads_address_arrays() {
        let store = crate::StateStore::new("controller0");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ipv4".into() },
            serde_json::json!(["10.0.0.20", "10.0.0.21"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ipv6".into() },
            serde_json::json!(["2001:db8::20", "2001:db8::21"]),
            None,
        );
        let mut e = ProxyEngine::new("controller0", vec![], 1000);
        e.sync_from_store(&store);
        for ip in ["10.0.0.20", "10.0.0.21", "2001:db8::20", "2001:db8::21"] {
            assert!(e.client_for_ip(ip.parse().unwrap()).is_some(), "missing {ip}");
        }
        assert!(e.handle_arp(&arp_req([0x02, 0, 0, 0, 0, 0xaa], [10, 0, 0, 1], [10, 0, 0, 21])).is_some());
    }

    #[test]
    fn ownership_without_ip_and_tunnel_health_failover() {
        let store = crate::StateStore::new("controller0");
        store.set_local(
            crate::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "vlan".into() },
            serde_json::json!(100),
            None,
        );
        let mut e = ProxyEngine::new("controller0", vec![], 1000);
        e.sync_from_store(&store);
        let mac = [0x02, 0, 0, 0, 0, 1];
        assert_eq!(e.should_proxy_mac(&mac), Some(true));
        assert!(e.is_known_unicast(mac));
        // Owner AP tunnel/BFD down: peer takes over proxy responsibility.
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() },
            serde_json::json!(false),
            None,
        );
        let mut peer = ProxyEngine::new("controller1", vec![], 1000);
        peer.sync_from_store(&store);
        assert_eq!(peer.should_proxy_mac(&mac), Some(true));
        e.sync_from_store(&store);
        assert_eq!(e.should_proxy_mac(&mac), Some(false));
    }

    #[test]
    fn client_snapshot_ignores_unrelated_state_updates() {
        let store = crate::StateStore::new("controller0");
        let before = store.client_mutation_seq();
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "telemetry".into() },
            serde_json::json!({"noise": 1}),
            None,
        );
        assert_eq!(store.client_mutation_seq(), before);
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() },
            serde_json::json!(true),
            None,
        );
        assert!(store.client_mutation_seq() > before);
        assert!(store.client_snapshot(crate::now_ms()).iter().any(|u| {
            matches!(&u.key, crate::StateKey::UserField { field, .. } if field.starts_with("bfd:"))
        }));
    }
}
