//! Active operational checks and infrastructure telemetry.
//!
//! - Controller-side DHCP/DNS probes on controller-routed VLANs
//!   (`br100.<vid>`), plus a basic internet reachability check.
//! - Parsing/storage of AP-reported LLDP/PoE/link/MTU and local-breakout
//!   probe results (`POST /v1/agent/ops`).
//! - Switch topology grouping and switch-down detection from AP LLDP data
//!   and AP heartbeat (`last_contact`).
//!
//! Protocol references: IEEE 802.1AB (LLDP TLVs, `EtherType` 0x88cc),
//! IEEE 802.3 Power via MDI / LLDP-MED `PoE` TLVs, RFC 2131 §4.1 / RFC 2132
//! §2/§9 (`DHCPv4` DISCOVER/BOOTP options), RFC 1035 §4.1 (DNS query/response),
//! RFC 791/768/4443/1071 (IPv4/UDP/ICMPv6 headers/checksums), and RFC 4861
//! §4.1 (Router Solicitation/MTU probe).

use crate::{now_ms, StateKey, StateStore};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const PROBE_TTL_MS: u64 = 300_000;
pub(crate) const AP_DOWN_MS: u64 = 120_000;

/// An AP is online only while its authenticated agent heartbeat is fresh.
/// Endpoint presence is sticky (NAT/underlay address) and is not liveness.
pub(crate) fn ap_contact_fresh(last_contact_ms: Option<u64>, at_ms: u64) -> bool {
    last_contact_ms.is_some_and(|t| at_ms.saturating_sub(t) <= AP_DOWN_MS)
}
/// DHCP probe for a controller-routed VLAN: one full DISCOVER round trip.
const DHCP_PROBE_TIMEOUT_MS: u64 = 3000;
/// HTTPS connectivity probe: single TCP connect to :443.
const HTTPS_PROBE_CONNECT_MS: u64 = 2500;
/// Probe loop: first tick is delayed (let tunnels settle), then every
/// minute minus the probe work itself.
const OPS_PROBE_INITIAL_DELAY_S: u64 = 5;
const OPS_PROBE_INTERVAL_S: u64 = 55;

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 { return None; }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn format_id_value(subtype: u8, val: &[u8]) -> String {
    match subtype {
        4 if val.len() == 6 => val.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
        5..=7 => String::from_utf8_lossy(val).trim_matches('\0').to_string(),
        _ => crate::dp_protocol::hex_encode(val),
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct LldpNeighbor {
    pub chassis_id: Option<String>,
    pub port_id: Option<String>,
    pub port_description: Option<String>,
    pub system_name: Option<String>,
    pub mgmt_ip: Option<String>,
    pub ttl_s: Option<u16>,
    pub poe_class: Option<u8>,
    pub poe_power_mw: Option<u32>,
    pub poe_source: Option<u16>,
    pub poe_priority: Option<u16>,
}

/// Parse an Ethernet LLDP frame (IEEE 802.1AB, `EtherType` 0x88cc): TLV
/// type/length header, Chassis/Port ID, TTL, port/system description,
/// management address, and IEEE 802.3/LLDP-MED `PoE` TLVs. Returns None if the
/// frame is not LLDP or has no useful identity TLVs.
#[must_use] pub fn parse_lldp_frame(frame: &[u8]) -> Option<LldpNeighbor> {
    if frame.len() < 14 || u16::from_be_bytes([frame[12], frame[13]]) != 0x88cc {
        return None;
    }
    let mut out = LldpNeighbor::default();
    let mut off = 14usize;
    let mut any = false;
    while off + 2 <= frame.len() {
        let hdr = u16::from_be_bytes([frame[off], frame[off + 1]]);
        let typ = (hdr >> 9) as u8;
        let len = (hdr & 0x01ff) as usize;
        off += 2;
        if typ == 0 || off + len > frame.len() { break; }
        let val = &frame[off..off + len];
        off += len;
        match typ {
            1 if !val.is_empty() => {
                out.chassis_id = Some(format_id_value(val[0], &val[1..]));
                any = true;
            }
            2 if !val.is_empty() => {
                out.port_id = Some(format_id_value(val[0], &val[1..]));
                any = true;
            }
            3 if len >= 2 => out.ttl_s = Some(u16::from_be_bytes([val[0], val[1]])),
            4 => out.port_description = Some(String::from_utf8_lossy(val).trim_matches('\0').to_string()),
            5 => {
                out.system_name = Some(String::from_utf8_lossy(val).trim_matches('\0').to_string());
                any = true;
            }
            8 if len >= 2 => {
                // Management Address TLV: addr-string-len, subtype, address...
                let slen = val[0] as usize;
                if slen >= 2 && slen < val.len() {
                    let sub = val[1];
                    let addr = &val[2..=slen];
                    if sub == 1 && addr.len() == 4 {
                        out.mgmt_ip = Some(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string());
                    } else if sub == 2 && addr.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(addr);
                        out.mgmt_ip = Some(std::net::Ipv6Addr::from(b).to_string());
                    }
                }
            }
            127 if len >= 4 => {
                let oui = &val[0..3];
                let sub = val[3];
                let body = &val[4..];
                if oui == [0x00, 0x12, 0x0f] && sub == 2 && body.len() >= 3 {
                    // IEEE 802.3 Power via MDI TLV: power class in byte 2.
                    out.poe_class = Some(body[2]);
                } else if oui == [0x00, 0x12, 0xbb] && sub == 4 && body.len() >= 8 {
                    // LLDP-MED Extended Power-via-MDI: type, source, priority, value (0.1 W).
                    out.poe_source = Some(u16::from_be_bytes([body[2], body[3]]));
                    out.poe_priority = Some(u16::from_be_bytes([body[4], body[5]]));
                    let pv = u32::from(u16::from_be_bytes([body[6], body[7]]));
                    if pv > 0 {
                        out.poe_power_mw = Some(pv.saturating_mul(100));
                    }
                }
            }
            _ => {}
        }
    }
    if any || out.ttl_s.is_some() { Some(out) } else { None }
}

#[derive(Debug, Clone, Default)]
pub struct DhcpReplyInfo {
    pub msg_type: u8,
    pub xid: u32,
    pub client_mac: [u8; 6],
    pub offered_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain_name: Option<String>,
    pub lease_s: Option<u32>,
}

/// Parse a `DHCPv4` server reply (RFC 2131 §4.1 BOOTREPLY, RFC 2132 §2/§3.3/
/// §3.6/§3.17/§9.2/§9.10): server id 54, DNS 6, domain 15, lease 51.
#[must_use] pub fn parse_dhcp_reply(frame: &[u8]) -> Option<DhcpReplyInfo> {
    let msg = crate::ha::parse_dhcpv4(frame)?;
    if msg.op != 2 { return None; }
    let mut info = DhcpReplyInfo {
        msg_type: msg.msg_type.unwrap_or(0),
        xid: msg.xid,
        client_mac: msg.client_mac,
        offered_ip: (msg.yiaddr != [0, 0, 0, 0]).then(|| Ipv4Addr::new(msg.yiaddr[0], msg.yiaddr[1], msg.yiaddr[2], msg.yiaddr[3])),
        ..Default::default()
    };
    let ip = frame.get(crate::wire::ETH_HDR_LEN..)?;
    if ip.len() < crate::wire::IPV4_MIN_HDR_LEN
        || ip[0] >> 4 != crate::wire::IPV4_VERSION
        || ip[crate::wire::IPV4_PROTO_OFFSET] != crate::wire::IPPROTO_UDP
    {
        return None;
    }
    let ihl = crate::wire::ipv4_ihl(ip[0]);
    if ihl < crate::wire::IPV4_MIN_HDR_LEN {
        return None;
    }
    let bootp = frame.get(crate::wire::ETH_HDR_LEN + ihl + crate::wire::UDP_HDR_LEN..)?;
    if bootp.len() < 240 { return None; }
    let mut off = 240usize;
    while off < bootp.len() {
        let code = bootp[off];
        if code == 255 { break; }
        if code == 0 { off += 1; continue; }
        if off + 2 > bootp.len() { break; }
        let len = bootp[off + 1] as usize;
        if off + 2 + len > bootp.len() { break; }
        let val = &bootp[off + 2..off + 2 + len];
        match code {
            54 if len == 4 => info.server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
            6 if len % 4 == 0 => {
                for c in val.chunks_exact(4) {
                    info.dns_servers.push(Ipv4Addr::new(c[0], c[1], c[2], c[3]));
                }
            }
            15 => info.domain_name = Some(String::from_utf8_lossy(val).trim_matches('\0').to_string()),
            51 if len == 4 => info.lease_s = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])),
            _ => {}
        }
        off += 2 + len;
    }
    Some(info)
}

/// Build an Ethernet/IPv4/UDP DHCPDISCOVER frame for an operational probe
/// (RFC 2131 §4.1 BOOTREQUEST, RFC 2132 §2 option format/53/55/12).
#[must_use] pub fn build_dhcp_discover(mac: [u8; 6], xid: u32, hostname: &str) -> Vec<u8> {
    let mut dhcp = vec![0u8; 240];
    dhcp[0] = 1; // BOOTREQUEST
    dhcp[1] = 1; // Ethernet
    dhcp[2] = 6; // hlen
    dhcp[4..8].copy_from_slice(&xid.to_be_bytes());
    dhcp[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    dhcp[28..34].copy_from_slice(&mac);
    dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    dhcp.extend_from_slice(&[53, 1, 1]); // DISCOVER
    dhcp.extend_from_slice(&[55, 5, 1, 3, 6, 15, 51]); // parameter request list
    if !hostname.is_empty() && hostname.len() <= 63 {
        dhcp.push(12);
        dhcp.push(hostname.len() as u8);
        dhcp.extend_from_slice(hostname.as_bytes());
    }
    dhcp.push(255);
    while dhcp.len() < 300 { dhcp.push(0); }
    let udp_len = (8 + dhcp.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut f = Vec::with_capacity(14 + ip_len as usize);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let ip_start = f.len();
    f.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
    f[ip_start + 2..ip_start + 4].copy_from_slice(&ip_len.to_be_bytes());
    let csum = crate::wire::ipv4_header_checksum(&f[ip_start..ip_start + 20]);
    f[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&68u16.to_be_bytes());
    f.extend_from_slice(&67u16.to_be_bytes());
    f.extend_from_slice(&udp_len.to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&dhcp);
    f
}

/// Encode a DNS QNAME label sequence (RFC 1035 §3.1/§4.1.2; max label 63).
fn encode_dns_name(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if name.is_empty() || name == "." {
        out.push(0);
        return Some(out);
    }
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 { return None; }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(out)
}

/// Build a DNS query (RFC 1035 §4.1.1/§4.1.2): RD flag, QDCOUNT=1, QTYPE/QCLASS IN.
#[must_use] pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let qname = encode_dns_name(name)?;
    let mut out = Vec::with_capacity(12 + qname.len() + 4);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0u8; 6]);
    out.extend_from_slice(&qname);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(out)
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut hops = 0;
    while off < buf.len() {
        let len = buf[off];
        if len == 0 { return Some(off + 1); }
        if len & 0xc0 == 0xc0 {
            if off + 2 > buf.len() { return None; }
            return Some(off + 2);
        }
        if len & 0xc0 != 0 { return None; }
        off += 1 + len as usize;
        hops += 1;
        if hops > 128 { return None; }
    }
    None
}

/// Parse a DNS response (RFC 1035 §4.1.1/§4.1.3/§4.1.4): matching id,
/// response bit, NOERROR/NXDOMAIN, skip questions, collect A(1)/AAAA(28) IN.
#[must_use] pub fn parse_dns_response(buf: &[u8], want_id: u16) -> Option<Vec<IpAddr>> {
    if buf.len() < 12 { return None; }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != want_id { return None; }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 { return None; }
    let rcode = flags & 0x000f;
    if rcode != 0 && rcode != 3 { return None; } /* NOERROR or NXDOMAIN */
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(buf, off)?;
        if off + 4 > buf.len() { return None; }
        off += 4;
    }
    let mut addrs = Vec::new();
    for _ in 0..an {
        off = skip_dns_name(buf, off)?;
        if off + 10 > buf.len() { return None; }
        let typ = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let class = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() { return None; }
        if class == 1 {
            if typ == 1 && rdlen == 4 {
                addrs.push(IpAddr::V4(Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3])));
            } else if typ == 28 && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&buf[off..off + 16]);
                addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(b)));
            }
        }
        off += rdlen;
    }
    Some(addrs)
}

/// Merge one probe result into `vlan:<vid>` field `probe`. Keeps the latest
/// dhcp/dns/internet sub-result plus timestamp/source so the UI/API can see
/// which path ran the check.
pub fn record_vlan_probe(
    store: &StateStore,
    vlan: u16,
    probe: &str,
    source: &str,
    ok: bool,
    latency_ms: Option<u64>,
    detail: Option<&str>,
    extra: impl std::borrow::Borrow<serde_json::Value>,
) {
        let extra = extra.borrow();
    let now = now_ms();
    let key = StateKey::UserField { client: format!("vlan:{vlan}"), field: "probe".into() };
    let mut obj = store
        .get(&key, now)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    if probe == "dhcp" {
        obj.remove("dns");
    }
    let mut res = serde_json::Map::new();
    res.insert("ok".into(), serde_json::json!(ok));
    res.insert("at_ms".into(), serde_json::json!(now));
    res.insert("source".into(), serde_json::json!(source));
    if let Some(l) = latency_ms { res.insert("latency_ms".into(), serde_json::json!(l)); }
    if let Some(d) = detail { res.insert("detail".into(), serde_json::json!(d)); }
    if let Some(extra_obj) = extra.as_object() {
        for (k, v) in extra_obj { res.insert(k.clone(), v.clone()); }
    }
    obj.insert(probe.to_string(), serde_json::Value::Object(res));
    obj.insert("at_ms".into(), serde_json::json!(now));
    obj.insert("source".into(), serde_json::json!(source));
    store.set_local(key, serde_json::Value::Object(obj), Some(now + PROBE_TTL_MS));
}

/// Site-configured probe domain, if any.
pub fn probe_domain(store: &StateStore, at: u64) -> Option<String> {
    for u in store.snapshot(at) {
        if let StateKey::UserField { client, field } = &u.key {
            if client.starts_with("site:") && field == "probe_domain" {
                if let Some(s) = u.value.as_str() {
                    if !s.is_empty() { return Some(s.to_string()); }
                }
            }
        }
    }
    None
}

/// Configured probe VLANs for this AP's local-breakout profiles.
pub fn local_breakout_vlans_for_ap(store: &StateStore, ap_cn: &str, at: u64) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for (field, value) in store.ap_user_fields(ap_cn, "profile:", at) {
        if !field.starts_with("profile:") { continue; }
        if value.get("tunnel_mode").and_then(|v| v.as_str()) != Some("local-breakout") { continue; }
        if let Some(v) = value.get("vlan").and_then(serde_json::Value::as_u64).and_then(|v| u16::try_from(v).ok()) {
            out.push(v);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct SwitchRow {
    pub id: String,
    pub name: Option<String>,
    pub mgmt_ip: Option<String>,
    pub aps: Vec<String>,
    pub down_aps: Vec<String>,
    pub status: String,
    pub last_seen_ms: Option<u64>,
}

/// Group APs by LLDP-reported switch and flag a switch when every AP on it
/// has missed its heartbeat. AP heartbeat (`last_contact`) is refreshed on
/// every agent API request, so a dead switch/PoE domain shows all its APs
/// going down together.
pub fn switch_rows(store: &StateStore, at: u64) -> Vec<SwitchRow> {
    struct Agg {
        name: Option<String>,
        mgmt_ip: Option<String>,
        aps: Vec<String>,
        down: Vec<String>,
        last: Option<u64>,
    }
    let snap = store.snapshot(at);
    let mut ap_switch: HashMap<String, (String, Option<String>, Option<String>)> = HashMap::new();
    let mut last_contact: HashMap<String, u64> = HashMap::new();
    for u in &snap {
        let StateKey::UserField { client, field } = &u.key else { continue };
        let Some(ap) = client.strip_prefix("ap:") else { continue };
        if field == "switch" {
            if let Some(id) = u.value.get("id").and_then(|v| v.as_str()) {
                ap_switch.insert(
                    ap.to_string(),
                    (
                        id.to_string(),
                        u.value.get("name").and_then(|v| v.as_str()).map(String::from),
                        u.value.get("mgmt_ip").and_then(|v| v.as_str()).map(String::from),
                    ),
                );
            }
        } else if field == "last_contact" {
            if let Some(t) = u.value.as_u64() { last_contact.insert(ap.to_string(), t); }
        }
    }
    let mut by_switch: BTreeMap<String, Agg> = BTreeMap::new();
    for (ap, (id, name, mgmt_ip)) in ap_switch {
        let e = by_switch.entry(id).or_insert_with(|| Agg {
            name: name.clone(), mgmt_ip: mgmt_ip.clone(), aps: Vec::new(), down: Vec::new(), last: None,
        });
        if e.name.is_none() { e.name = name; }
        if e.mgmt_ip.is_none() { e.mgmt_ip = mgmt_ip; }
        e.aps.push(ap.clone());
        if let Some(t) = last_contact.get(&ap).copied() {
            e.last = Some(e.last.map_or(t, |x| x.max(t)));
            if at.saturating_sub(t) > AP_DOWN_MS { e.down.push(ap); }
        } else {
            e.down.push(ap);
        }
    }
    by_switch
        .into_iter()
        .map(|(id, mut a)| {
            a.aps.sort();
            a.down.sort();
            let status = if a.aps.is_empty() || a.down.is_empty() {
                "up"
            } else if a.down.len() == a.aps.len() {
                "down"
            } else {
                "warning"
            };
            SwitchRow {
                id,
                name: a.name,
                mgmt_ip: a.mgmt_ip,
                aps: a.aps,
                down_aps: a.down,
                status: status.to_string(),
                last_seen_ms: a.last,
            }
        })
        .collect()
}

#[derive(Debug, serde::Deserialize)]
struct LinkReport {
    #[serde(default)]
    iface: Option<String>,
    #[serde(default)]
    carrier: Option<bool>,
    #[serde(default)]
    speed_mbps: Option<u32>,
    #[serde(default)]
    mtu: Option<u32>,
}

#[derive(Debug, serde::Deserialize)]
struct AgentProbe {
    vlan: u16,
    probe: String,
    ok: bool,
    #[serde(default)]
    latency_ms: Option<u64>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    offered_ip: Option<String>,
    #[serde(default)]
    dns_servers: Vec<String>,
    #[serde(default)]
    resolved_ip: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct AgentOpsReport {
    #[serde(default)]
    lldp_frame: Option<String>,
    #[serde(default)]
    link: Option<LinkReport>,
    #[serde(default)]
    mtu_path: Option<u32>,
    #[serde(default)]
    mtu_expected: Option<u32>,
    #[serde(default)]
    probes: Vec<AgentProbe>,
}

/// Handle `POST /v1/agent/ops`: parse LLDP, store link/PoE/MTU, and record
/// AP local-breakout probe results.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn handle_agent_ops(store: &StateStore, ap_cn: &str, body: &[u8]) -> Result<(), String> {
    let req: AgentOpsReport = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    apply_agent_ops(store, ap_cn, req);
    Ok(())
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn handle_agent_ops_pb(
    store: &StateStore,
    ap_cn: &str,
    req: &crate::agent_bus_pb::OpsReport,
) -> Result<(), String> {
    let lldp_frame = if req.lldp_frame.is_empty() {
        None
    } else {
        Some(crate::dp_protocol::hex_encode(&req.lldp_frame))
    };
    let link = req.link.as_ref().map(|l| LinkReport {
        iface: (!l.iface.is_empty()).then(|| l.iface.clone()),
        carrier: Some(l.carrier),
        speed_mbps: Some(l.speed_mbps),
        mtu: Some(l.mtu),
    });
    let probes = req
        .probes
        .iter()
        .map(|p| AgentProbe {
            vlan: p.vlan.min(u32::from(u16::MAX)) as u16,
            probe: p.probe.clone(),
            ok: p.ok,
            latency_ms: p.latency_ms,
            detail: (!p.detail.is_empty()).then(|| p.detail.clone()),
            offered_ip: (!p.offered_ip.is_empty()).then(|| p.offered_ip.clone()),
            dns_servers: p.dns_servers.clone(),
            resolved_ip: (!p.resolved_ip.is_empty()).then(|| p.resolved_ip.clone()),
        })
        .collect();
    apply_agent_ops(
        store,
        ap_cn,
        AgentOpsReport {
            lldp_frame,
            link,
            mtu_path: req.mtu_path,
            mtu_expected: req.mtu_expected,
            probes,
        },
    );
    Ok(())
}

fn apply_agent_ops(store: &StateStore, ap_cn: &str, req: AgentOpsReport) {
    let now = now_ms();
    if let Some(hex) = req.lldp_frame.as_deref() {
        if let Some(raw) = hex_decode(hex) {
            if let Some(neigh) = parse_lldp_frame(&raw) {
                let ap_key = StateKey::UserField { client: format!("ap:{ap_cn}"), field: "lldp".into() };
                let val = serde_json::to_value(&neigh).unwrap_or_default();
                store.set_local(ap_key, val, Some(now + 300_000));
                if let Some(id) = neigh
                    .chassis_id
                    .clone()
                    .or_else(|| neigh.mgmt_ip.clone())
                    .or_else(|| neigh.system_name.clone())
                {
                    store.set_local(
                        StateKey::UserField { client: format!("ap:{ap_cn}"), field: "switch".into() },
                        serde_json::json!({
                            "id": id,
                            "name": neigh.system_name,
                            "mgmt_ip": neigh.mgmt_ip,
                            "port_id": neigh.port_id,
                            "at_ms": now,
                        }),
                        Some(now + crate::DAY_MS),
                    );
                }
            }
        }
    }
    if let Some(link) = req.link {
        store.set_local(
            StateKey::UserField { client: format!("ap:{ap_cn}"), field: "link".into() },
            serde_json::json!({
                "at_ms": now,
                "iface": link.iface,
                "carrier": link.carrier,
                "speed_mbps": link.speed_mbps,
                "mtu": link.mtu,
            }),
            Some(now + 300_000),
        );
    }
    if let Some(path) = req.mtu_path {
        let expected = req.mtu_expected.filter(|v| *v > 0);
        let degraded = path <= crate::ETH_MTU || expected.is_some_and(|e| path < e);
        store.set_local(
            StateKey::UserField { client: format!("ap:{ap_cn}"), field: "mtu_probe".into() },
            serde_json::json!({
                "at_ms": now,
                "path_mtu": path,
                "expected_mtu": expected,
                "degraded": degraded,
            }),
            Some(now + 3_600_000),
        );
        if degraded {
            eprintln!("mtu: {ap_cn} path to controller is {path} (expected {expected:?}) — degraded");
        }
    }
    for p in req.probes {
        let mut extra = serde_json::Map::new();
        if let Some(ip) = p.offered_ip { extra.insert("offered_ip".into(), serde_json::json!(ip)); }
        if !p.dns_servers.is_empty() { extra.insert("dns_servers".into(), serde_json::json!(p.dns_servers)); }
        if let Some(ip) = p.resolved_ip { extra.insert("resolved_ip".into(), serde_json::json!(ip)); }
        record_vlan_probe(
            store,
            p.vlan,
            &p.probe,
            &format!("ap:{ap_cn}"),
            p.ok,
            p.latency_ms,
            p.detail.as_deref(),
            serde_json::Value::Object(extra),
        );
    }
}

#[repr(C)]
struct ProbeSockFilter { code: u16, jt: u8, jf: u8, k: u32 }
#[repr(C)]
struct ProbeSockFprog { len: u16, filter: *const ProbeSockFilter }

const BPF_LD_H_ABS: u16 = 0x28;
const BPF_LD_B_ABS: u16 = 0x30;
const BPF_LD_H_IND: u16 = 0x48;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_ALU_LSH_K: u16 = 0x64;
const BPF_MISC_TAX: u16 = 0x07;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const BPF_ACCEPT_SNAPLEN: u32 = 0xffff;
const ETHERTYPE_IPV4: u32 = 0x0800;
const ETHERTYPE_OFFSET: u32 = 12;
const IP_PROTO_OFFSET: u32 = 23;
const IP_IHL_OFFSET: u32 = 14;
const UDP_DPORT_FROM_IHL: u32 = 16;
const IPPROTO_UDP: u32 = 17;
const IHL_MASK: u32 = 0x0f;
const IHL_TO_BYTES_SHIFT: u32 = 2;
const DHCP_CLIENT_PORT: u32 = 68;

/// Kernel-side cBPF filter for the VLAN DHCP probe (RFC 791 §3.1 IPv4,
/// RFC 768 UDP, RFC 2131 §4.1 DHCP): only IPv4 UDP replies to
/// port 68. The probe socket uses `ETH_P_ALL` because Linux delivers locally
/// transmitted frames only to `ETH_P_ALL` packet sockets; the filter keeps
/// the probe from waking on unrelated traffic.
fn build_probe_bpf() -> [ProbeSockFilter; 12] {
    [
        ProbeSockFilter { code: BPF_LD_H_ABS, jt: 0, jf: 0, k: ETHERTYPE_OFFSET },
        ProbeSockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 9, k: ETHERTYPE_IPV4 },
        ProbeSockFilter { code: BPF_LD_B_ABS, jt: 0, jf: 0, k: IP_PROTO_OFFSET },
        ProbeSockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 7, k: IPPROTO_UDP },
        ProbeSockFilter { code: BPF_LD_B_ABS, jt: 0, jf: 0, k: IP_IHL_OFFSET },
        ProbeSockFilter { code: BPF_ALU_AND_K, jt: 0, jf: 0, k: IHL_MASK },
        ProbeSockFilter { code: BPF_ALU_LSH_K, jt: 0, jf: 0, k: IHL_TO_BYTES_SHIFT },
        ProbeSockFilter { code: BPF_MISC_TAX, jt: 0, jf: 0, k: 0 },
        ProbeSockFilter { code: BPF_LD_H_IND, jt: 0, jf: 0, k: UDP_DPORT_FROM_IHL },
        ProbeSockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 1, k: DHCP_CLIENT_PORT },
        ProbeSockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: BPF_ACCEPT_SNAPLEN },
        ProbeSockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: 0 },
    ]
}

fn attach_bpf(fd: i32) -> Result<(), String> {
    let code = build_probe_bpf();
    let prog = ProbeSockFprog { len: code.len() as u16, filter: code.as_ptr() };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const prog).cast::<libc::c_void>(),
            std::mem::size_of::<ProbeSockFprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(format!("attach BPF filter: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn dhcp_probe_iface(iface: &str, mac: [u8; 6], xid: u32, timeout_ms: u64) -> Result<DhcpReplyInfo, String> {
    let cif = std::ffi::CString::new(iface).map_err(|_| "bad iface".to_string())?;
    let ifindex = unsafe { libc::if_nametoindex(cif.as_ptr()) };
    if ifindex == 0 { return Err(format!("no such interface {iface}")); }
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            i32::from((libc::ETH_P_ALL as u16).to_be()),
        )
    };
    if fd < 0 { return Err(format!("socket: {}", std::io::Error::last_os_error())); }
    if let Err(e) = attach_bpf(fd) {
        unsafe { libc::close(fd); }
        return Err(e);
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    sll.sll_ifindex = ifindex as i32;
    if unsafe { libc::bind(fd, (&raw const sll).cast::<libc::sockaddr>(), std::mem::size_of::<libc::sockaddr_ll>() as u32) } < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd); }
        return Err(format!("bind: {e}"));
    }
    let frame = build_dhcp_discover(mac, xid, "");
    let mut tx = sll;
    tx.sll_halen = 6;
    tx.sll_addr[..6].copy_from_slice(&[0xff; 6]);
    let sent = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr().cast::<libc::c_void>(),
            frame.len(),
            0,
            (&raw const tx).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        )
    };
    if sent < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd); }
        return Err(format!("send: {e}"));
    }
    let start = Instant::now();
    let mut buf = vec![0u8; 2048];
    loop {
        let elapsed = start.elapsed().as_millis() as u64;
        if elapsed >= timeout_ms {
            unsafe { libc::close(fd); }
            return Err("dhcp timeout".into());
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let wait = (timeout_ms - elapsed).min(200) as i32;
        let rc = unsafe { libc::poll(&mut pfd, 1, wait) };
        if rc <= 0 { continue; }
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n <= 0 { continue; }
        if let Some(info) = parse_dhcp_reply(&buf[..n as usize]) {
            if info.xid == xid && info.client_mac == mac && matches!(info.msg_type, 2 | 5 | 6) {
                unsafe { libc::close(fd); }
                return Ok(info);
            }
        }
    }
}

fn dns_probe(server: Ipv4Addr, name: &str, qtype: u16, timeout_ms: u64) -> Result<(Vec<IpAddr>, u64), String> {
    let id = (now_ms() as u16) ^ ((std::process::id() as u16) << 4);
    let query = build_dns_query(id, name, qtype).ok_or("bad dns name")?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms))).map_err(|e| e.to_string())?;
    let start = Instant::now();
    sock.send_to(&query, SocketAddr::new(IpAddr::V4(server), 53)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    let addrs = parse_dns_response(&buf[..n], id).ok_or("bad dns response")?;
    Ok((addrs, start.elapsed().as_millis() as u64))
}

/// Run one DHCP + DNS probe against a controller-routed VLAN interface.
pub fn probe_vlan_interface(store: &StateStore, vlan: u16, iface: &str, domain: Option<&str>) {
    let mac = [0x02, 0x57, 0x49, 0x46, (vlan >> 8) as u8, vlan as u8];
    let xid = (now_ms() as u32) ^ (u32::from(vlan) << 16) ^ std::process::id();
    let start = Instant::now();
    match dhcp_probe_iface(iface, mac, xid, DHCP_PROBE_TIMEOUT_MS) {
        Ok(info) if info.msg_type == 6 => {
            record_vlan_probe(store, vlan, "dhcp", "controller", false, Some(start.elapsed().as_millis() as u64), Some("dhcp nak"), serde_json::Value::Null);
        }
        Ok(info) if info.msg_type == 2 || info.msg_type == 5 => {
            let latency = start.elapsed().as_millis() as u64;
            let mut extra = serde_json::Map::new();
            if let Some(ip) = info.offered_ip { extra.insert("offered_ip".into(), serde_json::json!(ip.to_string())); }
            if let Some(sid) = info.server_id { extra.insert("server_id".into(), serde_json::json!(sid.to_string())); }
            if !info.dns_servers.is_empty() {
                extra.insert("dns_servers".into(), serde_json::json!(info.dns_servers.iter().map(std::string::ToString::to_string).collect::<Vec<_>>()));
            }
            if let Some(lease) = info.lease_s { extra.insert("lease_s".into(), serde_json::json!(lease)); }
            record_vlan_probe(store, vlan, "dhcp", "controller", true, Some(latency), Some("dhcp offer received"), serde_json::Value::Object(extra));
            let Some(dns) = info.dns_servers.first().copied() else {
                record_vlan_probe(store, vlan, "dns", "controller", false, None, Some("no dns server in dhcp offer"), serde_json::Value::Null);
                return;
            };
            let (qname, qtype, label) = if let Some(d) = domain.filter(|d| !d.is_empty()) {
                (d.to_string(), 1u16, "configured probe domain")
            } else if let Some(d) = info.domain_name.as_deref().filter(|d| !d.is_empty()) {
                (d.to_string(), 1u16, "dhcp domain")
            } else if let Some(sid) = info.server_id {
                let o = sid.octets();
                (format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]), 12u16, "dhcp server ptr")
            } else {
                (String::new(), 2u16, "root ns")
            };
            match dns_probe(dns, &qname, qtype, 2000) {
                Ok((addrs, ms)) => {
                    let ok = qtype != 1 || !addrs.is_empty();
                    let mut ex = serde_json::Map::new();
                    ex.insert("server".into(), serde_json::json!(dns.to_string()));
                    if !addrs.is_empty() {
                        ex.insert("resolved".into(), serde_json::json!(addrs.iter().map(std::string::ToString::to_string).collect::<Vec<_>>()));
                    }
                    record_vlan_probe(store, vlan, "dns", "controller", ok, Some(ms), Some(label), serde_json::Value::Object(ex));
                }
                Err(e) => {
                    record_vlan_probe(store, vlan, "dns", "controller", false, None, Some(&format!("{label}: {e}")), serde_json::Value::Null);
                }
            }
        }
        Ok(_) => {
            record_vlan_probe(store, vlan, "dhcp", "controller", false, Some(start.elapsed().as_millis() as u64), Some("unexpected dhcp reply"), serde_json::Value::Null);
        }
        Err(e) => {
            record_vlan_probe(store, vlan, "dhcp", "controller", false, Some(start.elapsed().as_millis() as u64), Some(&e), serde_json::Value::Null);
        }
    }
}

fn internet_check(store: &StateStore, domain: &str) {
    let start = Instant::now();
    let now = now_ms();
    let key = StateKey::UserField { client: "ha".into(), field: "internet_probe".into() };
    let result = (|| -> Result<IpAddr, String> {
        let addrs: Vec<SocketAddr> = (domain, 443).to_socket_addrs().map_err(|e| e.to_string())?.collect();
        let first = addrs.first().copied().ok_or("no address")?;
        TcpStream::connect_timeout(&first, Duration::from_millis(HTTPS_PROBE_CONNECT_MS)).map_err(|e| e.to_string())?;
        Ok(first.ip())
    })();
    match result {
        Ok(ip) => {
            store.set_local(
                key,
                serde_json::json!({
                    "ok": true,
                    "at_ms": now,
                    "domain": domain,
                    "resolved_ip": ip.to_string(),
                    "latency_ms": start.elapsed().as_millis() as u64,
                }),
                Some(now + PROBE_TTL_MS),
            );
        }
        Err(e) => {
            store.set_local(
                key,
                serde_json::json!({"ok": false, "at_ms": now, "domain": domain, "detail": e}),
                Some(now + PROBE_TTL_MS),
            );
            eprintln!("internet probe {domain} failed: {e}");
        }
    }
}

/// Periodic controller-side operational probes for controller-routed VLANs.
pub fn spawn(store: std::sync::Arc<StateStore>) {
    let _ = std::thread::Builder::new()
        .name("ops-probe".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(OPS_PROBE_INITIAL_DELAY_S));
            loop {
                let now = now_ms();
                let domain = probe_domain(&store, now);
                let mut vlans: Vec<(u16, String)> = Vec::new();
                for u in store.snapshot(now) {
                    if let StateKey::UserField { client, field } = &u.key {
                        if let Some(vid) = client.strip_prefix("vlan:") {
                            if field == "config" {
                                let mode = u.value.get("tunnel_mode").and_then(|v| v.as_str()).unwrap_or("");
                                if mode != "local-breakout" {
                                    if let Ok(v) = vid.parse::<u16>() { vlans.push((v, mode.to_string())); }
                                }
                            }
                        }
                    }
                }
                vlans.sort_by_key(|(v, _)| *v);
                for (vlan, _) in vlans {
                    let iface = format!("br100.{vlan}");
                    if std::path::Path::new(&format!("/sys/class/net/{iface}")).exists() {
                        probe_vlan_interface(&store, vlan, &iface, domain.as_deref());
                    }
                }
                if let Some(d) = domain.as_deref() {
                    internet_check(&store, d);
                }
                std::thread::sleep(Duration::from_secs(OPS_PROBE_INTERVAL_S));
            }
        });
}

/// Operational state for `/v1/state/ops`.
pub fn ops_state_json(store: &StateStore, at: u64) -> serde_json::Value {
    let mut vlans = Vec::new();
    let mut aps = Vec::new();
    let mut internet = serde_json::Value::Null;
    for u in store.snapshot(at) {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(vid) = client.strip_prefix("vlan:") {
                if field == "probe" {
                    vlans.push(serde_json::json!({"vlan": vid, "probe": u.value}));
                }
            } else if client == "ha" && field == "internet_probe" {
                internet = u.value.clone();
            } else if let Some(ap) = client.strip_prefix("ap:") {
                if matches!(field.as_str(), "lldp" | "switch" | "link" | "mtu_probe") {
                    aps.push(serde_json::json!({"ap": ap, "field": field, "value": u.value}));
                }
            }
        }
    }
    serde_json::json!({
        "vlans": vlans,
        "switches": switch_rows(store, at),
        "aps": aps,
        "internet": internet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lldp_parses_switch_identity_and_poe() {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&0x88ccu16.to_be_bytes());
        let tlv = |typ: u8, val: &[u8], out: &mut Vec<u8>| {
            let hdr = (u16::from(typ) << 9) | (val.len() as u16 & 0x1ff);
            out.extend_from_slice(&hdr.to_be_bytes());
            out.extend_from_slice(val);
        };
        tlv(1, &[4, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], &mut f);
        tlv(2, &[5, b'g', b'i', b'0', b'/', b'1'], &mut f);
        tlv(3, &120u16.to_be_bytes(), &mut f);
        tlv(5, b"core-sw-1", &mut f);
        tlv(8, &[5, 1, 192, 0, 2, 1], &mut f);
        tlv(127, &[0x00, 0x12, 0x0f, 2, 0, 0, 4], &mut f);
        tlv(127, &[0x00, 0x12, 0xbb, 4, 0, 1, 0, 1, 0, 2, 0x01, 0x00], &mut f);
        tlv(0, &[], &mut f);
        let n = parse_lldp_frame(&f).unwrap();
        assert_eq!(n.chassis_id.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(n.port_id.as_deref(), Some("gi0/1"));
        assert_eq!(n.system_name.as_deref(), Some("core-sw-1"));
        assert_eq!(n.mgmt_ip.as_deref(), Some("192.0.2.1"));
        assert_eq!(n.ttl_s, Some(120));
        assert_eq!(n.poe_class, Some(4));
        assert_eq!(n.poe_power_mw, Some(25600));
    }

    #[test]
    fn dhcp_probe_builder_and_reply_parser() {
        let mac = [0x02, 0x57, 0x49, 0x46, 0, 5];
        let xid = 0x1234_5678;
        let req = build_dhcp_discover(mac, xid, "");
        let parsed = crate::ha::parse_dhcpv4(&req).unwrap();
        assert_eq!(parsed.op, 1);
        assert_eq!(parsed.msg_type, Some(1));
        assert_eq!(parsed.xid, xid);
        // Build a synthetic OFFER with server-id and DNS option.
        let mut rep = req.clone();
        rep[0..6].copy_from_slice(&[0xff; 6]);
        rep[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xfe]);
        let ip_off = 14;
        let ihl = (rep[ip_off] & 0x0f) as usize * 4;
        rep[ip_off + 12..ip_off + 16].copy_from_slice(&[10, 0, 100, 1]);
        rep[ip_off + 16..ip_off + 20].copy_from_slice(&[255, 255, 255, 255]);
        let udp = ip_off + ihl;
        rep[udp..udp + 2].copy_from_slice(&67u16.to_be_bytes());
        rep[udp + 2..udp + 4].copy_from_slice(&68u16.to_be_bytes());
        let bootp = udp + 8;
        rep[bootp] = 2;
        rep[bootp + 16..bootp + 20].copy_from_slice(&[10, 0, 100, 50]);
        let opt = bootp + 240;
        rep[opt] = 53; rep[opt + 1] = 1; rep[opt + 2] = 2;
        rep[opt + 3] = 54; rep[opt + 4] = 4;
        rep[opt + 5..opt + 9].copy_from_slice(&[10, 0, 100, 1]);
        rep[opt + 9] = 6; rep[opt + 10] = 4;
        rep[opt + 11..opt + 15].copy_from_slice(&[10, 0, 100, 2]);
        rep[opt + 15] = 255;
        let info = parse_dhcp_reply(&rep).unwrap();
        assert_eq!(info.msg_type, 2);
        assert_eq!(info.xid, xid);
        assert_eq!(info.offered_ip, Some(Ipv4Addr::new(10, 0, 100, 50)));
        assert_eq!(info.server_id, Some(Ipv4Addr::new(10, 0, 100, 1)));
        assert_eq!(info.dns_servers, vec![Ipv4Addr::new(10, 0, 100, 2)]);

        // Probe filter accepts server replies (UDP dport 68) only.
        let code = build_probe_bpf();
        assert_eq!(eval_probe_bpf(&code, &rep), 0xffff);
        assert_eq!(eval_probe_bpf(&code, &req), 0, "client request dport 67");
        let mut bad_proto = rep.clone();
        bad_proto[14 + 9] = 6;
        assert_eq!(eval_probe_bpf(&code, &bad_proto), 0);
        let mut bad_ether = rep.clone();
        bad_ether[12] = 0x86; bad_ether[13] = 0xdd;
        assert_eq!(eval_probe_bpf(&code, &bad_ether), 0);
    }

    fn eval_probe_bpf(code: &[ProbeSockFilter], frame: &[u8]) -> u32 {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        while pc < code.len() {
            let i = &code[pc];
            match i.code {
                BPF_LD_H_ABS => {
                    a = if i.k as usize + 2 <= frame.len() {
                        u32::from(u16::from_be_bytes([frame[i.k as usize], frame[i.k as usize + 1]]))
                    } else { 0 };
                    pc += 1;
                }
                BPF_LD_B_ABS => {
                    a = u32::from(frame.get(i.k as usize).copied().unwrap_or(0));
                    pc += 1;
                }
                BPF_LD_H_IND => {
                    let off = x as usize + i.k as usize;
                    a = if off + 2 <= frame.len() {
                        u32::from(u16::from_be_bytes([frame[off], frame[off + 1]]))
                    } else { 0 };
                    pc += 1;
                }
                BPF_ALU_AND_K => { a &= i.k; pc += 1; }
                BPF_ALU_LSH_K => { a <<= i.k; pc += 1; }
                BPF_MISC_TAX => { x = a; pc += 1; }
                BPF_JMP_JEQ_K => pc += 1 + if a == i.k { i.jt as usize } else { i.jf as usize },
                BPF_RET_K => return i.k,
                _ => return 0,
            }
        }
        0
    }

    #[test]
    fn dns_query_and_response_parser() {
        let q = build_dns_query(0x4242, "host.test", 1).unwrap();
        assert_eq!(&q[0..2], &[0x42, 0x42]);
        let mut resp = vec![0x42, 0x42, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        resp.extend_from_slice(&q[12..]);
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
        let addrs = parse_dns_response(&resp, 0x4242).unwrap();
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]);
        // NXDOMAIN is a valid DNS response (e.g. PTR for a gateway without PTR).
        let mut nx = vec![0x42, 0x42, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
        nx.extend_from_slice(&q[12..]);
        assert_eq!(parse_dns_response(&nx, 0x4242), Some(Vec::new()));
        // Server failure is not a valid probe response.
        let mut servfail = nx.clone();
        servfail[3] = 0x82;
        assert!(parse_dns_response(&servfail, 0x4242).is_none());
    }

    #[test]
    fn failed_dhcp_probe_clears_stale_dns_result() {
        let s = StateStore::new("ops");
        let now = now_ms();
        record_vlan_probe(&s, 101, "dns", "controller", false, None,
            Some("dhcp server ptr: bad dns response"), serde_json::Value::Null);
        assert!(s.get(&StateKey::UserField {
            client: "vlan:101".into(), field: "probe".into(),
        }, now).unwrap().get("dns").is_some());
        record_vlan_probe(&s, 101, "dhcp", "controller", false, Some(3000),
            Some("dhcp timeout"), serde_json::Value::Null);
        let probe = s.get(&StateKey::UserField {
            client: "vlan:101".into(), field: "probe".into(),
        }, now).unwrap();
        assert!(probe.get("dns").is_none(), "stale DNS result must be cleared: {probe}");
        assert_eq!(probe["dhcp"]["ok"], false);
    }

    #[test]
    fn ap_contact_freshness_requires_a_recent_heartbeat() {
        let now = 1_000_000u64;
        assert!(ap_contact_fresh(Some(now), now));
        assert!(ap_contact_fresh(Some(now - AP_DOWN_MS), now));
        assert!(!ap_contact_fresh(Some(now - AP_DOWN_MS - 1), now));
        assert!(!ap_contact_fresh(None, now));
    }

    #[test]
    fn switch_rows_group_and_flag_entire_switch_down() {
        let s = StateStore::new("ops");
        let now = now_ms();
        for (ap, sw, contact) in [
            ("ap1", "sw1", Some(now - 10_000)),
            ("ap2", "sw1", Some(now - 200_000)),
            ("ap3", "sw2", Some(now - 10_000)),
        ] {
            s.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "switch".into() },
                serde_json::json!({"id": sw, "name": "core", "mgmt_ip": "192.0.2.1"}),
                None,
            );
            if let Some(c) = contact {
                s.set_local(
                    StateKey::UserField { client: format!("ap:{ap}"), field: "last_contact".into() },
                    serde_json::json!(c),
                    None,
                );
            }
        }
        let rows = switch_rows(&s, now);
        let sw1 = rows.iter().find(|r| r.id == "sw1").unwrap();
        assert_eq!(sw1.status, "warning");
        assert_eq!(sw1.down_aps, vec!["ap2"]);
        // When all APs on sw1 are stale, the whole switch is flagged down.
        s.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() },
            serde_json::json!(now - 200_000),
            None,
        );
        let rows = switch_rows(&s, now);
        assert_eq!(rows.iter().find(|r| r.id == "sw1").unwrap().status, "down");
        assert_eq!(rows.iter().find(|r| r.id == "sw2").unwrap().status, "up");
    }

    #[test]
    fn agent_ops_report_stores_lldp_link_mtu_and_probes() {
        let s = StateStore::new("ops");
        let now = now_ms();
        let mut f = Vec::new();
        f.extend_from_slice(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&0x88ccu16.to_be_bytes());
        let tlv = |typ: u8, val: &[u8], out: &mut Vec<u8>| {
            let hdr = (u16::from(typ) << 9) | (val.len() as u16 & 0x1ff);
            out.extend_from_slice(&hdr.to_be_bytes());
            out.extend_from_slice(val);
        };
        tlv(1, &[4, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], &mut f);
        tlv(2, &[5, b'g', b'i', b'0', b'/', b'1'], &mut f);
        tlv(3, &120u16.to_be_bytes(), &mut f);
        tlv(5, b"sw-core", &mut f);
        let hex: String = crate::dp_protocol::hex_encode(&f);
        let body = serde_json::json!({
            "lldp_frame": hex,
            "link": {"iface": "eth0", "carrier": true, "speed_mbps": 1000, "mtu": 1500},
            "mtu_path": 1500,
            "mtu_expected": 9000,
            "probes": [{"vlan": 5, "probe": "dhcp", "ok": true, "latency_ms": 12, "offered_ip": "10.0.0.5", "dns_servers": ["10.0.0.1"]}]
        }).to_string();
        handle_agent_ops(&s, "ap1", body.as_bytes()).unwrap();
        assert!(s.get(&StateKey::UserField { client: "ap:ap1".into(), field: "lldp".into() }, now).is_some());
        let sw = s.get(&StateKey::UserField { client: "ap:ap1".into(), field: "switch".into() }, now).unwrap();
        assert_eq!(sw["id"], "aa:bb:cc:dd:ee:ff");
        let mtu = s.get(&StateKey::UserField { client: "ap:ap1".into(), field: "mtu_probe".into() }, now).unwrap();
        assert_eq!(mtu["degraded"], true);
        let pr = s.get(&StateKey::UserField { client: "vlan:5".into(), field: "probe".into() }, now).unwrap();
        assert_eq!(pr["dhcp"]["ok"], true);
        assert_eq!(pr["source"], "ap:ap1");

        let zero = serde_json::json!({"mtu_path": 1500, "mtu_expected": 0}).to_string();
        handle_agent_ops(&s, "ap1", zero.as_bytes()).unwrap();
        let mtu = s.get(&StateKey::UserField { client: "ap:ap1".into(), field: "mtu_probe".into() }, now).unwrap();
        assert!(mtu["expected_mtu"].is_null(), "zero expected MTU must not be displayed: {mtu}");
        assert_eq!(mtu["degraded"], true);

        let omitted = serde_json::json!({"mtu_path": 1500}).to_string();
        handle_agent_ops(&s, "ap1", omitted.as_bytes()).unwrap();
        let mtu = s.get(&StateKey::UserField { client: "ap:ap1".into(), field: "mtu_probe".into() }, now).unwrap();
        assert!(mtu["expected_mtu"].is_null(), "missing expected MTU must stay unknown: {mtu}");
    }
}
