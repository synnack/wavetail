//! Passive mDNS / DNS-SD observation database and whitelist helpers.
//!
//! Frames are only parsed from traffic already observed by the controller
//! proxies. No active mDNS queries are sent.
//!
//! Protocol references: RFC 6762 (mDNS, port 5353, message format §18),
//! RFC 1035 §4.1 (DNS message/name compression and RR format), and RFC 6763
//! §4.1.2/§5/§6 (DNS-SD service instance/type, PTR/SRV/TXT records).

use crate::{now_ms, StateKey, StateStore};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

pub const MDNS_DB_TTL_MS: u64 = 60 * 60 * 1000;
const MAX_DEVICES_PER_VLAN: usize = 256;
const MAX_SERVICES_PER_DEVICE: usize = 32;
const MAX_INSTANCES_PER_SERVICE: usize = 4;
const MAX_HOSTNAMES_PER_SERVICE: usize = 4;
const MAX_TXT_PER_SERVICE: usize = 8;

static MDNS_DB_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Default, Clone)]
pub struct MdnsObservation {
    /// Every service type seen anywhere in the packet (questions + records).
    pub services: HashSet<String>,
    /// Service types with actual answer/announcement records.
    pub record_services: HashSet<String>,
    pub instances: HashMap<String, Vec<String>>,
    pub hostnames: HashMap<String, Vec<String>>,
    pub txt: HashMap<String, Vec<String>>,
}

fn push_uniq(map: &mut HashMap<String, Vec<String>>, key: &str, value: String, cap: usize) {
    if value.is_empty() || value.len() > 128 { return; }
    let e = map.entry(key.to_string()).or_default();
    if !e.iter().any(|x| x.eq_ignore_ascii_case(&value)) && e.len() < cap {
        e.push(value);
    }
}

/// Canonicalize a DNS-SD service type: `_ipp._tcp`, `_raop._udp`, etc.
/// Service naming per RFC 6763 §4.1.2 (`_service._tcp|_udp`, optional `.local`).
/// Accepts an optional `.local` suffix and normalizes to lowercase.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn canonical_service(input: &str) -> Result<String, String> {
    let mut s = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = s.strip_suffix(".local") {
        s = stripped.to_string();
    }
    let mut parts = s.split('.');
    let svc = parts.next().unwrap_or("");
    let proto = parts.next().unwrap_or("");
    if parts.next().is_some() || svc.len() < 2 || !svc.starts_with('_') {
        return Err(format!("invalid mDNS service '{input}'"));
    }
    if !svc[1..].chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("invalid mDNS service '{input}'"));
    }
    if proto != "_tcp" && proto != "_udp" {
        return Err(format!("invalid mDNS service protocol in '{input}'"));
    }
    Ok(format!("{svc}.{proto}"))
}

/// Decode a DNS name with compression pointers (RFC 1035 §4.1.4, §3.1).
fn read_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut off = start;
    let mut next = start;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        if off >= buf.len() { return None; }
        let len = buf[off];
        if len == 0 {
            if !jumped { next = off + 1; }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= buf.len() { return None; }
            let ptr = (((len & 0x3f) as usize) << 8) | buf[off + 1] as usize;
            if !jumped { next = off + 2; jumped = true; }
            off = ptr;
            jumps += 1;
            if jumps > 16 { return None; }
            continue;
        }
        if len & 0xc0 != 0 { return None; }
        let l = len as usize;
        if off + 1 + l > buf.len() { return None; }
        if !name.is_empty() { name.push('.'); }
        name.push_str(&String::from_utf8_lossy(&buf[off + 1..off + 1 + l]));
        off += 1 + l;
        if name.len() > 255 { return None; }
    }
    Some((name, next))
}

fn split_service_instance(name: &str) -> Option<(String, Option<String>)> {
    let trimmed = name.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 { return None; }
    for i in 0..labels.len().saturating_sub(1) {
        let l = labels[i];
        if l.starts_with('_') && l.len() > 1 {
            let proto = labels[i + 1].to_ascii_lowercase();
            if proto == "_tcp" || proto == "_udp" {
                let svc = format!("{}.{}", l.to_ascii_lowercase(), proto);
                let inst = if i > 0 { Some(labels[..i].join(".")) } else { None };
                return Some((svc, inst));
            }
        }
    }
    None
}

fn is_hostname(name: &str) -> bool {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    std::path::Path::new(&lower).extension().is_some_and(|e| e.eq_ignore_ascii_case("local")) && !lower.split('.').any(|l| l.starts_with('_'))
}

fn l3_offset(frame: &[u8]) -> (usize, u16) {
    let mut off = 12usize;
    for _ in 0..2 {
        if frame.len() < off + 2 {
            return (off + 2, 0);
        }
        let et = u16::from_be_bytes([frame[off], frame[off + 1]]);
        if !crate::wire::is_vlan_ethertype(et) {
            return (off + 2, et);
        }
        off += 4;
    }
    if frame.len() < off + 2 {
        (off + 2, 0)
    } else {
        (off + 2, u16::from_be_bytes([frame[off], frame[off + 1]]))
    }
}

/// Locate an mDNS UDP payload (RFC 6762 §5/§18: port 5353 over IPv4/IPv6).
fn mdns_payload(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 14 { return None; }
    let (base, et) = l3_offset(frame);
    let (udp_off, payload_off) = if et == 0x0800 {
        if frame.len() < base + 20 + 8 { return None; }
        let ihl = (frame[base] & 0x0f) as usize * 4;
        if ihl < 20 || frame[base + 9] != 17 { return None; }
        (base + ihl, base + ihl + 8)
    } else if et == 0x86dd {
        if frame.len() < base + 40 + 8 || frame[base + 6] != 17 { return None; }
        (base + 40, base + 40 + 8)
    } else {
        return None;
    };
    if frame.len() < payload_off { return None; }
    let sport = u16::from_be_bytes([frame[udp_off], frame[udp_off + 1]]);
    let dport = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
    if sport != 5353 && dport != 5353 { return None; }
    let ulen = u16::from_be_bytes([frame[udp_off + 4], frame[udp_off + 5]]) as usize;
    let end = (udp_off + ulen).min(frame.len());
    if end <= payload_off { return None; }
    Some(&frame[payload_off..end])
}

fn source_ip(frame: &[u8]) -> Option<String> {
    if frame.len() < 14 { return None; }
    let (base, et) = l3_offset(frame);
    match et {
        0x0800 if frame.len() >= base + 20 => {
            let ip = &frame[base..];
            if ip[0] >> 4 != 4 { return None; }
            Some(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).to_string())
        }
        0x86dd if frame.len() >= base + 40 => {
            let ip = &frame[base..];
            if ip[0] >> 4 != 6 { return None; }
            let mut a = [0u8; 16];
            a.copy_from_slice(&ip[8..24]);
            Some(Ipv6Addr::from(a).to_string())
        }
        _ => None,
    }
}

/// Parse an mDNS/DNS-SD message (RFC 6762 §18, RFC 1035 §4.1): header counts,
/// questions, and PTR(12)/SRV(33)/TXT(16) answer/additional records
/// (RFC 6763 §4.1/§5/§6).
#[must_use] pub fn parse_frame(frame: &[u8]) -> Option<MdnsObservation> {
    let payload = mdns_payload(frame)?;
    if payload.len() < 12 { return None; }
    let qd = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let an = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    let ns = u16::from_be_bytes([payload[8], payload[9]]) as usize;
    let ar = u16::from_be_bytes([payload[10], payload[11]]) as usize;
    if qd + an + ns + ar > 512 { return None; }
    let mut obs = MdnsObservation::default();
    let mut off = 12usize;
    for _ in 0..qd {
        let (name, next) = read_name(payload, off)?;
        off = next;
        if off + 4 > payload.len() { break; }
        off += 4;
        if let Some((svc, _)) = split_service_instance(&name) {
            obs.services.insert(svc);
        }
    }
    for _ in 0..(an + ns + ar) {
        let (name, next) = read_name(payload, off)?;
        off = next;
        if off + 10 > payload.len() { break; }
        let typ = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let rdlen = u16::from_be_bytes([payload[off + 8], payload[off + 9]]) as usize;
        off += 10;
        if off + rdlen > payload.len() { break; }
        let rdata = &payload[off..off + rdlen];
        let owner = split_service_instance(&name);
        match typ {
            12 => {
                if let Some((target, _)) = read_name(payload, off) {
                    let target_info = split_service_instance(&target);
                    if let Some((svc, _)) = &target_info {
                        obs.services.insert(svc.clone());
                        obs.record_services.insert(svc.clone());
                    }
                    if let Some((svc, _)) = &owner {
                        obs.services.insert(svc.clone());
                        obs.record_services.insert(svc.clone());
                    }
                    if let Some((svc, inst)) = target_info {
                        if let Some(inst) = inst {
                            push_uniq(&mut obs.instances, &svc, inst, MAX_INSTANCES_PER_SERVICE);
                        }
                    } else if is_hostname(&target) {
                        if let Some((svc, _)) = &owner {
                            push_uniq(&mut obs.hostnames, svc, target, MAX_HOSTNAMES_PER_SERVICE);
                        }
                    }
                }
            }
            33 if rdlen >= 6 => {
                if let Some((svc, inst)) = owner {
                    obs.services.insert(svc.clone());
                    obs.record_services.insert(svc.clone());
                    if let Some(inst) = inst {
                        push_uniq(&mut obs.instances, &svc, inst, MAX_INSTANCES_PER_SERVICE);
                    }
                    if let Some((target, _)) = read_name(payload, off + 6) {
                        if is_hostname(&target) {
                            push_uniq(&mut obs.hostnames, &svc, target, MAX_HOSTNAMES_PER_SERVICE);
                        }
                    }
                }
            }
            16 => {
                if let Some((svc, inst)) = owner {
                    obs.services.insert(svc.clone());
                    obs.record_services.insert(svc.clone());
                    if let Some(inst) = inst {
                        push_uniq(&mut obs.instances, &svc, inst, MAX_INSTANCES_PER_SERVICE);
                    }
                    let mut p = 0usize;
                    while p < rdata.len() {
                        let l = rdata[p] as usize;
                        if p + 1 + l > rdata.len() { break; }
                        let txt = String::from_utf8_lossy(&rdata[p + 1..p + 1 + l]).to_string();
                        if let Some((k, v)) = txt.split_once('=') {
                            let kl = k.to_ascii_lowercase();
                            if matches!(kl.as_str(), "model" | "md" | "ty" | "fn" | "vendor" | "deviceid" | "am" | "product") {
                                push_uniq(&mut obs.txt, &svc, format!("{k}={v}"), MAX_TXT_PER_SERVICE);
                            }
                        }
                        p += 1 + l;
                    }
                }
            }
            // Hostname-only A/AAAA records (1/28) are not useful without an
            // associated service record; SRV carries the service host.
            _ => {}
        }
        off += rdlen;
    }
    if obs.services.is_empty() && obs.record_services.is_empty() {
        return None;
    }
    Some(obs)
}

/// All service types mentioned in a frame, for proxy whitelist decisions
/// (RFC 6763 §4.1.2 service-type labels).
#[must_use] pub fn services_in_frame(frame: &[u8]) -> Vec<String> {
    let mut v: Vec<String> = parse_frame(frame)
        .map(|o| o.services.into_iter().collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn merge_array(obj: &mut Map<String, Value>, key: &str, vals: &[String], cap: usize) {
    let mut out: Vec<String> = obj
        .get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    for v in vals {
        if v.is_empty() || v.len() > 128 { continue; }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(v)) && out.len() < cap {
            out.push(v.clone());
        }
    }
    obj.insert(key.to_string(), json!(out));
}

fn vlan_key(vlan: u16) -> StateKey {
    StateKey::UserField {
        client: format!("mdns:vlan:{vlan}"),
        field: "devices".into(),
    }
}

fn mac_string(frame: &[u8]) -> Option<String> {
    if frame.len() < 12 { return None; }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]
    ))
}

/// Record passive mDNS observations for a VLAN. Only frames carrying
/// answer/announcement records update the inventory; query-only frames do not
/// create fake device entries.
pub fn record_frame(
    store: &StateStore,
    vlan: u16,
    frame: &[u8],
    source_ap: Option<&str>,
    source_area: Option<&str>,
    now: u64,
) {
    let Some(obs) = parse_frame(frame) else { return };
    if obs.record_services.is_empty() { return; }
    let Some(mac) = mac_string(frame) else { return };
    let ip = source_ip(frame);
    let _guard = MDNS_DB_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = vlan_key(vlan);
    let mut root = store
        .get(&key, now)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let mut devices = root
        .remove("devices")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    // Drop stale device records inside the VLAN object.
    devices.retain(|_, v| {
        v.get("last_seen_ms")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|t| now.saturating_sub(t) <= MDNS_DB_TTL_MS)
    });
    if !devices.contains_key(&mac) && devices.len() >= MAX_DEVICES_PER_VLAN {
        if let Some(oldest) = devices
            .iter()
            .min_by_key(|(_, v)| v.get("last_seen_ms").and_then(serde_json::Value::as_u64).unwrap_or(0))
            .map(|(k, _)| k.clone())
        {
            devices.remove(&oldest);
        }
    }
    let mut dev = devices.remove(&mac).and_then(|v| v.as_object().cloned()).unwrap_or_default();
    let first = dev.get("first_seen_ms").and_then(serde_json::Value::as_u64).unwrap_or(now);
    let mut services = dev
        .remove("services")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    if services.len() > MAX_SERVICES_PER_DEVICE {
        let mut ordered: Vec<(String, u64)> = services
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.get("last_seen_ms").and_then(serde_json::Value::as_u64).unwrap_or(0),
                )
            })
            .collect();
        ordered.sort_by_key(|(_, t)| *t);
        for (k, _) in ordered.into_iter().take(services.len() - MAX_SERVICES_PER_DEVICE) {
            services.remove(&k);
        }
    }
    for svc in &obs.record_services {
        if !services.contains_key(svc) && services.len() >= MAX_SERVICES_PER_DEVICE {
            continue;
        }
        let mut sobj = services.remove(svc).and_then(|v| v.as_object().cloned()).unwrap_or_default();
        if let Some(v) = obs.instances.get(svc) {
            merge_array(&mut sobj, "instances", v, MAX_INSTANCES_PER_SERVICE);
        }
        if let Some(v) = obs.hostnames.get(svc) {
            merge_array(&mut sobj, "hostnames", v, MAX_HOSTNAMES_PER_SERVICE);
        }
        if let Some(v) = obs.txt.get(svc) {
            merge_array(&mut sobj, "txt", v, MAX_TXT_PER_SERVICE);
        }
        sobj.insert("last_seen_ms".into(), json!(now));
        services.insert(svc.clone(), Value::Object(sobj));
    }
    dev.insert("mac".into(), json!(mac));
    dev.insert("vlan".into(), json!(vlan));
    dev.insert("first_seen_ms".into(), json!(first));
    dev.insert("last_seen_ms".into(), json!(now));
    if let Some(ip) = ip { dev.insert("ip".into(), json!(ip)); }
    if let Some(ap) = source_ap { dev.insert("ap".into(), json!(ap)); }
    if let Some(area) = source_area { dev.insert("area".into(), json!(area)); }
    dev.insert("services".into(), Value::Object(services));
    devices.insert(mac, Value::Object(dev));
    root.insert("devices".into(), Value::Object(devices));
    store.set_local(key, Value::Object(root), Some(now.saturating_add(MDNS_DB_TTL_MS)));
}

/// Return the passive mDNS inventory as JSON, pruning stale devices.
pub fn snapshot_json(store: &StateStore, at_ms: u64) -> Value {
    let mut out: Vec<Value> = Vec::new();
    for u in store.snapshot(at_ms) {
        let StateKey::UserField { client, field } = &u.key else { continue };
        let Some(vlan_s) = client.strip_prefix("mdns:vlan:") else { continue };
        if field != "devices" { continue; }
        let Ok(vlan) = vlan_s.parse::<u16>() else { continue };
        let Some(devices) = u.value.get("devices").and_then(|v| v.as_object()) else { continue };
        for (mac, dev) in devices {
            let Some(dobj) = dev.as_object() else { continue };
            let last_seen = dobj.get("last_seen_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
            if at_ms.saturating_sub(last_seen) > MDNS_DB_TTL_MS { continue; }
            let mut svcs: Vec<Value> = Vec::new();
            if let Some(services) = dobj.get("services").and_then(|v| v.as_object()) {
                for (svc, s) in services {
                    let Some(sobj) = s.as_object() else { continue };
                    let slast = sobj.get("last_seen_ms").and_then(serde_json::Value::as_u64).unwrap_or(last_seen);
                    if at_ms.saturating_sub(slast) > MDNS_DB_TTL_MS { continue; }
                    svcs.push(json!({
                        "service": svc,
                        "instances": sobj.get("instances").cloned().unwrap_or_else(|| json!([])),
                        "hostnames": sobj.get("hostnames").cloned().unwrap_or_else(|| json!([])),
                        "txt": sobj.get("txt").cloned().unwrap_or_else(|| json!([])),
                        "last_seen_ms": slast,
                    }));
                }
            }
            svcs.sort_by(|a, b| a["service"].as_str().unwrap_or("").cmp(b["service"].as_str().unwrap_or("")));
            out.push(json!({
                "vlan": vlan,
                "mac": mac,
                "ip": dobj.get("ip").cloned().unwrap_or(Value::Null),
                "ap": dobj.get("ap").cloned().unwrap_or(Value::Null),
                "area": dobj.get("area").cloned().unwrap_or(Value::Null),
                "first_seen_ms": dobj.get("first_seen_ms").and_then(serde_json::Value::as_u64).unwrap_or(last_seen),
                "last_seen_ms": last_seen,
                "services": svcs,
            }));
        }
    }
    out.sort_by(|a, b| {
        let ka = (a["vlan"].as_u64().unwrap_or(0), a["mac"].as_str().unwrap_or(""));
        let kb = (b["vlan"].as_u64().unwrap_or(0), b["mac"].as_str().unwrap_or(""));
        ka.cmp(&kb)
    });
    json!({ "devices": out, "now_ms": now_ms(), "at_ms": at_ms })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mdns_response(src_mac: [u8; 6], service: &str, instance: &str, host: &str, txt: &str) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0, 0, 0xfb]);
        frame[6..12].copy_from_slice(&src_mac);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45; ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 100, 5]);
        ip[16..20].copy_from_slice(&[224, 0, 0, 251]);
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
        udp[2..4].copy_from_slice(&5353u16.to_be_bytes());
        let mut dns = Vec::new();
        // 1 question + 3 answers (PTR, SRV, TXT)
        dns.extend_from_slice(&[0, 0, 0x84, 0, 0, 1, 0, 3, 0, 0, 0, 0]);
        let labels = |s: &str, out: &mut Vec<u8>| {
            for l in s.split('.') {
                out.push(l.len() as u8);
                out.extend_from_slice(l.as_bytes());
            }
            out.push(0);
        };
        // Question _service._proto.local PTR
        labels(&format!("{service}.local"), &mut dns);
        dns.extend_from_slice(&[0, 12, 0, 1]);
        let inst_name = format!("{instance}.{service}.local");
        // PTR owner _service._proto.local -> instance
        labels(&format!("{service}.local"), &mut dns);
        dns.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120]);
        let mut rdata = Vec::new();
        labels(&inst_name, &mut rdata);
        dns.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        dns.extend_from_slice(&rdata);
        // SRV owner instance -> host
        labels(&inst_name, &mut dns);
        let mut srv_rdata = vec![0u8; 6];
        labels(host, &mut srv_rdata);
        dns.extend_from_slice(&[0, 33, 0, 1, 0, 0, 0, 120]);
        dns.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
        dns.extend_from_slice(&srv_rdata);
        // TXT owner instance -> model
        labels(&inst_name, &mut dns);
        dns.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 120]);
        let mut txt_data = Vec::new();
        txt_data.push(txt.len() as u8);
        txt_data.extend_from_slice(txt.as_bytes());
        dns.extend_from_slice(&(txt_data.len() as u16).to_be_bytes());
        dns.extend_from_slice(&txt_data);
        let ulen = (8 + dns.len()) as u16;
        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
        frame.extend_from_slice(&dns);
        frame
    }

    #[test]
    fn canonical_service_validation() {
        assert_eq!(canonical_service("_ipp._tcp").unwrap(), "_ipp._tcp");
        assert_eq!(canonical_service("_AirPlay._TCP.local").unwrap(), "_airplay._tcp");
        assert!(canonical_service("_ipp").is_err());
        assert!(canonical_service("_ipp._sctp").is_err());
    }

    #[test]
    fn mdns_parses_qinq_and_8021ad_tagged_frames() {
        let frame = mdns_response([0x02, 0, 0, 0, 0, 9], "_ipp._tcp", "QinQ", "qinq.local", "a=b");
        let mut tagged = Vec::new();
        tagged.extend_from_slice(&frame[..12]);
        tagged.extend_from_slice(&0x88a8u16.to_be_bytes());
        tagged.extend_from_slice(&0x0064u16.to_be_bytes());
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&0x0005u16.to_be_bytes());
        tagged.extend_from_slice(&frame[12..]);
        let obs = parse_frame(&tagged).expect("QinQ mDNS parses");
        assert!(obs.services.contains("_ipp._tcp"));
        assert_eq!(source_ip(&tagged).as_deref(), Some("10.0.100.5"));
    }

    #[test]
    fn parses_instance_service_hostname_and_records_per_vlan() {
        let frame = mdns_response([0x02, 0, 0, 0, 0, 9], "_ipp._tcp", "Kyocera ECOSYS M5521cdn", "printer.local", "model=M5521");
        let obs = parse_frame(&frame).expect("parsed");
        assert!(obs.services.contains("_ipp._tcp"));
        assert_eq!(obs.instances.get("_ipp._tcp").unwrap()[0], "Kyocera ECOSYS M5521cdn");
        assert_eq!(obs.hostnames.get("_ipp._tcp").unwrap()[0], "printer.local");
        assert_eq!(obs.txt.get("_ipp._tcp").unwrap()[0], "model=M5521");

        let s = StateStore::new("mdns-test");
        let now = now_ms();
        record_frame(&s, 100, &frame, None, None, now);
        let snap = snapshot_json(&s, now);
        let devices = snap["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0]["vlan"], 100);
        assert_eq!(devices[0]["mac"], "02:00:00:00:00:09");
        assert_eq!(devices[0]["ip"], "10.0.100.5");
        assert_eq!(devices[0]["services"][0]["service"], "_ipp._tcp");
        assert_eq!(devices[0]["services"][0]["instances"][0], "Kyocera ECOSYS M5521cdn");
    }

    #[test]
    fn oversized_service_map_is_pruned_to_newest() {
        let s = StateStore::new("mdns-prune");
        let now = now_ms();
        let mac = "02:00:00:00:00:11";
        let mut services = Map::new();
        for i in 0..MAX_SERVICES_PER_DEVICE {
            services.insert(
                format!("_svc{i}._tcp"),
                json!({"last_seen_ms": now.saturating_sub(1000 + i as u64)}),
            );
        }
        let root = json!({
            "devices": {
                mac: {
                    "mac": mac,
                    "vlan": 100,
                    "first_seen_ms": now.saturating_sub(5000),
                    "last_seen_ms": now.saturating_sub(1000),
                    "services": Value::Object(services),
                }
            }
        });
        s.set_local(
            StateKey::UserField { client: "mdns:100".into(), field: "db".into() },
            root,
            None,
        );
        let frame = mdns_response([0x02, 0, 0, 0, 0, 0x11], "_ipp._tcp", "p", "p.local", "a=b");
        record_frame(&s, 100, &frame, None, None, now);
        let snap = snapshot_json(&s, now);
        let dev = &snap["devices"][0];
        let svcs = dev["services"].as_array().unwrap();
        assert!(svcs.len() <= MAX_SERVICES_PER_DEVICE, "services: {svcs:?}");
        assert!(svcs.iter().any(|v| v["service"] == "_ipp._tcp"));
    }

    #[test]
    fn query_only_frame_does_not_create_device_entry() {
        let mut frame = mdns_response([0x02, 0, 0, 0, 0, 10], "_ipp._tcp", "x", "x.local", "a=b");
        // Keep header with one question and no answers, then the first question.
        let dns_start = 14 + 20 + 8;
        frame[dns_start + 6..dns_start + 8].copy_from_slice(&0u16.to_be_bytes());
        let mut q_end = dns_start + 12;
        while q_end < frame.len() && frame[q_end] != 0 { q_end += 1 + frame[q_end] as usize; }
        q_end += 1 + 4;
        frame.truncate(q_end);
        let ulen = (frame.len() - 14 - 20) as u16;
        frame[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&ulen.to_be_bytes());
        let obs = parse_frame(&frame).expect("parsed query");
        assert!(obs.services.contains("_ipp._tcp"));
        assert!(obs.record_services.is_empty());
        let s = StateStore::new("mdns-test");
        let now = now_ms();
        record_frame(&s, 100, &frame, None, None, now);
        assert!(snapshot_json(&s, now)["devices"].as_array().unwrap().is_empty());
    }
}
