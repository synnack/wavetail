//! Device fingerprinting from data the existing proxies already observe:
//! source MAC (OUI), `DHCPv4` option 55/60/12/61/57, `DHCPv6` DUID/ORO/enterprise/
//! user class/FQDN, and mDNS hostname/service/model records. No new packet
//! capture or proxy paths are introduced.
//!
//! Observations are merged progressively per client: later packets never erase
//! earlier non-empty fields, and all raw source data is exposed alongside the
//! derived classification so conflicting signals stay visible.

use crate::{now_ms, StateStore};
#[cfg(test)]
use crate::StateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const FP_TTL_MS: u64 = crate::DAY_MS;

fn mac_u64(mac: [u8; 6]) -> u64 {
    (u64::from(mac[0]) << 40)
        | (u64::from(mac[1]) << 32)
        | (u64::from(mac[2]) << 24)
        | (u64::from(mac[3]) << 16)
        | (u64::from(mac[4]) << 8)
        | u64::from(mac[5])
}

fn clean_text(bytes: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim_matches('\0').trim();
    s.chars().take(max).collect()
}

#[derive(Debug, Default)]
pub struct OuiDb {
    /// (prefix bits, prefix value) -> vendor.
    entries: HashMap<(u8, u64), String>,
}

impl OuiDb {
    #[must_use] pub fn parse_text(text: &str) -> Self {
        let mut db = OuiDb::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let mut parts = line.split_whitespace();
            let Some(prefix_s) = parts.next() else { continue };
            let Some((bits, val)) = prefix_from_token(prefix_s) else { continue };
            if !line.contains("(hex)") && !line.contains("(base 16)") { continue; }
            let rest = line.split("(hex)").nth(1).or_else(|| line.split("(base 16)").nth(1)).unwrap_or("").trim();
            if rest.is_empty() { continue; }
            db.entries.entry((bits, val)).or_insert_with(|| rest.to_string());
        }
        db
    }

    #[must_use] pub fn parse_csv(text: &str) -> Self {
        let mut db = OuiDb::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() { continue; }
            let fields = split_csv_fields(line);
            if fields.len() < 3 { continue; }
            if fields[0].eq_ignore_ascii_case("registry") { continue; }
            let Some((bits, val)) = prefix_from_token(&fields[1]) else { continue };
            let vendor = fields[2].trim();
            if vendor.is_empty() { continue; }
            db.entries.entry((bits, val)).or_insert_with(|| vendor.to_string());
        }
        db
    }

    #[must_use] pub fn lookup(&self, mac: [u8; 6]) -> Option<String> {
        // Locally administered (randomized/virtual) MACs do not carry an
        // IEEE-assigned OUI prefix, so looking them up can only produce a
        // bogus vendor.
        if mac[0] & 0x02 != 0 { return None; }
        let v = mac_u64(mac);
        for bits in [36u8, 28, 24] {
            let key = (bits, v >> (48 - bits));
            if let Some(name) = self.entries.get(&key) {
                return Some(name.clone());
            }
        }
        None
    }
}

fn prefix_from_token(tok: &str) -> Option<(u8, u64)> {
    let t = tok.trim().trim_start_matches("0x");
    let clean: String = t.chars().filter(char::is_ascii_hexdigit).collect();
    if clean.len() < 6 || clean.len() > 9 { return None; }
    let bits = (clean.len() * 4) as u8;
    Some((bits, u64::from_str_radix(&clean, 16).ok()?))
}

/// Split one CSV record, honoring quoted fields and doubled quotes. The IEEE
/// OUI files contain vendor names with commas, so a plain `split(',')`
/// truncates names like `"DATA ELECTRONIC DEVICES, INC"`.
fn split_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            fields.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

static OUI_DB: OnceLock<OuiDb> = OnceLock::new();

fn load_oui_db() -> &'static OuiDb {
    OUI_DB.get_or_init(|| {
        let mut db = OuiDb::default();
        let mut paths: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("WAVETAIL_OUI_DB") {
            if !p.is_empty() { paths.push(p); }
        }
        for p in [
            "/usr/share/ieee-data",
            "/usr/share/misc",
            "/var/lib/wavetail/oui",
        ] {
            paths.push(p.to_string());
        }
        for path in paths {
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            let files: Vec<std::path::PathBuf> = if meta.is_dir() {
                ["oui.txt", "oui.csv", "mam.csv", "mas.csv", "iab.csv", "oui36.csv"]
                    .iter()
                    .map(|f| std::path::Path::new(&path).join(f))
                    .filter(|p| p.exists())
                    .collect()
            } else {
                vec![std::path::PathBuf::from(&path)]
            };
            for file in files {
                if let Ok(text) = std::fs::read_to_string(&file) {
                    let parsed = if file.extension().and_then(|e| e.to_str()) == Some("csv") {
                        OuiDb::parse_csv(&text)
                    } else {
                        OuiDb::parse_text(&text)
                    };
                    for (k, v) in parsed.entries { db.entries.entry(k).or_insert(v); }
                }
            }
        }
        db
    })
}

#[must_use] pub fn oui_vendor(mac: [u8; 6]) -> Option<String> {
    if mac[0] & 0x02 != 0 {
        return None;
    }
    load_oui_db().lookup(mac)
}

fn merge_scalar(obj: &mut Map<String, Value>, key: &str, value: Value) {
    let empty = match &value {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    };
    if !empty {
        obj.insert(key.to_string(), value);
    }
}

fn merge_seen(obj: &mut Map<String, Value>, key: &str, value: Value, cap: usize) {
    if value.is_null() { return; }
    let entry = obj.entry(key.to_string()).or_insert_with(|| json!([]));
    if let Some(arr) = entry.as_array_mut() {
        if !arr.iter().any(|x| x == &value) && arr.len() < cap {
            arr.push(value);
        }
    } else {
        *entry = json!([value]);
    }
}

fn load_obj(store: &StateStore, mac: &str, field: &str, now: u64) -> Map<String, Value> {
    match store.get_hot_user_field(field, mac, now) {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn store_obj(store: &StateStore, mac: &str, field: &str, obj: Map<String, Value>) {
    let now = now_ms();
    let value = Value::Object(obj);
    if store.get_hot_user_field(field, mac, now).as_ref() == Some(&value) { return; }
    store.set_user_field_json_if_changed(mac, field, value, Some(now.saturating_add(FP_TTL_MS)));
}

fn set_if_changed_staged(batch: &mut crate::StateBatch<'_>, mac: &str, field: &str, value: Value) {
    let now = now_ms();
    if batch.get_user_field(mac, field, now).as_ref() == Some(&value) { return; }
    batch.set_user_field_json_if_changed(mac, field, value, Some(now.saturating_add(FP_TTL_MS)));
}

pub(crate) fn record_mac_staged_with_str(
    batch: &mut crate::StateBatch<'_>,
    mac: [u8; 6],
    mac_s: &str,
) {
    let randomized = mac[0] & 0x02 != 0;
    set_if_changed_staged(batch, mac_s, "mac_randomized", json!(randomized));
    if let Some(vendor) = oui_vendor(mac) {
        set_if_changed_staged(batch, mac_s, "oui_vendor", json!(vendor));
    }
}

pub(crate) fn record_mac_staged(batch: &mut crate::StateBatch<'_>, mac: [u8; 6]) {
    let mac_s = crate::splitmac::mac_str(&mac);
    record_mac_staged_with_str(batch, mac, &mac_s);
}

pub fn record_mac(store: &StateStore, mac: [u8; 6]) {
    let mut batch = store.batch();
    record_mac_staged(&mut batch, mac);
    let _ = batch.commit();
}

/// Record `DHCPv4` fingerprint fields: option 55 PRL, option 60 vendor class,
/// option 12 hostname, option 61 client-id type, option 57 max size, and
/// option wire order (RFC 2131 §4.1, RFC 2132 §2/§9.10).
pub(crate) fn record_dhcpv4_staged(batch: &mut crate::StateBatch<'_>, mac: &str, msg: &crate::ha::DhcpV4Message) {
    let now = now_ms();
    let expires = Some(now.saturating_add(FP_TTL_MS));
    batch.update_user_json_field(mac, "dhcp_fingerprint", now, expires, |obj| {
        if !msg.option55.is_empty() {
            let opt55: Vec<u8> = msg.option55.iter().take(64).copied().collect();
            let v = json!(opt55);
            merge_scalar(obj, "option55", v.clone());
            merge_seen(obj, "option55_seen", v, 4);
        }
        if let Some(vc) = msg.vendor_class.as_deref().map(|s| clean_text(s.as_bytes(), 128)) {
            if !vc.is_empty() {
                let v = json!(vc);
                merge_scalar(obj, "vendor_class", v.clone());
                merge_seen(obj, "vendor_class_seen", v, 4);
            }
        }
        if let Some(h) = msg.hostname.as_deref().map(|s| clean_text(s.as_bytes(), 128)) {
            if !h.is_empty() {
                let v = json!(h);
                merge_scalar(obj, "hostname", v.clone());
                merge_seen(obj, "hostname_seen", v, 4);
            }
        }
        if let Some(t) = msg.client_id_type {
            merge_scalar(obj, "client_id_type", json!(t));
        }
        if let Some(m) = msg.max_msg_size {
            merge_scalar(obj, "max_msg_size", json!(m));
        }
        if let Some(t) = msg.msg_type {
            merge_scalar(obj, "msg_type", json!(t));
        }
        if !msg.option_order.is_empty() {
            let order: Vec<u8> = msg.option_order.iter().take(128).copied().collect();
            merge_scalar(obj, "option_order", json!(order));
        }
    });
}

pub fn record_dhcpv4(store: &StateStore, mac: &str, msg: &crate::ha::DhcpV4Message) {
    let mut batch = store.batch();
    record_dhcpv4_staged(&mut batch, mac, msg);
    let _ = batch.commit();
}

/// Record `DHCPv6` fingerprint fields: DUID type, ORO option 6, User Class 15,
/// Vendor Class 16, Client FQDN 39, and option wire order (RFC 8415 §8/§11/
/// §21.2/§21.6/§21.15/§21.16/§21.35).
pub(crate) fn record_dhcpv6_staged(batch: &mut crate::StateBatch<'_>, mac: &str, msg: &crate::ha::DhcpV6Message) {
    let now = now_ms();
    let expires = Some(now.saturating_add(FP_TTL_MS));
    batch.update_user_json_field(mac, "dhcpv6_fingerprint", now, expires, |obj| {
        if let Some(t) = msg.duid_type {
            merge_scalar(obj, "duid_type", json!(t));
        }
        if !msg.oro.is_empty() {
            let oro: Vec<u16> = msg.oro.iter().take(64).copied().collect();
            merge_scalar(obj, "oro", json!(oro));
        }
        if let Some(uc) = msg.user_class.as_deref().map(|b| clean_text(b, 128)) {
            if !uc.is_empty() {
                let v = json!(uc);
                merge_scalar(obj, "user_class", v.clone());
                merge_seen(obj, "user_class_seen", v, 4);
            }
        }
        if let Some((ent, data)) = &msg.vendor_class {
            let vc = json!({
                "enterprise": ent,
                "data": clean_text(data, 128),
                "data_hex": crate::dp_protocol::hex_encode(&data[..data.len().min(128)]),
            });
            merge_scalar(obj, "vendor_class", vc.clone());
            merge_seen(obj, "vendor_class_seen", vc, 4);
        }
        if let Some(fqdn) = msg.fqdn.as_deref().map(|s| clean_text(s.as_bytes(), 128)) {
            if !fqdn.is_empty() {
                let v = json!(fqdn);
                merge_scalar(obj, "fqdn", v.clone());
                merge_seen(obj, "fqdn_seen", v, 4);
            }
        }
        if !msg.option_order.is_empty() {
            let order: Vec<u16> = msg.option_order.iter().take(64).copied().collect();
            merge_scalar(obj, "option_order", json!(order));
        }
    });
}

pub fn record_dhcpv6(store: &StateStore, mac: &str, msg: &crate::ha::DhcpV6Message) {
    let mut batch = store.batch();
    record_dhcpv6_staged(&mut batch, mac, msg);
    let _ = batch.commit();
}
/// Decode a DNS name with compression pointers (RFC 1035 §4.1.4).
fn read_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut off = start;
    let mut next = start;
    let mut jumped = false;
    let mut jumps = 0;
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

fn canonical_service(name: &str) -> Option<String> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let idx = labels.iter().position(|l| l.ends_with("_tcp") || l.ends_with("_udp"))?;
    if idx > 0 && labels[idx - 1].starts_with('_') {
        Some(format!("{}.{}", labels[idx - 1], labels[idx]))
    } else {
        Some(labels[idx].to_string())
    }
}

fn is_hostname(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    std::path::Path::new(&lower).extension().is_some_and(|e| e.eq_ignore_ascii_case("local")) && !lower.split('.').any(|l| l.starts_with('_'))
}

fn mdns_instance(name: &str) -> Option<String> {
    if !name.contains("._") { return None; }
    let first = name.split('.').next()?.trim();
    if first.is_empty() || first.starts_with('_') { return None; }
    Some(first.to_string())
}

fn merge_array_field(obj: &mut Map<String, Value>, key: &str, vals: &[String], cap: usize) {
    let mut out: Vec<String> = obj
        .get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    for v in vals {
        if v.is_empty() || v.len() > 128 { continue; }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(v)) && out.len() < cap { out.push(v.clone()); }
    }
    obj.insert(key.to_string(), json!(out));
}

/// Record passive mDNS/DNS-SD fingerprint data: PTR(12), SRV(33), TXT(16),
/// A(1)/AAAA(28) records (RFC 6762 §18, RFC 1035 §4.1.3, RFC 6763 §5/§6).
pub fn record_mdns(store: &StateStore, mac: &str, frame: &[u8]) {
    let Some(payload) = mdns_payload(frame) else { return };
    if payload.len() < 12 { return; }
    let qd = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let an = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    let ns = u16::from_be_bytes([payload[8], payload[9]]) as usize;
    let ar = u16::from_be_bytes([payload[10], payload[11]]) as usize;
    if qd + an + ns + ar > 512 { return; }
    let mut off = 12usize;
    let mut services: Vec<String> = Vec::new();
    let mut hostnames: Vec<String> = Vec::new();
    let mut instances: Vec<String> = Vec::new();
    let mut models: Vec<String> = Vec::new();
    let mut txt_values: Vec<String> = Vec::new();
    for _ in 0..qd {
        let Some((name, next)) = read_dns_name(payload, off) else { return };
        off = next;
        if off + 4 > payload.len() { break; }
        off += 4;
        if let Some(s) = canonical_service(&name) { services.push(s); }
        if is_hostname(&name) { hostnames.push(name); }
    }
    for _ in 0..(an + ns + ar) {
        let Some((name, next)) = read_dns_name(payload, off) else { break };
        off = next;
        if off + 10 > payload.len() { break; }
        let typ = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let rdlen = u16::from_be_bytes([payload[off + 8], payload[off + 9]]) as usize;
        off += 10;
        if off + rdlen > payload.len() { break; }
        let rdata = &payload[off..off + rdlen];
        match typ {
            12 => {
                if let Some((target, _)) = read_dns_name(payload, off) {
                    if let Some(s) = canonical_service(&target) { services.push(s); }
                    if let Some(inst) = mdns_instance(&target) { instances.push(inst); }
                    if is_hostname(&target) { hostnames.push(target); }
                }
                if let Some(s) = canonical_service(&name) { services.push(s); }
            }
            33 if rdlen >= 6 => {
                if let Some((target, _)) = read_dns_name(payload, off + 6) {
                    if is_hostname(&target) { hostnames.push(target); }
                }
                if let Some(inst) = mdns_instance(&name) { instances.push(inst); }
            }
            16 => {
                if let Some(inst) = mdns_instance(&name) { instances.push(inst); }
                let mut p = 0usize;
                while p < rdata.len() {
                    let l = rdata[p] as usize;
                    if p + 1 + l > rdata.len() { break; }
                    let txt = String::from_utf8_lossy(&rdata[p + 1..p + 1 + l]).to_string();
                    if let Some((k, v)) = txt.split_once('=') {
                        let kl = k.to_ascii_lowercase();
                        if matches!(kl.as_str(), "model" | "md" | "ty" | "fn" | "vendor" | "deviceid" | "am") {
                            if kl == "model" || kl == "md" || kl == "ty" {
                                models.push(v.to_string());
                            } else {
                                txt_values.push(format!("{k}={v}"));
                            }
                        }
                    }
                    p += 1 + l;
                }
            }
            1 | 28 => {
                if is_hostname(&name) { hostnames.push(name); }
            }
            _ => {}
        }
        off += rdlen;
    }
    if services.is_empty() && hostnames.is_empty() && instances.is_empty()
        && models.is_empty() && txt_values.is_empty()
    {
        return;
    }
    let now = now_ms();
    let mut obj = load_obj(store, mac, "mdns_fingerprint", now);
    merge_array_field(&mut obj, "services", &services, 16);
    merge_array_field(&mut obj, "hostnames", &hostnames, 4);
    merge_array_field(&mut obj, "instances", &instances, 4);
    merge_array_field(&mut obj, "models", &models, 4);
    merge_array_field(&mut obj, "txt", &txt_values, 8);
    store_obj(store, mac, "mdns_fingerprint", obj);
}

/// Locate an mDNS UDP payload (RFC 6762 §5/§18: port 5353).
fn mdns_payload(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 14 { return None; }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    let (udp_off, payload_off) = if et == 0x0800 {
        if frame.len() < 14 + 20 + 8 { return None; }
        let ihl = (frame[14] & 0x0f) as usize * 4;
        if ihl < 20 || frame[14 + 9] != 17 { return None; }
        (14 + ihl, 14 + ihl + 8)
    } else if et == 0x86dd {
        if frame.len() < 14 + 40 + 8 || frame[14 + 6] != 17 { return None; }
        (14 + 40, 14 + 40 + 8)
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

#[derive(Debug, Clone, Deserialize)]
struct SatoriTest {
    #[serde(default)]
    weight: String,
    #[serde(default)]
    matchtype: String,
    #[serde(default)]
    dhcptype: String,
    #[serde(default)]
    dhcpoption55: Option<String>,
    #[serde(default)]
    dhcpoptions: Option<String>,
    #[serde(default)]
    dhcpvendorcode: Option<String>,
    #[serde(default)]
    dhcpv6type: String,
    #[serde(default)]
    dhcpv6options: Option<String>,
    #[serde(default)]
    dhcpv6optionrequest: Option<String>,
    #[serde(default)]
    dhcpv6vendorcode: Option<String>,
    #[serde(default)]
    ipttl: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct SatoriEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    os_name: String,
    #[serde(default)]
    os_class: String,
    #[serde(default)]
    device_type: String,
    #[serde(default)]
    device_vendor: String,
    #[serde(default)]
    tests: Vec<SatoriTest>,
}

#[derive(Debug, Clone, Deserialize)]
struct ComboEntry {
    #[serde(default)]
    satori_name: String,
    #[serde(default)]
    device_type: String,
    #[serde(default)]
    device_vendor: String,
    #[serde(default)]
    dhcp_option55: String,
    #[serde(default)]
    device_id: Option<u32>,
    #[serde(default)]
    device_match: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct DeviceProfile {
    name: String,
    parent_id: Option<u32>,
    mobile: bool,
    tablet: bool,
    simplified_name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AppleDevice {
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
}

#[derive(Debug, Clone, Deserialize)]
struct EnterpriseEntry {
    #[serde(default)]
    value: String,
    #[serde(default)]
    organization: Option<String>,
}

#[derive(Debug, Default)]
pub struct HuginnDb {
    dhcp: Vec<SatoriEntry>,
    dhcpv6: Vec<SatoriEntry>,
    dhcp_by_opt55: HashMap<Vec<u8>, Vec<usize>>,
    dhcp_by_options: HashMap<Vec<u8>, Vec<usize>>,
    dhcp_vendor_exact: HashMap<String, Vec<usize>>,
    dhcp_vendor_partial: Vec<(String, usize)>,
    dhcpv6_by_oro: HashMap<Vec<u16>, Vec<usize>>,
    dhcpv6_by_options: HashMap<Vec<u16>, Vec<usize>>,
    dhcpv6_vendor_exact: HashMap<String, Vec<usize>>,
    dhcpv6_vendor_partial: Vec<(String, usize)>,
    combos: HashMap<Vec<u8>, Vec<ComboEntry>>,
    apple: HashMap<String, AppleDevice>,
    enterprises: HashMap<u32, String>,
    devices: HashMap<u32, DeviceProfile>,
    device_names: Vec<(String, u32)>,
    satori_device_map: HashMap<String, u32>,
}

fn norm_name(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn load_devices_csv(text: &str) -> HashMap<u32, DeviceProfile> {
    let mut devices = HashMap::new();
    let mut lines = text.lines();
    let Some(header) = lines.next() else { return devices };
    let cols = split_csv_fields(header);
    let find = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let Some(id_i) = find("id") else { return devices };
    let Some(name_i) = find("name") else { return devices };
    let parent_i = find("parent_id");
    let mobile_i = find("mobile");
    let tablet_i = find("tablet");
    let simp_i = find("simplified_name");
    for line in lines {
        if line.trim().is_empty() { continue; }
        let f = split_csv_fields(line);
        let Some(id) = f.get(id_i).and_then(|s| s.trim().parse::<u32>().ok()) else { continue };
        let Some(name) = f.get(name_i).map(|s| s.trim().to_string()) else { continue };
        if name.is_empty() { continue; }
        let parent_id = parent_i
            .and_then(|i| f.get(i))
            .and_then(|s| s.trim().parse::<u32>().ok());
        let flag = |i: Option<usize>| -> bool {
            i.and_then(|i| f.get(i))
                .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        };
        let simplified_name = simp_i
            .and_then(|i| f.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| norm_name(&name));
        devices.insert(id, DeviceProfile {
            name,
            parent_id,
            mobile: flag(mobile_i),
            tablet: flag(tablet_i),
            simplified_name,
        });
    }
    devices
}

fn parse_opt_u8(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for tok in s.split(',') {
        let t = tok.trim();
        if t.is_empty() { continue; }
        let n: u16 = t.parse().ok()?;
        if n > 255 { return None; }
        out.push(n as u8);
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_opt_u16(s: &str) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    for tok in s.split(',') {
        let t = tok.trim();
        if t.is_empty() { continue; }
        let n: u16 = t.parse().ok()?;
        out.push(n);
    }
    if out.is_empty() { None } else { Some(out) }
}

fn push_unique(map: &mut HashMap<Vec<u8>, Vec<usize>>, key: Vec<u8>, idx: usize) {
    let e = map.entry(key).or_default();
    if !e.contains(&idx) { e.push(idx); }
}

fn push_unique16(map: &mut HashMap<Vec<u16>, Vec<usize>>, key: Vec<u16>, idx: usize) {
    let e = map.entry(key).or_default();
    if !e.contains(&idx) { e.push(idx); }
}

impl HuginnDb {
    fn build_indexes(&mut self) {
        let mut dhcp_by_opt55 = HashMap::new();
        let mut dhcp_by_options = HashMap::new();
        let mut dhcp_vendor_exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut dhcp_vendor_partial = Vec::new();
        for (i, entry) in self.dhcp.iter().enumerate() {
            for t in &entry.tests {
                if let Some(v) = t.dhcpoption55.as_deref().and_then(parse_opt_u8) {
                    push_unique(&mut dhcp_by_opt55, v, i);
                }
                if let Some(v) = t.dhcpoptions.as_deref().and_then(parse_opt_u8) {
                    push_unique(&mut dhcp_by_options, v, i);
                }
                if let Some(v) = t.dhcpvendorcode.as_deref() {
                    let pat = v.trim().to_ascii_lowercase();
                    if pat.is_empty() { continue; }
                    if t.matchtype.eq_ignore_ascii_case("partial") {
                        dhcp_vendor_partial.push((pat, i));
                    } else {
                        let e = dhcp_vendor_exact.entry(pat).or_default();
                        if !e.contains(&i) { e.push(i); }
                    }
                }
            }
        }
        let mut dhcpv6_by_oro = HashMap::new();
        let mut dhcpv6_by_options = HashMap::new();
        let mut dhcpv6_vendor_exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut dhcpv6_vendor_partial = Vec::new();
        for (i, entry) in self.dhcpv6.iter().enumerate() {
            for t in &entry.tests {
                if let Some(v) = t.dhcpv6optionrequest.as_deref().and_then(parse_opt_u16) {
                    push_unique16(&mut dhcpv6_by_oro, v, i);
                }
                if let Some(v) = t.dhcpv6options.as_deref().and_then(parse_opt_u16) {
                    push_unique16(&mut dhcpv6_by_options, v, i);
                }
                if let Some(v) = t.dhcpv6vendorcode.as_deref() {
                    let pat = v.trim().to_ascii_lowercase();
                    if pat.is_empty() { continue; }
                    if t.matchtype.eq_ignore_ascii_case("partial") {
                        dhcpv6_vendor_partial.push((pat, i));
                    } else {
                        let e = dhcpv6_vendor_exact.entry(pat).or_default();
                        if !e.contains(&i) { e.push(i); }
                    }
                }
            }
        }
        self.dhcp_by_opt55 = dhcp_by_opt55;
        self.dhcp_by_options = dhcp_by_options;
        self.dhcp_vendor_exact = dhcp_vendor_exact;
        self.dhcp_vendor_partial = dhcp_vendor_partial;
        self.dhcpv6_by_oro = dhcpv6_by_oro;
        self.dhcpv6_by_options = dhcpv6_by_options;
        self.dhcpv6_vendor_exact = dhcpv6_vendor_exact;
        self.dhcpv6_vendor_partial = dhcpv6_vendor_partial;
    }
}

fn huginn_dir() -> String {
    std::env::var("WAVETAIL_HUGINN_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/var/lib/wavetail/huginn-muninn".to_string())
}

impl HuginnDb {
    fn load_dir(dir: &std::path::Path) -> Self {
        let read = |rel: &str| std::fs::read_to_string(dir.join(rel)).ok();
        let mut db = HuginnDb::default();
        if let Some(text) = read("Satori_Fingerprints/json/dhcp.json") {
            if let Ok(v) = serde_json::from_str::<Vec<SatoriEntry>>(&text) { db.dhcp = v; }
        }
        if let Some(text) = read("Satori_Fingerprints/json/dhcpv6.json") {
            if let Ok(v) = serde_json::from_str::<Vec<SatoriEntry>>(&text) { db.dhcpv6 = v; }
        }
        if let Some(text) = read("Combinations/json/dhcp_combinations.json") {
            if let Ok(v) = serde_json::from_str::<Vec<ComboEntry>>(&text) {
                for c in v {
                    if let Some(opt) = parse_opt_u8(&c.dhcp_option55) {
                        db.combos.entry(opt).or_default().push(c);
                    }
                }
            }
        }
        if let Some(text) = read("AppleDB/json/devices.json") {
            if let Ok(v) = serde_json::from_str::<Vec<AppleDevice>>(&text) {
                for d in v {
                    if !d.identifier.is_empty() {
                        db.apple.entry(d.identifier.clone()).or_insert(d);
                    }
                }
            }
        }
        if let Some(text) = read("DHCPv6_Enterprise/json/dhcp6_enterprise.json") {
            if let Ok(v) = serde_json::from_str::<Vec<EnterpriseEntry>>(&text) {
                for e in v {
                    if let Ok(id) = e.value.trim().parse::<u32>() {
                        if let Some(org) = e.organization.filter(|o| !o.is_empty()) {
                            db.enterprises.entry(id).or_insert(org);
                        }
                    }
                }
            }
        }
        if let Some(text) = read("Devices/csv/device.csv") {
            db.devices = load_devices_csv(&text);
            db.device_names = db.devices.iter()
                .map(|(id, p)| (p.simplified_name.clone(), *id))
                .filter(|(n, _)| !n.is_empty())
                .collect();
            db.device_names.sort();
        }
        if let Some(text) = read("Combinations/satori_device_map.json") {
            if let Ok(v) = serde_json::from_str::<HashMap<String, u32>>(&text) {
                db.satori_device_map = v;
            }
        }
        db.build_indexes();
        db
    }
}

impl HuginnDb {
    fn device_chain(&self, id: u32) -> Vec<&DeviceProfile> {
        let mut out = Vec::new();
        let mut cur = Some(id);
        let mut seen = HashSet::new();
        while let Some(id) = cur {
            if !seen.insert(id) || out.len() >= 32 { break; }
            let Some(p) = self.devices.get(&id) else { break };
            out.push(p);
            cur = p.parent_id;
        }
        out
    }

    fn os_profile_name(name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        ["linux", "windows", "mac os", "macos", "ios", "android", "openwrt", "freebsd",
         "openbsd", "netbsd", "solaris", "sunos", "haiku", "tizen", "chrome os", "busybox"]
            .iter().any(|k| n.contains(k))
    }

    fn profile_os(&self, id: u32) -> Option<String> {
        let chain = self.device_chain(id);
        let root = chain.iter().rposition(|p| Self::os_profile_name(&p.name))?;
        let chosen = if root > 0 { chain[root - 1] } else { chain[root] };
        Some(chosen.name.clone())
    }

    fn profile_type(&self, id: u32) -> Option<&'static str> {
        let chain = self.device_chain(id);
        if chain.iter().any(|p| p.tablet) { return Some("tablet"); }
        if chain.iter().any(|p| p.mobile) { return Some("phone"); }
        for p in &chain {
            if let Some(t) = classify_type_text(&p.name) { return Some(t); }
        }
        self.profile_os(id).and_then(|os| classify_type_text(&os))
    }

    fn prefix_device_ids(&self, token: &str, limit: usize) -> Vec<u32> {
        let start = self.device_names.partition_point(|(n, _)| n.as_str() < token);
        let mut ids = Vec::new();
        for (n, id) in &self.device_names[start..] {
            if !n.starts_with(token) { break; }
            ids.push(*id);
            if ids.len() >= limit { break; }
        }
        ids
    }

    fn resolve_entry_device(&self, entry: &SatoriEntry, option55: &[u8]) -> Option<u32> {
        let mut scored: HashMap<u32, u32> = HashMap::new();
        if let Some(id) = self.satori_device_map.get(&entry.name) {
            if self.devices.contains_key(id) {
                *scored.entry(*id).or_default() += 3;
            }
        }
        if let Some(combos) = self.combos.get(option55) {
            for c in combos {
                if c.satori_name.eq_ignore_ascii_case(&entry.name) {
                    if let Some(id) = c.device_id {
                        if self.devices.contains_key(&id) {
                            let boost = match c.device_match.as_deref() {
                                Some("exact-name") => 3,
                                Some("os-name") => 2,
                                _ => 1,
                            };
                            *scored.entry(id).or_default() += boost;
                        }
                    }
                }
            }
        }
        let tokens = entry_tokens(entry);
        for (tok, weight) in &tokens {
            for id in self.prefix_device_ids(tok, 32) {
                *scored.entry(id).or_default() += *weight;
                if self.devices.get(&id).is_some_and(|p| {
                    p.simplified_name == *tok || p.simplified_name == format!("{tok}os")
                }) {
                    *scored.entry(id).or_default() += *weight;
                }
            }
        }
        let mut best: Option<(u32, (u32, u8, u32))> = None;
        for (id, mut score) in scored {
            if !self.devices.contains_key(&id) { continue; }
            let chain = self.device_chain(id);
            for (tok, weight) in &tokens {
                if chain.iter().any(|p| norm_name(&p.name).contains(tok)) {
                    score = score.saturating_add(*weight);
                }
            }
            let os_bonus = u8::from(self.profile_os(id).is_some());
            let rank = (score, os_bonus, chain.len() as u32);
            if best.is_none_or(|(_, br)| rank > br) {
                best = Some((id, rank));
            }
        }
        best.map(|(id, _)| id)
    }

    fn resolve_dhcp_peers(
        &self,
        pattern: &str,
        option55: &[u8],
        option_order: &[u8],
        msg_type: Option<u8>,
    ) -> Vec<usize> {
        let mut peers = Vec::new();
        for (idx, entry) in self.dhcp.iter().enumerate() {
            let mut vendor_hit = false;
            let mut has_opt_test = false;
            let mut opt_match = false;
            for t in &entry.tests {
                if t.ipttl.is_some() { continue; }
                if !t.dhcptype.is_empty() && !dhcptype_matches(&t.dhcptype, msg_type) { continue; }
                if let Some(vcpat) = t.dhcpvendorcode.as_deref() {
                    if vcpat.trim().to_ascii_lowercase().contains(pattern) {
                        vendor_hit = true;
                    }
                }
                let partial = t.matchtype.eq_ignore_ascii_case("partial");
                if let Some(fp) = t.dhcpoption55.as_deref().and_then(parse_opt_u8) {
                    has_opt_test = true;
                    if !option55.is_empty()
                        && (if partial { option55.starts_with(&fp) } else { option55 == fp.as_slice() })
                    {
                        opt_match = true;
                    }
                } else if let Some(opts) = t.dhcpoptions.as_deref().and_then(parse_opt_u8) {
                    has_opt_test = true;
                    if !option_order.is_empty() && option_order == opts.as_slice() {
                        opt_match = true;
                    }
                }
            }
            if vendor_hit && (!has_opt_test || opt_match) {
                peers.push(idx);
            }
        }
        peers
    }
}

fn load_huginn_db() -> &'static HuginnDb {
    static HUGINN_DB: OnceLock<HuginnDb> = OnceLock::new();
    HUGINN_DB.get_or_init(|| HuginnDb::load_dir(&std::path::PathBuf::from(huginn_dir())))
}

fn dhcptype_matches(name: &str, msg_type: Option<u8>) -> bool {
    if name.is_empty() || name.eq_ignore_ascii_case("any") { return true; }
    let Some(mt) = msg_type else { return true; };
    let want = match name.to_ascii_lowercase().as_str() {
        "discover" => 1,
        "offer" => 2,
        "request" => 3,
        "decline" => 4,
        "ack" => 5,
        "nak" => 6,
        "release" => 7,
        "inform" => 8,
        _ => return true,
    };
    want == mt
}

fn dhcpv6type_matches(name: &str, msg_type: Option<u8>) -> bool {
    if name.is_empty() || name.eq_ignore_ascii_case("any") { return true; }
    let Some(mt) = msg_type else { return true; };
    let want = match name.to_ascii_lowercase().as_str() {
        "solicit" => 1,
        "advertise" => 2,
        "request" => 3,
        "confirm" => 4,
        "renew" => 5,
        "rebind" => 6,
        "reply" => 7,
        "release" => 8,
        "decline" => 9,
        "reconfigure" => 10,
        "information-request" => 11,
        _ => return true,
    };
    want == mt
}

#[derive(Debug, Clone)]
struct SatoriMatch {
    idx: usize,
    score: u32,
    vendor_rank: u8,
    vendor_partial_pattern: Option<String>,
    ambiguous: bool,
}

fn satori_entries_differ(a: &SatoriEntry, b: &SatoriEntry) -> bool {
    a.name != b.name
        || a.os_name != b.os_name
        || a.os_class != b.os_class
        || a.device_type != b.device_type
        || a.device_vendor != b.device_vendor
}

fn match_satori_dhcp(
    db: &HuginnDb,
    option55: &[u8],
    option_order: &[u8],
    vendor_class: Option<&str>,
    msg_type: Option<u8>,
) -> Option<SatoriMatch> {
    let mut candidates: Vec<usize> = Vec::new();
    if !option55.is_empty() {
        if let Some(v) = db.dhcp_by_opt55.get(option55) { candidates.extend(v); }
    }
    if !option_order.is_empty() {
        if let Some(v) = db.dhcp_by_options.get(option_order) { candidates.extend(v); }
    }
    let vc_norm = vendor_class
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(vc) = &vc_norm {
        if let Some(v) = db.dhcp_vendor_exact.get(vc) { candidates.extend(v); }
        for (pat, i) in &db.dhcp_vendor_partial {
            if vc.contains(pat) { candidates.push(*i); }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    type SatoriScore = (u8, u8, u32, u32, u32);
    let mut best: Option<(SatoriMatch, SatoriScore)> = None;
    for idx in candidates {
        let entry = &db.dhcp[idx];
        let mut opt55_score = 0u32;
        let mut opt55_spec = 0u32;
        let mut opts_score = 0u32;
        let mut opts_spec = 0u32;
        let mut vendor_score = 0u32;
        let mut vendor_spec = 0u32;
        let mut vendor_rank = 0u8;
        let mut vendor_tests = 0u32;
        let mut vendor_matched = false;
        let mut vendor_partial_pattern: Option<String> = None;
        for t in &entry.tests {
            if t.ipttl.is_some() { continue; }
            if !t.dhcptype.is_empty() && !dhcptype_matches(&t.dhcptype, msg_type) { continue; }
            let partial = t.matchtype.eq_ignore_ascii_case("partial");
            let weight = t.weight.parse::<u32>().unwrap_or(0);
            if let Some(fp) = t.dhcpoption55.as_deref().and_then(parse_opt_u8) {
                if !option55.is_empty()
                    && (if partial { option55.starts_with(&fp) } else { option55 == fp.as_slice() })
                {
                    opt55_score = opt55_score.max(weight);
                    opt55_spec = opt55_spec.max(if partial { 1 } else { 2 });
                }
            } else if let Some(opts) = t.dhcpoptions.as_deref().and_then(parse_opt_u8) {
                if !option_order.is_empty() && option_order == opts.as_slice() {
                    opts_score = opts_score.max(weight);
                    opts_spec = opts_spec.max(1);
                }
            } else if let Some(vcpat) = t.dhcpvendorcode.as_deref() {
                vendor_tests = vendor_tests.saturating_add(1);
                if let Some(vc) = &vc_norm {
                    let pat = vcpat.trim().to_ascii_lowercase();
                    if !pat.is_empty() {
                        let ok = if partial { vc.contains(&pat) } else { *vc == pat };
                        if ok {
                            vendor_matched = true;
                            vendor_score = vendor_score.max(weight);
                            vendor_rank = vendor_rank.max(if partial { 1 } else { 2 });
                            vendor_spec = vendor_spec.max(if partial { 3 } else { 4 });
                            if partial && vendor_partial_pattern.as_ref().is_none_or(|p| pat.len() > p.len())
                            {
                                vendor_partial_pattern = Some(pat);
                            }
                        }
                    }
                }
            }
        }
        let score = opt55_score.saturating_add(opts_score).saturating_add(vendor_score);
        let specificity = opt55_spec.saturating_add(opts_spec).saturating_add(vendor_spec);
        let matched_categories = u32::from(opt55_score > 0)
            .saturating_add(u32::from(opts_score > 0))
            .saturating_add(u32::from(vendor_score > 0));
        if matched_categories == 0 || score == 0 { continue; }
        let vendor_conflict = vc_norm.is_some() && vendor_tests > 0 && !vendor_matched;
        let rank = (vendor_rank, u8::from(!vendor_conflict), score, matched_categories, specificity);
        let cand = SatoriMatch { idx, score, vendor_rank, vendor_partial_pattern, ambiguous: false };
        match &mut best {
            None => best = Some((cand, rank)),
            Some((bm, brank)) => {
                if rank > *brank {
                    *bm = cand;
                    *brank = rank;
                } else if rank == *brank && satori_entries_differ(&db.dhcp[bm.idx], entry) {
                    bm.ambiguous = true;
                }
            }
        }
    }
    best.map(|(m, _)| m)
}

fn match_satori_dhcpv6(
    db: &HuginnDb,
    oro: &[u16],
    option_order: &[u16],
    vendor_code: Option<&str>,
    msg_type: Option<u8>,
) -> Option<SatoriMatch> {
    let mut candidates: Vec<usize> = Vec::new();
    if !oro.is_empty() {
        if let Some(v) = db.dhcpv6_by_oro.get(oro) { candidates.extend(v); }
    }
    if !option_order.is_empty() {
        if let Some(v) = db.dhcpv6_by_options.get(option_order) { candidates.extend(v); }
    }
    let vc_norm = vendor_code
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(vc) = &vc_norm {
        if let Some(v) = db.dhcpv6_vendor_exact.get(vc) { candidates.extend(v); }
        for (pat, i) in &db.dhcpv6_vendor_partial {
            if vc.contains(pat) { candidates.push(*i); }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    type SatoriScore = (u8, u8, u32, u32, u32);
    let mut best: Option<(SatoriMatch, SatoriScore)> = None;
    for idx in candidates {
        let entry = &db.dhcpv6[idx];
        let mut oro_score = 0u32;
        let mut oro_spec = 0u32;
        let mut opts_score = 0u32;
        let mut opts_spec = 0u32;
        let mut vendor_score = 0u32;
        let mut vendor_spec = 0u32;
        let mut vendor_rank = 0u8;
        let mut vendor_tests = 0u32;
        let mut vendor_matched = false;
        let mut vendor_partial_pattern: Option<String> = None;
        for t in &entry.tests {
            if !t.dhcpv6type.is_empty() && !dhcpv6type_matches(&t.dhcpv6type, msg_type) { continue; }
            let partial = t.matchtype.eq_ignore_ascii_case("partial");
            let weight = t.weight.parse::<u32>().unwrap_or(0);
            if let Some(fp) = t.dhcpv6optionrequest.as_deref().and_then(parse_opt_u16) {
                if !oro.is_empty() && oro == fp.as_slice() {
                    oro_score = oro_score.max(weight);
                    oro_spec = oro_spec.max(2);
                }
            } else if let Some(opts) = t.dhcpv6options.as_deref().and_then(parse_opt_u16) {
                if !option_order.is_empty() && option_order == opts.as_slice() {
                    opts_score = opts_score.max(weight);
                    opts_spec = opts_spec.max(1);
                }
            } else if let Some(vcpat) = t.dhcpv6vendorcode.as_deref() {
                vendor_tests = vendor_tests.saturating_add(1);
                if let Some(vc) = &vc_norm {
                    let pat = vcpat.trim().to_ascii_lowercase();
                    if !pat.is_empty() {
                        let ok = if partial { vc.contains(&pat) } else { *vc == pat };
                        if ok {
                            vendor_matched = true;
                            vendor_score = vendor_score.max(weight);
                            vendor_rank = vendor_rank.max(if partial { 1 } else { 2 });
                            vendor_spec = vendor_spec.max(if partial { 3 } else { 4 });
                            if partial && vendor_partial_pattern.as_ref().is_none_or(|p| pat.len() > p.len())
                            {
                                vendor_partial_pattern = Some(pat);
                            }
                        }
                    }
                }
            }
        }
        let score = oro_score.saturating_add(opts_score).saturating_add(vendor_score);
        let specificity = oro_spec.saturating_add(opts_spec).saturating_add(vendor_spec);
        let matched_categories = u32::from(oro_score > 0)
            .saturating_add(u32::from(opts_score > 0))
            .saturating_add(u32::from(vendor_score > 0));
        if matched_categories == 0 || score == 0 { continue; }
        let vendor_conflict = vc_norm.is_some() && vendor_tests > 0 && !vendor_matched;
        let rank = (vendor_rank, u8::from(!vendor_conflict), score, matched_categories, specificity);
        let cand = SatoriMatch { idx, score, vendor_rank, vendor_partial_pattern, ambiguous: false };
        match &mut best {
            None => best = Some((cand, rank)),
            Some((bm, brank)) => {
                if rank > *brank {
                    *bm = cand;
                    *brank = rank;
                } else if rank == *brank && satori_entries_differ(&db.dhcpv6[bm.idx], entry) {
                    bm.ambiguous = true;
                }
            }
        }
    }
    best.map(|(m, _)| m)
}

fn entry_tokens(entry: &SatoriEntry) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = Vec::new();
    let mut add = |s: &str, weight: u32| {
        for tok in s.to_ascii_lowercase().split(|c: char| !c.is_ascii_alphanumeric()) {
            if tok.len() < 4 { continue; }
            if let Some(existing) = out.iter_mut().find(|(t, _)| t == tok) {
                existing.1 = existing.1.max(weight);
            } else {
                out.push((tok.to_string(), weight));
            }
        }
    };
    add(&entry.name, 3);
    add(&entry.device_type, 2);
    add(&entry.device_vendor, 2);
    add(&entry.os_name, 1);
    add(&entry.os_class, 1);
    out
}

fn os_family(label: &str) -> Option<&'static str> {
    let l = label.to_ascii_lowercase();
    if l.contains("linux") || l.contains("openwrt") || l.contains("busybox") {
        Some("linux")
    } else if l.contains("windows") {
        Some("windows")
    } else if l.contains("mac os") || l.contains("macos") {
        Some("macos")
    } else if l.contains("ios") || l.contains("iphone") || l.contains("ipad") {
        Some("ios")
    } else if l.contains("android") {
        Some("android")
    } else if l.contains("bsd") || l.contains("unix") {
        Some("unix")
    } else {
        None
    }
}

struct Consensus {
    os: String,
    ty: &'static str,
    vendor: Option<String>,
    conflicts: Vec<(&'static str, String)>,
    evidence: Vec<String>,
}

fn satori_consensus(db: &HuginnDb, peers: &[usize], option55: &[u8]) -> Option<Consensus> {
    if peers.len() < 2 { return None; }
    let mut labels: Vec<String> = Vec::new();
    let mut types: Vec<(String, Option<&'static str>)> = Vec::new();
    let mut evidence = Vec::new();
    let mut vendors: Vec<String> = Vec::new();
    for &idx in peers {
        let entry = &db.dhcp.get(idx)?;
        evidence.push(format!("huginn:{}", entry.name));
        if !entry.device_vendor.is_empty() {
            vendors.push(entry.device_vendor.clone());
        }
        let pid = db.resolve_entry_device(entry, option55);
        let prof_os = pid.and_then(|id| db.profile_os(id));
        let os = prof_os.or_else(|| {
            if !entry.os_name.is_empty() { Some(entry.os_name.clone()) }
            else if !entry.os_class.is_empty() { Some(entry.os_class.clone()) }
            else { None }
        });
        if let Some(o) = os { labels.push(o); }
        let ty = if pid.and_then(|id| db.profile_os(id)).is_some() {
            pid.and_then(|id| db.profile_type(id)).or_else(|| satori_type(entry))
        } else {
            satori_type(entry).or_else(|| pid.and_then(|id| db.profile_type(id)))
        };
        types.push((entry.name.clone(), ty));
    }
    let known: Vec<&str> = labels.iter().filter_map(|l| os_family(l)).collect();
    let os = if !known.is_empty() && known.iter().all(|f| *f == known[0]) {
        let fam = known[0];
        if fam == "linux" {
            if labels.iter().any(|l| l.to_ascii_lowercase().contains("embedded linux")) {
                "Embedded Linux".to_string()
            } else if labels.iter().any(|l| l.to_ascii_lowercase().contains("openwrt")) {
                "OpenWrt".to_string()
            } else {
                labels.iter().min_by_key(|l| l.len()).cloned().unwrap_or_else(|| "Linux".into())
            }
        } else {
            labels.first().cloned().unwrap_or_else(|| fam.to_string())
        }
    } else {
        return None;
    };
    let ty = classify_type_text(&os)?;
    let mut conflicts: Vec<(&'static str, String)> = Vec::new();
    for (name, t) in &types {
        if let Some(t) = t {
            if *t != ty && !conflicts.iter().any(|(ct, _)| ct == t) {
                conflicts.push((*t, name.clone()));
            }
        }
    }
    let vendor = if vendors.len() == peers.len() {
        let first = &vendors[0];
        if vendors.iter().all(|v| v == first) { Some(first.clone()) } else { None }
    } else {
        None
    };
    Some(Consensus { os, ty, vendor, conflicts, evidence })
}

fn classify_type_text(s: &str) -> Option<&'static str> {
    let v = s.to_ascii_lowercase();
    if v.is_empty() { return None; }
    if v.contains("printer") || v.contains("scanner") { return Some("printer"); }
    if v.contains("camera") { return Some("camera"); }
    if v.contains("voip") || v.contains("ip phone") || v.contains("video phone") || v.contains("video conferencing") { return Some("voip"); }
    if v.contains("game console") { return Some("gaming"); }
    if v.contains("router") || v.contains("access point") || v.contains("wireless controller") || v.contains("switch") || v.contains("firewall") || v.contains("load balancer") || v.contains("network diagnostics") { return Some("network"); }
    if v.contains("storage") || v.contains("nas") { return Some("nas"); }
    if v.contains("tablet") || v.contains("ipad") || v.contains("ebook") { return Some("tablet"); }
    if v.contains("smartphone") || v.contains("iphone") || v.contains("ipod") || v.contains("pda") || v.contains("phone") { return Some("phone"); }
    if v.contains("android") { return Some("phone"); }
    if v.contains("smart tv") || v.contains("dvr") || v.contains("iptv") || v.contains("digital media player") || v.contains("digital signage") || v.contains("multimedia device") || v.contains("media link controller") || v.contains("video equipment") { return Some("media"); }
    if v.contains("speaker") || v.contains("audio") || v.contains("homepod") || v.contains("airpods") { return Some("speaker"); }
    if v.contains("watch") || v.contains("wearable") { return Some("wearable"); }
    if v.contains("ups") || v.contains("sensor") || v.contains("miscellaneous") || v.contains("key lock box") || v.contains("iot") || v.contains("dsp") { return Some("iot"); }
    if v.contains("workstation") || v.contains("thin client") || v.contains("desktop") || v.contains("laptop") || v.contains("computer") || v.contains("windows") || v.contains("linux") || v.contains("openwrt") || v.contains("busybox") || v.contains("mac os") || v.contains("bsd") || v.contains("solaris") || v.contains("chrome") || v.contains("tizen") || v.contains("haiku") || v.contains("os/2") { return Some("computer"); }
    None
}

fn satori_type(entry: &SatoriEntry) -> Option<&'static str> {
    if let Some(t) = classify_type_text(&entry.device_type) { return Some(t); }
    let n = entry.name.to_ascii_lowercase();
    if n.contains("ipad") || n.contains("tablet") { return Some("tablet"); }
    if n.contains("iphone") || n.contains("ipod") || n.contains("android") || n.contains("pixel") { return Some("phone"); }
    if let Some(t) = classify_type_text(&entry.name) { return Some(t); }
    let os = format!("{} {}", entry.os_name, entry.os_class).to_ascii_lowercase();
    if os.contains("android") || os.contains("ios") || os.contains("iphone") { return Some("phone"); }
    if os.contains("windows") || os.contains("linux") || os.contains("mac") || os.contains("bsd") || os.contains("solaris") || os.contains("chrome") || os.contains("tizen") || os.contains("haiku") || os.contains("os/2") { return Some("computer"); }
    None
}

fn apple_type(kind: &str, name: &str) -> Option<&'static str> {
    let k = format!("{kind} {name}").to_ascii_lowercase();
    if k.contains("iphone") || k.contains("ipod") { return Some("phone"); }
    if k.contains("ipad") { return Some("tablet"); }
    if k.contains("macbook") || k.contains("imac") || k.contains("mac mini") || k.contains("mac studio") || k.contains("mac pro") || k.contains("powerbook") || k.contains("powermac") { return Some("computer"); }
    if k.contains("apple tv") || k.contains("airport") || k.contains("display") { return Some("media"); }
    if k.contains("homepod") || k.contains("airpods") || k.contains("beats") || k.contains("audio") { return Some("speaker"); }
    if k.contains("watch") { return Some("wearable"); }
    if k.contains("airtag") { return Some("iot"); }
    None
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FingerprintData {
    pub oui_vendor: Option<String>,
    pub mac_randomized: Option<bool>,
    pub dhcpv4: Option<Value>,
    pub dhcpv6: Option<Value>,
    pub mdns: Option<Value>,
}

pub fn from_state(f: &HashMap<String, Value, impl std::hash::BuildHasher>) -> FingerprintData {
    FingerprintData {
        oui_vendor: f.get("oui_vendor").and_then(|v| v.as_str()).map(String::from),
        mac_randomized: f.get("mac_randomized").and_then(serde_json::Value::as_bool),
        dhcpv4: f.get("dhcp_fingerprint").cloned(),
        dhcpv6: f.get("dhcpv6_fingerprint").cloned(),
        mdns: f.get("mdns_fingerprint").cloned(),
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DeviceClass {
    pub vendor: Option<String>,
    pub device_vendor: Option<String>,
    pub device_type: Option<String>,
    pub device_model: Option<String>,
    pub device_model_name: Option<String>,
    pub device_os: Option<String>,
    pub device_db: Option<String>,
    pub confidence: Option<String>,
    pub mac_randomized: bool,
    pub evidence: Vec<String>,
    pub conflicts: Vec<String>,
}

#[derive(Debug, Clone)]
struct Hit {
    ty: String,
    conf: u8, // 3 high, 2 medium, 1 low
    evidence: String,
    os: Option<String>,
    db: Option<String>,
}

fn push_hit(hits: &mut Vec<Hit>, ty: &str, conf: u8, evidence: String, os: Option<String>, db: Option<String>) {
    hits.push(Hit { ty: ty.to_string(), conf, evidence, os, db });
}

fn mdns_model_type(model: &str) -> Option<&'static str> {
    let lower = model.to_ascii_lowercase();
    if lower.starts_with("iphone") { Some("phone") }
    else if lower.starts_with("ipad") { Some("tablet") }
    else if lower.starts_with("mac") || lower.contains("macbook") || lower.contains("imac") { Some("computer") }
    else if lower.starts_with("appletv") { Some("media") }
    else if lower.starts_with("watch") { Some("wearable") }
    else if lower.starts_with("audioaccessory") || lower.contains("homepod") { Some("speaker") }
    else if lower.starts_with("ipod") { Some("media") }
    else { None }
}

fn mdns_service_type(svc: &str) -> Option<&'static str> {
    let s = svc.to_ascii_lowercase();
    if s.starts_with("_ipp") || s.starts_with("_pdl-datastream") || s.starts_with("_printer") || s.starts_with("_lpd") {
        Some("printer")
    } else if s.starts_with("_axis-video") || s.starts_with("_rtsp") || s.starts_with("_camera") || s.starts_with("_onvif") {
        Some("camera")
    } else if s.starts_with("_airplay") || s.starts_with("_raop") || s.starts_with("_googlecast") || s.starts_with("_androidtvremote") || s.starts_with("_spotify-connect") || s.starts_with("_sonos") || s.starts_with("_amzn-wplay") {
        Some(if s.starts_with("_raop") || s.starts_with("_sonos") || s.starts_with("_spotify") { "speaker" } else { "media" })
    } else if s.starts_with("_hap") || s.starts_with("_homekit") || s.starts_with("_matter") || s.starts_with("_esphome") {
        Some("iot")
    } else if s.starts_with("_ssh") || s.starts_with("_sftp-ssh") || s.starts_with("_smb") || s.starts_with("_workstation") {
        Some("computer")
    } else {
        None
    }
}

fn host_type(host: &str) -> Option<&'static str> {
    let h = host.to_ascii_lowercase();
    if h.contains("iphone") || h.contains("android") || h.contains("pixel") { return Some("phone"); }
    if h.contains("ipad") || h.contains("tablet") { return Some("tablet"); }
    if h.contains("macbook") || h.contains("laptop") || h.contains("desktop") || h.contains("thinkpad") || h.contains("windows") || h.contains("linux") { return Some("computer"); }
    if h.contains("printer") || h.contains("laserjet") || h.contains("officejet") || h.contains("canon") || h.contains("brother") || h.contains("epson") { return Some("printer"); }
    if h.contains("chromecast") || h.contains("appletv") || h.contains("roku") || h.contains("firetv") || h.contains("tv") { return Some("media"); }
    if h.contains("sonos") || h.contains("speaker") || h.contains("homepod") { return Some("speaker"); }
    if h.contains("camera") || h.contains("cam-") { return Some("camera"); }
    None
}

fn vendor_class_type(vc: &str) -> Option<&'static str> {
    let v = vc.to_ascii_lowercase();
    if v.contains("android") { return Some("phone"); }
    if v.contains("iphone") { return Some("phone"); }
    if v.contains("ipad") { return Some("tablet"); }
    if v.contains("msft") || v.contains("microsoft") || v.contains("windows") || v.contains("mac os") || v.contains("macintosh") { return Some("computer"); }
    if v.contains("canon") || v.contains("hewlett") || v.contains("hp ") || v.contains("brother") || v.contains("epson") || v.contains("xerox") || v.contains("lexmark") || v.contains("kyocera") { return Some("printer"); }
    if v.contains("sonos") { return Some("speaker"); }
    if v.contains("roku") || v.contains("chromecast") || v.contains("androidtv") || v.contains("fire tv") || v.contains("appletv") { return Some("media"); }
    if v.contains("cisco") || v.contains("polycom") || v.contains("yealink") || v.contains("grandstream") || v.contains("snom") || v.contains("avaya") { return Some("voip"); }
    if v.contains("espressif") || v.contains("tuya") || v.contains("shelly") || v.contains("tasmota") { return Some("iot"); }
    if v.contains("dhcpcd") || v.contains("udhcp") || v.contains("linux") { return Some("computer"); }
    None
}

fn vendor_fallback(vendor: &str) -> Option<(&'static str, &'static str)> {
    let v = vendor.to_ascii_lowercase();
    if v.contains("canon") || v.contains("brother") || v.contains("epson") || v.contains("lexmark") || v.contains("kyocera") || v.contains("xerox") { return Some(("printer", "low")); }
    if v.contains("axis communications") || v.contains("hikvision") || v.contains("dahua") || v.contains("hanwha") { return Some(("camera", "low")); }
    if v.contains("polycom") || v.contains("yealink") || v.contains("grandstream") || v.contains("snom") || v.contains("avaya") { return Some(("voip", "low")); }
    if v.contains("sonos") || v.contains("bose") || v.contains("harman") { return Some(("speaker", "low")); }
    if v.contains("roku") { return Some(("media", "low")); }
    if v.contains("cisco") || v.contains("ubiquiti") || v.contains("aruba") || v.contains("juniper") || v.contains("tp-link") || v.contains("netgear") { return Some(("network", "low")); }
    if v.contains("raspberry pi") || v.contains("espressif") || v.contains("tuya") { return Some(("iot", "low")); }
    None
}

/// Classify a device from state fields already recorded by the proxies.
#[must_use] pub fn classify_from_state(f: &HashMap<String, Value, impl std::hash::BuildHasher>) -> DeviceClass {
    classify_with_db(f, load_huginn_db())
}

fn classify_with_db(f: &HashMap<String, Value, impl std::hash::BuildHasher>, db: &HuginnDb) -> DeviceClass {
    let vendor = f.get("oui_vendor").and_then(|v| v.as_str()).map(String::from);
    let mac_randomized = f.get("mac_randomized").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let dhcp4 = f.get("dhcp_fingerprint");
    let dhcp6 = f.get("dhcpv6_fingerprint");
    let mdns = f.get("mdns_fingerprint");
    let mut out = DeviceClass { vendor: vendor.clone(), mac_randomized, ..Default::default() };
    let mut evidence: Vec<String> = Vec::new();
    let mut hits: Vec<Hit> = Vec::new();
    if let Some(v) = &vendor { evidence.push(format!("oui:{v}")); }
    if mac_randomized { evidence.push("mac:randomized".into()); }

    if let Some(m) = mdns {
        if let Some(models) = m.get("models").and_then(|v| v.as_array()) {
            for mv in models.iter().filter_map(|x| x.as_str()) {
                if out.device_model.is_none() { out.device_model = Some(mv.to_string()); }
                evidence.push(format!("mdns:model={mv}"));
                if let Some(apple) = db.apple.get(mv) {
                    if !apple.name.is_empty() {
                        out.device_model_name = Some(apple.name.clone());
                        evidence.push(format!("huginn:apple={} ({mv})", apple.name));
                        if out.device_vendor.is_none() { out.device_vendor = Some("Apple".into()); }
                        if let Some(t) = apple_type(&apple.kind, &apple.name) {
                            push_hit(&mut hits, t, 3, format!("huginn:apple={}", apple.name), None, Some(apple.name.clone()));
                        }
                    }
                }
                if let Some(t) = mdns_model_type(mv) {
                    push_hit(&mut hits, t, 3, format!("mdns:model={mv}"), None, None);
                }
            }
        }
        if let Some(services) = m.get("services").and_then(|v| v.as_array()) {
            for svc in services.iter().filter_map(|x| x.as_str()) {
                evidence.push(format!("mdns:service={svc}"));
                if let Some(t) = mdns_service_type(svc) {
                    push_hit(&mut hits, t, 3, format!("mdns:service={svc}"), None, None);
                }
            }
        }
        if let Some(instances) = m.get("instances").and_then(|v| v.as_array()) {
            for inst in instances.iter().filter_map(|x| x.as_str()) {
                evidence.push(format!("mdns:instance={inst}"));
                if let Some(t) = vendor_class_type(inst).or_else(|| host_type(inst)) {
                    push_hit(&mut hits, t, 2, format!("mdns:instance={inst}"), None, None);
                }
            }
        }
        if let Some(hosts) = m.get("hostnames").and_then(|v| v.as_array()) {
            for h in hosts.iter().filter_map(|x| x.as_str()) {
                evidence.push(format!("mdns:hostname={h}"));
                if let Some(t) = host_type(h) {
                    push_hit(&mut hits, t, 2, format!("mdns:hostname={h}"), None, None);
                }
            }
        }
        if let Some(txt) = m.get("txt").and_then(|v| v.as_array()) {
            for t in txt.iter().filter_map(|x| x.as_str()) {
                evidence.push(format!("mdns:txt={t}"));
            }
        }
    }

    if let Some(d4) = dhcp4 {
        let option55: Vec<u8> = d4
            .get("option55")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect())
            .unwrap_or_default();
        let option_order: Vec<u8> = d4
            .get("option_order")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect())
            .unwrap_or_default();
        let msg_type = d4.get("msg_type").and_then(serde_json::Value::as_u64).and_then(|n| u8::try_from(n).ok());
        let vendor_class = d4.get("vendor_class").and_then(|v| v.as_str());
        if let Some(vc) = vendor_class {
            if !vc.is_empty() {
                evidence.push(format!("dhcpv4:vendor_class={vc}"));
                if let Some(t) = vendor_class_type(vc) {
                    push_hit(&mut hits, t, 2, format!("dhcpv4:vendor_class={vc}"), None, None);
                }
            }
        }
        if let Some(host) = d4.get("hostname").and_then(|v| v.as_str()) {
            if !host.is_empty() {
                evidence.push(format!("dhcpv4:hostname={host}"));
                if let Some(t) = host_type(host) {
                    push_hit(&mut hits, t, 2, format!("dhcpv4:hostname={host}"), None, None);
                }
            }
        }
        if !option55.is_empty() {
            let list: Vec<String> = option55.iter().map(std::string::ToString::to_string).collect();
            evidence.push(format!("dhcpv4:option55={}", list.join(",")));
        }
        if !option_order.is_empty() {
            let list: Vec<String> = option_order.iter().map(std::string::ToString::to_string).collect();
            evidence.push(format!("dhcpv4:option_order={}", list.join(",")));
        }
        let mut huginn_typed = false;
        let mut huginn_ambiguous = false;
        if let Some(m) = match_satori_dhcp(db, &option55, &option_order, vendor_class, msg_type) {
            // Without a vendor-code match, a tie between several Satori
            // entries is usually a generic option55 fingerprint shared by
            // many devices (e.g. udhcp/Kindle/cameras). Do not claim a
            // specific model/OS from an arbitrary database-order winner.
            if !m.ambiguous || m.vendor_rank > 0 {
                let consensus = m.vendor_partial_pattern.as_deref().and_then(|pat| {
                    let peers = db.resolve_dhcp_peers(pat, &option55, &option_order, msg_type);
                    satori_consensus(db, &peers, &option55)
                });
                if let Some(c) = consensus {
                    evidence.extend(c.evidence);
                    evidence.push(format!("huginn-device:{}", c.os));
                    push_hit(&mut hits, c.ty, 2, format!("huginn-device:{}", c.os), Some(c.os.clone()), Some(c.os.clone()));
                    huginn_typed = true;
                    if out.device_db.is_none() { out.device_db = Some(c.os.clone()); }
                    if out.device_os.is_none() { out.device_os = Some(c.os.clone()); }
                    if out.device_vendor.is_none() { out.device_vendor = c.vendor; }
                    for (ty, name) in c.conflicts {
                        push_hit(&mut hits, ty, 2, format!("huginn:{name}"), None, Some(name));
                    }
                } else {
                    let entry = &db.dhcp[m.idx];
                    let name = entry.name.clone();
                    evidence.push(format!("huginn:{name}"));
                    let pid = db.resolve_entry_device(entry, &option55);
                    let prof_os = pid.and_then(|id| db.profile_os(id));
                    let prof_ty = pid.and_then(|id| db.profile_type(id));
                    let os = prof_os.or_else(|| {
                        if !entry.os_name.is_empty() { Some(entry.os_name.clone()) }
                        else if !entry.os_class.is_empty() { Some(entry.os_class.clone()) }
                        else { None }
                    });
                    let vend = if entry.device_vendor.is_empty() { None } else { Some(entry.device_vendor.clone()) };
                    if let Some(t) = satori_type(entry).or(prof_ty) {
                        let conf = if m.score >= 10 { 3 } else if m.score >= 5 { 2 } else { 1 };
                        push_hit(&mut hits, t, conf, format!("huginn:{name}"), os.clone(), Some(name.clone()));
                        huginn_typed = true;
                    }
                    if out.device_db.is_none() { out.device_db = Some(name.clone()); }
                    if out.device_os.is_none() { out.device_os = os; }
                    if out.device_vendor.is_none() { out.device_vendor = vend; }
                    if let Some(combos) = db.combos.get(&option55) {
                        if let Some(c) = combos.iter().find(|c| c.satori_name.eq_ignore_ascii_case(&name)) {
                            if out.device_vendor.is_none() && !c.device_vendor.is_empty() {
                                out.device_vendor = Some(c.device_vendor.clone());
                            }
                        }
                    }
                }
            } else {
                huginn_ambiguous = true;
            }
        }
        if !huginn_typed && !option55.is_empty() {
            if let Some(combos) = db.combos.get(&option55) {
                let mut seen_types: HashSet<&'static str> = HashSet::new();
                let mut names: HashSet<&str> = HashSet::new();
                let mut vendors: HashSet<&str> = HashSet::new();
                for c in combos {
                    if let Some(t) = classify_type_text(&c.device_type) {
                        seen_types.insert(t);
                        if !c.satori_name.is_empty() { names.insert(c.satori_name.as_str()); }
                        if !c.device_vendor.is_empty() { vendors.insert(c.device_vendor.as_str()); }
                    }
                }
                let conf = if seen_types.len() == 1 { 2 } else { 1 };
                let mut emitted: HashSet<&'static str> = HashSet::new();
                for c in combos {
                    if let Some(t) = classify_type_text(&c.device_type) {
                        if emitted.insert(t) {
                            let ev = format!("huginn-combo:{}", c.satori_name);
                            evidence.push(ev.clone());
                            let db_hit = if huginn_ambiguous { None } else { Some(c.satori_name.clone()) };
                            push_hit(&mut hits, t, conf, ev, None, db_hit);
                        }
                    }
                }
                if !huginn_ambiguous && out.device_db.is_none() && names.len() == 1 {
                    out.device_db = names.iter().next().map(|s| (*s).to_string());
                }
                if !huginn_ambiguous && out.device_vendor.is_none() && vendors.len() == 1 {
                    out.device_vendor = vendors.iter().next().map(|s| (*s).to_string());
                }
            }
        }
        if let Some(t) = d4.get("client_id_type").and_then(serde_json::Value::as_u64) {
            evidence.push(format!("dhcpv4:client_id_type={t}"));
        }
        if let Some(m) = d4.get("max_msg_size").and_then(serde_json::Value::as_u64) {
            evidence.push(format!("dhcpv4:max_msg_size={m}"));
        }
    }

    if let Some(d6) = dhcp6 {
        if let Some(t) = d6.get("duid_type").and_then(serde_json::Value::as_u64) {
            evidence.push(format!("dhcpv6:duid_type={t}"));
        }
        let oro: Vec<u16> = d6
            .get("oro")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok())).collect())
            .unwrap_or_default();
        if !oro.is_empty() {
            let list: Vec<String> = oro.iter().map(std::string::ToString::to_string).collect();
            evidence.push(format!("dhcpv6:oro={}", list.join(",")));
        }
        let option_order: Vec<u16> = d6
            .get("option_order")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok())).collect())
            .unwrap_or_default();
        if !option_order.is_empty() {
            let list: Vec<String> = option_order.iter().map(std::string::ToString::to_string).collect();
            evidence.push(format!("dhcpv6:option_order={}", list.join(",")));
        }
        let msg_type = d6.get("msg_type").and_then(serde_json::Value::as_u64).and_then(|n| u8::try_from(n).ok());
        if let Some(uc) = d6.get("user_class").and_then(|v| v.as_str()) {
            if !uc.is_empty() {
                evidence.push(format!("dhcpv6:user_class={uc}"));
                if let Some(t) = vendor_class_type(uc) {
                    push_hit(&mut hits, t, 2, format!("dhcpv6:user_class={uc}"), None, None);
                }
            }
        }
        if let Some(fqdn) = d6.get("fqdn").and_then(|v| v.as_str()) {
            if !fqdn.is_empty() {
                evidence.push(format!("dhcpv6:fqdn={fqdn}"));
                if let Some(t) = host_type(fqdn) {
                    push_hit(&mut hits, t, 2, format!("dhcpv6:fqdn={fqdn}"), None, None);
                }
            }
        }
        let mut vendor_data = None;
        if let Some(vc) = d6.get("vendor_class") {
            if let Some(ent) = vc.get("enterprise").and_then(serde_json::Value::as_u64) {
                let data = vc.get("data").and_then(|v| v.as_str()).unwrap_or("");
                vendor_data = Some(data);
                evidence.push(format!("dhcpv6:vendor_class={ent}:{data}"));
                if let Some(org) = db.enterprises.get(&(ent as u32)) {
                    evidence.push(format!("huginn:dhcpv6-enterprise={org}"));
                    if out.device_vendor.is_none() { out.device_vendor = Some(org.clone()); }
                }
                if let Some(t) = vendor_class_type(data) {
                    push_hit(&mut hits, t, 2, format!("dhcpv6:vendor_class={ent}:{data}"), None, None);
                } else if ent == 311 {
                    push_hit(&mut hits, "computer", 1, format!("dhcpv6:enterprise={ent}"), None, None);
                }
            }
        }
        if let Some(m) = match_satori_dhcpv6(db, &oro, &option_order, vendor_data, msg_type) {
            if !m.ambiguous || m.vendor_rank > 0 {
                let entry = &db.dhcpv6[m.idx];
                let name = entry.name.clone();
                evidence.push(format!("huginn:{name}"));
                let pid = db.resolve_entry_device(entry, &[]);
                let prof_os = pid.and_then(|id| db.profile_os(id));
                let prof_ty = pid.and_then(|id| db.profile_type(id));
                let os = prof_os.or_else(|| {
                    if !entry.os_name.is_empty() { Some(entry.os_name.clone()) }
                    else if !entry.os_class.is_empty() { Some(entry.os_class.clone()) }
                    else { None }
                });
                if let Some(t) = satori_type(entry).or(prof_ty) {
                    let conf = if m.score >= 10 { 3 } else if m.score >= 5 { 2 } else { 1 };
                    push_hit(&mut hits, t, conf, format!("huginn:{name}"), os.clone(), Some(name.clone()));
                }
                if out.device_db.is_none() { out.device_db = Some(name); }
                if out.device_os.is_none() { out.device_os = os; }
                if out.device_vendor.is_none() && !entry.device_vendor.is_empty() {
                    out.device_vendor = Some(entry.device_vendor.clone());
                }
            }
        }
    }

    if !mac_randomized {
        if let Some(v) = &vendor {
            if let Some((t, _)) = vendor_fallback(v) {
                push_hit(&mut hits, t, 1, format!("oui:{v}"), None, None);
            }
        }
    }

    hits.sort_by(|a, b| b.conf.cmp(&a.conf));
    if let Some(chosen) = hits.first().cloned() {
        let mut conf = chosen.conf;
        let mut conflicts = Vec::new();
        for h in hits.iter().skip(1) {
            if h.ty != chosen.ty && h.conf >= 2 {
                conflicts.push(format!("{} vs {} ({})", chosen.ty, h.ty, h.evidence));
            }
        }
        if !conflicts.is_empty() && conf > 1 {
            conf -= 1;
        }
        out.device_type = Some(chosen.ty);
        out.confidence = Some(match conf { 3 => "high", 2 => "medium", _ => "low" }.into());
        for h in &hits {
            evidence.push(h.evidence.clone());
            out.device_os.clone_from(&h.os);
            out.device_db.clone_from(&h.db);
        }
        out.conflicts = conflicts;
    }
    evidence.sort();
    evidence.dedup();
    out.evidence = evidence;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oui_parses_text_and_csv_and_handles_randomized() {
        let txt = "00-1A-2B   (hex)\tApple, Inc.\n00-1A-2C   (base 16)\tOther\n";
        let db = OuiDb::parse_text(txt);
        assert_eq!(db.lookup([0x00, 0x1a, 0x2b, 0x11, 0x22, 0x33]).as_deref(), Some("Apple, Inc."));
        assert_eq!(db.lookup([0x00, 0x1a, 0x2c, 0, 0, 1]).as_deref(), Some("Other"));
        let csv = "Registry,Assignment,Organization Name,Organization Address\n\
                   MA-M,001A2B3,Some Vendor,Somewhere\n\
                   MA-L,001A2C,\"Data Devices, Inc.\",\"1 Main St, City\"\n\
                   MA-S,001A2B3C4,Long Prefix Vendor,Somewhere\n";
        let db = OuiDb::parse_csv(csv);
        assert_eq!(db.lookup([0x00, 0x1a, 0x2b, 0x30, 0, 1]).as_deref(), Some("Some Vendor"));
        assert_eq!(db.lookup([0x00, 0x1a, 0x2c, 0, 0, 1]).as_deref(), Some("Data Devices, Inc."));
        assert_eq!(db.lookup([0x00, 0x1a, 0x2b, 0x3c, 0x40, 0x01]).as_deref(), Some("Long Prefix Vendor"));
        let local = OuiDb::parse_text("02-1A-2B   (hex)\tLocal Vendor\n");
        assert_eq!(local.lookup([0x02, 0x1a, 0x2b, 0x11, 0x22, 0x33]), None);
    }

    #[test]
    fn mdns_fingerprint_extracts_services_hostname_and_model() {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0, 0, 0xfb]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45; ip[9] = 17;
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
        udp[2..4].copy_from_slice(&5353u16.to_be_bytes());
        let mut dns = Vec::new();
        dns.extend_from_slice(&[0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        for label in ["_airplay", "_tcp", "local"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0, 12, 0, 1]);
        dns.extend_from_slice(&[0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 120, 0, 12]);
        dns.push(4); dns.extend_from_slice(b"host"); dns.push(5); dns.extend_from_slice(b"local"); dns.push(0);
        let ulen = (8 + dns.len()) as u16;
        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
        frame.extend_from_slice(&dns);
        let s = StateStore::new("fp");
        record_mdns(&s, "02:00:00:00:00:01", &frame);
        let v = s.get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "mdns_fingerprint".into() }, now_ms()).unwrap();
        assert!(v["services"].as_array().unwrap().iter().any(|x| x == "_airplay._tcp"), "{v}");
        assert!(v["hostnames"].as_array().unwrap().iter().any(|x| x == "host.local"), "{v}");
    }

    #[test]
    fn classification_uses_mdns_model_and_dhcp_vendor_class() {
        let mut f = HashMap::new();
        f.insert("mdns_fingerprint".into(), json!({"models": ["iPhone15,2"], "services": ["_companion-link._tcp"]}));
        f.insert("dhcp_fingerprint".into(), json!({"vendor_class": "android-dhcp-14", "option55": [1,3,6]}));
        f.insert("oui_vendor".into(), json!("Apple, Inc."));
        let c = classify_from_state(&f);
        assert_eq!(c.device_type.as_deref(), Some("phone"));
        assert_eq!(c.device_model.as_deref(), Some("iPhone15,2"));
        assert_eq!(c.confidence.as_deref(), Some("high"));

        let mut p = HashMap::new();
        p.insert("dhcp_fingerprint".into(), json!({"vendor_class": "Canon iR-ADV"}));
        let c = classify_from_state(&p);
        assert_eq!(c.device_type.as_deref(), Some("printer"));

        let mut mdns = HashMap::new();
        mdns.insert("mdns_fingerprint".into(), json!({"instances": ["Kyocera ECOSYS M5521cdn"]}));
        let c = classify_from_state(&mdns);
        assert_eq!(c.device_type.as_deref(), Some("printer"));
        assert!(c.evidence.iter().any(|e| e.contains("mdns:instance=Kyocera")), "{:?}", c.evidence);
    }

    #[test]
    fn dhcp_fingerprint_merges_progressively_without_erasing() {
        let s = StateStore::new("fp");
        let msg1 = crate::ha::DhcpV4Message {
            op: 1, xid: 1, client_mac: [2, 0, 0, 0, 0, 1], ciaddr: [0; 4], yiaddr: [0; 4],
            msg_type: Some(1), option55: vec![1, 3, 6], vendor_class: Some("android-dhcp-14".into()),
            hostname: None, client_id_type: None, max_msg_size: None,
            option_order: vec![53, 55, 60, 255],
        };
        record_dhcpv4(&s, "02:00:00:00:00:01", &msg1);
        let msg2 = crate::ha::DhcpV4Message {
            op: 1, xid: 2, client_mac: [2, 0, 0, 0, 0, 1], ciaddr: [0; 4], yiaddr: [0; 4],
            msg_type: Some(1), option55: vec![], vendor_class: None,
            hostname: Some("phone".into()), client_id_type: Some(1), max_msg_size: Some(1500),
            option_order: vec![53, 12, 61, 57, 255],
        };
        record_dhcpv4(&s, "02:00:00:00:00:01", &msg2);
        let v = s.get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "dhcp_fingerprint".into() }, now_ms()).unwrap();
        assert_eq!(v["vendor_class"], "android-dhcp-14");
        assert_eq!(v["option55"], json!([1, 3, 6]));
        assert_eq!(v["hostname"], "phone");
        assert_eq!(v["client_id_type"], 1);
        assert_eq!(v["max_msg_size"], 1500);
        assert_eq!(v["vendor_class_seen"], json!(["android-dhcp-14"]));
    }

    #[test]
    fn staged_dhcp_fingerprint_merges_within_one_batch() {
        let s = StateStore::new("fp");
        let mac = "02:00:00:00:00:01";
        let msg1 = crate::ha::DhcpV4Message {
            op: 1, xid: 1, client_mac: [2, 0, 0, 0, 0, 1], ciaddr: [0; 4], yiaddr: [0; 4],
            msg_type: Some(1), option55: vec![1, 3, 6], vendor_class: Some("android-dhcp-14".into()),
            hostname: None, client_id_type: None, max_msg_size: None,
            option_order: vec![53, 55, 60, 255],
        };
        let msg2 = crate::ha::DhcpV4Message {
            op: 1, xid: 2, client_mac: [2, 0, 0, 0, 0, 1], ciaddr: [0; 4], yiaddr: [0; 4],
            msg_type: Some(3), option55: vec![], vendor_class: None,
            hostname: Some("phone".into()), client_id_type: Some(1), max_msg_size: Some(1500),
            option_order: vec![53, 12, 61, 57, 255],
        };
        let mut batch = s.batch();
        record_dhcpv4_staged(&mut batch, mac, &msg1);
        record_dhcpv4_staged(&mut batch, mac, &msg2);
        let applied = batch.commit();
        assert!(applied >= 1);
        let v = s.get(
            &StateKey::UserField { client: mac.into(), field: "dhcp_fingerprint".into() },
            now_ms(),
        ).unwrap();
        assert_eq!(v["vendor_class"], "android-dhcp-14");
        assert_eq!(v["option55"], json!([1, 3, 6]));
        assert_eq!(v["hostname"], "phone");
        assert_eq!(v["client_id_type"], 1);
        assert_eq!(v["max_msg_size"], 1500);
        assert_eq!(v["msg_type"], 3);
        assert_eq!(v["vendor_class_seen"], json!(["android-dhcp-14"]));
    }

    #[test]
    fn huginn_datasets_match_mdns_dhcpv4_dhcpv6_and_combinations() {
        let dir = std::env::temp_dir().join(format!("wavetail-huginn-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |rel: &str, body: &str| {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write("Satori_Fingerprints/json/dhcp.json", r#"[
            {"name":"Android 14.x","os_name":"Android 14","os_class":"Android","device_type":"Smartphone","device_vendor":"","tests":[
                {"weight":"7","matchtype":"partial","dhcptype":"Discover","dhcpvendorcode":"android-dhcp-14"}
            ]},
            {"name":"Windows 7","os_name":"Windows 7","os_class":"Windows","device_type":"","device_vendor":"Microsoft Corp.","tests":[
                {"weight":"5","matchtype":"exact","dhcptype":"Any","dhcpoption55":"1,15,3,6,44,46,47,31,33,121,249,43"}
            ]}
        ]"#);
        write("Satori_Fingerprints/json/dhcpv6.json", r#"[
            {"name":"Windows 7","os_name":"Windows 7","os_class":"Windows","device_type":"","device_vendor":"Microsoft Corp.","tests":[
                {"weight":"5","matchtype":"exact","dhcpv6type":"Solicit","dhcpv6options":"8,1,3,39,16,6"},
                {"weight":"5","matchtype":"exact","dhcpv6type":"Solicit","dhcpv6optionrequest":"24,23,17,39"}
            ]}
        ]"#);
        write("Combinations/json/dhcp_combinations.json", r#"[
            {"satori_name":"Cisco 7912 IP Phone","device_type":"VoIP Phone","device_vendor":"Cisco Systems, Inc.","dhcp_option55":"1,3,6,12,15,28,42,66"}
        ]"#);
        write("AppleDB/json/devices.json", r#"[
            {"identifier":"iPhone15,2","name":"iPhone 14 Pro","type":"iPhone","soc":"A16","released":"2022-09-16"}
        ]"#);
        write("DHCPv6_Enterprise/json/dhcp6_enterprise.json", r#"[
            {"id":2,"value":"311","organization":"Microsoft"}
        ]"#);
        let db = HuginnDb::load_dir(&dir);

        let mut mdns = HashMap::new();
        mdns.insert("mdns_fingerprint".into(), json!({"models":["iPhone15,2"], "services":["_airplay._tcp"]}));
        let c = classify_with_db(&mdns, &db);
        assert_eq!(c.device_type.as_deref(), Some("phone"));
        assert_eq!(c.device_model_name.as_deref(), Some("iPhone 14 Pro"));
        assert!(c.evidence.iter().any(|e| e.contains("huginn:apple")), "{:?}", c.evidence);

        let mut d4 = HashMap::new();
        d4.insert("dhcp_fingerprint".into(), json!({
            "vendor_class":"android-dhcp-14","msg_type":1,
            "option55":[1,3,6,15,26,28,51,58,59,43,114,108]
        }));
        let c = classify_with_db(&d4, &db);
        assert_eq!(c.device_type.as_deref(), Some("phone"));
        assert_eq!(c.device_os.as_deref(), Some("Android 14"));
        assert_eq!(c.device_db.as_deref(), Some("Android 14.x"));

        let mut d4c = HashMap::new();
        d4c.insert("dhcp_fingerprint".into(), json!({"option55":[1,3,6,12,15,28,42,66]}));
        let c = classify_with_db(&d4c, &db);
        assert_eq!(c.device_type.as_deref(), Some("voip"));
        assert_eq!(c.device_vendor.as_deref(), Some("Cisco Systems, Inc."));

        let mut d6 = HashMap::new();
        d6.insert("dhcpv6_fingerprint".into(), json!({
            "msg_type":1,"option_order":[8,1,3,39,16,6],"oro":[24,23,17,39],
            "vendor_class":{"enterprise":311,"data":"MSFT 5.0"}
        }));
        let c = classify_with_db(&d6, &db);
        assert_eq!(c.device_type.as_deref(), Some("computer"));
        assert_eq!(c.device_os.as_deref(), Some("Windows 7"));
        assert!(c.evidence.iter().any(|e| e.contains("dhcpv6-enterprise=Microsoft")), "{:?}", c.evidence);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn udhcp_vendor_code_prefers_generic_linux_over_kindle_option55() {
        let dir = std::env::temp_dir().join(format!("wavetail-huginn-udhcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |rel: &str, body: &str| {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write("Satori_Fingerprints/json/dhcp.json", r#"[
            {"name":"Kindle Firmware 5.10.x","os_name":"Linux 2.6","os_class":"Linux","device_type":"eBook Reader","device_vendor":"Amazon","tests":[
                {"weight":"5","matchtype":"exact","dhcptype":"Discover","dhcpoptions":"53,61,60,57,55,255"},
                {"weight":"5","matchtype":"exact","dhcptype":"Discover","dhcpoption55":"1,3,6,12,15,28,42"},
                {"weight":"5","matchtype":"exact","dhcptype":"Discover","dhcpvendorcode":"udhcp 1.17.1"}
            ]},
            {"name":"Kindle Firmware 5.12.x","os_name":"","os_class":"Linux","device_type":"eBook Reader","device_vendor":"Amazon","tests":[
                {"weight":"5","matchtype":"exact","dhcptype":"Discover","dhcpoptions":"53,61,57,55,60,255"},
                {"weight":"5","matchtype":"exact","dhcptype":"Discover","dhcpoption55":"1,3,6,12,15,28,42"},
                {"weight":"5","matchtype":"exact","dhcptype":"Discover","dhcpvendorcode":"udhcp 1.28.3"}
            ]},
            {"name":"Linux","os_name":"","os_class":"Linux","device_type":"","device_vendor":"","tests":[
                {"weight":"5","matchtype":"partial","dhcptype":"Request","dhcpvendorcode":"udhcp"},
                {"weight":"5","matchtype":"partial","dhcptype":"Discover","dhcpvendorcode":"udhcp"}
            ]},
            {"name":"BusyBox Client","os_name":"BusyBox","os_class":"Unix","device_type":"IP Network Camera","device_vendor":"Open Source Lab","tests":[
                {"weight":"5","matchtype":"exact","dhcptype":"Any","dhcpvendorcode":"udhcp 1.11.2"},
                {"weight":"5","matchtype":"exact","dhcptype":"Any","dhcpvendorcode":"udhcp 1.28.3"}
            ]}
        ]"#);
        write("Combinations/json/dhcp_combinations.json", r#"[
            {"dhcp_fingerprint_id":419,"device_id":9419,"device_match":"april-map","satori_name":"Kindle Firmware 5.10.x","device_type":"eBook Reader","device_vendor":"Amazon","dhcp_option55":"1,3,6,12,15,28,42"}
        ]"#);
        write("Combinations/satori_device_map.json", r#"{
            "Kindle Firmware 5.10.x": 9419,
            "Kindle Firmware 5.12.x": 9419,
            "OpenWRT Chaos Calmer 15.x": 76371
        }"#);
        write("Devices/csv/device.csv", "id,name,mobile,tablet,parent_id,simplified_name\n\
            5,Linux OS,0,0,16879,linuxos\n\
            16879,Operating System,,,,operatingsystem\n\
            75475,Embedded Linux,,,5,embeddedlinux\n\
            76371,BusyBox/OpenWrt,,,75475,busyboxopenwrt\n\
            9419,Amazon Kindle,1,,11,amazonkindle\n\
            11,\"Phone, Tablet or Wearable\",1,0,,phonetabletorwearable\n");
        let db = HuginnDb::load_dir(&dir);

        let mut f = HashMap::new();
        f.insert("mac_randomized".into(), json!(true));
        f.insert("dhcp_fingerprint".into(), json!({
            "msg_type": 1,
            "option55": [1, 3, 6, 12, 15, 28, 42],
            "option_order": [53, 57, 55, 60, 61, 255],
            "vendor_class": "udhcp 1.37.0"
        }));
        let c = classify_with_db(&f, &db);
        assert_eq!(c.device_type.as_deref(), Some("computer"));
        assert_eq!(c.device_os.as_deref(), Some("Embedded Linux"));
        assert_eq!(c.device_db.as_deref(), Some("Embedded Linux"));
        assert_eq!(c.device_vendor, None);
        assert!(c.evidence.iter().any(|e| e == "huginn-device:Embedded Linux"), "{:?}", c.evidence);
        assert!(c.conflicts.iter().any(|s| s.contains("Kindle")), "{:?}", c.conflicts);

        // A matching exact vendor code still identifies the Kindle model.
        f.insert("dhcp_fingerprint".into(), json!({
            "msg_type": 1,
            "option55": [1, 3, 6, 12, 15, 28, 42],
            "option_order": [53, 61, 60, 57, 55, 255],
            "vendor_class": "udhcp 1.17.1"
        }));
        let c = classify_with_db(&f, &db);
        assert_eq!(c.device_type.as_deref(), Some("tablet"));
        assert_eq!(c.device_os.as_deref(), Some("Linux 2.6"));
        assert_eq!(c.device_db.as_deref(), Some("Kindle Firmware 5.10.x"));
        assert_eq!(c.device_vendor.as_deref(), Some("Amazon"));

        // Without a vendor class, tied entries must not pick one by DB order.
        f.insert("dhcp_fingerprint".into(), json!({
            "msg_type": 1,
            "option55": [1, 3, 6, 12, 15, 28, 42]
        }));
        let c = classify_with_db(&f, &db);
        assert_eq!(c.device_db, None);
        assert_eq!(c.device_os, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conflicting_sources_are_surfaced_and_downgrade_confidence() {
        let mut f = HashMap::new();
        f.insert("mdns_fingerprint".into(), json!({"models": ["iPhone15,2"]}));
        f.insert("dhcp_fingerprint".into(), json!({"vendor_class": "Canon iR-ADV"}));
        let c = classify_from_state(&f);
        assert_eq!(c.device_type.as_deref(), Some("phone"));
        assert_eq!(c.confidence.as_deref(), Some("medium"));
        assert!(!c.conflicts.is_empty(), "{:?}", c.conflicts);
    }
}
