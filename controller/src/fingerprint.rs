//! Device fingerprinting from data the existing proxies already observe:
//! source MAC (OUI), DHCPv4 option 55/60/12/61/57, DHCPv6 DUID/ORO/enterprise/
//! user class/FQDN, and mDNS hostname/service/model records. No new packet
//! capture or proxy paths are introduced.
//!
//! Observations are merged progressively per client: later packets never erase
//! earlier non-empty fields, and all raw source data is exposed alongside the
//! derived classification so conflicting signals stay visible.

use crate::{now_ms, StateKey, StateStore};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const FP_TTL_MS: u64 = 24 * 3600 * 1000;

fn mac_u64(mac: [u8; 6]) -> u64 {
    ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | mac[5] as u64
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
    pub fn parse_text(text: &str) -> Self {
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

    pub fn parse_csv(text: &str) -> Self {
        let mut db = OuiDb::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() { continue; }
            let fields: Vec<&str> = line.split(',').map(|f| f.trim().trim_matches('"')).collect();
            if fields.len() < 3 { continue; }
            if fields[0].eq_ignore_ascii_case("registry") { continue; }
            let Some((bits, val)) = prefix_from_token(fields[1]) else { continue };
            let vendor = fields[2].trim();
            if vendor.is_empty() { continue; }
            db.entries.entry((bits, val)).or_insert_with(|| vendor.to_string());
        }
        db
    }

    pub fn lookup(&self, mac: [u8; 6]) -> Option<String> {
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
    let clean: String = t.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() < 6 || clean.len() > 9 { return None; }
    let bits = (clean.len() * 4) as u8;
    Some((bits, u64::from_str_radix(&clean, 16).ok()?))
}

static OUI_DB: OnceLock<OuiDb> = OnceLock::new();

fn load_oui_db() -> &'static OuiDb {
    OUI_DB.get_or_init(|| {
        let mut db = OuiDb::default();
        let mut paths: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("WIFICTL_OUI_DB") {
            if !p.is_empty() { paths.push(p); }
        }
        for p in [
            "/usr/share/ieee-data",
            "/usr/share/misc",
            "/var/lib/wifictl/oui",
        ] {
            paths.push(p.to_string());
        }
        for path in paths {
            let meta = match std::fs::metadata(&path) { Ok(m) => m, Err(_) => continue };
            let files: Vec<std::path::PathBuf> = if meta.is_dir() {
                ["oui.txt", "oui.csv", "mam.csv", "mas.csv"]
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

pub fn oui_vendor(mac: [u8; 6]) -> Option<String> {
    load_oui_db().lookup(mac)
}

fn set_if_changed(store: &StateStore, mac: &str, field: &str, value: Value) {
    let now = now_ms();
    let key = StateKey::UserField { client: mac.to_string(), field: field.to_string() };
    if store.get(&key, now).as_ref() == Some(&value) { return; }
    store.set_local(key, value, Some(now.saturating_add(FP_TTL_MS)));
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
    store
        .get(&StateKey::UserField { client: mac.to_string(), field: field.to_string() }, now)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn store_obj(store: &StateStore, mac: &str, field: &str, obj: Map<String, Value>) {
    let now = now_ms();
    let key = StateKey::UserField { client: mac.to_string(), field: field.to_string() };
    let value = Value::Object(obj);
    if store.get(&key, now).as_ref() == Some(&value) { return; }
    store.set_local(key, value, Some(now.saturating_add(FP_TTL_MS)));
}

pub fn record_mac(store: &StateStore, mac: [u8; 6]) {
    let mac_s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    let randomized = mac[0] & 0x02 != 0;
    set_if_changed(store, &mac_s, "mac_randomized", json!(randomized));
    if let Some(vendor) = oui_vendor(mac) {
        set_if_changed(store, &mac_s, "oui_vendor", json!(vendor));
    }
}

pub fn record_dhcpv4(store: &StateStore, mac: &str, msg: &crate::ha::DhcpV4Message) {
    let now = now_ms();
    let mut obj = load_obj(store, mac, "dhcp_fingerprint", now);
    if !msg.option55.is_empty() {
        let opt55: Vec<u8> = msg.option55.iter().take(64).copied().collect();
        let v = json!(opt55);
        merge_scalar(&mut obj, "option55", v.clone());
        merge_seen(&mut obj, "option55_seen", v, 4);
    }
    if let Some(vc) = msg.vendor_class.as_deref().map(|s| clean_text(s.as_bytes(), 128)) {
        if !vc.is_empty() {
            let v = json!(vc);
            merge_scalar(&mut obj, "vendor_class", v.clone());
            merge_seen(&mut obj, "vendor_class_seen", v, 4);
        }
    }
    if let Some(h) = msg.hostname.as_deref().map(|s| clean_text(s.as_bytes(), 128)) {
        if !h.is_empty() {
            let v = json!(h);
            merge_scalar(&mut obj, "hostname", v.clone());
            merge_seen(&mut obj, "hostname_seen", v, 4);
        }
    }
    if let Some(t) = msg.client_id_type {
        merge_scalar(&mut obj, "client_id_type", json!(t));
    }
    if let Some(m) = msg.max_msg_size {
        merge_scalar(&mut obj, "max_msg_size", json!(m));
    }
    store_obj(store, mac, "dhcp_fingerprint", obj);
}

pub fn record_dhcpv6(store: &StateStore, mac: &str, msg: &crate::ha::DhcpV6Message) {
    let now = now_ms();
    let mut obj = load_obj(store, mac, "dhcpv6_fingerprint", now);
    if let Some(t) = msg.duid_type {
        merge_scalar(&mut obj, "duid_type", json!(t));
    }
    if !msg.oro.is_empty() {
        let oro: Vec<u16> = msg.oro.iter().take(64).copied().collect();
        merge_scalar(&mut obj, "oro", json!(oro));
    }
    if let Some(uc) = msg.user_class.as_deref().map(|b| clean_text(b, 128)) {
        if !uc.is_empty() {
            let v = json!(uc);
            merge_scalar(&mut obj, "user_class", v.clone());
            merge_seen(&mut obj, "user_class_seen", v, 4);
        }
    }
    if let Some((ent, data)) = &msg.vendor_class {
        let vc = json!({
            "enterprise": ent,
            "data": clean_text(data, 128),
            "data_hex": data.iter().take(128).map(|b| format!("{b:02x}")).collect::<String>(),
        });
        merge_scalar(&mut obj, "vendor_class", vc.clone());
        merge_seen(&mut obj, "vendor_class_seen", vc, 4);
    }
    if let Some(fqdn) = msg.fqdn.as_deref().map(|s| clean_text(s.as_bytes(), 128)) {
        if !fqdn.is_empty() {
            let v = json!(fqdn);
            merge_scalar(&mut obj, "fqdn", v.clone());
            merge_seen(&mut obj, "fqdn_seen", v, 4);
        }
    }
    store_obj(store, mac, "dhcpv6_fingerprint", obj);
}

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
    lower.ends_with(".local") && !lower.split('.').any(|l| l.starts_with('_'))
}

fn merge_array_field(obj: &mut Map<String, Value>, key: &str, vals: &[String], cap: usize) {
    let mut out: Vec<String> = obj
        .get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    for v in vals {
        if v.is_empty() || v.len() > 128 { continue; }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(v)) {
            if out.len() < cap { out.push(v.clone()); }
        }
    }
    obj.insert(key.to_string(), json!(out));
}

pub fn record_mdns(store: &StateStore, mac: &str, frame: &[u8]) {
    let payload = match mdns_payload(frame) { Some(p) => p, None => return };
    if payload.len() < 12 { return; }
    let qd = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let an = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    let ns = u16::from_be_bytes([payload[8], payload[9]]) as usize;
    let ar = u16::from_be_bytes([payload[10], payload[11]]) as usize;
    if qd + an + ns + ar > 512 { return; }
    let mut off = 12usize;
    let mut services: Vec<String> = Vec::new();
    let mut hostnames: Vec<String> = Vec::new();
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
                    if is_hostname(&target) { hostnames.push(target); }
                }
                if let Some(s) = canonical_service(&name) { services.push(s); }
            }
            33 if rdlen >= 6 => {
                if let Some((target, _)) = read_dns_name(payload, off + 6) {
                    if is_hostname(&target) { hostnames.push(target); }
                }
            }
            16 => {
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
    if services.is_empty() && hostnames.is_empty() && models.is_empty() && txt_values.is_empty() {
        return;
    }
    let now = now_ms();
    let mut obj = load_obj(store, mac, "mdns_fingerprint", now);
    merge_array_field(&mut obj, "services", &services, 16);
    merge_array_field(&mut obj, "hostnames", &hostnames, 4);
    merge_array_field(&mut obj, "models", &models, 4);
    merge_array_field(&mut obj, "txt", &txt_values, 8);
    store_obj(store, mac, "mdns_fingerprint", obj);
}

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

#[derive(Debug, Clone)]
struct DhcpSig {
    option55: Vec<u8>,
    vendor_ids: Vec<String>,
    description: String,
    class_name: Option<String>,
    score: u32,
}

#[derive(Debug, Clone)]
pub struct DbMatch {
    pub description: String,
    pub class_name: Option<String>,
    pub device_type: Option<String>,
    pub os: Option<String>,
    pub vendor_matched: bool,
    pub fp_matched: bool,
    pub score: u32,
}

#[derive(Debug, Default)]
pub struct DhcpFpDb {
    sigs: Vec<DhcpSig>,
}

fn parse_option55_list(s: &str) -> Option<Vec<u8>> {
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

fn fb_class_for(id: u32, classes: &[(u32, u32, String)]) -> Option<String> {
    classes.iter().find(|(lo, hi, _)| id >= *lo && id <= *hi).map(|(_, _, n)| n.clone())
}

fn flush_fb_os(
    id: u32,
    desc: &str,
    vendors: &[String],
    fps: &[Vec<u8>],
    classes: &[(u32, u32, String)],
    out: &mut Vec<DhcpSig>,
) {
    if desc.is_empty() || fps.is_empty() { return; }
    let class_name = fb_class_for(id, classes);
    for fp in fps {
        out.push(DhcpSig {
            option55: fp.clone(),
            vendor_ids: vendors.to_vec(),
            description: desc.to_string(),
            class_name: class_name.clone(),
            score: 87,
        });
    }
}

impl DhcpFpDb {
    /// Parse FingerBank-style `dhcp_fingerprints.conf` (`[class N]`, `[os N]`,
    /// `description=`, `vendor_id=<<EOT`, `fingerprints=<<EOT`).
    pub fn parse_fingerbank(text: &str) -> Self {
        let mut db = DhcpFpDb::default();
        let mut classes: Vec<(u32, u32, String)> = Vec::new();
        let mut cur_kind: Option<&'static str> = None;
        let mut cur_id: u32 = 0;
        let mut cur_desc = String::new();
        let mut cur_vendors: Vec<String> = Vec::new();
        let mut cur_fps: Vec<Vec<u8>> = Vec::new();
        let mut mode: Option<&'static str> = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            if let Some(mode_now) = mode {
                if line == "EOT" {
                    mode = None;
                } else if mode_now == "vendor" {
                    if cur_vendors.len() < 32 { cur_vendors.push(line.to_string()); }
                } else if mode_now == "fp" {
                    if let Some(fp) = parse_option55_list(line) {
                        if cur_fps.len() < 256 { cur_fps.push(fp); }
                    }
                }
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if cur_kind == Some("os") {
                    flush_fb_os(cur_id, &cur_desc, &cur_vendors, &cur_fps, &classes, &mut db.sigs);
                }
                cur_desc.clear();
                cur_vendors.clear();
                cur_fps.clear();
                let inner = &line[1..line.len() - 1];
                let mut parts = inner.split_whitespace();
                cur_kind = match parts.next() {
                    Some("class") => Some("class"),
                    Some("os") => Some("os"),
                    _ => None,
                };
                cur_id = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                continue;
            }
            if cur_kind == Some("class") {
                if let Some(rest) = line.strip_prefix("description=") {
                    cur_desc = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("members=") {
                    for part in rest.split(',') {
                        let p = part.trim();
                        if let Some((a, b)) = p.split_once('-') {
                            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                                classes.push((lo, hi, cur_desc.clone()));
                            }
                        } else if let Ok(v) = p.parse::<u32>() {
                            classes.push((v, v, cur_desc.clone()));
                        }
                    }
                }
                continue;
            }
            if cur_kind == Some("os") {
                if let Some(rest) = line.strip_prefix("description=") {
                    cur_desc = rest.trim().to_string();
                } else if line.starts_with("vendor_id=") && line.contains("<<EOT") {
                    mode = Some("vendor");
                } else if line.starts_with("fingerprints=") && line.contains("<<EOT") {
                    mode = Some("fp");
                }
            }
        }
        if cur_kind == Some("os") {
            flush_fb_os(cur_id, &cur_desc, &cur_vendors, &cur_fps, &classes, &mut db.sigs);
        }
        db
    }

    /// Parse Zeek/FingerBank `dhcp-db.txt`: tab-separated
    /// `hash<TAB>option55<TAB>device name<TAB>score`.
    pub fn parse_zeek(text: &str) -> Self {
        let mut db = DhcpFpDb::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
            if fields.len() < 4 { continue; }
            let Some(fp) = parse_option55_list(fields[1]) else { continue };
            let name = fields[2].trim();
            if name.is_empty() { continue; }
            let score = fields[3].parse::<u32>().unwrap_or(50);
            db.sigs.push(DhcpSig {
                option55: fp,
                vendor_ids: Vec::new(),
                description: name.to_string(),
                class_name: None,
                score,
            });
        }
        db
    }

    pub fn lookup(&self, option55: &[u8], vendor_class: Option<&str>) -> Option<DbMatch> {
        if option55.is_empty() { return None; }
        let vc = vendor_class.map(str::trim).filter(|s| !s.is_empty());
        let vendor_match = |ids: &[String]| -> bool {
            let Some(vc) = vc else { return false; };
            ids.iter().any(|id| {
                let id = id.trim();
                !id.is_empty() && (vc == id || vc.starts_with(id) || id.starts_with(vc))
            })
        };
        let mut best: Option<(&DhcpSig, bool, bool)> = None;
        for sig in &self.sigs {
            if sig.option55 != option55 { continue; }
            let vm = vendor_match(&sig.vendor_ids);
            let better = match best {
                None => true,
                Some((b, bvm, _)) => (vm, sig.score) > (bvm, b.score),
            };
            if better { best = Some((sig, vm, true)); }
        }
        if best.is_none() {
            if let Some(vc) = vc {
                for sig in &self.sigs {
                    if sig.vendor_ids.iter().any(|id| {
                        let id = id.trim();
                        !id.is_empty() && (vc == id || vc.starts_with(id))
                    }) {
                        best = Some((sig, true, false));
                        break;
                    }
                }
            }
        }
        let (sig, vm, fp_matched) = best?;
        let mut score = sig.score;
        if vm { score = score.saturating_add(10); }
        if !fp_matched { score = score.min(50); }
        let device_type = db_type_for(&sig.description, sig.class_name.as_deref()).map(String::from);
        let os = if sig.class_name.as_deref().map(|c| c.to_ascii_lowercase().contains("operating system")).unwrap_or(false)
            || sig.description.to_ascii_lowercase().contains("operating system")
        {
            Some(sig.description.clone())
        } else {
            None
        };
        Some(DbMatch {
            description: sig.description.clone(),
            class_name: sig.class_name.clone(),
            device_type,
            os,
            vendor_matched: vm,
            fp_matched,
            score,
        })
    }
}

static DHCP_FP_DB: OnceLock<DhcpFpDb> = OnceLock::new();

fn load_dhcp_fp_db() -> &'static DhcpFpDb {
    DHCP_FP_DB.get_or_init(|| {
        let mut db = DhcpFpDb::default();
        let mut paths: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("WIFICTL_DHCP_FP_DB") {
            if !p.is_empty() { paths.push(p); }
        }
        for p in [
            "/var/lib/wifictl/dhcp_fingerprints.conf",
            "/var/lib/wifictl/dhcp-db.txt",
            "/usr/share/wifictl/dhcp_fingerprints.conf",
            "/usr/share/wifictl/dhcp-db.txt",
        ] {
            paths.push(p.to_string());
        }
        for path in paths {
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let parsed = if text.contains("[os ") || text.contains("fingerprints=<<EOT") {
                DhcpFpDb::parse_fingerbank(&text)
            } else if text.contains("DHCP_FP") || text.contains("#fields") {
                DhcpFpDb::parse_zeek(&text)
            } else if text.contains('[') {
                DhcpFpDb::parse_fingerbank(&text)
            } else {
                DhcpFpDb::parse_zeek(&text)
            };
            db.sigs.extend(parsed.sigs);
        }
        db
    })
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FingerprintData {
    pub oui_vendor: Option<String>,
    pub mac_randomized: Option<bool>,
    pub dhcpv4: Option<Value>,
    pub dhcpv6: Option<Value>,
    pub mdns: Option<Value>,
}

pub fn from_state(f: &HashMap<String, Value>) -> FingerprintData {
    FingerprintData {
        oui_vendor: f.get("oui_vendor").and_then(|v| v.as_str()).map(String::from),
        mac_randomized: f.get("mac_randomized").and_then(|v| v.as_bool()),
        dhcpv4: f.get("dhcp_fingerprint").cloned(),
        dhcpv6: f.get("dhcpv6_fingerprint").cloned(),
        mdns: f.get("mdns_fingerprint").cloned(),
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DeviceClass {
    pub vendor: Option<String>,
    pub device_type: Option<String>,
    pub device_model: Option<String>,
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

fn db_type_for(desc: &str, class_name: Option<&str>) -> Option<&'static str> {
    let d = desc.to_ascii_lowercase();
    let c = class_name.unwrap_or("").to_ascii_lowercase();
    let both = format!("{d} {c}");
    if both.contains("printer") || both.contains("scanner") { return Some("printer"); }
    if both.contains("camera") { return Some("camera"); }
    if both.contains("voip") || both.contains("ip phone") || both.contains("telephone") || both.contains("ata ") { return Some("voip"); }
    if both.contains("gaming") || both.contains("xbox") || both.contains("playstation") || both.contains("nintendo") { return Some("gaming"); }
    if both.contains("router") || both.contains("access point") || both.contains("wireless controller") || both.contains("switch") { return Some("network"); }
    if both.contains("storage") || both.contains("nas") { return Some("nas"); }
    if both.contains("projector") || both.contains("video conferencing") { return Some("media"); }
    if both.contains("smartphone") || both.contains("mobile") || both.contains("phone, tablet") || both.contains("tablet") || both.contains("iphone") || both.contains("ipad") || both.contains("android") {
        return Some(if both.contains("tablet") || both.contains("ipad") { "tablet" } else { "phone" });
    }
    if both.contains("video equipment") || both.contains("smart tv") || both.contains("set-top") || both.contains("media appliance") || both.contains("roku") { return Some("media"); }
    if both.contains("audio") || both.contains("speaker") || both.contains("sonos") { return Some("speaker"); }
    if both.contains("iot") || both.contains("internet of things") || both.contains("embedded") { return Some("iot"); }
    if both.contains("operating system") || both.contains("windows") || both.contains("linux") || both.contains("mac os") || both.contains("bsd") || both.contains("thin client") || both.contains("network boot") { return Some("computer"); }
    if both.contains("monitoring") || both.contains("ups") || both.contains("point of sale") { return Some("iot"); }
    None
}

/// Classify a device from state fields already recorded by the proxies.
pub fn classify_from_state(f: &HashMap<String, Value>) -> DeviceClass {
    let vendor = f.get("oui_vendor").and_then(|v| v.as_str()).map(String::from);
    let mac_randomized = f.get("mac_randomized").and_then(|v| v.as_bool()).unwrap_or(false);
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
            let list: Vec<String> = option55.iter().map(|n| n.to_string()).collect();
            evidence.push(format!("dhcpv4:option55={}", list.join(",")));
            if let Some(m) = load_dhcp_fp_db().lookup(&option55, vendor_class) {
                let desc = m.description.clone();
                evidence.push(format!("dhcpfp:{desc}"));
                if let Some(t) = &m.device_type {
                    let conf = if m.fp_matched && m.vendor_matched && m.score >= 80 { 3 }
                        else if m.fp_matched { 2 }
                        else { 1 };
                    push_hit(&mut hits, t, conf, format!("dhcpfp:{desc}"), m.os.clone(), Some(desc.clone()));
                }
                if out.device_db.is_none() { out.device_db = Some(desc.clone()); }
                if out.device_os.is_none() { out.device_os = m.os.clone(); }
            }
        }
        if let Some(t) = d4.get("client_id_type").and_then(|v| v.as_u64()) {
            evidence.push(format!("dhcpv4:client_id_type={t}"));
        }
        if let Some(m) = d4.get("max_msg_size").and_then(|v| v.as_u64()) {
            evidence.push(format!("dhcpv4:max_msg_size={m}"));
        }
    }

    if let Some(d6) = dhcp6 {
        if let Some(t) = d6.get("duid_type").and_then(|v| v.as_u64()) {
            evidence.push(format!("dhcpv6:duid_type={t}"));
        }
        if let Some(oro) = d6.get("oro").and_then(|v| v.as_array()) {
            if !oro.is_empty() {
                let list: Vec<String> = oro.iter().filter_map(|x| x.as_u64().map(|n| n.to_string())).collect();
                if !list.is_empty() { evidence.push(format!("dhcpv6:oro={}", list.join(","))); }
            }
        }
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
        if let Some(vc) = d6.get("vendor_class") {
            if let Some(ent) = vc.get("enterprise").and_then(|v| v.as_u64()) {
                let data = vc.get("data").and_then(|v| v.as_str()).unwrap_or("");
                evidence.push(format!("dhcpv6:vendor_class={ent}:{data}"));
                if let Some(t) = vendor_class_type(data) {
                    push_hit(&mut hits, t, 2, format!("dhcpv6:vendor_class={ent}:{data}"), None, None);
                } else if ent == 311 {
                    push_hit(&mut hits, "computer", 1, format!("dhcpv6:enterprise={ent}"), None, None);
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
            if out.device_os.is_none() { out.device_os = h.os.clone(); }
            if out.device_db.is_none() { out.device_db = h.db.clone(); }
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
        let csv = "Registry,Assignment,Organization Name\nMA-M,001A2B3,Some Vendor\n";
        let db = OuiDb::parse_csv(csv);
        assert_eq!(db.lookup([0x00, 0x1a, 0x2b, 0x30, 0, 1]).as_deref(), Some("Some Vendor"));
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
    }

    #[test]
    fn dhcp_fingerprint_merges_progressively_without_erasing() {
        let s = StateStore::new("fp");
        let msg1 = crate::ha::DhcpV4Message {
            op: 1, xid: 1, client_mac: [2, 0, 0, 0, 0, 1], ciaddr: [0; 4], yiaddr: [0; 4],
            msg_type: Some(1), option55: vec![1, 3, 6], vendor_class: Some("android-dhcp-14".into()),
            hostname: None, client_id_type: None, max_msg_size: None,
        };
        record_dhcpv4(&s, "02:00:00:00:00:01", &msg1);
        let msg2 = crate::ha::DhcpV4Message {
            op: 1, xid: 2, client_mac: [2, 0, 0, 0, 0, 1], ciaddr: [0; 4], yiaddr: [0; 4],
            msg_type: Some(1), option55: vec![], vendor_class: None,
            hostname: Some("phone".into()), client_id_type: Some(1), max_msg_size: Some(1500),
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
    fn fingerbank_and_zeek_databases_match_device_classes() {
        let fb = "\
[class 1]
description=Windows
members=100-199

[class 8]
description=Printers
members=800-899

[os 100]
description=Microsoft Windows 7
vendor_id=<<EOT
MSFT 5.0
EOT
fingerprints=<<EOT
1,15,3,6,44,46,47
EOT

[os 800]
description=HP Printer
fingerprints=<<EOT
1,3,7,44,51,54,58,59,12,15,144,18
EOT
";
        let db = DhcpFpDb::parse_fingerbank(fb);
        let m = db.lookup(&[1, 15, 3, 6, 44, 46, 47], Some("MSFT 5.0")).expect("match");
        assert_eq!(m.device_type.as_deref(), Some("computer"));
        assert!(m.vendor_matched);
        assert!(m.fp_matched);
        assert_eq!(m.class_name.as_deref(), Some("Windows"));
        let p = db.lookup(&[1, 3, 7, 44, 51, 54, 58, 59, 12, 15, 144, 18], None).expect("match");
        assert_eq!(p.device_type.as_deref(), Some("printer"));
        assert!(!p.vendor_matched);

        let zeek = "#fields\tDHCP_hash\tDHCP_FP\tFingerBank_Device_name\tScore\n\
h1\t1,3,6,12,15,42,66,67,120\tVoIP Device/Snom VoIP solutions\t88\n";
        let db = DhcpFpDb::parse_zeek(zeek);
        let m = db.lookup(&[1, 3, 6, 12, 15, 42, 66, 67, 120], None).expect("match");
        assert_eq!(m.device_type.as_deref(), Some("voip"));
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
