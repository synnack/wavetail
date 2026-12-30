//! Prometheus northbound metrics derived from live controller state and
//! process counters. Never includes key material or client payloads.

use crate::{now_ms, StateKey, StateStore};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU64, Ordering};

static RADIUS_ACCESS_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCESS_ACCEPTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCESS_REJECTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCESS_CHALLENGES: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCOUNTING_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_BAD_AUTH: AtomicU64 = AtomicU64::new(0);
static RADIUS_UPSTREAM_ERRORS: AtomicU64 = AtomicU64::new(0);
static PROXY_ARP_REPLIES: AtomicU64 = AtomicU64::new(0);
static PROXY_ND_REPLIES: AtomicU64 = AtomicU64::new(0);
static PROXY_DHCPV4_RELAYED: AtomicU64 = AtomicU64::new(0);
static PROXY_DHCPV6_RELAYED: AtomicU64 = AtomicU64::new(0);
static PROXY_RA_RECEIVED: AtomicU64 = AtomicU64::new(0);
static PROXY_RA_RELAYED: AtomicU64 = AtomicU64::new(0);
static PROXY_MDNS_RELAYED: AtomicU64 = AtomicU64::new(0);
static PROXY_OWNERSHIP_ANNOUNCE: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_SCRAPE_ERRORS: AtomicU64 = AtomicU64::new(0);

pub fn radius_access_request() { RADIUS_ACCESS_REQUESTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_access_accept() { RADIUS_ACCESS_ACCEPTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_access_reject() { RADIUS_ACCESS_REJECTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_access_challenge() { RADIUS_ACCESS_CHALLENGES.fetch_add(1, Ordering::Relaxed); }
pub fn radius_accounting_request() { RADIUS_ACCOUNTING_REQUESTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_bad_auth() { RADIUS_BAD_AUTH.fetch_add(1, Ordering::Relaxed); }
pub fn radius_upstream_error() { RADIUS_UPSTREAM_ERRORS.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_arp_reply() { PROXY_ARP_REPLIES.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_nd_reply() { PROXY_ND_REPLIES.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_dhcpv4_relayed() { PROXY_DHCPV4_RELAYED.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_dhcpv6_relayed() { PROXY_DHCPV6_RELAYED.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_ra_received() { PROXY_RA_RECEIVED.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_ra_relayed() { PROXY_RA_RELAYED.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_mdns_relayed() { PROXY_MDNS_RELAYED.fetch_add(1, Ordering::Relaxed); }
pub fn proxy_ownership_announcement() { PROXY_OWNERSHIP_ANNOUNCE.fetch_add(1, Ordering::Relaxed); }
pub fn telemetry_scrape_error() { TELEMETRY_SCRAPE_ERRORS.fetch_add(1, Ordering::Relaxed); }

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn metric(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!("{k}=\"{}\"", esc(v)));
        }
        out.push('}');
    }
    if value.fract() == 0.0 {
        out.push_str(&format!(" {}\n", value as i64));
    } else {
        out.push_str(&format!(" {value}\n"));
    }
}

fn is_mac(s: &str) -> bool {
    s.split(':').count() == 6 && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn host_metrics(out: &mut String) {
    if let Some(stat) = read_trim("/proc/stat") {
        let mut cpus = 0u64;
        let mut user = 0u64;
        let mut system = 0u64;
        let mut idle = 0u64;
        let mut iowait = 0u64;
        let mut steal = 0u64;
        for line in stat.lines() {
            if let Some(rest) = line.strip_prefix("cpu") {
                if rest.starts_with(' ') {
                    let vals: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
                    if vals.len() >= 8 {
                        user += vals[0] + vals[1];
                        system += vals[2] + vals[5] + vals[6];
                        idle += vals[3];
                        iowait += vals[4];
                        steal += vals[7];
                    }
                } else {
                    cpus += 1;
                }
            }
        }
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let hz = if hz > 0 { hz as f64 } else { 100.0 };
        metric(out, "wavetail_host_cpu_count", &[], cpus as f64);
        metric(out, "wavetail_host_cpu_seconds_total", &[("mode", "user")], user as f64 / hz);
        metric(out, "wavetail_host_cpu_seconds_total", &[("mode", "system")], system as f64 / hz);
        metric(out, "wavetail_host_cpu_seconds_total", &[("mode", "idle")], idle as f64 / hz);
        metric(out, "wavetail_host_cpu_seconds_total", &[("mode", "iowait")], iowait as f64 / hz);
        metric(out, "wavetail_host_cpu_seconds_total", &[("mode", "steal")], steal as f64 / hz);
    }
    if let Some(load) = read_trim("/proc/loadavg") {
        let f: Vec<f64> = load.split_whitespace().take(3).filter_map(|v| v.parse().ok()).collect();
        if f.len() == 3 {
            metric(out, "wavetail_host_load1", &[], f[0]);
            metric(out, "wavetail_host_load5", &[], f[1]);
            metric(out, "wavetail_host_load15", &[], f[2]);
        }
    }
    if let Some(mem) = read_trim("/proc/meminfo") {
        let mut total = 0.0;
        let mut avail = 0.0;
        let mut swap_total = 0.0;
        let mut swap_free = 0.0;
        for line in mem.lines() {
            let mut it = line.split_whitespace();
            let key = it.next().unwrap_or("");
            let val = it.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) * 1024.0;
            match key {
                "MemTotal:" => total = val,
                "MemAvailable:" => avail = val,
                "SwapTotal:" => swap_total = val,
                "SwapFree:" => swap_free = val,
                _ => {}
            }
        }
        metric(out, "wavetail_host_memory_bytes", &[("state", "total")], total);
        metric(out, "wavetail_host_memory_bytes", &[("state", "available")], avail);
        metric(out, "wavetail_host_memory_bytes", &[("state", "used")], (total - avail).max(0.0));
        metric(out, "wavetail_host_swap_bytes", &[("state", "total")], swap_total);
        metric(out, "wavetail_host_swap_bytes", &[("state", "free")], swap_free);
    }
    if let Some(up) = read_trim("/proc/uptime") {
        if let Some(v) = up.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()) {
            metric(out, "wavetail_host_uptime_seconds", &[], v);
            if let Some(stat) = read_trim("/proc/self/stat") {
                let close = stat.rfind(')').map_or(0, |i| i + 2);
                let fields: Vec<&str> = stat[close..].split_whitespace().collect();
                if let Some(start_ticks) = fields.get(19).and_then(|v| v.parse::<f64>().ok()) {
                    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
                    let hz = if hz > 0 { hz as f64 } else { 100.0 };
                    metric(out, "wavetail_process_uptime_seconds", &[], (v - start_ticks / hz).max(0.0));
                }
            }
        }
    }
    if let Some(statm) = read_trim("/proc/self/statm") {
        let vals: Vec<u64> = statm.split_whitespace().filter_map(|v| v.parse().ok()).collect();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as f64;
        if vals.len() >= 2 {
            metric(out, "wavetail_process_virtual_memory_bytes", &[], vals[0] as f64 * page);
            metric(out, "wavetail_process_resident_memory_bytes", &[], vals[1] as f64 * page);
        }
    }
    if let Some(status) = read_trim("/proc/self/status") {
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("Threads:") {
                if let Ok(n) = v.trim().parse::<f64>() {
                    metric(out, "wavetail_process_threads", &[], n);
                }
            }
        }
    }
    if let Ok(fds) = std::fs::read_dir("/proc/self/fd") {
        metric(out, "wavetail_process_open_fds", &[], fds.count() as f64);
    }
    if let Some(sock) = read_trim("/proc/net/sockstat") {
        for line in sock.lines() {
            if let Some(rest) = line.strip_prefix("TCP:") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                for pair in toks.chunks(2).filter(|c| c.len() == 2) {
                    let k = pair[0];
                    let v = pair[1];
                    if matches!(k, "inuse" | "orphan" | "tw" | "alloc") {
                        if let Ok(n) = v.parse::<f64>() {
                            metric(out, "wavetail_host_tcp_sockets", &[("state", k)], n);
                        }
                    }
                }
            }
        }
    }
    if let Some(ct) = read_trim("/proc/sys/net/netfilter/nf_conntrack_count") {
        if let Ok(n) = ct.parse::<f64>() {
            metric(out, "wavetail_host_conntrack_entries", &[], n);
        }
    }
    if let Some(dev) = read_trim("/proc/net/dev") {
        for line in dev.lines().skip(2) {
            let Some((iface, rest)) = line.split_once(':') else { continue };
            let iface = iface.trim();
            let f: Vec<f64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
            if f.len() < 16 {
                continue;
            }
            metric(out, "wavetail_interface_receive_bytes_total", &[("interface", iface)], f[0]);
            metric(out, "wavetail_interface_receive_packets_total", &[("interface", iface)], f[1]);
            metric(out, "wavetail_interface_receive_errors_total", &[("interface", iface)], f[2]);
            metric(out, "wavetail_interface_receive_dropped_total", &[("interface", iface)], f[3]);
            metric(out, "wavetail_interface_transmit_bytes_total", &[("interface", iface)], f[8]);
            metric(out, "wavetail_interface_transmit_packets_total", &[("interface", iface)], f[9]);
            metric(out, "wavetail_interface_transmit_errors_total", &[("interface", iface)], f[10]);
            metric(out, "wavetail_interface_transmit_dropped_total", &[("interface", iface)], f[11]);
        }
    }
}

pub fn prometheus(store: &StateStore) -> String {
    let now = now_ms();
    let snap = store.snapshot(now);
    let mut user_fields = 0u64;
    let mut pmks = 0u64;
    let mut ra_entries = 0u64;
    let mut ap_endpoints: HashMap<String, String> = HashMap::new();
    let mut ap_bfd: HashMap<(String, String), bool> = HashMap::new();
    let mut ap_pairs: HashMap<String, Vec<String>> = HashMap::new();
    let mut controller_uplink: HashMap<String, (Option<String>, bool)> = HashMap::new();
    let mut client_owner: HashMap<String, u64> = HashMap::new();
    let mut client_owner_epoch: HashMap<String, u64> = HashMap::new();
    let mut client_owner_name: HashMap<String, String> = HashMap::new();
    let mut radius_status: HashMap<String, u64> = HashMap::new();
    let mut clients_with_radius = 0u64;
    let mut owner_epoch_total = 0u64;
    let mut owner_epoch_max: HashMap<String, u64> = HashMap::new();
    let mut radius_input_octets = 0u64;
    let mut radius_output_octets = 0u64;
    let mut bindings = 0u64;
    for u in &snap {
        match &u.key {
            StateKey::Pmk { .. } => { pmks += 1; continue; }
            StateKey::UserField { client, field } => {
                user_fields += 1;
                if client == "ra" {
                    ra_entries += 1;
                    continue;
                }
                if let Some(cid) = client.strip_prefix("controller:") {
                    let ent = controller_uplink.entry(cid.to_string()).or_insert((None, true));
                    if field == "local_ip" {
                        ent.0 = u.value.as_str().map(String::from);
                    } else if field == "uplink" {
                        ent.1 = u.value.as_bool().unwrap_or(true);
                    }
                } else if let Some(ap) = client.strip_prefix("ap:") {
                    if field == "endpoint" {
                        if let Some(ip) = u.value.as_str() { ap_endpoints.insert(ap.to_string(), ip.to_string()); }
                    } else if field == "pair" {
                        if let Ok(p) = serde_json::from_value::<Vec<String>>(u.value.clone()) {
                            ap_pairs.insert(ap.to_string(), p);
                        }
                    } else if let Some(ctl) = field.strip_prefix("bfd:") {
                        if let Some(up) = u.value.as_bool() {
                            ap_bfd.insert((ap.to_string(), ctl.to_string()), up);
                        }
                    }
                } else if is_mac(client) {
                    match field.as_str() {
                        "owner" => {
                            if let Some(o) = u.value.as_str() {
                                *client_owner.entry(o.to_string()).or_default() += 1;
                                client_owner_name.insert(client.clone(), o.to_string());
                            }
                        }
                        "owner_epoch" => {
                            if let Some(e) = u.value.as_u64() {
                                owner_epoch_total += e;
                                *client_owner_epoch.entry(client.clone()).or_default() = e;
                            }
                        }
                        "ipv4" | "ipv6" => { bindings += 1; }
                        "radius_session" => {
                            clients_with_radius += 1;
                            let st = u.value.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
                            *radius_status.entry(st.to_string()).or_default() += 1;
                            radius_input_octets += u.value.get("input_octets").and_then(serde_json::Value::as_u64).unwrap_or(0);
                            radius_output_octets += u.value.get("output_octets").and_then(serde_json::Value::as_u64).unwrap_or(0);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for (client, epoch) in &client_owner_epoch {
        if let Some(owner) = client_owner_name.get(client) {
            let ent = owner_epoch_max.entry(owner.clone()).or_insert(0);
            *ent = (*ent).max(*epoch);
        }
    }
    let users = crate::users::build_users(store, now);
    let aps = crate::users::build_aps(store, now);
    let mut clients_by_band: HashMap<String, u64> = HashMap::new();
    let mut clients_by_ssid: HashMap<String, u64> = HashMap::new();
    let mut clients_by_vlan: HashMap<String, u64> = HashMap::new();
    let mut clients_by_ap: HashMap<String, u64> = HashMap::new();
    let mut clients_by_suite: HashMap<String, u64> = HashMap::new();
    let mut clients_ipv4 = 0u64;
    let mut clients_ipv6 = 0u64;
    let mut clients_associated = 0u64;
    for u in &users {
        *clients_by_band.entry(u.band.clone().unwrap_or_else(|| "unknown".into())).or_default() += 1;
        *clients_by_ssid.entry(u.ssid.clone().unwrap_or_else(|| "unknown".into())).or_default() += 1;
        *clients_by_vlan.entry(u.vlan.map_or_else(|| "none".into(), |v| v.to_string())).or_default() += 1;
        if let Some(ap) = &u.ap {
            *clients_by_ap.entry(ap.clone()).or_default() += 1;
        }
        *clients_by_suite.entry(u.suite.clone().unwrap_or_else(|| "unknown".into())).or_default() += 1;
        if u.ipv4.is_some() { clients_ipv4 += 1; }
        if u.ipv6.is_some() { clients_ipv6 += 1; }
        if u.tk.is_some() { clients_associated += 1; }
    }
    let mut out = String::new();
    metric(&mut out, "wavetail_controller_up", &[], 1.0);
    metric(&mut out, "wavetail_controller_info", &[("controller", store.controller_id())], 1.0);
    metric(&mut out, "wavetail_controller_now_ms", &[], now as f64);
    metric(&mut out, "wavetail_state_entries", &[("kind", "user_field")], user_fields as f64);
    metric(&mut out, "wavetail_state_entries", &[("kind", "pmk")], pmks as f64);
    metric(&mut out, "wavetail_peer_pending_updates", &[], store.pending_len() as f64);
    let (peer_connected, peer_rx, peer_tx, peer_last_rx, peer_last_tx) = crate::transport::peer_metrics();
    metric(&mut out, "wavetail_peer_connected", &[], if peer_connected { 1.0 } else { 0.0 });
    metric(&mut out, "wavetail_peer_rx_frames_total", &[], peer_rx as f64);
    metric(&mut out, "wavetail_peer_tx_frames_total", &[], peer_tx as f64);
    metric(&mut out, "wavetail_peer_last_rx_timestamp_seconds", &[], peer_last_rx as f64 / 1000.0);
    metric(&mut out, "wavetail_peer_last_tx_timestamp_seconds", &[], peer_last_tx as f64 / 1000.0);
    metric(&mut out, "wavetail_telemetry_configured", &[], if crate::telemetry::clickhouse_url().is_some() { 1.0 } else { 0.0 });
    metric(&mut out, "wavetail_telemetry_scrape_errors_total", &[], TELEMETRY_SCRAPE_ERRORS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_access_requests_total", &[], RADIUS_ACCESS_REQUESTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_access_accepts_total", &[], RADIUS_ACCESS_ACCEPTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_access_rejects_total", &[], RADIUS_ACCESS_REJECTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_access_challenges_total", &[], RADIUS_ACCESS_CHALLENGES.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_accounting_requests_total", &[], RADIUS_ACCOUNTING_REQUESTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_bad_authenticator_total", &[], RADIUS_BAD_AUTH.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_upstream_errors_total", &[], RADIUS_UPSTREAM_ERRORS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_radius_sessions", &[], clients_with_radius as f64);
    metric(&mut out, "wavetail_radius_session_input_octets", &[], radius_input_octets as f64);
    metric(&mut out, "wavetail_radius_session_output_octets", &[], radius_output_octets as f64);
    for (status, count) in &radius_status {
        metric(&mut out, "wavetail_radius_sessions_by_status", &[("status", status)], *count as f64);
    }
    metric(&mut out, "wavetail_proxy_arp_replies_total", &[], PROXY_ARP_REPLIES.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_nd_replies_total", &[], PROXY_ND_REPLIES.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_dhcpv4_relayed_total", &[], PROXY_DHCPV4_RELAYED.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_dhcpv6_relayed_total", &[], PROXY_DHCPV6_RELAYED.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_ra_received_total", &[], PROXY_RA_RECEIVED.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_ra_relayed_total", &[], PROXY_RA_RELAYED.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_mdns_relayed_total", &[], PROXY_MDNS_RELAYED.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_ownership_announcements_total", &[], PROXY_OWNERSHIP_ANNOUNCE.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wavetail_proxy_ra_cache_entries", &[], ra_entries as f64);
    metric(&mut out, "wavetail_client_bindings", &[], bindings as f64);
    metric(&mut out, "wavetail_client_owner_epoch_total", &[], owner_epoch_total as f64);
    for (owner, count) in &client_owner {
        metric(&mut out, "wavetail_client_owner_count", &[("owner", owner)], *count as f64);
    }
    for (owner, max_epoch) in &owner_epoch_max {
        metric(&mut out, "wavetail_client_owner_epoch_max", &[("owner", owner)], *max_epoch as f64);
    }
    for (cid, (ip, healthy)) in &controller_uplink {
        metric(&mut out, "wavetail_controller_uplink_healthy",
            &[("controller", cid), ("ip", ip.as_deref().unwrap_or(""))],
            if *healthy { 1.0 } else { 0.0 });
    }
    let mut ap_online = 0u64;
    let mut ap_warning = 0u64;
    let mut ap_offline = 0u64;
    for ap in &aps {
        let bfd_down = ap_bfd.iter().any(|((a, _), up)| a == &ap.name && !up);
        let status = if ap.status == "offline" {
            ap_offline += 1;
            "offline"
        } else if bfd_down {
            ap_warning += 1;
            "warning"
        } else {
            ap_online += 1;
            "online"
        };
        metric(&mut out, "wavetail_ap_status", &[("ap", &ap.name), ("status", status)], 1.0);
        metric(&mut out, "wavetail_ap_clients", &[("ap", &ap.name)], f64::from(ap.total_clients));
        metric(&mut out, "wavetail_ap_clients_by_band", &[("ap", &ap.name), ("band", "2g")], f64::from(ap.clients_2g));
        metric(&mut out, "wavetail_ap_clients_by_band", &[("ap", &ap.name), ("band", "5g")], f64::from(ap.clients_5g));
        metric(&mut out, "wavetail_ap_clients_by_band", &[("ap", &ap.name), ("band", "6g")], f64::from(ap.clients_6g));
        metric(&mut out, "wavetail_ap_endpoint_present", &[("ap", &ap.name)], if ap.endpoint.is_some() { 1.0 } else { 0.0 });
        if let Some(model) = &ap.model {
            metric(&mut out, "wavetail_ap_info", &[("ap", &ap.name), ("model", model)], 1.0);
        }
    }
    metric(&mut out, "wavetail_aps_total", &[], aps.len() as f64);
    metric(&mut out, "wavetail_aps_online", &[], ap_online as f64);
    metric(&mut out, "wavetail_aps_warning", &[], ap_warning as f64);
    metric(&mut out, "wavetail_aps_offline", &[], ap_offline as f64);
    for ((ap, ctl), up) in &ap_bfd {
        metric(&mut out, "wavetail_ap_bfd_up", &[("ap", ap), ("controller", ctl)], if *up { 1.0 } else { 0.0 });
    }
    for (ap, pair) in &ap_pairs {
        for ctl in pair {
            if !ap_bfd.contains_key(&(ap.clone(), ctl.clone())) {
                metric(&mut out, "wavetail_ap_bfd_missing", &[("ap", ap), ("controller", ctl)], 1.0);
            }
        }
    }
    for sw in crate::ops::switch_rows(store, now) {
        let status = match sw.status.as_str() {
            "up" => 1.0,
            "warning" => 0.5,
            _ => 0.0,
        };
        metric(&mut out, "wavetail_switch_status", &[("switch", &sw.id), ("name", sw.name.as_deref().unwrap_or("")), ("status", &sw.status)], status);
        metric(&mut out, "wavetail_switch_aps", &[("switch", &sw.id)], sw.aps.len() as f64);
        metric(&mut out, "wavetail_switch_aps_down", &[("switch", &sw.id)], sw.down_aps.len() as f64);
    }
    for u in &snap {
        let StateKey::UserField { client, field } = &u.key else { continue };
        if let Some(ap) = client.strip_prefix("ap:") {
            match field.as_str() {
                "mtu_probe" => {
                    if let Some(v) = u.value.get("path_mtu").and_then(serde_json::Value::as_u64) {
                        metric(&mut out, "wavetail_ap_path_mtu", &[("ap", ap)], v as f64);
                    }
                    let deg = u.value.get("degraded").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    metric(&mut out, "wavetail_ap_mtu_degraded", &[("ap", ap)], if deg { 1.0 } else { 0.0 });
                }
                "link" => {
                    if let Some(v) = u.value.get("speed_mbps").and_then(serde_json::Value::as_u64) {
                        metric(&mut out, "wavetail_ap_link_speed_mbps", &[("ap", ap)], v as f64);
                    }
                    let up = u.value.get("carrier").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    metric(&mut out, "wavetail_ap_link_carrier", &[("ap", ap)], if up { 1.0 } else { 0.0 });
                }
                "lldp" => {
                    if let Some(v) = u.value.get("poe_power_mw").and_then(serde_json::Value::as_u64) {
                        metric(&mut out, "wavetail_ap_poe_power_mw", &[("ap", ap)], v as f64);
                    }
                    if let Some(v) = u.value.get("poe_class").and_then(serde_json::Value::as_u64) {
                        metric(&mut out, "wavetail_ap_poe_class", &[("ap", ap)], v as f64);
                    }
                }
                _ => {}
            }
        } else if let Some(vid) = client.strip_prefix("vlan:") {
            if field == "probe" {
                if let Some(o) = u.value.as_object() {
                    for (k, v) in o {
                        if matches!(k.as_str(), "dhcp" | "dns" | "internet") {
                            let ok = v.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
                            metric(&mut out, "wavetail_vlan_probe_ok", &[("vlan", vid), ("probe", k)], if ok { 1.0 } else { 0.0 });
                        }
                    }
                }
            }
        }
    }
    metric(&mut out, "wavetail_clients_total", &[], users.len() as f64);
    metric(&mut out, "wavetail_clients_associated", &[], clients_associated as f64);
    metric(&mut out, "wavetail_clients_with_ipv4", &[], clients_ipv4 as f64);
    metric(&mut out, "wavetail_clients_with_ipv6", &[], clients_ipv6 as f64);
    for (band, count) in &clients_by_band {
        metric(&mut out, "wavetail_clients_by_band", &[("band", band)], *count as f64);
    }
    for (ssid, count) in &clients_by_ssid {
        metric(&mut out, "wavetail_clients_by_ssid", &[("ssid", ssid)], *count as f64);
    }
    for (vlan, count) in &clients_by_vlan {
        metric(&mut out, "wavetail_clients_by_vlan", &[("vlan", vlan)], *count as f64);
    }
    for (ap, count) in &clients_by_ap {
        metric(&mut out, "wavetail_clients_by_ap", &[("ap", ap)], *count as f64);
    }
    for (suite, count) in &clients_by_suite {
        metric(&mut out, "wavetail_clients_by_suite", &[("suite", suite)], *count as f64);
    }
    let (evpn_routes, evpn_withdraw, evpn_forward_via, evpn_redirects) = crate::evpn::metrics_snapshot();
    metric(&mut out, "wavetail_evpn_type2_local_routes", &[], evpn_routes as f64);
    metric(&mut out, "wavetail_evpn_type2_withdrawals", &[], evpn_withdraw as f64);
    metric(&mut out, "wavetail_evpn_forward_via_clients", &[], evpn_forward_via as f64);
    metric(&mut out, "wavetail_evpn_redirected_upstream_macs", &[], evpn_redirects as f64);
    host_metrics(&mut out);
    out
}

static TELEMETRY_CACHE: OnceLock<Mutex<Option<(Instant, String)>>> = OnceLock::new();

fn ch_f64(v: &serde_json::Value, key: &str) -> Option<f64> {
    match v.get(key)? {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn band_from_freq(freq: f64) -> Option<&'static str> {
    if (2400.0..2500.0).contains(&freq) { Some("2g") }
    else if (4900.0..5925.0).contains(&freq) { Some("5g") }
    else if (5925.0..7200.0).contains(&freq) { Some("6g") }
    else { None }
}

fn emit_radio_metrics(out: &mut String, text: &str) {
    let mut ap_band_airtime: HashMap<(String, String), f64> = HashMap::new();
    let mut ap_band_noise: HashMap<(String, String), f64> = HashMap::new();
    let mut ap_band_devices: HashMap<(String, String), std::collections::HashSet<String>> = HashMap::new();
    let mut ch_airtime: HashMap<(String, String), f64> = HashMap::new();
    let mut ch_noise: HashMap<(String, String), f64> = HashMap::new();
    let mut ch_aps: HashMap<(String, String), std::collections::HashSet<String>> = HashMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else { continue };
        let ap = v.get("ap").and_then(|x| x.as_str()).unwrap_or("");
        let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("");
        if ap.is_empty() || device.is_empty() { continue; }
        let channel = ch_f64(&v, "channel").unwrap_or(0.0) as i64;
        let freq = ch_f64(&v, "freq").unwrap_or(0.0);
        let Some(band) = band_from_freq(freq) else { continue };
        if channel <= 0 { continue; }
        let channel_s = channel.to_string();
        let airtime = ch_f64(&v, "airtime").map(|a| {
            let pct = if a > 100.0 { a * 100.0 / 255.0 } else { a };
            pct.clamp(0.0, 100.0)
        });
        let noise = ch_f64(&v, "noise").filter(|n| *n < 0.0 && *n > -130.0);
        let txpower = ch_f64(&v, "txpower");
        let stations = ch_f64(&v, "stations").unwrap_or(0.0);
        let dfs = ch_f64(&v, "dfs_cac").unwrap_or(0.0);
        metric(out, "wavetail_ap_radio_channel", &[("ap", ap), ("device", device), ("band", band), ("channel", &channel_s)], 1.0);
        metric(out, "wavetail_ap_radio_frequency_mhz", &[("ap", ap), ("device", device), ("band", band), ("channel", &channel_s)], freq);
        if let Some(a) = airtime {
            metric(out, "wavetail_ap_radio_airtime_utilization", &[("ap", ap), ("device", device), ("band", band), ("channel", &channel_s)], a);
            let e = ap_band_airtime.entry((ap.to_string(), band.to_string())).or_insert(0.0);
            *e = e.max(a);
            let e = ch_airtime.entry((band.to_string(), channel_s.clone())).or_insert(0.0);
            *e = e.max(a);
        }
        if let Some(n) = noise {
            metric(out, "wavetail_ap_radio_noise_dbm", &[("ap", ap), ("device", device), ("band", band), ("channel", &channel_s)], n);
            let e = ap_band_noise.entry((ap.to_string(), band.to_string())).or_insert(-130.0);
            *e = e.max(n);
            let e = ch_noise.entry((band.to_string(), channel_s.clone())).or_insert(-130.0);
            *e = e.max(n);
        }
        if let Some(p) = txpower {
            metric(out, "wavetail_ap_radio_tx_power_dbm", &[("ap", ap), ("device", device), ("band", band)], p);
        }
        metric(out, "wavetail_ap_radio_stations", &[("ap", ap), ("device", device), ("band", band)], stations);
        metric(out, "wavetail_ap_radio_dfs_cac_active", &[("ap", ap), ("device", device), ("band", band)], dfs);
        ap_band_devices.entry((ap.to_string(), band.to_string())).or_default().insert(device.to_string());
        ch_aps.entry((band.to_string(), channel_s)).or_default().insert(ap.to_string());
    }
    for ((ap, band), v) in ap_band_airtime {
        metric(out, "wavetail_ap_band_airtime_utilization", &[("ap", &ap), ("band", &band)], v);
    }
    for ((ap, band), v) in ap_band_noise {
        metric(out, "wavetail_ap_band_noise_dbm", &[("ap", &ap), ("band", &band)], v);
    }
    for ((ap, band), set) in ap_band_devices {
        metric(out, "wavetail_ap_band_radio_count", &[("ap", &ap), ("band", &band)], set.len() as f64);
    }
    for ((band, channel), v) in ch_airtime {
        metric(out, "wavetail_channel_airtime_utilization", &[("band", &band), ("channel", &channel)], v);
    }
    for ((band, channel), v) in ch_noise {
        metric(out, "wavetail_channel_noise_dbm", &[("band", &band), ("channel", &channel)], v);
    }
    for ((band, channel), set) in ch_aps {
        metric(out, "wavetail_channel_ap_count", &[("band", &band), ("channel", &channel)], set.len() as f64);
    }
}

fn emit_station_metrics(out: &mut String, text: &str) {
    const SIG_BUCKETS: &[f64] = &[-90.0, -85.0, -80.0, -75.0, -70.0, -65.0, -60.0, -55.0, -50.0];
    const TP_BUCKETS: &[f64] = &[1e6, 5e6, 10e6, 25e6, 50e6, 100e6, 250e6, 500e6, 1e9];
    struct Agg {
        count: u64,
        sig_sum: f64,
        sig_n: u64,
        sig_min: f64,
        sig_max: f64,
        tp_sum: f64,
        tp_n: u64,
        retries: f64,
        failed: f64,
        sig_buckets: [u64; 9],
        tp_buckets: [u64; 9],
    }
    let mut by: HashMap<(String, String), Agg> = HashMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else { continue };
        let ap = v.get("ap").and_then(|x| x.as_str()).unwrap_or("");
        let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("");
        let station = v.get("station").and_then(|x| x.as_str()).unwrap_or("");
        if ap.is_empty() || station.is_empty() { continue; }
        let band = if device.starts_with("w2") { "2g" }
            else if device.starts_with("w5") { "5g" }
            else if device.starts_with("w6") { "6g" }
            else { "unknown" };
        let ent = by.entry((ap.to_string(), band.to_string())).or_insert(Agg {
            count: 0, sig_sum: 0.0, sig_n: 0, sig_min: 0.0, sig_max: -130.0,
            tp_sum: 0.0, tp_n: 0, retries: 0.0, failed: 0.0,
            sig_buckets: [0; 9], tp_buckets: [0; 9],
        });
        ent.count += 1;
        if let Some(s) = ch_f64(&v, "signal").filter(|s| *s < 0.0 && *s >= -130.0) {
            ent.sig_sum += s;
            ent.sig_n += 1;
            if ent.sig_n == 1 || s < ent.sig_min { ent.sig_min = s; }
            if ent.sig_n == 1 || s > ent.sig_max { ent.sig_max = s; }
            for (i, b) in SIG_BUCKETS.iter().enumerate() {
                if s <= *b { ent.sig_buckets[i] += 1; }
            }
        }
        if let Some(tp) = ch_f64(&v, "expected").filter(|t| *t >= 0.0) {
            ent.tp_sum += tp;
            ent.tp_n += 1;
            for (i, b) in TP_BUCKETS.iter().enumerate() {
                if tp <= *b { ent.tp_buckets[i] += 1; }
            }
        }
        ent.retries += ch_f64(&v, "retries").unwrap_or(0.0);
        ent.failed += ch_f64(&v, "failed").unwrap_or(0.0);
    }
    for ((ap, band), a) in by {
        let labels = [("ap", ap.as_str()), ("band", band.as_str())];
        metric(out, "wavetail_station_count", &labels, a.count as f64);
        if a.sig_n > 0 {
            metric(out, "wavetail_station_signal_dbm_avg", &labels, a.sig_sum / a.sig_n as f64);
            metric(out, "wavetail_station_signal_dbm_min", &labels, a.sig_min);
            metric(out, "wavetail_station_signal_dbm_max", &labels, a.sig_max);
            for (i, b) in SIG_BUCKETS.iter().enumerate() {
                let le = format!("{b:.0}");
                metric(out, "wavetail_station_signal_dbm_bucket", &[("ap", &ap), ("band", &band), ("le", &le)], a.sig_buckets[i] as f64);
            }
            metric(out, "wavetail_station_signal_dbm_bucket", &[("ap", &ap), ("band", &band), ("le", "+Inf")], a.sig_n as f64);
            metric(out, "wavetail_station_signal_dbm_sum", &labels, a.sig_sum);
            metric(out, "wavetail_station_signal_dbm_count", &labels, a.sig_n as f64);
        }
        if a.tp_n > 0 {
            metric(out, "wavetail_station_expected_throughput_bps_avg", &labels, a.tp_sum / a.tp_n as f64);
            for (i, b) in TP_BUCKETS.iter().enumerate() {
                let le = format!("{b:.0}");
                metric(out, "wavetail_station_expected_throughput_bps_bucket", &[("ap", &ap), ("band", &band), ("le", &le)], a.tp_buckets[i] as f64);
            }
            metric(out, "wavetail_station_expected_throughput_bps_bucket", &[("ap", &ap), ("band", &band), ("le", "+Inf")], a.tp_n as f64);
            metric(out, "wavetail_station_expected_throughput_bps_sum", &labels, a.tp_sum);
            metric(out, "wavetail_station_expected_throughput_bps_count", &labels, a.tp_n as f64);
        }
        metric(out, "wavetail_station_tx_retries_sum", &labels, a.retries);
        metric(out, "wavetail_station_tx_failed_sum", &labels, a.failed);
    }
}

fn emit_bandwidth_metrics(out: &mut String, text: &str) {
    let mut by_ap: HashMap<String, (f64, f64)> = HashMap::new();
    let mut total_rx = 0.0;
    let mut total_tx = 0.0;
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else { continue };
        let ap = v.get("ap").and_then(|x| x.as_str()).unwrap_or("");
        let metric_name = v.get("metric").and_then(|x| x.as_str()).unwrap_or("");
        let first = ch_f64(&v, "first_v").unwrap_or(0.0);
        let last = ch_f64(&v, "last_v").unwrap_or(0.0);
        let dt = ch_f64(&v, "dt").unwrap_or(0.0);
        if ap.is_empty() || dt <= 0.0 || last < first { continue; }
        let bps = (last - first) * 8.0 / dt;
        if !bps.is_finite() { continue; }
        let ent = by_ap.entry(ap.to_string()).or_insert((0.0, 0.0));
        if metric_name.ends_with("rx_bytes") {
            ent.0 += bps;
            total_rx += bps;
        } else if metric_name.ends_with("tx_bytes") {
            ent.1 += bps;
            total_tx += bps;
        }
    }
    for (ap, (rx, tx)) in by_ap {
        metric(out, "wavetail_ap_rx_bps", &[("ap", &ap)], rx);
        metric(out, "wavetail_ap_tx_bps", &[("ap", &ap)], tx);
    }
    metric(out, "wavetail_network_rx_bps", &[], total_rx);
    metric(out, "wavetail_network_tx_bps", &[], total_tx);
}

async fn collect_telemetry_metrics() -> String {
    let Some(url) = crate::telemetry::clickhouse_url() else {
        return "wavetail_telemetry_up 0\n".to_string();
    };
    let radio_q = "SELECT host AS ap, labels['device'] AS device, \
        argMaxIf(value, ts, metric='wlan_bss_channel') AS channel, \
        argMaxIf(value, ts, metric='wlan_bss_freq_mhz') AS freq, \
        argMaxIf(value, ts, metric='wlan_bss_airtime_utilization') AS airtime, \
        argMaxIf(value, ts, metric='wlan_active_channel_noise_dbm') AS noise, \
        argMaxIf(value, ts, metric='wlan_interface_tx_power_dbm') AS txpower, \
        argMaxIf(value, ts, metric='wlan_num_stations') AS stations, \
        argMaxIf(value, ts, metric='wlan_bss_enabled') AS bss_enabled, \
        argMaxIf(value, ts, metric='wlan_bss_dfs_cac_active') AS dfs_cac \
     FROM wavetail.otlp_metrics \
     WHERE ts > now() - INTERVAL 10 MINUTE \
       AND metric IN ('wlan_bss_channel','wlan_bss_freq_mhz','wlan_bss_airtime_utilization',\
         'wlan_active_channel_noise_dbm','wlan_interface_tx_power_dbm','wlan_num_stations',\
         'wlan_bss_enabled','wlan_bss_dfs_cac_active') \
     GROUP BY host, device LIMIT 4000 FORMAT JSONEachRow";
    let bw_q = "SELECT host AS ap, labels['station'] AS station, metric, \
        argMin(value, ts) AS first_v, argMax(value, ts) AS last_v, \
        dateDiff('second', min(ts), max(ts)) AS dt \
     FROM wavetail.otlp_metrics \
     WHERE ts > now() - INTERVAL 180 SECOND \
       AND metric IN ('wlan_station_rx_bytes','wlan_station_tx_bytes') \
     GROUP BY host, station, metric HAVING dt > 0 AND last_v >= first_v \
     LIMIT 5000 FORMAT JSONEachRow";
    let station_q = "SELECT host AS ap, labels['device'] AS device, labels['station'] AS station, \
        argMaxIf(value, ts, metric='wlan_station_signal_dbm') AS signal, \
        argMaxIf(value, ts, metric='wlan_station_expected_throughput') AS expected, \
        argMaxIf(value, ts, metric='wlan_station_tx_retries') AS retries, \
        argMaxIf(value, ts, metric='wlan_station_tx_failed') AS failed \
     FROM wavetail.otlp_metrics \
     WHERE ts > now() - INTERVAL 5 MINUTE AND labels['station'] != '' \
       AND metric IN ('wlan_station_signal_dbm','wlan_station_expected_throughput',\
         'wlan_station_tx_retries','wlan_station_tx_failed') \
     GROUP BY host, device, station LIMIT 20000 FORMAT JSONEachRow";
    let fresh_q = "SELECT host AS ap, toUnixTimestamp(max(ts)) AS last_ts, count() AS samples \
     FROM wavetail.otlp_metrics WHERE ts > now() - INTERVAL 10 MINUTE \
     GROUP BY host LIMIT 1000 FORMAT JSONEachRow";
    let events_q = "SELECT host AS ap, event, count() AS n \
     FROM wavetail.otlp_logs WHERE ts > now() - INTERVAL 5 MINUTE \
     GROUP BY host, event LIMIT 2000 FORMAT JSONEachRow";
    let timeout = Duration::from_secs(2);
    let (radio, bw, station, fresh, events) = tokio::join!(
        tokio::time::timeout(timeout, crate::persist::clickhouse_post(&url, radio_q)),
        tokio::time::timeout(timeout, crate::persist::clickhouse_post(&url, bw_q)),
        tokio::time::timeout(timeout, crate::persist::clickhouse_post(&url, station_q)),
        tokio::time::timeout(timeout, crate::persist::clickhouse_post(&url, fresh_q)),
        tokio::time::timeout(timeout, crate::persist::clickhouse_post(&url, events_q)),
    );
    let mut out = String::new();
    let mut ok_any = false;
    let mut handle = |res: Result<Result<String, String>, tokio::time::error::Elapsed>| -> Option<String> {
        if let Ok(Ok(text)) = res { ok_any = true; Some(text) } else { telemetry_scrape_error(); None }
    };
    if let Some(text) = handle(radio) { emit_radio_metrics(&mut out, &text); }
    if let Some(text) = handle(bw) { emit_bandwidth_metrics(&mut out, &text); }
    if let Some(text) = handle(station) { emit_station_metrics(&mut out, &text); }
    if let Some(text) = handle(fresh) {
        let now_s = now_ms() as f64 / 1000.0;
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else { continue };
            let ap = v.get("ap").and_then(|x| x.as_str()).unwrap_or("");
            if ap.is_empty() { continue; }
            let last = ch_f64(&v, "last_ts").unwrap_or(0.0);
            let samples = ch_f64(&v, "samples").unwrap_or(0.0);
            metric(&mut out, "wavetail_ap_telemetry_last_seen_timestamp_seconds", &[("ap", ap)], last);
            metric(&mut out, "wavetail_ap_telemetry_age_seconds", &[("ap", ap)], (now_s - last).max(0.0));
            metric(&mut out, "wavetail_ap_telemetry_samples_10m", &[("ap", ap)], samples);
        }
    }
    if let Some(text) = handle(events) {
        let mut totals: HashMap<String, f64> = HashMap::new();
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else { continue };
            let ap = v.get("ap").and_then(|x| x.as_str()).unwrap_or("");
            let event = v.get("event").and_then(|x| x.as_str()).unwrap_or("unknown");
            if ap.is_empty() { continue; }
            let n = ch_f64(&v, "n").unwrap_or(0.0);
            metric(&mut out, "wavetail_ap_events_5m", &[("ap", ap), ("event", event)], n);
            *totals.entry(ap.to_string()).or_default() += n;
        }
        for (ap, n) in totals {
            metric(&mut out, "wavetail_ap_logs_5m", &[("ap", &ap)], n);
        }
    }
    metric(&mut out, "wavetail_telemetry_up", &[], if ok_any { 1.0 } else { 0.0 });
    out
}

/// # Panics
///
/// Panics if an internal invariant is violated.
pub async fn prometheus_async(store: &StateStore) -> String {
    let mut out = prometheus(store);
    let cached = {
        let cache = TELEMETRY_CACHE.get_or_init(|| Mutex::new(None));
        let guard = cache.lock().unwrap();
        guard.as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(10)).map(|(_, s)| s.clone())
    };
    let tele = if let Some(s) = cached { s } else {
        let s = collect_telemetry_metrics().await;
        let cache = TELEMETRY_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), s.clone()));
        }
        s
    };
    out.push_str(&tele);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_exposes_all_health_states_without_keys() {
        let store = StateStore::new("controller0");
        let now = now_ms();
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.1"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() }, serde_json::json!(now), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller1".into() }, serde_json::json!(false), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.3"), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "last_contact".into() }, serde_json::json!(now), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "ap:ap3".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.4"), None);
        store.set_local(StateKey::UserField { client: "ap:ap3".into(), field: "last_contact".into() }, serde_json::json!(now - crate::ops::AP_DOWN_MS - 1), None);
        store.set_local(StateKey::UserField { client: "controller:controller0".into(), field: "local_ip".into() }, serde_json::json!("10.0.0.2"), None);
        store.set_local(StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "owner".into() }, serde_json::json!("controller0"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv4".into() }, serde_json::json!("10.0.0.9"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "radius_session".into() }, serde_json::json!({"status":"Start"}), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() }, serde_json::json!({"tk":"secret"}), None);
        let text = prometheus(&store);
        for m in ["wavetail_ap_status", "wavetail_ap_bfd_up", "wavetail_ap_bfd_missing",
                  "wavetail_controller_uplink_healthy", "wavetail_client_owner_count",
                  "wavetail_radius_sessions", "wavetail_radius_access_requests_total",
                  "wavetail_state_entries", "wavetail_peer_pending_updates",
                  "wavetail_evpn_type2_local_routes", "wavetail_evpn_forward_via_clients"] {
            assert!(text.contains(m), "missing metric {m}:\n{text}");
        }
        assert!(text.contains("status=\"warning\""));
        assert!(text.contains("wavetail_ap_status{ap=\"ap3\",status=\"offline\"} 1"), "{text}");
        assert!(!text.contains("secret"));
        assert!(!text.contains("02:00:00:00:00:01")); // no per-client cardinality/labels
    }

    #[test]
    fn prometheus_exposes_dashboard_dimensions_and_host_metrics() {
        let store = StateStore::new("controller0");
        let now = now_ms();
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.1"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() }, serde_json::json!(now), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller1".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "owner".into() }, serde_json::json!("controller0"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "owner_epoch".into() }, serde_json::json!(4), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv4".into() }, serde_json::json!("10.0.0.9"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "band".into() }, serde_json::json!("5g"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ssid".into() }, serde_json::json!("lab"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "vlan".into() }, serde_json::json!(100), None);
        store.set_local(StateKey::UserField { client: "ra".into(), field: "100:fe80".into() }, serde_json::json!({}), None);
        let text = prometheus(&store);
        for m in [
            "wavetail_controller_info", "wavetail_peer_connected", "wavetail_peer_rx_frames_total",
            "wavetail_aps_total", "wavetail_ap_clients_by_band", "wavetail_clients_by_band",
            "wavetail_clients_by_ssid", "wavetail_clients_by_vlan", "wavetail_clients_by_ap",
            "wavetail_client_owner_epoch_max", "wavetail_proxy_ra_cache_entries",
            "wavetail_host_cpu_seconds_total", "wavetail_host_memory_bytes",
            "wavetail_interface_receive_bytes_total", "wavetail_process_resident_memory_bytes",
        ] {
            assert!(text.contains(m), "missing dashboard metric {m}");
        }
        assert!(text.contains("wavetail_client_owner_epoch_max{owner=\"controller0\"} 4"));
        assert!(!text.contains("02:00:00:00:00:01"));
    }

    #[test]
    fn telemetry_emitters_aggregate_without_mac_labels() {
        let radio = r#"{"ap":"ap1","device":"w5v100","channel":36,"freq":5180,"airtime":12.5,"noise":-92,"txpower":20,"stations":3,"dfs_cac":0}"#;
        let mut out = String::new();
        emit_radio_metrics(&mut out, radio);
        assert!(out.contains("wavetail_ap_radio_airtime_utilization{ap=\"ap1\",device=\"w5v100\",band=\"5g\",channel=\"36\"} 12.5"));
        assert!(out.contains("wavetail_ap_band_noise_dbm{ap=\"ap1\",band=\"5g\"} -92"));
        assert!(out.contains("wavetail_channel_airtime_utilization{band=\"5g\",channel=\"36\"} 12.5"));
        let station = r#"{"ap":"ap1","device":"w5v100","station":"02:aa:bb:cc:dd:ee","signal":-67,"expected":120000000,"retries":3,"failed":1}"#;
        let mut out = String::new();
        emit_station_metrics(&mut out, station);
        assert!(out.contains("wavetail_station_count{ap=\"ap1\",band=\"5g\"} 1"));
        assert!(out.contains("wavetail_station_signal_dbm_bucket"));
        assert!(out.contains("wavetail_station_expected_throughput_bps_bucket"));
        assert!(!out.contains("02:aa:bb:cc:dd:ee"), "station MAC must not become a Prometheus label");
    }

    #[test]
    fn airtime_255_is_clamped_to_100_percent() {
        let radio = r#"{"ap":"ap1","device":"w5v100","channel":36,"freq":5180,"airtime":255,"noise":-92,"txpower":20,"stations":3,"dfs_cac":0}"#;
        let mut out = String::new();
        emit_radio_metrics(&mut out, radio);
        assert!(out.contains("wavetail_ap_radio_airtime_utilization{ap=\"ap1\",device=\"w5v100\",band=\"5g\",channel=\"36\"} 100"));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
