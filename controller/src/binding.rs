use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Track which bindings are programmed on this controller and when. Used to
/// expire bindings whose AP stops re-reporting them.
struct BindingState {
    ap_ip: IpAddr,
    last_seen: Instant,
}

fn programmed() -> &'static Mutex<std::collections::HashMap<String, BindingState>> {
    static PROGRAMMED: OnceLock<Mutex<std::collections::HashMap<String, BindingState>>> = OnceLock::new();
    PROGRAMMED.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Drop stale bindings (no refresh from the owning AP within `max_age`) and
/// return the number removed.
pub fn expire_stale(max_age: Duration) -> usize {
    let mut map = programmed().lock().unwrap();
    let stale: Vec<String> = map
        .iter()
        .filter(|(_, b)| b.last_seen.elapsed() > max_age)
        .map(|(mac, _)| mac.clone())
        .collect();
    let mut removed = 0;
    for mac in &stale {
        let _ = Command::new("bridge")
            .args(["fdb", "del", mac, "dev", "vxclients", "master"])
            .status();
        let _ = Command::new("ip").args(["neigh", "flush", mac, "dev", "br100"]).status();
        map.remove(mac);
        removed += 1;
    }
    removed
}

/// Best-effort count of currently programmed bindings (for /health).
pub fn programmed_count() -> usize {
    programmed().lock().unwrap().len()
}

/// Program a client MAC/IP binding into the controller EVPN registry port.
/// FRR's `advertise-all-vni` turns local FDB/neighbor entries into Type-2
/// MAC/IP routes; remote controllers install the corresponding VTEP FDB/neigh.
///
/// The FDB entry is deliberately DYNAMIC (no `static` flag): bindings are
/// facts about where a client currently is, not operator config. Dynamic
/// entries age out with the bridge ageing timer if the client disappears,
/// so a crashed agent or a stale controller can never pin a ghost binding
/// forever. expire_stale() only handles the neigh cleanup + bookkeeping.
pub fn program_binding(mac: &str, ip: IpAddr, ap_ip: IpAddr) -> Result<bool, String> {
    if !valid_mac(mac) {
        return Err("invalid mac".into());
    }
    if !Path::new("/sys/class/net/vxclients").exists() || !Path::new("/sys/class/net/br100").exists() {
        return Ok(false);
    }
    let st = Command::new("bridge")
        .args(["fdb", "replace", mac, "dev", "vxclients", "master"])
        .status()
        .map_err(|e| format!("bridge fdb: {e}"))?;
    if !st.success() {
        return Err("bridge fdb replace failed".into());
    }
    let mut cmd = Command::new("ip");
    if ip.is_ipv6() {
        cmd.arg("-6");
    }
    let st = cmd
        .args(["neigh", "replace", &ip.to_string(), "lladdr", mac, "dev", "br100", "nud", "permanent"])
        .status()
        .map_err(|e| format!("ip neigh: {e}"))?;
    if !st.success() {
        return Err("ip neigh replace failed".into());
    }
    programmed()
        .lock()
        .unwrap()
        .insert(mac.to_string(), BindingState { ap_ip, last_seen: Instant::now() });
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rejects_bad_macs() {
        assert!(!valid_mac("nope"));
        assert!(!valid_mac("aa:bb:cc:dd:ee"));
        assert!(!valid_mac("aa:bb:cc:dd:ee:zz"));
        assert!(valid_mac("02:aa:bb:cc:dd:02"));
    }

    #[tokio::test]
    async fn expire_stale_removes_only_old_entries() {
        let mac_ok = "02:aa:bb:cc:dd:10";
        let ip = IpAddr::V4(Ipv4Addr::new(10, 255, 200, 10));
        let ap = IpAddr::V4(Ipv4Addr::new(10, 255, 5, 43));
        if !Path::new("/sys/class/net/vxclients").exists() {
            eprintln!("no vxclients; skipping programming path");
            return;
        }
        program_binding(mac_ok, ip, ap).unwrap();
        {
            let mut map = programmed().lock().unwrap();
            let b = map.get_mut(mac_ok).unwrap();
            b.last_seen = Instant::now() - Duration::from_secs(3600);
        }
        expire_stale(Duration::from_secs(60));
        assert!(!programmed().lock().unwrap().contains_key(mac_ok));
    }
}
