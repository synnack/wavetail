//! Client binding bookkeeping.
//!
//! Bindings (MAC → IP/AP) live in the user table, keyed by the client's MAC
//! with TTLs set by the reporting AP. The kernel FDB is populated purely by
//! dynamic learning on the edge port (vxlan100) and advertised to the peer
//! controller by FRR (`advertise-all-vni`); the controller never programs
//! kernel state for a client. Static FDB entries were removed: they outlived
//! clients, survived controller restarts, and fought the dataplane on roaming.

use std::net::IpAddr;

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Learn MAC->IP bindings from the kernel neighbor table on vxlan100 and
/// upsert them into the user table (client = MAC). The controller observes
/// client ARP through the tunnels, so its neigh table is authoritative.
/// Entries get a TTL (default 1h) so stale clients age out naturally.
pub async fn sync_neigh_bindings(store: &std::sync::Arc<crate::StateStore>) {
    let store = store.clone();
    let _ = tokio::task::spawn_blocking(move || sync_neigh_bindings_blocking(&store))
        .await;
}

fn sync_neigh_bindings_blocking(store: &crate::StateStore) {
    let out = match std::process::Command::new("ip")
        .args(["-4", "neigh", "show", "dev", "vxlan100"])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return,
    };
    let now = crate::now_ms();
    for line in out.lines() {
        // "10.255.100.210 dev vxlan100 lladdr 02:00:00:00:00:10 REACHABLE"
        let mut it = line.split_whitespace();
        let ip = match it.next() {
            Some(ip) if ip.parse::<std::net::Ipv4Addr>().is_ok() => ip,
            _ => continue,
        };
        let mac = {
            let v: Vec<&str> = it.collect();
            let mut found = None;
            for w in v {
                if valid_mac(w) {
                    found = Some(w.to_string());
                }
            }
            match found {
                Some(m) => m,
                None => continue,
            }
        };
        // Skip entries in a failed/incomplete state
        if line.contains(" FAILED") || line.contains(" INCOMPLETE") {
            continue;
        }
        let expires = Some(now + 3_600_000);
        store.set_local(
            crate::StateKey::UserField { client: mac.clone(), field: "ipv4".into() },
            serde_json::json!(ip),
            expires,
        );
        // Record that this controller's edge sees the client (the "ap" field
        // in the user table normally names the owning AP's tunnel IP; the
        // controller's own tunnel IP is the closest truth it has).
        store.set_local(
            crate::StateKey::UserField { client: mac, field: "ap".into() },
            serde_json::json!("controller-edge"),
            expires,
        );
    }
}

/// Legacy no-op: kept so the API shape stays stable. Always 0.
pub fn expire_stale(_max_age: std::time::Duration) -> usize {
    0
}

/// Legacy no-op count (for /health). Always 0.
pub fn programmed_count() -> usize {
    0
}

/// Legacy no-op: bindings live in the user table only. Always Ok(false).
pub fn program_binding(_mac: &str, _ip: IpAddr, _ap_ip: IpAddr) -> Result<bool, String> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_macs() {
        assert!(!valid_mac("nope"));
        assert!(!valid_mac("aa:bb:cc:dd:ee"));
        assert!(!valid_mac("aa:bb:cc:dd:ee:zz"));
        assert!(valid_mac("02:aa:bb:cc:dd:02"));
    }

    #[test]
    fn program_binding_is_a_noop() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 255, 200, 10));
        let ap = IpAddr::V4(std::net::Ipv4Addr::new(10, 255, 5, 43));
        assert_eq!(program_binding("02:aa:bb:cc:dd:10", ip, ap).unwrap(), false);
        assert_eq!(programmed_count(), 0);
        assert_eq!(expire_stale(std::time::Duration::from_secs(60)), 0);
    }
}
