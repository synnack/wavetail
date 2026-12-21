//! Client bindings in the user table (MAC → {ipv4, ap}).
//!
//! Sources of truth, in order:
//! - the AP's agent POSTing /v1/agent/binding on association events
//!   (cert-CN identifies the AP, ARP snooper on the AP provides the IP)
//! - the controller's own vxlan100 neighbor table (kernel-level truth)

use std::net::IpAddr;

/// Learn MAC->IP bindings from the kernel neighbor table on vxlan100 and
/// upsert them into the user table (client = MAC). Entries get a TTL
/// (1h) so stale clients age out naturally.
pub async fn sync_neigh_bindings(store: &std::sync::Arc<crate::StateStore>) {
    let store = store.clone();
    let _ = tokio::task::spawn_blocking(move || sync_neigh_bindings_blocking(&store)).await;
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
        let mut it = line.split_whitespace();
        let ip = match it.next() {
            Some(ip) if ip.parse::<IpAddr>().is_ok() => ip.to_string(),
            _ => continue,
        };
        let mac = {
            let toks: Vec<&str> = it.collect();
            let mut found = None;
            for w in toks {
                let parts: Vec<&str> = w.split(':').collect();
                if parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit())) {
                    found = Some(w.to_string());
                }
            }
            match found {
                Some(m) => m,
                None => continue,
            }
        };
        if line.contains(" FAILED") || line.contains(" INCOMPLETE") {
            continue;
        }
        let expires = Some(now + 3_600_000);
        store.set_local(
            crate::StateKey::UserField { client: mac, field: "ipv4".into() },
            serde_json::json!(ip),
            expires,
        );
    }
}
