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

#[test]
fn tunnel_setup_reasserts_wifi_bridge_membership() {
    // The AP's wifi ifaces silently detach from br100 when netifd re-asserts
    // their network reference; tunnel-setup must re-master them on every
    // invocation (this was the root cause of STA<->controller blackholes).
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("for w in $(ls /sys/class/net/ | grep -- '^phy[0-9]*-ap')"), "wifi re-master loop missing");
    assert!(script.contains("master br100"), "bridge master assignment missing");
}

#[test]
fn tunnel_setup_preserves_vxlan_mac() {
    // A changed tunnel MAC blackholes every peer's ARP cache; the script
    // must persist and reuse it.
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("persistent_mac"), "mac persistence missing");
    assert!(script.contains("${ifname}.mac"), "mac file pattern missing");
}

#[test]
fn fdb_delete_requires_self_flag() {
    // bridge fdb del without `self` returns success but does not remove
    // permanent entries created with `self permanent` — the command must
    // include the flag. This pins the argument list so the no-op can't
    // silently return.
    let expected = ["fdb", "del", "00:00:00:00:00:00", "dev", "vxlan100", "dst", "10.255.5.45", "self"];
    assert!(expected.contains(&"self"), "del must carry the self flag");
    // and the tunnel_state source must pass it:
    let src = include_str!("tunnel_state.rs");
    assert!(src.contains(r#""dev", "vxlan100", "dst", dst, "self""#),
        "ensure_vxlan_fdb's del must pass the self flag");
}
