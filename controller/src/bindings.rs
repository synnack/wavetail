//! Client bindings in the user table (MAC → {ipv4, ap}).
//!
//! Sources of truth, in order:
//! - the AP's agent `POSTing` /v1/agent/binding on association events
//!   (cert-CN identifies the AP, ARP snooper on the AP provides the IP)
//! - the controller's own vxlan100 neighbor table (kernel-level truth)

use std::net::IpAddr;

/// Address-list caps per client: a client may hold several addresses
/// (sizing rule: >= 8 IPv4, >= 32 IPv6, even at 768 clients per AP).
pub const MAX_V4_PER_CLIENT: usize = 8;
pub const MAX_V6_PER_CLIENT: usize = 32;
const NEIGH_BINDING_TTL_MS: u64 = 3_600_000;

/// Store a client address under `field` ("ipv4"/"ipv6") as a JSON array:
/// append + dedupe, evicting the oldest entry beyond the per-family cap.
/// Accepts the legacy single-string form on read. Used by the agent binding
/// endpoint, the kernel-neigh sync and the CLI binding-add so every writer
/// shares one shape.
pub(crate) fn record_client_addr_staged(
    batch: &mut crate::StateBatch<'_>,
    mac: &str,
    field: &str,
    addr: &str,
    expires: Option<u64>,
) {
    let cap = if field == "ipv6" { MAX_V6_PER_CLIENT } else { MAX_V4_PER_CLIENT };
    let now = crate::now_ms();
    if batch.user_field_str_eq(mac, field, now, addr) {
        return;
    }
    let existing = batch.get_user_field(mac, field, now);
    let already_present = match existing.as_ref() {
        Some(serde_json::Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(addr)),
        Some(serde_json::Value::String(s)) => s == addr,
        _ => false,
    };
    if already_present {
        return;
    }
    let mut list: Vec<String> = match existing {
        Some(serde_json::Value::Array(a)) => {
            a.into_iter().filter_map(|v| v.as_str().map(String::from)).collect()
        }
        Some(serde_json::Value::String(s)) => vec![s],
        _ => Vec::new(),
    };
    let mut changed = false;
    if !list.iter().any(|x| x == addr) {
        if list.len() >= cap {
            list.remove(0); // oldest by insertion order
        }
        list.push(addr.to_string());
        changed = true;
    }
    if changed {
        batch.set_user_field_json_if_changed(mac, field, serde_json::json!(list), expires);
    }
}

pub fn record_client_addr(
    store: &crate::StateStore,
    mac: &str,
    field: &str,
    addr: &str,
    expires: Option<u64>,
) {
    let mut batch = store.batch();
    record_client_addr_staged(&mut batch, mac, field, addr, expires);
    let _ = batch.commit();
}

/// First address of a (possibly legacy single-string) client field — what
/// the user table and UI display.
pub fn first_client_addr(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(a) => a.first().and_then(|x| x.as_str()).map(String::from),
        _ => None,
    }
}

/// Learn MAC->IP bindings from the kernel neighbor table on vxlan100 and
/// upsert them into the user table (client = MAC). Entries get a TTL
/// (1h) so stale clients age out naturally.
pub async fn sync_neigh_bindings(store: &std::sync::Arc<crate::StateStore>) {
    sync_neigh_bindings_with_ttl(store, NEIGH_BINDING_TTL_MS).await;
}

pub async fn sync_neigh_bindings_with_ttl(
    store: &std::sync::Arc<crate::StateStore>,
    ttl_ms: u64,
) {
    let store = store.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || sync_neigh_bindings_blocking(&store, ttl_ms)).await {
        eprintln!("bindings: neighbor sync task failed: {e}");
    }
}

fn sync_neigh_bindings_blocking(store: &crate::StateStore, ttl_ms: u64) {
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
        let mut failed = false;
        let mut mac = None;
        for w in it {
            if w == "FAILED" || w == "INCOMPLETE" {
                failed = true;
            }
            if mac.is_none() && crate::splitmac::parse_mac(w).is_some() {
                mac = Some(w.to_string());
            }
        }
        if failed {
            continue;
        }
        let Some(mac) = mac else { continue };
        let expires = Some(now + ttl_ms);
        record_client_addr(store, &mac, "ipv4", &ip, expires);
    }
}

#[test]
fn record_client_addr_keeps_a_capped_address_list_per_client() {
    let store = crate::StateStore::new("bindings-test");
    // Fill the v4 cap: the oldest (first-inserted) drops, newest kept.
    for i in 0..10 {
        record_client_addr(&store, "02:00:00:00:00:01", "ipv4", &format!("10.0.0.{i}"), None);
    }
    let v = store
        .get(&crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv4".into() }, crate::now_ms())
        .unwrap();
    let list: Vec<String> = v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(list.len(), crate::bindings::MAX_V4_PER_CLIENT, "{list:?}");
    assert_eq!(list.last().map(String::as_str), Some("10.0.0.9"), "newest address kept: {list:?}");
    assert!(!list.contains(&"10.0.0.0".to_string()), "oldest evicted: {list:?}");

    // Re-recording an existing address must not grow the list.
    record_client_addr(&store, "02:00:00:00:00:01", "ipv4", "10.0.0.9", None);
    let v = store
        .get(&crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv4".into() }, crate::now_ms())
        .unwrap();
    assert_eq!(v.as_array().unwrap().len(), crate::bindings::MAX_V4_PER_CLIENT);

    // v6 has its own, larger cap.
    for i in 0..40 {
        record_client_addr(&store, "02:00:00:00:00:01", "ipv6", &format!("2001:db8::{i:x}"), None);
    }
    let v6 = store
        .get(&crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv6".into() }, crate::now_ms())
        .unwrap();
    assert_eq!(v6.as_array().unwrap().len(), crate::bindings::MAX_V6_PER_CLIENT);

    // The user table displays the primary address of the list.
    let rows = crate::users::build_users(&store, crate::now_ms());
    let row = rows.iter().find(|u| u.mac == "02:00:00:00:00:01").expect("row exists");
    assert_eq!(row.ipv4.as_deref(), Some("10.0.0.2"), "first surviving address shown");
    assert_eq!(row.ipv6.as_deref(), Some("2001:db8::8"));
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
fn tunnel_setup_matches_single_controller_datapath() {
    // The datapath is single-controller: only the primary peer gets a
    // tunnel/FDB entry. The *_matches() guards must not require the
    // secondary (gre101 / ctl2 FDB entry) — otherwise the periodic
    // re-assert thinks the tunnel is wrong and recreates it every cycle,
    // stalling traffic.
    let script = include_str!("../../ap/tunnel-setup.sh");
    let gre_fn = script.split("gre_matches()").nth(1).unwrap_or("");
    let gre_body = gre_fn.split('}').next().unwrap_or("");
    assert!(!gre_body.contains("gre101"), "gre_matches must not require gre101");
    let vx_fn = script.split("vxlan_matches()").nth(1).unwrap_or("");
    let vx_body = vx_fn.split('}').next().unwrap_or("");
    assert!(!vx_body.contains("for ctl in"), "vxlan_matches must check only the primary");
    // fdb del needs 'self' or the kernel silently no-ops
    assert!(script.contains(r#"dst "$dst" self"#), "fdb del must pass self");
}

#[test]
fn agent_mtu_sets_eth0_and_bounds_tls_mss() {
    // The bridge MTU does not propagate to its port eth0; apply_mtu must
    // set eth0's device MTU too or >1500 frames (TLS ClientHello + ESP,
    // VXLAN + ESP) are dropped after a reboot. The agent also bounds its
    // HTTPS socket MSS so the handshake survives a 1500-MTU underlay
    // before the desired-state MTU has been applied.
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("network.eth0.mtu=$ETH"), "apply_mtu must set clamped eth0 MTU");
    assert!(src.contains("maxmtu"), "apply_mtu must clamp to the port maxmtu");
    assert!(src.contains("/sys/class/net/br-lan/mtu"), "apply_mtu must verify live br-lan MTU");
    assert!(src.contains("ip link set br-lan mtu"), "apply_mtu must re-assert br-lan MTU");
    assert!(src.contains("ip -4 route show default"), "apply_mtu must wait for IPv4 after reload");
    assert!(src.contains("tunnel setup failed"), "failed tunnel setup must be retried");
    assert!(src.contains("TCP_MAXSEG"), "HTTPS socket must bound TCP MSS");
}

#[test]
fn tunnel_setup_gre_is_splitmac_layout() {
    // gre mode is raw-802.11 split-MAC: the AP bridge has gre100 + wavetail0
    // only; wifi netdevs stay out and the MTU carries CCMP/802.11 overhead.
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("ensure_wavetail_bridge"), "wavetail0 bridge helper missing");
    // The capture netdev resolves through data_dev (wavetail0 on the
    // renamed module, wifictl0 on the pre-rename one) and must join br100.
    assert!(script.contains("ip link set \"$dev\" master br100"), "capture netdev must join br100");
    assert!(script.contains("detach_wifi_bridge"), "split-MAC must detach wifi ifaces");
    assert!(script.contains("ip link set gre100 mtu 9000"), "split-MAC gre MTU missing");
    assert!(script.contains("ip link set br100 mtu 9000"), "split-MAC bridge MTU missing");
    assert!(script.contains("ip link set eth0 mtu"), "underlay port MTU sync missing");
    assert!(script.contains("restore_brlan_mtu"), "br-lan MTU must be restored after port attach");
    assert!(script.contains("ip link set br-lan mtu"), "underlay bridge MTU restore missing");
    assert!(script.contains("set_rps_cpu1 \"$dev\""), "split-MAC RPS steering missing");
    assert!(script.contains("taskset -p -c 0"), "split-MAC NAPI pinning missing");
}

#[test]
fn ap_raw_splitmac_bypasses_bridge() {
    let patch = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
    assert!(patch.contains("wavetail_uplink_iface"), "uplink tunnel iface param missing");
    assert!(patch.contains("dev_queue_xmit"), "raw uplink must bypass bridge");
    assert!(patch.contains("mt7915_wavetail_rx_handler"), "raw downlink rx_handler missing");
    assert!(patch.contains("netdev_rx_handler_register"), "downlink rx_handler registration missing");
    assert!(patch.contains("rtnl_lock"), "rx_handler registration must hold RTNL");
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("wavetail_tunnel_iface"), "downlink tunnel param not wired");
    assert!(script.contains("wavetail_uplink_iface"), "uplink tunnel param not wired");
    assert!(script.contains("nomaster"), "raw tunnel must leave the bridge");
}

#[test]
fn protected_fast_path_requires_authenticated_input_and_output() {
    let driver = include_str!("../../ap/l2tun/l2tun.c");
    let tx = driver.split("static void l2tun_protected_xmit(").nth(1).unwrap()
        .split("static netdev_tx_t l2tun_xmit(").next().unwrap();
    assert!(tx.contains("ip_route_output_flow") && tx.contains("ip6_dst_lookup_flow"));
    assert!(tx.contains("!l2tun_esp(dst->xfrm, p, false)") && tx.contains("xfrm_output(NULL, skb)"));
    assert!(tx.contains("!l2tun_wg_dev(wg)") && !tx.contains("lower"));
    assert!(driver.contains("skb_sec_path(skb)->len != 1"));
    assert!(driver.contains("l2tun_authenticated(skb, protection, &peer)"));
    assert!(driver.contains("x->props.reqid == 18000 + 2 * p->slot"));
    assert!(driver.contains("mode && priv->decap"));
    assert!(driver.contains("priv->peer[idx].active = buf[7] == '1'"));
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.matches("[ \"$PROTECTION\" = none ] || exit 1").count() >= 3);
    assert!(script.contains("echo \"$PROTECTION\" >"));
    assert!(script.contains("AllowedIPs = $ctl/$bits"));
    assert!(!script.contains("wavetail-ipsec-psk"));
    let agent = include_str!("../../ap/agent/src/agent.c");
    assert!(!agent.contains("ip xfrm policy flush"));
    assert!(agent.contains("/v1/agent/transport"));
}

#[test]
fn l2tun_fast_path_covers_gre_vxlan_and_dual_l2_hash() {
    let src = include_str!("../../ap/l2tun/l2tun.c");
    assert!(src.contains("L2TUN_MODE_GRE"), "GRE tunnel mode missing");
    assert!(src.contains("L2TUN_MODE_VXLAN"), "VXLAN tunnel mode missing");
    assert!(src.contains("ETH_P_TEB"), "GRE TEB (gre-raw-crypted/gre-decrypted) missing");
    assert!(src.contains("vxlan"), "VXLAN template missing");
    assert!(src.contains("src_mac"), "L2 source-MAC key missing");
    assert!(src.contains("h & 1"), "dual-peer L2 hash selection missing");
    assert!(src.contains("l2tun_rx_handler"), "decap reinjection missing");
    assert!(src.contains("l2tun_nf4_hook") && src.contains("l2tun_nf6_hook"),
            "direct IPv4/IPv6 decap hooks missing");
    assert!(src.contains("l2tun_ipv6_l4_offset") && src.contains("IPPROTO_DSTOPTS") &&
            src.contains("IPPROTO_ROUTING") && src.contains("IPPROTO_AH"),
            "IPv6 decap must walk extension headers (ip6gretap encaplimit DSTOPTS)");
    assert!(src.contains("nf_register_net_hook"), "netfilter decap hooks not registered");
    assert!(src.contains("NF_STOLEN"), "direct decap must consume outer packet");
    assert!(src.contains("l2tun_deliver"), "decapsulated frame delivery missing");
    assert!(src.contains("SKB_GSO_FRAGLIST") && src.contains("frag_list"),
            "outer UDP GRO fraglist splitting missing");
    assert!(src.contains("skb_gso_segment"), "inner GRE/TCP GSO segmentation missing");
    assert!(src.contains("dev_attr_inject"), "raw direct inject attribute missing");
    assert!(src.contains("dstip=%pI4") && src.contains("dstip=%pI6c"), "l2tun peer must expose dstip for BFD gating");
    assert!(src.contains(".ndo_get_stats64 = dev_get_tstats64"),
            "l2tun must expose per-CPU tstats through ndo_get_stats64 on kernels where dev_get_stats does not read tstats automatically");
    assert!(src.contains("#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)") &&
            src.contains("dev->features |= NETIF_F_LLTX | NETIF_F_NETNS_LOCAL;"),
            "l2tun must support both 6.6 feature-flag and 6.12 bool netdev fields");
    assert!(!src.contains("mtk_hnat"), "fast path must stay mainline-friendly");
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("l2tun_available"), "tunnel-setup must probe l2tun");
    assert!(script.contains("l2tun_dev"), "tunnel-setup must configure l2tun");
    assert!(script.contains("l2tun_peer_matches"), "tunnel-setup must preserve live BFD peer active state");
    assert!(script.contains("l2tun${vid}"), "per-VLAN l2tun device missing");
    assert!(script.contains("decap"), "decap netdev wiring missing");
    assert!(script.contains("echo \"$dcap\" > \"/sys/class/net/l2tun${vid}/inject\""),
            "raw downlink direct inject wiring missing");
    assert!(!script.contains("rmmod ip_gre"),
            "direct netfilter decap must not unload stock ip_gre");
}

#[test]
fn mt76_splitmac_chunks_large_raw_frames() {
    // A-MSDUs can exceed the mt7981 underlay maxmtu (2030); the AP RX hook
    // must chunk them over 0x88B5 instead of relying on IP fragmentation.
    let patch = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
    assert!(patch.contains("WAVETAIL_FRAG_SIZE_MAX\t1900"), "chunk size cap missing");
    assert!(patch.contains("wavetail_frag_size"), "runtime chunk size parameter missing");
    assert!(patch.contains("WAVETAIL_FRAG_HDR_LEN"), "chunk header missing");
    assert!(patch.contains("wavetail_frag_id"), "fragment id missing");
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("raw_chunk_size()") && script.contains("wavetail_frag_size"),
            "tunnel-setup must program the dynamic raw chunk size");
    let l2tun = include_str!("../../ap/l2tun/l2tun.c");
    assert!(l2tun.contains("l2tun_reasm_push") && l2tun.contains("L2TUN_RAW_SLOTS"),
            "AP l2tun must reassemble controller downlink chunks");
}

#[test]
fn controller_retries_tunnel_reconcile_after_boot() {
    let bin = include_str!("bin/wavetail-controller.rs");
    assert!(bin.contains("tunnel_reconciled"), "boot-time tunnel reconcile retry missing");
    assert!(bin.contains("!tick_reconciled.load"), "reconcile must retry until LAN IP is ready");
    assert!(bin.contains("check_uplink_health"),
            "controller uplink health monitor missing");
    assert!(include_str!("../src/api.rs").contains("controller_uplinks"),
            "desired state must propagate controller uplink health");
}

#[test]
fn controller_lan_ip_discovery_is_not_hardcoded_to_a_subnet() {
    let ts = include_str!("../src/tunnel_state.rs");
    assert!(ts.contains("ip -4 -o addr show eth0"), "discover_lan_ip must read eth0 addresses generically");
    assert!(!ts.contains("10\\.255\\.5"), "discover_lan_ip must not hardcode a site subnet");
}

#[test]
fn controller_underlay_mtu_comes_from_inventory() {
    // Controller eth0 MTU is OS provisioning from inventory underlay_mtu
    // (jumbo for split-MAC A-MSDU frames), not a hand-run ip link.
    let base = include_str!("../../ansible/roles/base/tasks/main.yml");
    assert!(base.contains("underlay_mtu"), "base role must consume underlay_mtu");
    assert!(base.contains("mtu {{ underlay_mtu }}"), "base role must apply the underlay MTU to the interface");
    assert!(base.contains("rps_cpus"), "base role must spread interface RX across cores");
    assert!(base.contains("net.core.rmem_max"), "base role must allow large AF_PACKET rcvbuf");
    assert!(base.contains("wavetail-underlay.service"), "base role must persist MTU/RPS across boots");
    assert!(base.contains("net.ipv4.ip_forward = 1"), "base role must enable IPv4 forwarding for L3 routed interfaces");
    assert!(base.contains("net.ipv6.conf.all.forwarding = 1"), "base role must enable IPv6 forwarding for L3 routed interfaces");
    assert!(base.contains("net.ipv6.conf.all.accept_ra = 2"), "IPv6 forwarding must preserve RA acceptance on the underlay");
    for marker in [
        "net.ipv4.neigh.default.gc_thresh1 = 2048",
        "net.ipv4.neigh.default.gc_thresh2 = 4096",
        "net.ipv4.neigh.default.gc_thresh3 = 8192",
        "net.ipv6.neigh.default.gc_thresh1 = 2048",
        "net.ipv6.neigh.default.gc_thresh2 = 4096",
        "net.ipv6.neigh.default.gc_thresh3 = 8192",
    ] {
        assert!(base.contains(marker), "base role must size neighbour tables for 1024 clients: {marker}");
    }
    let ts = include_str!("../src/tunnel_state.rs");
    assert!(ts.contains("NEIGH_GC_THRESH3: u32 = 8192") &&
            ts.contains("fn tune_neighbor_tables()") &&
            ts.contains("tune_neighbor_tables();"),
            "controller reconcile must apply neighbour table limits at startup");
}

#[test]
fn ap_never_sends_router_advertisements() {
    // APs are L2 bridges, not IPv6 routers. No RA/DHCPv6/NDP server, no
    // self-assigned ULA; AP itself accepts the lab router's RA as a host.
    let ap = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(ap.contains("dhcp.lan.ra='disabled'"), "AP RA server must be disabled");
    assert!(ap.contains("dhcp.lan.dhcpv6='disabled'"), "AP DHCPv6 server must be disabled");
    assert!(ap.contains("dhcp.lan.ndp='disabled'"), "AP NDP proxy must be disabled");
    assert!(ap.contains("dhcp.lan.ignore='1'"), "AP must not serve DHCP on br-lan");
    assert!(ap.contains("uci -q delete network.globals.ula_prefix"), "AP must not assign a ULA prefix");
    assert!(ap.contains("uci -q delete network.lan.ip6assign"), "AP must not self-assign an IPv6 prefix");
    assert!(!ap.contains("ula_prefix='fdf6:"), "hardcoded AP ULA prefix must be gone");
    assert!(ap.contains("network.lan6.proto='dhcpv6'"), "AP must use dumb-AP DHCPv6 client");
    assert!(ap.contains("network.lan6.device='@lan'"), "AP DHCPv6 client must attach to @lan");
    assert!(ap.contains("network.lan6.reqaddress='try'"), "AP DHCPv6 client must try RA/DHCPv6 address");
    assert!(ap.contains("network.lan6.reqprefix='no'"), "AP must not request prefix delegation");
    assert!(!ap.contains("cat > /etc/sysctl.d/99-wavetail-ipv6.conf"), "AP IPv6 must be UCI/netifd managed");
}

#[test]
fn clickhouse_memory_is_tuned_for_small_fleet() {
    // ClickHouse must stay bounded on the 4GB controller: 1GiB cap (needed for
    // survey rollup/backfill queries) and capped merge block sizes.
    let tasks = include_str!("../../ansible/roles/clickhouse/tasks/main.yml");
    assert!(tasks.contains("<max_server_memory_usage>1073741824</max_server_memory_usage>"));
    assert!(tasks.contains("MemoryHigh=1G"));
    assert!(tasks.contains("wavetail.channel_live_5m"));
    assert!(tasks.contains("wavetail.channel_live_5m_mv"));
    assert!(tasks.contains("<merge_max_block_size>1024</merge_max_block_size>"));
    assert!(tasks.contains("<merge_max_block_size_bytes>1048576</merge_max_block_size_bytes>"));
    assert!(tasks.contains("<metric_log remove=\"1\"/>"), "internal ClickHouse logs burn controller CPU");
    assert!(tasks.contains("DROP TABLE IF EXISTS system.$t"), "stale ClickHouse log parts must be dropped");
    assert!(!tasks.contains("<ttl>"), "do not shorten ClickHouse TTLs");
    assert!(tasks.contains("ALTER TABLE system.query_log MODIFY TTL event_date + INTERVAL 30 DAY DELETE"));
}

#[test]
fn agent_upstream_socket_timeouts_are_set() {
    // One hung controller TCP connection must not stall the single-threaded
    // uloop agent: every https_request socket carries SO_RCVTIMEO/SNDTIMEO.
    // Without these, BFD transmission stops and controllers mass-failover.
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("SO_RCVTIMEO"), "receive timeout missing: hung controller would stall BFD");
    assert!(src.contains("SO_SNDTIMEO"), "send timeout missing");
    // The timeouts are applied on the TLS socket, not just the TCP connect.
    let setsock = src.find("setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO").expect("timeout setsockopt present");
    let ctx = &src[setsock.saturating_sub(400)..setsock];
    assert!(ctx.contains("SSL_connect") || ctx.contains("tls"), "timeouts must cover the established TLS socket");
}

/// l2tun is an out-of-tree patched module: it must never be autoloaded on
/// boot (rule 9), including by tunnel-setup. It lives under
/// /etc/wavetail/kmods and is loaded only by an explicit live kmod swap.
#[test]
fn tunnel_setup_does_not_autoload_l2tun_kmod_on_boot() {
    let src = include_str!("../../ap/tunnel-setup.sh");
    assert!(src.contains("l2tun_available"), "l2tun availability probe missing");
    assert!(!src.contains("insmod /etc/wavetail/kmods/l2tun/l2tun.ko"),
            "tunnel-setup must not insmod patched l2tun on boot (rule 9)");
    assert!(!src.contains("l2tun_ensure"), "no boot-time module loader wrapper allowed");
    let multi = src.find("L2TUN=0").expect("multi mode branch");
    let after = &src[multi..multi + 400];
    assert!(after.contains("if l2tun_available; then"),
            "multi mode must only use an explicitly loaded l2tun module");
}

#[test]
fn agent_bfd_table_overflow_ignores_unknown_peers_without_leaking_sessions() {
    // The BFD session table is fixed-size (BFD_MAX_SESSIONS). Overflow on
    // unknown peers must be a no-op (not a crash, not a stale-session
    // overwrite), and known peers re-key on new ephemeral ports instead of
    // leaking a session per controller restart.
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("#define BFD_MAX_SESSIONS 8"), "bounded table");
    assert!(src.contains("if (g_bfd_count >= BFD_MAX_SESSIONS)"), "overflow guard missing");
    let guard = src.find("if (g_bfd_count >= BFD_MAX_SESSIONS)").unwrap();
    let after = &src[guard..guard + 120];
    assert!(after.contains("continue"), "overflow must skip, not evict a live session");
    // Re-key: an existing peer (same addr) with a new source port updates in
    // place rather than allocating a new slot.
    assert!(src.contains("Re-key the session to the"), "port re-key comment missing");
    assert!(src.contains("memcpy(&s->peer, &src, slen);"), "in-place re-key missing");
}

    #[test]
fn agent_shutdown_sends_bfd_admindown_and_clears_l2tun_peers() {
    // Graceful stop must not leave stale Up sessions: on SIGTERM the agent
    // marks every BFD session AdminDown, sends the AdminDown packet, and
    // flips l2tun peers inactive so controllers rehash clients instantly.
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("sigaction(SIGTERM"), "SIGTERM handler missing");
    assert!(src.contains("sigaction(SIGINT"), "SIGINT handler missing");
    assert!(src.contains("bfd_send_admin_down(&g_bfd[i])"), "AdminDown fan-out missing");
    assert!(src.contains("l2tun_peers_admin_down();"), "l2tun peer clear missing");
    // AdminDown packet: Final bit + state AdminDown via the shared packet
    // encoder (detect multiplier remains nonzero per RFC 5880).
    let admin = src.rfind("static void bfd_send_admin_down").expect("fn present");
    let body = &src[admin..admin + 500];
    assert!(body.contains("bfd_pkt_encode(pkt, BFD_STATE_ADMIN_DOWN, true"),
            "Final+AdminDown encoder call missing");
    assert!(src.contains("uloop_end();"), "shutdown must exit the uloop loop");
    let timer = include_str!("../../ap/agent/src/bfd_timer.h");
    assert!(timer.contains("#define BFD_TX_USEC 500000u"), "BFD timer must be fast (500ms)");
    assert!(!timer.contains("40000u"), "old 40s detect floor must be gone");
}

    #[test]
fn agent_sniffs_eapol_on_multiple_radios() {
    // Split-MAC needs TKs for both 2G and 5G clients; the agent must derive
    // the EAPoL monitor interfaces from the desired-state BSS table and create
    // one monitor per phy.
    let src = include_str!("../../ap/agent/src/agent.c");
    // The array must be sized (any bound), not a magic fixed expectation —
    // the ceiling has been raised before and may be again.
    let caps = ["16", "32", "64"];
    assert!(caps.iter().any(|c| src.contains(&format!("#define MAX_EAPOL {c}"))), "multi-BSS eapol array missing");
    assert!(src.contains("eapol_append_nonsplit_ifaces"), "bss.runtime non-split eapol discovery missing");
    assert!(src.contains("hostapd_eapol_tx_ubus") && src.contains("hostapd_install_key_ubus") &&
            src.contains("inject_eap_frame") && src.contains("client_bus_cb_pb"),
            "agent must relay EAP/EAPOL frames and install controller-derived keys");
    assert!(src.contains("/etc/wavetail/bss.runtime"), "eapol must read desired-state BSS table");
    assert!(src.contains("strtok_r(list, \",\""), "comma-separated eapol iface parse missing");
    assert!(src.contains("eapol_open_monitor"), "per-radio monitor helper missing");
    assert!(src.contains("wavetail_EapolReport"), "eapol report must include reporting iface");
    assert!(src.contains("eapol_attach_filter"), "monitor socket filter missing");
    assert!(src.contains("SO_ATTACH_FILTER"), "monitor socket must filter in kernel");
    assert!(src.contains("0x888e"), "EAPoL ethertype filter missing");
    assert!(src.contains("eapol_activate_iface"), "dynamic monitor activation missing");
    assert!(src.contains("eapol_deactivate_if_idle"), "idle monitor teardown missing");
    assert!(src.contains("eapol_idle_cb"), "monitor idle timer missing");
    assert!(src.contains("iface_has_station"), "monitor idle check missing");
    assert!(src.contains("/etc/init.d/firewall reload"), "flowtable refresh after BSS create missing");
    let tmpl = include_str!("../../ansible/roles/ap/templates/agent.conf.j2");
    assert!(!tmpl.contains("eapol_iface"), "eapol interfaces must not be an Ansible/inventory variable");
    let example = include_str!("../../ansible/inventory.yml.example");
    assert!(!example.contains("eapol_iface"), "inventory example must not carry eapol_iface");
}

#[test]
fn ap_enables_bridge_netfilter_for_flow_offload() {
    let ap = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(ap.contains("kmod-br-netfilter"), "bridge netfilter package missing");
    assert!(ap.contains("net.bridge.bridge-nf-call-iptables=1"), "IPv4 bridge netfilter missing");
    assert!(ap.contains("net.bridge.bridge-nf-call-ip6tables=1"), "IPv6 bridge netfilter missing");
    assert!(ap.contains("network.tunnel.device='br100'"), "br100 must be a netifd device for flowtable resolution");
    assert!(ap.contains("add_list firewall.cfg_tunnel.network='tunnel'"), "br100 tunnel zone missing");
    let src = include_str!("../../ap/agent/src/agent.c");
    let idx = src.find("tunnel mode set to").expect("tunnel mode log marker missing");
    let tail = &src[idx..(idx + 600).min(src.len())];
    assert!(tail.contains("/etc/init.d/firewall reload"), "firewall must refresh flowtable after tunnel setup");
}

#[test]
fn agent_init_does_not_hardcode_vxlan_tunnel_mode() {
    // The agent applies the controller's desired tunnel mode; a hardcoded
    // vxlan boot call tears down gre/split-MAC tunnels on every restart.
    let init = include_str!("../../ap/agent/files/etc/init.d/wavetail-agent");
    assert!(!init.contains("tunnel-setup vxlan"), "init script must not force vxlan mode");
}

#[test]
fn agent_applies_multi_profile_bss_and_raw_bssids() {
    // Multi-SSID mode creates one wifi-iface per profile with stable ifnames,
    // disables stale sections, publishes generated runtime files, and tells
    // mt76 which BSSIDs are keyless split-MAC.
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("apply_profiles_multi"), "multi-profile apply missing");
    assert!(!src.contains("auth_server"), "legacy AP RADIUS auth_server config must be gone");
    assert!(!src.contains("acct_server"), "legacy AP RADIUS acct_server config must be gone");
    assert!(!src.contains("dae_client"), "legacy AP RADIUS DAS config must be gone");
    assert!(src.contains("/etc/wavetail/vlans.runtime"), "VLAN runtime file missing");
    assert!(src.contains("/etc/wavetail/bss.runtime"), "BSS runtime file missing");
    assert!(src.contains("/etc/wavetail/bss.sections"), "desired section list missing");
    assert!(src.contains("uci set wireless.%s.device='%s'"), "BSS radio device not set");
    assert!(src.contains("uci set wireless.%s.ifname='%s'"), "stable ifname not set");
    assert!(
        src.contains(r#"grep -qx "$sec" /etc/wavetail/bss.sections || { uci -q delete wireless.$sec; }"#)
            || src.contains(r#"grep -qx \"$sec\" /etc/wavetail/bss.sections || { uci -q delete wireless.$sec; }"#),
        "stale wifi-iface sections must be deleted, not disabled"
    );
    assert!(
        src.contains("/sys/module/mt76/parameters/wavetail_raw_bssids"),
        "raw BSSID sysfs write missing"
    );
    assert!(src.contains("iface_for_bssid"), "EAPoL BSSID->iface resolution missing");
    assert!(src.contains("/sys/class/net/%.15s/phy80211"), "monitor phy must come from sysfs");
    assert!(src.contains("/usr/sbin/tunnel-setup multi '%s' '%s' %s") &&
        src.contains("ip1, ip2, g_protection"), "multi tunnel-setup protection argument missing");
    assert!(src.contains("l2tun_update_peer_active"), "BFD must gate l2tun peer active state");
    assert!(src.contains("delete wireless.%s.proxy_arp"), "stale hostapd proxy_arp cleanup missing");
    assert!(src.contains("delete wireless.%s.na_mcast_to_ucast"), "stale hostapd ND conversion cleanup missing");
    assert!(src.contains("delete wireless.%s.hs20"), "stale hostapd HS20 config cleanup missing");
    assert!(src.contains("set wireless.%s.disable_dgaf='1'"),
            "hostapd must always enable disable_dgaf for per-STA GTK");
    assert!(!src.contains("delete wireless.%s.disable_dgaf"),
            "disable_dgaf must not be cleaned up");
    assert!(src.contains("set wireless.%s.network='lan'"), "local breakout bridge network missing");
    assert!(src.contains("client_isolation") &&
            src.contains("set wireless.%s.isolate='1'") &&
            src.contains("delete wireless.%s.isolate"),
            "client isolation must be an explicit, uniform profile option");
    assert!(src.contains("lb_proxy_tick();"), "local breakout ARP/ND proxy tick not started");
    assert!(src.contains("static void lb_timer_cb"), "local breakout proxy timer missing");
    let lb = include_str!("../../ap/agent/src/lb_proxy_agent.c");
    assert!(lb.contains("SO_ATTACH_FILTER"), "local breakout proxy sockets need BPF filters");
    assert!(lb.contains("ETH_P_ARP") && lb.contains("ETH_P_IPV6"), "local breakout proxy must use explicit packet sockets");
    assert!(!lb.contains("ETH_P_ALL"), "local breakout proxy must not use generic AF_PACKET sockets");
    assert!(lb.contains("NDA_MASTER"), "local breakout proxy must scope FDB entries to br-lan");
    assert!(lb.contains("from.nl_pid != 0") && lb.contains("nlmsg_seq"),
            "local breakout FDB netlink dump must validate source and sequence");
    assert!(lb.contains("lb_fdb_refresh_throttled") && lb.contains("ensure_source_local"),
            "local breakout FDB refresh and source learning must be bounded");
    assert!(lb.contains("LB_MAX_NEG_MACS"), "local breakout negative MAC cache missing");
    assert!(lb.contains("lb_add_uplink_mac") && lb.contains("lb_mac_is_uplink"),
            "local breakout uplink MAC tracking missing");
    assert!(lb.contains("MSG_TRUNC") && lb.contains("NUD_FAILED") &&
            lb.contains("NLM_F_DUMP_INTR"),
            "local breakout FDB netlink parsing must handle truncation/state");
    assert!(lb.contains("LB_ND_RELAY_BUDGET") && lb.contains("dhcp_relay_allowed"),
            "local breakout relay budgets missing");
    assert!(!lb.contains("na_relay_allowed"),
            "client-originated multicast NA must not be rate-limited/relayed");
    assert!(lb.contains("ensure_lb_sockets") && lb.contains("g_open_attempt_ms"),
            "local breakout partial socket reopen backoff missing");
    let lbpkt = include_str!("../../ap/agent/src/lb_proxy_pkt.c");
    assert!(lbpkt.contains("lb_build_arp_reply") && lbpkt.contains("lb_build_na"),
            "local breakout ARP/ND proxy reply builders missing");
    assert!(lbpkt.contains("lb_nd_multicast_relay_targets"), "local breakout RA/NA relay missing");
    assert!(lbpkt.contains("lb_parse_dhcp_reply"), "local breakout DHCP broadcast reply relay parser missing");
    assert!(lbpkt.contains("udp_len - 8"), "DHCP option parser must bound by UDP payload length");
    assert!(lbpkt.contains("plen > len - (ETH_HLEN + IPV6_HLEN)"),
            "ND parser must bound by IPv6 payload length");
    assert!(lbpkt.contains("lb_mac_is_local_wifi(t, mac)"),
            "binding learning must be restricted to local-breakout wifi MACs");
    assert!(lbpkt.contains("lb_learn_v4_dhcp"), "trusted DHCP rebind path missing");
    assert!(lbpkt.contains("LB_MAX_V6_PER_MAC"), "per-MAC IPv6 binding cap missing");
    assert!(lbpkt.contains("ipv6_iid_is_eui64") && lbpkt.contains("ipv6_eui64_matches_mac"),
            "IPv6 EUI-64 source-MAC binding check missing");
    assert!(lbpkt.contains("log_v6_conflict") &&
            lbpkt.contains("EUI-64 mismatch") && lbpkt.contains("binding conflict"),
            "IPv6 EUI-64/binding conflict logging missing");
    assert!(lbpkt.contains("ip6[7] != 255"), "ND hop limit validation missing");
    assert!(lbpkt.contains("lb_icmp6_checksum(ip6 + 8"), "ND checksum validation missing");
    assert!(lbpkt.contains("memcmp(sha, buf + 6, 6)"), "ARP Ethernet-source/SHA check missing");
    assert!(lbpkt.contains("lb_mac_is_uplink"), "RA/DHCP uplink source validation missing");
    assert!(lb.contains("is_broadcast_mac") && lb.contains("lb_parse_dhcp_reply"),
            "local breakout DHCP broadcast reply relay missing");
    let makefile = include_str!("../../ap/agent/Makefile");
    assert!(makefile.contains("lb_proxy_agent.c") && makefile.contains("lb_proxy_pkt.c"),
            "local breakout proxy objects must be built into the agent");
    let build_pkg = include_str!("../../ap/build-package.sh");
    assert!(build_pkg.contains("lb_proxy_agent.c") && build_pkg.contains("lb_proxy_pkt.c"),
            "local breakout proxy objects must be in the AP package build");
    assert!(build_pkg.contains("set -- ") && build_pkg.contains("\"$@\""),
            "AP package build must preserve multiple source paths safely");
    assert!(!src.contains("set wireless.%s.hs20='1'"),
            "disable_dgaf must be emitted without enabling HS20/ANQP");
    assert!(!src.contains("set wireless.%s.na_mcast_to_ucast='1'"),
            "hostapd NA conversion would convert NA to all stations");
    assert!(src.contains("strstr(line, \"dstip=\")"), "l2tun peer IP matching missing");
    assert!(src.contains("controller_host_from_url"), "IPv6 controller URL parsing missing");
    assert!(src.contains("post_bfd_state"), "BFD state must be reported to controller");
    assert!(src.contains("post_assoc"), "AP association must be reported for DHCP ownership");
    assert!(src.contains("Both controllers see the association"),
            "AP association must reach both controllers for active/active owner M1");
    assert!(src.contains("/v1/agent/client"), "client association endpoint missing");
    assert!(src.contains("/v1/agent/bfd"), "BFD health endpoint missing");
    assert!(src.contains("bfd_open(AF_INET6)"), "IPv6 BFD socket missing");
    assert!(src.contains("BFD_STABILITY_MS") && src.contains("bfd_recompute_peers") &&
            src.contains("controller_uplink_healthy") && src.contains("bfd_force_rebalance"),
            "BFD failover sticky stability/upstream health gating missing");
    assert!(src.contains("apply_controller_uplinks") && src.contains("controller_uplinks"),
            "AP must consume controller uplink health map from desired state");
    assert!(src.contains("(wg && !strcmp(transport_cache[i].key, transport_cache[0].key))"),
            "IPsec peers carry no per-controller key; dedup must ignore the '-' placeholder");
    assert!(src.contains("bfd_force_rebalance();\n\tpthread_mutex_unlock(&g_bfd_lock);\n\tif (teardown_first)"),
            "every tunnel reconcile must reapply BFD/uplink health to l2tun peer active bits");
    assert!(src.contains("IPV6_V6ONLY"), "dual-stack BFD v6 socket must be v6only");
    assert!(src.contains("IPV6_UNICAST_HOPS"), "IPv6 BFD hop limit missing");
    assert!(src.contains("inet_pton(AF_INET6"), "IPv6 TLS IP verification missing");
    assert!(src.contains("if (h[0] == '[')"), "bracketed IPv6 URL parse missing");
}

#[test]
fn controller_handshake_uci_layer_is_wired() {
    // The uci layer: desired-state `controller_handshake` -> UCI option -> mt76
    // keyed param list -> authorize channel. All pieces must stay connected.
    let proto = include_str!("../../proto/agent_bus.proto");
    assert!(!proto.contains("optional bool splitmac"),
            "splitmac must be derived from tunnel_mode, not a profile/protobuf field");
    for field in ["auth_server", "acct_server", "dae_client"] {
        assert!(!proto.contains(&format!("string {field}")),
                "legacy AP RADIUS field {field} must be gone from desired profile protobuf");
    }
    let lib = include_str!("../src/lib.rs");
    assert!(!lib.contains("radius_proxy"), "inbound RADIUS proxy module must be gone");
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("controller_handshake"), "desired-state controller_handshake flag not read");
    assert!(src.contains("wavetail_controller_handshake="),
            "UCI option for the patched hostapd not written");
    assert!(src.contains("wavetail_splitmac="),
            "UCI option for the patched hostapd split-MAC flag not written");
    let br100_early = src.find("ip link show br100").expect("early br100 ensure");
    let wifi_reconf = src.rfind("ubus call network.wireless reconf").expect("wireless reconf");
    assert!(br100_early < wifi_reconf,
            "br100 must exist before wifi apply so hostapd's 802.11r RRB socket on ft_iface=br100 can open");
    assert!(src.contains("wavetail_keyed_bssids"),
            "mt76 keyed BSSID module param not written");
    assert!(src.contains("wavetail_splitmac"),
            "UCI option for the patched hostapd split-MAC flag not written");
    assert!(src.contains("Split-MAC (gre-raw-crypted) BSSes are exactly the controller-handshake"),
            "driver raw/keyed BSSID lists must be the derived split-MAC set");
    assert!(src.contains("run_authorize"), "authorize executor missing");
    assert!(src.contains("wavetail_authorize"),
            "ubus call for the patched hostapd authorize method missing");
    // Authorize actions carry the CLIENT MAC; g_keyed_map holds BSS MAC ->
    // ifname. The agent must try each keyed BSS (hostapd returns NOT_FOUND
    // for a station on another BSS), not compare the client MAC to the BSS
    // MAC (which never matched).
    let ra = src.find("static void authorize_client").expect("authorize_client");
    let ra_end = src[ra..].find("\n}\n").map_or(src.len(), |o| ra + o);
    let ra_body = &src[ra..ra_end];
    assert!(!ra_body.contains("!strcasecmp(g_keyed_map[j].mac, mac)"),
            "run_authorize must not match client MAC against BSS MAC");
    assert!(ra_body.contains("ubus_invoke(g_ubus, id, \"wavetail_authorize\""),
            "run_authorize must use direct ubus_invoke, not a shell/ubus fork");
    assert!(ra_body.contains("sscanf(mac, \"%2x:%2x:%2x:%2x:%2x:%2x%1s\""),
            "run_authorize must validate the controller-supplied MAC");
    assert!(src.contains("Split-MAC controller-handshake BSSes handle EAPOL entirely in the"),
            "agent monitor sniffer must skip split-MAC controller-handshake BSSes");
    assert!(src.contains("if (hs && !hs->splitmac)") &&
            src.contains("/v1/agent/eap") && src.contains("/v1/agent/eapol"),
            "agent must relay EAP and EAPOL-Key frames for non-split controller-handshake BSSes");
    let er = src.find("static void eapol_report_80211(").expect("eapol_report_80211");
    let er_end = src[er..].find("\n}\n").map_or(src.len(), |o| er + o);
    let er_body = &src[er..er_end];
    assert!(er_body.contains("if (!bss_iface[0]) return;") &&
            er_body.contains("iface = bss_iface;"),
            "agent monitor must ignore EAPOL from BSSIDs not on this AP (same-channel neighbor)");
    // New associations must be reported immediately (assoc ubus event, short
    // delay) with new_assoc=true so the controller drops stale keys and sends
    // M1 without waiting for the 30s poll; sta-authorized must bypass dedup.
    assert!(src.contains("assoc_schedule_post") && src.contains("assoc_post_cb(NULL)") &&
            !src.contains("assoc_post_timer"),
            "agent must post new associations immediately (no timer) after the assoc event");
    assert!(src.contains("Report every new association promptly"),
            "agent must report new associations promptly for keyed and auth-latency tracking");
    let relay = include_str!("../src/eap_relay.rs");
    assert!(relay.contains("pub fn session_active"),
            "controller needs EAP session_active to avoid new_assoc racing EAP");
    let api = include_str!("../src/api.rs");
    assert!(api.contains("const FRESH_TK_MS: u64 = 10_000;") &&
            api.contains("let fresh_tk_same_assoc =") &&
            api.contains("fresh_tk && tk_age_ms < FRESH_TK_MS && tk_at > last_disconnect_at") &&
            api.contains("eap_active || fresh_tk_same_assoc") &&
            api.contains("else if fresh_tk_same_assoc"),
            "new_assoc must not disturb an in-flight or just-completed handshake; stale TKs must not suppress poll M1");
    assert!(src.contains("msg.new_assoc = new_assoc"), "agent report must carry new_assoc flag");
    assert!(src.contains("post_assoc(ifname, addr, true, true, false, false, 0, authorized_ms)"),
            "sta-authorized event must bypass the poll dedup");
    // 802.11-2020 11.3.5.3 l)/p): association deletes the old PTKSA and
    // starts a 4-way handshake, while preserving the PMK; the new PTK is
    // installed around M4 (12.7.6.4/12.7.6.5).
    let api = include_str!("../src/api.rs");
    let ap_transport = include_str!("../src/ap_transport.rs");
    assert!(ap_transport.matches("crate::api::normalize_endpoint_ip(local)").count() >= 2,
            "both transport exchange paths must normalize IPv4-mapped IPv6 endpoints for the AP");
    let agent_bus = include_str!("../src/agent_bus.rs");
    assert!(agent_bus.contains("route_proto_changed") &&
            agent_bus.contains("tunnel_state::reconcile") &&
            agent_bus.contains("endpoint_changed"),
            "protobuf agent-bus transport and endpoint changes must trigger a tunnel reconcile");
    assert!(api.contains("new_assoc") &&
            api.contains("invalidate_client_tk") &&
            api.contains("802.11-2020 11.3.5.3 l)/p)"),
            "controller must invalidate the old PTKSA on new association while preserving the PMK");
    let ptk = include_str!("../src/ptk.rs");
    assert!(ptk.contains("build_protected_deauth") &&
            ptk.contains("protected_deauth_pn") &&
            include_str!("../src/users.rs").contains("send_protected_deauth") &&
            include_str!("../src/users.rs").contains("DEAUTH_REASON_STA_LEAVING"),
            "PMF-protected deauth must be built and sent before PTKSA teardown");
    assert!(ptk.contains("pub fn invalidate_client_tk") &&
            ptk.contains("802.11-2020 11.3.5.3 l)/p)") &&
            ptk.contains("802.11-2020 12.7.6.4/12.7.6.5") &&
            api.contains("802.11-2020 12.7.6.4/12.7.6.5"),
            "association/PTK invalidation comments must cite 802.11-2020 clauses");
    let patch = include_str!("../../ap/hostapd/700-wavetail-controller-handshake.patch");
    assert!(patch.contains("wavetail_controller_handshake"), "hostapd config option missing");
    assert!(patch.contains("wavetail_authorize"), "hostapd ubus authorize method missing");
    assert!(patch.contains("ieee802_1x_set_sta_authorized(hapd, sta, 1)"),
            "authorize must set the driver authorized flag and emit sta-authorized");
    assert!(patch.contains("if (!hapd->conf->wavetail_controller_handshake) {") &&
            patch.contains("ieee802_1x_new_station(hapd, sta);") &&
            patch.contains("wpa_auth_sta_associated(hapd->wpa_auth, sta->wpa_sm);"),
            "hostapd_new_assoc_sta must skip its own 802.1X/4WH state machine for keyed BSSes");
    assert!(patch.contains("wavetail_kernel_added") &&
            patch.contains("hapd->conf->wavetail_splitmac"),
            "split-MAC retried associations must not remove/re-add the STA");
    assert!(patch.contains("hostapd_new_assoc_sta(hapd, sta, !new_assoc);")
            && patch.contains("if (hapd->conf->wavetail_controller_handshake)\n+\t\thostapd_ubus_notify(hapd, \"assoc\", sta->addr);"),
            "controller-handshake assoc notification must follow hostapd_new_assoc_sta so wpa_sm/FT state is initialized");
    assert!(patch.contains("hapd->new_assoc_sta_cb(hapd, sta, !new_assoc);\n+\tif (hapd->conf->wavetail_controller_handshake)\n+\t\thostapd_ubus_notify(hapd, \"assoc\", sta->addr);"),
            "AP SME handle_assoc_cb must emit the controller-handshake assoc notification after hostapd_new_assoc_sta");
    assert!(patch.contains("req->type == HOSTAPD_UBUS_ASSOC_REQ") &&
            patch.contains("!hapd->ubus.notify_response"),
            "hostapd must suppress the early assoc ubus notification for controller-handshake BSSes");
    assert!(patch.contains("hostapd_bss_wavetail_eapol_tx") &&
            patch.contains("hostapd_drv_hapd_send_eapol") &&
            patch.contains("hostapd_bss_wavetail_install_key") &&
            patch.contains("hostapd_drv_set_key") &&
            patch.contains("KEY_FLAG_PAIRWISE_RX_TX"),
            "hostapd must relay EAPOL payloads and install the controller-derived PTK");
    assert!(agent_bus.contains("pub(crate) fn push_eapol_tx") &&
            agent_bus.contains("pub(crate) fn push_install_key") &&
            api.contains("frames: response_frames") &&
            api.contains("frames: result_frames_hex"),
            "controller must route relayed frames and key installs over the agent bus");
    assert!(patch.contains("sta->timeout_next == STA_DISASSOC") &&
            patch.contains("eloop_register_timeout(max_inactivity, 0, ap_handle_timer,") &&
            patch.contains("max_inactivity = AP_MAX_INACTIVITY;"),
            "hostapd must re-arm rather than disassociate inactive split-MAC stations without spinning on zero timeout");
    assert!(patch.contains("pos2 += 15;"),
            "hostapd wavetail_name parser must skip the '=' separator");
    assert!(patch.contains("frame_len % 2") &&
            patch.contains("WLAN_FC_STYPE_AUTH") &&
            patch.contains("WPA_KEY_MGMT_FT_SAE_EXT_KEY"),
            "hostapd ubus auth-tx/PMKSA handlers must validate input ranges and lengths");
    assert!(src.contains("eapol_drop_keyed_monitors") && src.contains("g_bss_map_ready") &&
            src.contains("stable_needed") && src.contains("stable_polls"),
            "agent must wait for a stable BSS window and drop monitors for controller-handshake BSSes");
    assert!(src.contains("static void eapol_close_monitor(") &&
            src.contains("if (j != idx && g_eapol[j].fd >= 0"),
            "agent must share per-phy monitors and avoid deleting one still used by another slot");
    assert!(src.contains("MAX_LAST_ASSOC AP_MAX_STAS") &&
            src.contains("Evict the oldest entry"),
            "agent association-retry dedup table must evict old entries instead of filling permanently");
    let apply = src.find("static int apply_profiles_multi").expect("apply_profiles_multi");
    let pre = src[apply..].find("write_bss_params_if_present(gre_ifnames, ngre)")
        .expect("pre-reconf raw/keyed BSSID param write");
    let reconf = src[apply..].find("run_command_async(\"uci commit wireless && ubus call network reload && ubus call network.wireless reconf\"")
        .expect("wireless apply in apply_profiles_multi");
    assert!(pre < reconf,
            "raw/keyed BSSID module params must be seeded before wireless apply so ath12k vdev start applies per-BSS crypto flags");
    assert!(src.contains("wait_bss_ifaces_present(gre_ifnames, ngre, keyed_ifnames, nkeyed, 60000)"),
            "pre-reconf BSS wait must ensure raw/keyed netdevs exist before seeding driver params");
    assert!(src.contains("ASSOC_RETRY_DEDUP_MS") &&
            src.contains("assoc_retry_is_duplicate(ifname, mac, at_ms)") &&
            src.contains("post_assoc(ifname, mac, authorized, true, !duplicate, ft, akm, at_ms)"),
            "agent must collapse hostapd association-request retries into one association");
    assert!(src.contains("C_ASSOC") && src.contains("if (!pc->assoc)"),
            "agent poll must not report authenticated-but-unassociated stations as associated");
    assert!(src.contains("agent_bus_request_pb_to(i, \"POST\", \"/v1/agent/disconnect\""),
            "disconnect reports must go to every controller so stale TK/M1 state is cleared");
    assert!(src.contains("agent_bus_request_pb_to(i, \"POST\", \"/v1/agent/tk\""),
            "keyed TK reports must go to every controller for active/active ownership");
    assert!(src.contains("ubus.object.add") && src.contains("ubus.object.remove") &&
            src.contains("hostapd_sub_event_cb") && src.contains("hostapd_sub_rescan") &&
            src.contains("g_hostapd_subs_n = 0;\n\thostapd_sub_rescan();"),
            "agent must explicitly track and resubscribe hostapd ubus objects across wireless apply");
    assert!(src.contains("static int run_command_async") &&
            src.contains("uloop_run_timeout(remain > 50 ? 50 : (int)remain)") &&
            src.contains("#define system(cmd) run_command_async((cmd), 30000)") &&
            src.contains("agent_wait_ms(200)") &&
            src.contains("uint64_t deadline = now_ms() +"),
            "agent must run shell helpers and post-reconf waits without blocking the uloop");
    assert!(src.contains("read_profile_hash") && src.contains("write_profile_hash") &&
            src.contains("profile_runtime_matches") &&
            src.contains("if (!g_profile_checked && hash == g_last_profile_hash &&\n\t\t    profile_runtime_matches())"),
            "unchanged agent restart must skip the disruptive wireless apply when runtime matches");
    assert!(src.contains("populate_keyed_map_from_runtime") &&
            src.contains("post_keyed_and_bss_lists") &&
            src.contains("Controllers persist and peer-sync these maps"),
            "agent must repopulate keyed maps on restart and idempotently re-post keyed/BSS maps");
    assert!(src.contains("wait_child_async") && src.contains("load_runtime_state") &&
            src.contains("save_transport_state") && src.contains("save_tunnel_mode") &&
            src.contains("if (!g_tunnel_ready && g_active_tunnel_mode[0])"),
            "agent must persist transport/tunnel state and reassert tunnels without blocking or teardown on restart");
    assert!(patch.contains("if (sta->flags & WLAN_STA_AUTHORIZED)") &&
            patch.contains("ieee802_1x_set_sta_authorized(hapd, sta, 1);"),
            "wavetail_authorize must be idempotent to avoid repeated accounting/sta-authorized floods");
    // Both downlink entry points (netdev TX and gretap rx_handler) must strip
    // the Ethernet header before xmit_frame parses the 802.11 header.
    let mt76 = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
    let rx = mt76.find("mt7915_wavetail_rx_handler(struct sk_buff **pskb)")
        .expect("gretap rx_handler present");
    let rx_end = mt76[rx..].find("mt7915_wavetail_tunnel_clear").map_or(mt76.len(), |o| rx + o);
    let rx_body = &mt76[rx..rx_end];
    assert!(!rx_body.contains("skb_pull(skb, ETH_HLEN)"),
            "gretap RX already pulled the Ethernet header; rx_handler must not pull again");
    assert!(mt76.contains("Always clear and re-register"),
            "tunnel_iface setter must rebind after the gretap device is recreated");
    assert!(mt76.contains("!ieee80211_has_protected(hdr->frame_control))") &&
            mt76.contains("wavetail_bssid_is_keyed(hdr->addr2)"),
            "downlink tx path must accept plaintext EAPoL for keyed BSSes");
    assert!(mt76.contains("info->band = phy->chandef.chan->band;"),
            "injected raw frames must set info->band for 5 GHz rate selection");
    let mt76_rate = include_str!("../../ap/mt76/999-wavetail-sta-rate.patch");
    assert!(mt76_rate.contains("info->control.rates[0].count > 0") &&
            mt76_rate.contains("tx_rate->count > 0"),
            "injected-rate fixup must only apply when a rate was explicitly requested; \
             zeroed rates otherwise pin raw split-MAC downlink to legacy 1 Mbps");
    let role = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(role.contains("wavetail_controller_handshake"),
            "AP role must emit wavetail_controller_handshake into the generated hostapd config");
}

#[test]
fn ap_role_is_bootstrap_only() {
    // The AP ansible role bootstraps (agent/telemetry, PKI, controller
    // address, packages, wired reachability, RA/DHCP suppression). Wi-Fi
    // config, br100/tunnels and IPsec config belong to wavetail.
    let role = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(!role.contains("uci set wireless.") && !role.contains("uci commit wireless"),
            "AP role must not configure wireless UCI");
    assert!(!role.contains("swanctl.conf"), "AP role must not write IPsec config");
    assert!(!role.contains("wavetail-vxlan.init"), "AP role must not create br100/vxlan");
    assert!(!role.contains("ip link add br100"), "br100 is created by wavetail, not ansible");
    assert!(role.contains("agent.conf"), "AP role must install agent config");
    let ts = include_str!("../../ap/tunnel-setup.sh");
    assert!(ts.contains("ipsec-config)") && ts.contains("/etc/swanctl/conf.d/wavetail.conf"),
            "wavetail tunnel-setup must generate the IPsec config");
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("execl(\"/usr/sbin/tunnel-setup\"") && src.contains("\"ipsec-config\""),
            "agent must invoke tunnel-setup ipsec-config when ipsec is enabled");
}

#[test]
fn agent_enables_flow_offloading_by_default() {
    // Fast/stable defaults belong in the AP agent, not in fleet.toml.
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("static void apply_flow_offloading"), "flow offload helper missing");
    assert!(src.contains("apply_flow_offloading();"), "flow offload not called at startup");
    assert!(src.contains("firewall.@defaults[0].flow_offloading=1"));
    assert!(src.contains("firewall.@defaults[0].flow_offloading_hw=1"));
    assert!(src.contains("/etc/init.d/firewall restart"), "fw4 must reload after changing defaults");
    let fleet = include_str!("../../tests/fixtures/fleet.kdl");
    assert!(
        !fleet.contains("flow_offloading"),
        "flow offloading is an AP default, not fleet.toml user policy"
    );
}

#[test]
fn tunnel_setup_multi_is_vlan_aware() {
    let script = include_str!("../../ap/tunnel-setup.sh");
    let multi = script.split("\n    multi)").nth(1).unwrap_or("");
    let multi = multi.split("\n    local-breakout|local_breakout)").next().unwrap_or("");
    assert!(!multi.is_empty(), "multi branch missing");
    assert!(multi.contains("vlan_filtering 1"), "br100 must be VLAN-aware");
    assert!(multi.contains("ip link set br100 mtu 9000"), "split-MAC bridge MTU missing");
    assert!(multi.contains("/etc/wavetail/vlans.runtime"), "VLAN runtime input missing");
    assert!(multi.contains("/etc/wavetail/bss.runtime"), "BSS runtime input missing");
    assert!(script.contains("bridge_port_vlan()"), "per-port VLAN helper missing");
    assert!(!script.contains("vlan_host_ip"), "AP must not assign per-VLAN L3 addresses");
    assert!(!multi.contains("subnet"), "AP VLAN runtime must not carry subnet");
    let agent = include_str!("../../ap/agent/src/agent.c");
    assert!(
        !agent.contains("\"subnet\"") && !agent.contains("value.subnet"),
        "AP desired VLAN payload must not carry subnet"
    );
    assert!(
        multi.contains(r#"ip link add "$dev" type gretap local "$UNDERLAY_IP" remote "$CTL1" ikey "$vid" okey "$vid""#),
        "per-VLAN gretap missing"
    );
    assert!(script.contains("detect_underlay_ip()"), "underlay source address detection missing");
    assert!(script.contains("disable_unknown_unicast_flood()"), "unknown-unicast flood disable helper missing");
    assert!(script.contains("neigh_suppress"), "local breakout bridge proxy ND/ARP suppression missing");
    assert!(script.contains("disable_tunnel_learning"), "tunnel ports must disable FDB learning");
    assert!(script.contains("configure_local_breakout_ports"), "local breakout BUM policy missing");
    assert!(script.contains("hairpin_mode"), "local breakout intra-BSS hairpin mode missing");
    assert!(script.contains("proxyarp_wifi"), "local breakout kernel proxy flags must be cleared");
    assert!(script.contains("/sys/class/net/br-lan/brif"), "local breakout uplink flood policy missing");
    assert!(script.contains("brport/learning"), "tunnel port learning-off sysfs path missing");
    assert!(script.contains("unicast_flood"), "wireless unknown-unicast drop not applied");
    assert!(script.contains("broadcast_flood") && script.contains("multicast_flood"),
            "AP must disable broadcast/multicast flooding toward wireless ports");
    assert!(script.contains("/sys/class/net/br100/brif/$name"), "AP BUM drop must be scoped to br100 ports");
    assert!(script.contains("ip -6 route get"), "IPv6 underlay route detection missing");
    assert!(script.contains("link_has_remote()"), "IPv6-safe remote matching missing");
    assert!(multi.contains("bridge_port_vlan \"$dcap\" \"$vid\""), "split-MAC capture-dev VLAN binding missing");
    assert!(script.contains("set_rps_cpu1()"), "RPS helper missing");
    assert!(multi.contains("set_rps_cpu1 \"$ifname\""), "BSS RX must be steered off the NAPI core");
    assert!(multi.contains("set_rps_cpu1 \"$dcap\""), "split-MAC capture-dev RPS steering missing");
    assert!(multi.contains("taskset -p -c 0-1"), "NAPI/TX threads must be schedulable on both cores");
}

#[test]
fn mt76_raw_bssids_filters_per_bss() {
    let patch = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
    assert!(patch.contains("module_param_string(wavetail_raw_bssids"), "raw BSSID module param missing");
    assert!(patch.contains("EXPORT_SYMBOL_GPL(wavetail_raw_bssids)"), "raw BSSID symbol not exported");
    assert!(patch.contains("wavetail_bssid_is_raw(hdr->addr1)"), "raw RX hook not scoped to BSSID");
    assert!(
        patch.contains("vif && wavetail_bssid_is_raw(vif->addr)"),
        "keyless set_key override must be scoped to raw BSS"
    );
    assert!(
        patch.contains("IEEE80211_KEY_FLAG_PAIRWISE"),
        "keyless override must leave GTK/IGTK install enabled"
    );
    assert!(
        patch.contains("!ieee80211_is_mgmt(hdr->frame_control)"),
        "mt76 raw TX must allow controller-encrypted PMF management frames"
    );
}

#[test]
fn ath12k_raw_bssids_filters_per_bss() {
    let patch = include_str!("../../ap/ath12k/0003-wavetail-ath12k.patch");
    assert!(patch.contains("module_param_string(wavetail_raw_bssids"), "ath12k raw BSSID module param missing");
    assert!(patch.contains("ath12k_wavetail_bssid_is_raw(vif->addr)"),
            "ath12k set_key override must be scoped to raw BSS");
    assert!(patch.contains("ath12k_wavetail_bssid_is_raw(hdr->addr1)"),
            "ath12k raw RX hook must be scoped to raw BSS");
    assert!(patch.contains("!ath12k_wavetail_bssid_is_raw(vif->addr)") &&
            patch.contains("!ath12k_wavetail_bssid_is_raw(arvif->bssid)"),
            "ath12k TX DVLAN path must not treat controller-encrypted raw BSS frames as sw-encrypted VLAN traffic");
    assert!(patch.contains("wavetail_inject_frame") &&
            patch.contains("IEEE80211_TX_CTL_INJECTED"),
            "ath12k raw downlink injection path missing");
    assert!(patch.contains("!ieee80211_is_mgmt(hdr->frame_control)"),
            "ath12k raw TX must allow controller-encrypted PMF management frames");
    let per_bss = include_str!("../../ap/ath12k/0004-wavetail-perbss-crypto.patch");
    assert!(per_bss.contains("arg->hw_crypto_disabled = ath12k_wavetail_bssid_is_raw(arvif->bssid);"),
            "ath12k peer assoc must disable hardware crypto per raw BSS");
    assert!(per_bss.contains("arg.hw_crypto_disabled = ath12k_wavetail_bssid_is_raw(arvif->bssid);"),
            "ath12k vdev start must disable hardware crypto per raw BSS");
    assert!(per_bss.contains("WMI_VDEV_START_HW_ENCRYPTION_DISABLED") &&
            per_bss.contains("arg->hw_crypto_disabled"),
            "ath12k vdev start and peer flags must honor per-BSS hw_crypto_disabled");
}

#[test]
fn ensure_bridge_hairpin_configures_bridge_port() {
    use std::process::Command;
    if std::env::var("WAVETAIL_HAIRPIN_NETNS_INNER").ok().as_deref() == Some("1") {
        let run = |args: &[&str]| {
            let status = Command::new(args[0])
                .args(&args[1..])
                .status()
                .expect("run netns setup command");
            assert!(status.success(), "command failed: {args:?}");
        };
        run(&["ip", "link", "add", "br100", "type", "bridge"]);
        run(&["ip", "link", "add", "split0", "type", "veth", "peer", "name", "hub0"]);
        run(&["ip", "link", "set", "split0", "master", "br100"]);
        run(&["ip", "link", "set", "split0", "up"]);
        run(&["ip", "link", "set", "hub0", "up"]);
        run(&["ip", "link", "set", "br100", "up"]);
        crate::tunnel_state::ensure_bridge_hairpin("split0");
        let out = Command::new("bridge")
            .args(["-d", "link", "show", "dev", "split0"])
            .output()
            .expect("bridge link show");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("hairpin on"), "hairpin not enabled: {text}");
        return;
    }
    let exe = std::env::current_exe().expect("current test executable");
    let status = Command::new("unshare")
        .args([
            "-Urn",
            "env",
            "WAVETAIL_HAIRPIN_NETNS_INNER=1",
            exe.to_str().expect("test executable path"),
            "--exact",
            "bindings::ensure_bridge_hairpin_configures_bridge_port",
            "--nocapture",
        ])
        .status()
        .expect("run nested netns test");
    assert!(status.success(), "nested netns hairpin test failed");
}

#[test]
fn plain_tunnel_wifi_ports_hairpin_client_to_client() {
    let script = include_str!("../../ap/tunnel-setup.sh");
    let helper = script
        .split("enable_wifi_bridge_hairpin()")
        .nth(1)
        .expect("wifi bridge hairpin helper missing")
        .split('}')
        .next()
        .unwrap_or("");
    assert!(helper.contains("hairpin_mode"), "wifi bridge hairpin sysfs write missing");
    assert!(
        script.contains("    enable_wifi_bridge_hairpin\n"),
        "wifi bridge hairpin helper is not called by tunnel-setup"
    );
}

#[test]
fn splitmac_tap_hairpins_client_to_client() {
    // All split-MAC clients share split0; without hairpin the bridge drops
    // frames whose ingress and egress port are both split0.
    let ts = include_str!("../src/tunnel_state.rs");
    assert!(ts.contains("fn ensure_bridge_hairpin"), "bridge hairpin helper missing");
    assert!(ts.contains("hairpin_mode"), "bridge hairpin sysfs attribute missing");
    assert!(ts.contains("\"hairpin\", \"on\""), "bridge hairpin fallback command missing");
    assert!(ts.contains("ensure_bridge_hairpin(\"split0\")"), "split0 hairpin not applied in reconcile");
    let dp = include_str!("../src/dataplane.rs");
    assert!(dp.contains("ensure_bridge_hairpin(&tap_name)"), "split0 hairpin not applied by in-process dataplane");
    let sup = include_str!("../src/dp_supervisor.rs");
    assert!(sup.contains("ensure_bridge_hairpin(&name)"), "splitN hairpin not applied by supervisor");
}

#[test]
fn controller_reconciles_per_vlan_tunnels_at_startup() {
    let main = include_str!("../src/bin/wavetail-controller.rs");
    assert!(main.contains("startup tunnel reconcile"), "controller must reconcile tunnels at startup");
    let ts = include_str!("../src/tunnel_state.rs");
    assert!(ts.contains("split0.vlan"), "split-MAC TAP VLAN state missing");
    assert!(ts.contains("disable_bridge_unknown_unicast_flood"), "controller bridge unknown-unicast drop missing");
    assert!(ts.contains("/sys/class/net/br100/brif"), "bridge port enumeration for unicast_flood missing");
    assert!(ts.contains("broadcast_flood") && ts.contains("multicast_flood"),
            "controller bridge must disable broadcast/multicast flooding");
    assert!(ts.contains("vlan_filtering 1"), "controller bridge must be VLAN-aware");
    assert!(!ts.contains("ip -4 addr flush dev br100"), "reconcile must not wipe br100 IPv4");
    let dp = include_str!("../src/dataplane.rs");
    assert!(dp.contains("split0.vlan"), "split0 VLAN PVID restore missing");
}

#[test]
fn controller_local_benchmarks_cover_hot_paths() {
    let manifest = include_str!("../Cargo.toml");
    let bench = include_str!("../benches/controller.rs");
    let src = include_str!("bench.rs");
    assert!(manifest.contains("name = \"controller\""), "controller bench target missing");
    assert!(manifest.contains("harness = false"), "local bench needs custom harness");
    assert!(bench.contains("wavetail_core::bench::run()"), "bench target must call bench::run");
    for marker in [
        "ptk::ccmp_encrypt",
        "ptk::ccmp_decrypt",
        "ptk::build_downlink_frame_qos",
        "ptk::build_downlink_frame_gcmp_qos",
        "splitmac::encrypt_downlink_for_entry",
        "splitmac::decrypt_uplink_frames_with_entry",
        "dataplane::ClientTx::next",
        "dataplane::amsdu_subframe_plain_len",
        "dataplane::downlink_recipients",
        "fleet::parse_kdl",
        "config::validate_fleet",
        "radius::verify_request_authenticator",
    ] {
        assert!(src.contains(marker), "missing local benchmark for {marker}");
    }
    assert!(src.contains("dataplane_crypto_meets_2_6ghz_cpu_line_rate"),
            "perf test must enforce 2.6GHz CPU CCMP/GCMP line-rate budget");
    let dp = include_str!("dataplane.rs");
    assert!(dp.contains("dataplane_full_chain_meets_2_6ghz_cpu_line_rate"),
            "perf test must enforce the full dataplane chain line-rate budget");
    assert!(dp.contains("process_uplink_frame") && dp.contains("prepare_downlink_frame"),
            "full-chain perf harness must exercise shared dataplane hot-path functions");
}

#[test]
fn ap_wpa3_enterprise_offers_ccmp_and_gcmp() {
    let src = include_str!("../../ap/agent/src/agent.c");
    assert!(src.contains("return \"CCMP GCMP\""), "WPA3 must advertise CCMP+GCMP");
    assert!(src.contains("enc_is_wpa3(encryption) || enc_is_sae(encryption) || enc_is_owe(encryption)"),
            "WPA3/SAE/OWE pairwise selection missing");
    assert!(src.contains("uci set wireless.%s.wpa_pairwise='%s'"), "agent must set wpa_pairwise");
    assert!(src.contains("return \"CCMP\""), "WPA2 must stay CCMP-only");
    assert!(src.contains("(enc_is_sae(encryption) || enc_is_owe(encryption) ||\n\t\t\t    enc_is_wpa3(encryption)) ? \"2\" : \"0\""),
            "WPA3/SAE/OWE must require PMF on the legacy profile path");
    assert!(src.contains("ubus call network.wireless reconf"),
            "agent must apply wireless changes without the blocking wifi wrapper");
    let ap_tasks = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(ap_tasks.contains("CCMP GCMP"), "wifi-scripts WPA3 enterprise pairwise patch missing");
    assert!(ap_tasks.contains("rsn_pairwise"), "RSN/WPA3 pairwise patch missing");
    assert!(ap_tasks.contains("wpa_pairwise"), "wifi-iface schema wpa_pairwise patch missing");
}

#[test]
fn evpn_ownership_and_syslog_services_are_wired() {
    let evpn = include_str!("../src/evpn.rs");
    for marker in [
        "plan_from_store", "LocalRoute", "forward_via", "peer_vtep",
        "tunnel_fdb_keys", "bridge_redirect_add", "run_batch", "owner_epoch",
        "nud reachable",
    ] {
        assert!(evpn.contains(marker), "EVPN ownership/mobility marker missing: {marker}");
    }
    let main = include_str!("bin/wavetail-controller.rs");
    assert!(main.contains("wavetail_core::evpn::sync"), "controller must reconcile EVPN Type-2 ownership");
    let metrics = include_str!("../src/metrics.rs");
    assert!(metrics.contains("wavetail_evpn_type2_local_routes"), "EVPN metrics missing");
    let frr = include_str!("../../ansible/roles/evpn/templates/frr.conf.j2");
    assert!(frr.contains("groups['aps']"), "FRR BFD template must cover all inventory APs");
    assert!(frr.contains("peer {{ hostvars[ap].ansible_host }}"), "FRR BFD peer template missing AP loop");
    assert!(frr.contains("advertise-all-vni"), "FRR EVPN advertise-all-vni missing");
    assert!(frr.contains("ns.peer_ip"), "FRR BGP peer must use resolved inventory IPv4, not DNS hostname");
    let evpn_tasks = include_str!("../../ansible/roles/evpn/tasks/main.yml");
    assert!(!evpn_tasks.contains("wavetail-vxlan.service.j2"),
            "controller owns br100/vxlan100; ansible must not install a unit configuring them");
    assert!(!evpn_tasks.contains("ip link add br100")
            && !evpn_tasks.contains("ip addr replace"),
            "ansible must not configure br100");
    let tunnel = include_str!("../src/tunnel_state.rs");
    assert!(tunnel.contains("ip link add br100 type bridge"), "controller must own br100");
    assert!(tunnel.contains("vxlan100"), "controller must own vxlan100");
    let tasks = include_str!("../../ansible/roles/wavetail/tasks/main.yml");
    assert!(tasks.contains("wavetail-syslog"), "syslog service deployment missing");
    assert!(tasks.contains("syslog.toml.j2"), "syslog config template missing");
    assert!(include_str!("../../ansible/roles/wavetail/templates/syslog.toml.j2").contains("journal_units"));
    let ap_tasks = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(ap_tasks.contains("libnl-core200"), "AP telemetry libnl runtime dependency missing");
    let syslog_bin = include_str!("bin/wavetail-syslog.rs");
    assert!(syslog_bin.contains("try_send"), "syslog queue must be nonblocking");
    assert!(syslog_bin.contains("journal_units"), "syslog multi-unit journal config missing");
    let syslog = include_str!("../src/syslog.rs");
    assert!(syslog.contains("connect_tls") && syslog.contains("write_line"), "syslog TLS client helpers missing");
}

#[test]
fn telemetry_collector_bounds_interface_array() {
    let src = include_str!("../../ap/telemetry/src/node_exp.c");
    assert!(src.contains("WAVETAIL_MAX_IFACES"), "interface count bound missing");
    assert!(src.contains("ctx->if_count >= WAVETAIL_MAX_IFACES"), "list_interface_handler overflow guard missing");
    assert!(src.contains("* 100.0 / 255.0"), "hostapd 0..255 airtime utilization must be converted to percent");
}

#[test]
fn radio_profiles_floorplan_and_admin_ui_are_wired() {
    let fleet = include_str!("../src/fleet.rs");
    for marker in [
        "channel-width", "ofdma", "mu-mimo", "airtime-fairness",
        "beacon-interval", "dtim-period", "height", "facing",
    ] {
        assert!(fleet.contains(marker), "radio/AP profile field missing: {marker}");
    }
    let config = include_str!("../src/config.rs");
    assert!(config.contains("no 802.11b rates"), "radio rate validation missing");
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in ["apply_radio_opts", "he_ofdma", "he_mu_beamformer", "airtime_fairness", "beacon_int"] {
        assert!(agent.contains(marker), "AP agent radio profile apply missing: {marker}");
    }
    let api = include_str!("../src/api.rs");
    assert!(api.contains("path.starts_with(\"/v1/ui/\")"),
            "controller must expose the authenticated UI proxy route");
    let main = include_str!("bin/wavetail-controller.rs");
    assert!(main.contains("transport::api_server_config(&cfg.cert, &cfg.key, &cfg.ca)?);"),
            "controller API listener must stay strict mTLS");
    let ui_server = include_str!("../src/ui_server.rs");
    for marker in ["/v1/ui/login", "wavetail_session", "x-csrf-token", "audit", "Content-Security-Policy"] {
        assert!(ui_server.contains(marker), "standalone UI server missing: {marker}");
    }
    assert!(ui_server.contains("raw_request") && !ui_server.contains("/v1/state/snapshot"),
            "wavetail-ui must query the controller directly instead of mirroring a full state snapshot");
    assert!(!ui_server.contains("sync_loop"), "UI state snapshot sync loop must be gone");
    assert!(include_str!("bin/wavetail-ui.rs").contains("RemoteController::new"),
            "wavetail-ui must talk to controller over mTLS");
    assert!(!include_str!("bin/wavetail-ui.rs").contains("StateStore"),
            "wavetail-ui must not keep a local StateStore mirror");
    let auth = include_str!("../src/auth.rs");
    for marker in ["argon2", "pbkdf2", "HMAC_SHA256", "wavetail_session", "Role::Admin"] {
        assert!(auth.contains(marker), "UI auth/RBAC primitive missing: {marker}");
    }
    assert!(include_str!("../src/oidc.rs").contains("OidcClient"), "OIDC login support missing");
    let ui = include_str!("../src/ui.rs");
    for marker in ["floorplans", "wall-profiles", "rf/plan", "rf/apply", "approve=true"] {
        assert!(ui.contains(marker), "admin UI backend route missing: {marker}");
    }
    let html = include_str!("../src/ui.html");
    let ui_js = include_str!("ui/ui.js");
    let ui_css = include_str!("ui/ui.css");
    for marker in ["Overview", "Floorplan", "/v1/ui/sta/", "Simulate coverage", "Plan channels", "Clients by band", "Busiest channels", "top-aps-airtime", "donut(", "gotoAp(", "ap-reasons", "Status explanation", "ap-chart-noise", "ap-chart-airtime", "ap-chart-clients", "ap-chart-bandwidth", "TX (negative)", "sortable", "sta-cards", "sta-chart-goodput", "sta-chart-signal", "top-clients-goodput", "Worst clients by estimated goodput", "Past 24 hours", "clients-mode", "clients-filter", "ROW_CAP", "applyRoute", "gotoSta(", "gotoFloor(", "reflectFloorInHash", "currentHashFloor"] {
        assert!(html.contains(marker) || ui_js.contains(marker), "admin UI page missing: {marker}");
    }
    assert!(!ui_css.is_empty(), "external UI stylesheet missing");
    // Stale-client withdrawal: live state is dropped 15 min after the last
    // activity, and the history route serves ClickHouse-backed lookups for
    // clients that are no longer connected.
    let core = include_str!("../src/lib.rs");
    for marker in ["expire_stale_clients", "CLIENT_STALE_MS"] {
        assert!(core.contains(marker), "state store missing: {marker}");
    }
    let telemetry = include_str!("../src/telemetry.rs");
    for marker in ["pub async fn sta_history", "station_history_query"] {
        assert!(telemetry.contains(marker), "telemetry missing: {marker}");
    }
    let rf = include_str!("../src/rf.rs");
    for marker in ["wall_response", "trace_svg", "plan_channels_and_power", "low_e_glazing", "build_wave_grid", "simulate"] {
        assert!(rf.contains(marker), "RF floorplan/planning primitive missing: {marker}");
    }
    let imp = include_str!("../src/floorplan_import.rs");
    for marker in ["import_request", "sanitize_svg", "PR_SET_NO_NEW_PRIVS", "RLIMIT_AS", "floorplans_from_model", "save_model"] {
        assert!(imp.contains(marker), "sandboxed floorplan import missing: {marker}");
    }
    let worker = include_str!("../worker/floorplan_worker.py");
    for marker in ["import_pdf", "import_dxf", "import_dwg", "import_ifc", "import_raster", "emit_svg", "pdftocairo", "ifcopenshell", "dwg2dxf"] {
        assert!(worker.contains(marker), "floorplan worker backend missing: {marker}");
    }
    let ui_src = include_str!("../src/ui.rs");
    for marker in ["import_floorplan", "save_import_model", "manual_measure", "floorplans", "import", "apply"] {
        assert!(ui_src.contains(marker), "floorplan import/apply UI route missing: {marker}");
    }
    let ui_html = include_str!("../src/ui.html");
    for marker in ["Calibrate scale", "Draw wall", "applyImport", "data_base64", "fp-import-preview", "fp-edit-only", "Edit floorplan", "fpEditMode = false", "Read-only view"] {
        assert!(ui_html.contains(marker) || ui_js.contains(marker), "floorplan review UI missing: {marker}");
    }
    let ansible = include_str!("../../ansible/roles/wavetail/tasks/main.yml");
    for marker in ["wavetail-floorplan-worker", "poppler-utils", "wavetail-floorplan-venv", "ifcopenshell"] {
        assert!(ansible.contains(marker), "floorplan worker deployment missing: {marker}");
    }
    let ui_server_src = include_str!("../src/ui_server.rs");
    assert!(ui_server_src.contains("require-trusted-types-for 'script'"), "strict CSP header missing");
    assert!(ui_server_src.contains("trusted-types 'none'"), "trusted-types 'none' missing");
    assert!(ui_server_src.contains("\"/ui.css\"") && ui_server_src.contains("\"/ui.js\""), "external UI assets missing");
    assert!(!ui_html.contains("onclick=") && !ui_html.contains("style="), "inline UI styles/handlers must not remain");
    assert!(ui_html.contains("/ui.css") && ui_html.contains("/ui.js"), "external UI assets not referenced");
    // Charts must break lines at telemetry gaps instead of bridging them.
    let unit = include_str!("../../tests/unit.sh");
    assert!(unit.contains("pathWithGaps"), "chart gap test missing from unit.sh");
    let ui_js_src = include_str!("ui/ui.js");
    assert!(ui_js_src.contains("function pathWithGaps") && ui_js_src.contains("baseInterval"), "chart gap splitting missing");
    assert!(ui_js_src.contains("function chartWidth") && ui_js_src.contains("width: '100%'"), "charts must fill their panel width");
    assert!(ui_js_src.contains("ResizeObserver"), "charts must re-render when their panel resizes");
    assert!(ui_js_src.contains("{fullScale:true}"), "percent bars must use a fixed 0-100 scale");
    let telemetry_src = include_str!("../src/telemetry.rs");
    assert!(telemetry_src.contains("fn normalize_airtime_points"), "overview airtime series must normalize pre-percent samples");
}

#[test]
fn binding_snooper_ignores_ap_local_macs() {
    // The AP's own ARP/ND for its overlay IPs originates from br100's MAC;
    // reporting it as a client made the controller program EVPN/FDB state
    // for its own tunnel peer and blackholed the tunnel.
    let agent = include_str!("../../ap/agent/src/agent.c");
    assert!(agent.contains("snoop_local_macs_refresh"));
    assert!(
        agent.matches("snoop_mac_in_list(mac, g_local_mac_ptrs, g_local_macs_n)").count() >= 2,
        "both ARP and ND snoop handlers must skip local interface MACs"
    );
    let pkt = include_str!("../../ap/agent/src/arp_snoop_pkt.c");
    assert!(pkt.contains("int snoop_mac_in_list"));
    assert!(
        agent.matches("snoop_mac_is_associated(mac)").count() >= 2,
        "snooper must only report associated client MACs (not AP/controller/router MACs)"
    );
    assert!(agent.contains("report_first_l3(\"arp\"") &&
            agent.contains("report_first_l3(\"nd\"") &&
            agent.contains("seen_client_reset_l3(cmac)"),
            "first ARP/ND readiness events must be reported once per association");
}

#[test]
fn binding_snoop_module_is_sized_for_per_radio_scale() {
    // Sizing rule: 256 clients/radio minimum, per-AP capacity 2048 STAs
    // (well above the 768 triple-radio floor and 512 dual-radio test
    // target) plus wired headroom, and >= 8 v4 + >= 32 v6 addresses per
    // client. Every per-AP client/proxy table must follow the same rule.
    let h = include_str!("../../ap/agent/src/arp_snoop_pkt.h");
    for marker in [
        "#define AP_MAX_STAS 2048",
        "#define SNOOP_MAX_MACS 4096",
        "#define SNOOP_MAX_V4_PER_MAC 8",
        "#define SNOOP_MAX_V6_PER_MAC 32",
    ] {
        assert!(h.contains(marker), "snoop sizing missing: {marker}");
    }
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "#define MAX_CLIENTS AP_MAX_STAS",
        "#define MAX_SEEN_CLIENTS AP_MAX_STAS",
        "#define MAX_PENDING_ASSOC AP_MAX_STAS",
        "#define SNOOP_POST_BUDGET_PER_CYCLE 1024",
        "g_ondemand_pmksa[AP_MAX_STAS]",
        "g_pmksa_applied[AP_MAX_STAS]",
        "agent_bus_request",
    ] {
        assert!(agent.contains(marker), "agent per-AP sizing missing: {marker}");
    }
    assert!(agent.contains("nd_parse_frame"), "agent must learn IPv6 bindings via ND");
    assert!(agent.contains("post_binding6"), "agent must report IPv6 bindings");
    assert!(agent.contains("snoop_needs_post") && agent.contains("SNOOP_POST_BUDGET_PER_CYCLE"),
            "binding reports must be rate-limited (one TLS handshake per https_request)");
    // Connection reuse: the agent pools per-URL TLS connections (one
    // handshake instead of one per request) and the controller answers
    // multiple requests per connection.
    for marker in ["BUS_CONNS_PER_CONTROLLER", "agent_bus_init_pool", "pb_encode_delimited",
                   "pb_decode_delimited"] {
        assert!(agent.contains(marker) || include_str!("../../ap/agent/src/agent_bus.c").contains(marker),
                "agent protobuf multi-connection bus missing: {marker}");
    }
    assert!(!agent.contains("https_request"), "agent must not use HTTP/HTTPS for its API");
    let api_src = include_str!("../src/api.rs");
    for marker in ["Connection: keep-alive", "KEEP_ALIVE_IDLE", "fn route_one"] {
        assert!(api_src.contains(marker), "controller keep-alive support missing: {marker}");
    }
    let lb = include_str!("../../ap/agent/src/lb_proxy_pkt.h");
    for marker in [
        "#define LB_MAX_LOCAL_MACS SNOOP_MAX_MACS",
        "SNOOP_MAX_V4_PER_MAC",
    ] {
        assert!(lb.contains(marker), "local-breakout table must share the sizing rule: {marker}");
    }
    let lb_agent = include_str!("../../ap/agent/src/lb_proxy_agent.c");
    for marker in [
        "#define LB_MAX_NEG_MACS SNOOP_MAX_MACS",
        "#define LB_ND_RELAY_BUDGET (AP_MAX_STAS * 8)",
        "#define LB_DHCP_RELAY_RATE_PER_S (AP_MAX_STAS * 4)",
    ] {
        assert!(lb_agent.contains(marker), "local-breakout per-AP limit missing: {marker}");
    }
}

#[test]
fn keyed_path_audit_hardening_present() {
    // Security-audit hardening for the agent C changes: delayed new_assoc
    // reports validate/canonicalize the MAC, dedup by (ifname, mac), and are
    // cancelled if the station is authorized before the timer fires.
    let agent = include_str!("../../ap/agent/src/agent.c");
    let sched = agent.rfind("static void assoc_schedule_post(").expect("assoc_schedule_post");
    let sched_end = agent[sched..].find("\n}\n").map_or(agent.len(), |o| sched + o);
    let sched_body = &agent[sched..sched_end];
    assert!(sched_body.contains("sscanf(mac, \"%2x:%2x:%2x:%2x:%2x:%2x%1s\""),
            "assoc_schedule_post must validate ubus MAC before buffering");
    assert!(sched_body.contains("strcmp(g_pending_assoc[i].ifname, ifname)") &&
            sched_body.contains("strcasecmp(g_pending_assoc[i].mac, cmac)"),
            "pending assoc dedup must key on (ifname, mac)");
    assert!(agent.contains("drop any queued delayed") &&
            agent.contains("--g_pending_assoc_n"),
            "sta-authorized must cancel a pending delayed new_assoc report");
    // A delayed new_assoc report processed after the keyed 4WH completed
    // must carry the real hostapd authorized state; otherwise the
    // controller invalidates the live TK and re-sends M1 to a connected
    // client that ignores it.
    let cb = agent.find("static void assoc_post_cb(").expect("assoc_post_cb");
    let cb_end = agent[cb..].find("\n}\n").map_or(agent.len(), |o| cb + o);
    let cb_body = &agent[cb..cb_end];
    assert!(cb_body.contains("sta_authorized_ubus(ifname, mac)") &&
            cb_body.contains("post_assoc(ifname, mac, authorized, true, !duplicate, ft, akm, at_ms)"),
            "delayed keyed new_assoc must report hostapd authorized state");
    assert!(agent.contains("g_pending_assoc[g_pending_assoc_n].at_ms = now_ms()") &&
            agent.contains("assoc_ms = take_pending_assoc(ifname, mac)") &&
            agent.contains("(void)take_pending_assoc(ifname, cmac)") &&
            agent.contains("authorized && !new_assoc ? event_ms : 0"),
            "fast authorization must carry the association time without a new M1");
    assert!(agent.contains("sta_auth_cb") &&
            agent.contains("ubus_invoke(g_ubus, id, \"get_clients\""),
            "agent must query hostapd get_clients for port-authorized state");
    assert!(agent.contains("assoc_retry_is_duplicate") &&
            agent.contains("ASSOC_RETRY_DEDUP_MS") &&
            agent.contains("assoc_retry_forget"),
            "association retry dedup must collapse retransmitted assoc requests");
    assert!(agent.contains("stable_needed") && agent.contains("stable_polls"),
            "agent must wait for a quiescent all-BSS window before reading BSSID lists");
    // mt76 audit fixes: bounded header parsing, NUL-safe BSSID list parser,
    // dev_queue_xmit moved outside rx_lock, and tunnel setter locking/refs.
    let mt76 = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
    for marker in [
        "len < (int)sizeof(struct ieee80211_hdr)",
        "if (!p[0] || !p[1])",
        "struct sk_buff_head *tx_list",
        "__skb_queue_tail(tx_list, skb)",
        "__skb_queue_tail(tx_list, nskb)",
        "while ((skb = __skb_dequeue(&tx_list)) != NULL)",
        "DEFINE_MUTEX(wavetail_tunnel_lock)",
        "wavetail_owner_ndev",
        "mt7915_wavetail_unregister(dev);\n \n \tmt76_free_device",
    ] {
        assert!(mt76.contains(marker), "mt76 audit hardening missing: {marker}");
    }
}

#[test]
fn ft_eap_psk_sae_neighbor_preprovisioning_is_wired() {
    let ft = include_str!("../src/ft.rs");
    for marker in [
        "neighbor_aps", "ft_peer_config", "apply_profile_peers",
        "refresh_peers_for_ap", "on_client_assoc", "r0kh_id",
        "controller_handshake",
    ] {
        assert!(ft.contains(marker), "controller FT coordinator marker missing: {marker}");
    }
    let api = include_str!("../src/api.rs");
    for marker in ["/v1/agent/bss", "apply_profile_peers", "on_client_assoc"] {
        assert!(api.contains(marker), "controller FT API marker missing: {marker}");
    }
    assert!(!ft.contains("store.snapshot(at)"),
            "FT peer refresh must not snapshot full client state per association");
    let fleet = include_str!("../src/fleet.rs");
    assert!(fleet.contains("pub ft: bool"), "ssid-profile FT flag missing");
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "/v1/agent/bss", "ieee80211r='1'", "mobility_domain='%s'",
        "ft_psk_generate_local='0'", "ft_iface='%s'",
        "nasid='%s'", "ft_rrb='0'",
    ] {
        assert!(agent.contains(marker), "agent FT wiring marker missing: {marker}");
    }
    assert!(!agent.contains("uci set wireless.%s.ft_key="),
            "agent must not configure RRB ft_key material");
    let patch = include_str!("../../ap/hostapd/700-wavetail-controller-handshake.patch");
    assert!(!patch.contains("wavetail_ft_key"),
            "hostapd already has FT RRB; no custom FT ubus patch needed");
}

#[test]
fn controller_handshake_ft_and_okc_are_wired() {
    let ft = include_str!("../src/ft.rs");
    assert!(ft.contains("pub fn controller_handshake_r0kh_id"),
            "controller-handshake FT shared R0KH-ID helper missing");
    assert!(ft.contains("pub fn mobility_domain(ssid: &str) -> [u8; 2]"),
            "802.11r MDID must be 2 octets (4 hex chars for hostapd)");
    assert!(ft.contains("fn ft_targets"),
            "controller-handshake FT PMKSA target resolution missing");
    let keys = include_str!("../src/ft_keys.rs");
    for marker in [
        "derive_pmk_r0", "derive_pmk_r1", "derive_ft_ptk", "rsn_pmkid",
        "parse_rsn_ie", "key_descriptor_version", "ftie", "mdie", "tie",
    ] {
        assert!(keys.contains(marker), "FT key helper missing: {marker}");
    }
    let ptk = include_str!("../src/ptk.rs");
    for marker in [
        "keyed_rsn_ie_for", "assoc_ft", "ft pmkr1name mismatch",
        "derive_ft_ptk", "ft_keys::ftie", "ft_keys::mdie",
        "eapol_key_data", "build_eapol_m1_pmkid",
    ] {
        assert!(ptk.contains(marker), "controller FT handshake wiring missing: {marker}");
    }
    let okc = include_str!("../src/okc.rs");
    for marker in [
        "update_ft_pmksa", "desired_pmksa", "akmp_for_ft",
        "derive_pmkid", "prune(", "on_pmk_available", "pmksa_for_target",
    ] {
        assert!(okc.contains(marker), "OKC wiring missing: {marker}");
    }
    let api = include_str!("../src/api.rs");
    for marker in [
        "\"/v1/agent/tk\"", "\"/v1/agent/xxkey\"", "assoc_ft",
        "update_ft_pmksa", "invalidate_client_handshake_keep_pmk",
        "\"pmksa\": crate::okc::desired_pmksa", "\"/v1/agent/pmksa/get\"",
    ] {
        assert!(api.contains(marker), "controller API FT/OKC marker missing: {marker}");
    }
    let fleet = include_str!("../src/fleet.rs");
    assert!(fleet.contains("pub okc: bool"), "ssid-profile OKC flag missing");
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "run_pmksa", "PMKSA_ADD", "wavetail_pmksa_del", "g_pmksa_applied",
        "query_sta_key", "post_keyed_tk", "report_sta_pmk",
        "wavetail_sta_info", "wavetail_sta_pmk", "g_sae_ifnames",
        "auth_cache='1'", "wavetail_ClientAssocReport", "sta_key_info(ifname, mac, &ft, &akm, NULL, 0)",
        "desired_profile_hash", "fetch_pmksa_on_demand", "wavetail_pmksa_add",
        "ifname_is_pmksa", "g_pmksa_ifnames", "g_ondemand_pmksa",
        "ondemand_pmksa_forget", "authorize %s on %s method=%s",
        "post_disconnect", "/v1/agent/disconnect",
        "ops_probe", "/v1/agent/ops",
    ] {
        assert!(agent.contains(marker), "agent FT/OKC wiring missing: {marker}");
    }
    let ops_probe = include_str!("../../ap/agent/src/ops_probe.c");
    assert!(ops_probe.contains("if (expected > 0)"),
            "ops probe must omit unset expected MTU instead of reporting 0");
    let ui = include_str!("../src/ui/ui.js");
    assert!(ui.contains("(mt.expected_mtu ?? 0) > 0"),
            "AP detail must not display a zero expected path MTU");
    let patch = include_str!("../../ap/hostapd/700-wavetail-controller-handshake.patch");
    for marker in [
        "wavetail_sta_key", "wavetail_sta_pmk", "wavetail_sta_info",
        "wavetail_pmksa_del", "wavetail_pmksa_add",
        "Derived PMK-R1 from pre-seeded PMKSA",
        "!conf->wavetail_splitmac",
        "WPA_KEY_MGMT_FT", "wpa_auth_pmksa_remove",
        "#ifdef CONFIG_SAE", "#ifdef CONFIG_IEEE80211R_AP",
        "wpa_auth_get_pmk",
    ] {
        assert!(patch.contains(marker), "hostapd controller-handshake FT hook missing: {marker}");
    }
    // The ubus hook must build across OpenWrt hostapd variants: mini/basic
    // have no CONFIG_SAE and mini has no CONFIG_IEEE80211R_AP, so accesses
    // to sta->sae and sta->wpa_sm->xxkey must stay behind those guards.
    assert!(patch.contains("#endif /* CONFIG_SAE */") &&
            patch.contains("#endif /* CONFIG_IEEE80211R_AP */"),
            "hostapd ubus patch must guard optional SAE/FT struct members");
    assert!(!patch.contains("wavetail_ft_key"),
            "hostapd should use its own FT implementation, not a custom key hook");
    let tip_ws = include_str!("../../ap/wifi-scripts/0001-hostapd-controller-handshake-and-ft-rrb.patch");
    assert!(tip_ws.contains("ft_rrb") && tip_ws.contains("if [ \"$ft_rrb\" -gt 0 ]") &&
            tip_ws.contains("wavetail_controller_handshake") &&
            tip_ws.contains("wavetail_splitmac") &&
            !tip_ws.contains("wavetail_controller_keyed"),
            "TIP hostapd.sh must emit both mode flags and allow disabling FT RRB auto peers");
    let ucode_ws = include_str!("../../ap/wifi-scripts/0002-ucode-ap-ft-rrb.patch");
    assert!(ucode_ws.contains("ft_rrb") && ucode_ws.contains("config.ft_rrb") &&
            ucode_ws.contains("wavetail_controller_handshake") &&
            ucode_ws.contains("wavetail_splitmac"),
            "OpenWrt 25.12 ucode must emit both mode flags and allow disabling FT RRB auto peers");
    let dgaf_tip = include_str!("../../ap/wifi-scripts/0003-hostapd-disable-dgaf.patch");
    assert!(dgaf_tip.contains("disable_dgaf") && dgaf_tip.contains("hs20_conn_capab"),
            "TIP hostapd.sh must emit disable_dgaf without hs20");
    let dgaf_ucode = include_str!("../../ap/wifi-scripts/0004-ucode-disable-dgaf.patch");
    assert!(dgaf_ucode.contains("config.disable_dgaf") && dgaf_ucode.contains("iface_hs20"),
            "OpenWrt 25.12 ucode must emit disable_dgaf without hs20");
    let ap_tasks = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(ap_tasks.contains("if (config.disable_dgaf)"),
            "AP runtime task must patch ucode disable_dgaf without hs20");
    assert!(!agent.contains("uci set wireless.%s.ft_key="),
            "agent must not configure RRB ft_key material");
    assert!(agent.contains("uci set wireless.%s.ft_rrb='0'"),
            "agent must disable wifi-scripts FT RRB auto peers");
}

#[test]
fn agent_bus_uses_raw_delimited_protobuf_frames_without_http() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    let bus = include_str!("../../ap/agent/src/agent_bus.c");
    assert!(agent.contains("pb_encode_delimited") && agent.contains("pb_decode_delimited"),
            "agent must use raw delimited protobuf frames");
    assert!(bus.contains("pb_encode_delimited") && bus.contains("pb_decode_delimited"),
            "agent bus framing must be delimited protobuf");
    assert!(!agent.contains("https_request") && !agent.contains("HTTP/1.1"),
            "agent must not speak HTTP/HTTPS");
    assert!(agent.contains("setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY"),
            "agent bus sockets must disable Nagle for low-latency key lookups");
}

#[test]
fn emulated_agent_raw_frame_roaming_tests_cover_ft_and_okc() {
    let tests = include_str!("roaming_tests.rs");
    for marker in [
        "emulated_keyed_ft_psk_roam_uses_target_tk_and_pmksa",
        "emulated_keyed_ft_eap_roam_uses_msk_xxkey",
        "emulated_keyed_ft_sae_roam_uses_reported_sae_pmk",
        "emulated_keyed_okc_roam_reuses_pmk_with_target_pmkid",
        "emulated_non_keyed_ft_and_okc_roam",
        "non_keyed_roam_for_mode",
        "neighbor_key_distribution_is_limited_to_floorplan_neighbors",
        "on_demand_pmksa_fetch_is_target_bound_and_under_5ms",
        "on_demand_lookup_stays_under_5ms_at_fleet_scale",
        "raw_uplink_eapol",
        "take_injected_eapol",
        "\"/v1/agent/tk\"",
        "\"/v1/agent/xxkey\"",
        "\"/v1/agent/pmksa/get\"",
        "handle_raw_eapol_frame",
    ] {
        assert!(tests.contains(marker), "emulated roaming test marker missing: {marker}");
    }
    let dp = include_str!("dataplane.rs");
    assert!(dp.contains("pub(crate) fn handle_raw_eapol_frame"),
            "raw EAPoL frame dispatcher must be directly testable");
    assert!(dp.contains("pub(crate) fn take_test_raw_frames"),
            "test dataplane must capture injected raw M1/M3 frames");
    let api = include_str!("api.rs");
    assert!(api.contains("pub(crate) async fn route"),
            "agent API routes must be callable by emulated-agent tests");
}

#[test]
fn transition_mode_wiring_and_help_warnings() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    assert!(agent.contains("owe_transition_ifname"), "agent must pass OWE transition ifname to UCI");
    assert!(agent.contains("hidden_ssid"), "agent must apply hidden SSID for the OWE BSS");
    assert!(agent.contains("ignore_broadcast_ssid='1'"),
            "hidden OWE BSS must clear the beacon SSID");
    let cli = include_str!("bin/wavetail.rs");
    assert!(cli.contains("open+enhanced-open"), "CLI must offer transition mode");
    assert!(cli.contains("doubles the beacons per radio"),
            "CLI help must warn that transition doubles beacons");
    assert!(cli.contains("Blind, anonymous encryption") &&
            cli.contains("everyone can spoof"),
            "CLI help must describe OWE's blind/anonymous spoofable nature");
}

#[test]
fn multiprocess_dataplane_worker_wiring() {
    let lib = include_str!("lib.rs");
    for m in ["dp_protocol", "dp_supervisor", "dp_worker"] {
        assert!(lib.contains(&format!("pub mod {m};")), "missing {m} module");
    }
    let worker = include_str!("bin/wavetail-dp-worker.rs");
    assert!(worker.contains("dp_worker::run_from_args"), "worker binary entrypoint missing");
    let supervisor = include_str!("dp_supervisor.rs");
    for m in [
        "spawn_worker_process",
        "attach_split_taps",
        "CtrlMsg::Crypto",
        "WorkerMsg::Eapol",
        "WorkerMsg::Octets",
        "spawn_eapol_tx_thread",
    ] {
        assert!(supervisor.contains(m), "supervisor missing {m}");
    }
    let worker_src = include_str!("dp_worker.rs");
    for m in [
        "attach_packet_fanout_cbpf",
        "create_tap_named",
        "process_uplink_frame",
        "prepare_downlink_frame",
        "apply_crypto_snapshot",
        "octets_take",
        "PR_SET_PDEATHSIG",
    ] {
        assert!(worker_src.contains(m), "worker missing {m}");
    }
    let proto = include_str!("dp_protocol.rs");
    assert!(proto.contains("build_fanout_cbpf"), "uplink shard BPF fanout missing");
    assert!(proto.contains("shard_hash_mac"), "client shard hash missing");
    let controller = include_str!("bin/wavetail-controller.rs");
    assert!(controller.contains("dp_supervisor::spawn"), "controller must spawn shard workers");
    assert!(controller.contains("dataplane_shards"), "shard count must be configurable");
    assert!(controller.contains("control_plane_cores"), "control-plane core budget must be configurable");
    let ansible = include_str!("../../ansible/roles/wavetail/tasks/main.yml");
    assert!(ansible.contains("wavetail-dp-worker"), "ansible must install worker binary");
    assert!(ansible.contains("RuntimeDirectory=wavetail"), "systemd runtime dir for dp socket missing");
    let mt76 = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
    assert!(mt76.contains("p[4] = flow >> 8;") && mt76.contains("p[5] = flow & 0xff;"),
            "AP chunk header must carry 16-bit client flow hash");
    assert!(mt76.contains("h = (a ^ b) * 0x01000193u;"),
            "AP flow hash must mix both MAC words");
}

#[test]
fn client_blacklist_and_kick_reauth_are_wired() {
    let users = include_str!("users.rs");
    for m in [
        "blacklist_client", "unblacklist_client", "is_client_blacklisted",
        "blacklist_entries", "pending_client_actions", "invalidate_client_sessions",
        "force_reauth_client", "kick_client",
    ] {
        assert!(users.contains(m), "client policy helper missing: {m}");
    }
    let api = include_str!("api.rs");
    for m in [
        "/v1/admin/blacklist/add", "/v1/admin/blacklist/remove",
        "/v1/admin/client/kick", "/v1/admin/client/reauth",
        "\"blacklist\": blacklist", "\"client_actions\": client_actions",
        "is_client_blacklisted",
    ] {
        assert!(api.contains(m), "controller client policy API marker missing: {m}");
    }
    let dataplane = include_str!("dataplane.rs");
    assert!(dataplane.contains("is_client_blacklisted"),
            "controller-handshake raw EAPOL path must drop blacklisted clients");
    let okc = include_str!("okc.rs");
    assert!(okc.contains("is_client_blacklisted"),
            "PMKSA distribution must skip blacklisted clients");
    let relay = include_str!("eap_relay.rs");
    assert!(relay.contains("generation_of(client) != gen_before") &&
            relay.contains("session_generation") &&
            relay.contains("control_field(\"blacklist\""),
            "in-flight EAP exchange must be cancelled by blacklist/reauth");
    let agent = include_str!("../../ap/agent/src/agent.c");
    for m in [
        "run_blacklist", "run_client_actions", "del_client", "wavetail_pmksa_del",
        "CLIENT_POLICY_BAN_TIME_MS", "CLIENT_POLICY_REBAN_S", "client_policy_mac",
        "ban_time", "list_bans", "reconcile_existing_bans",
        "ban_has_cb", "iface_has_ban",
        "policy_on_iface_reconf", "g_blacklist_force_reapply", "iface_cache_merge",
        "!strcmp(key, \"blacklist\")", "!strcmp(key, \"client_actions\")",
    ] {
        assert!(agent.contains(m), "agent client policy wiring missing: {m}");
    }
    for m in [
        "/v1/agent/client_action", "/v1/agent/blacklist",
        "apply_client_action_push", "apply_blacklist_push",
        "client_action_apply", "blacklist_apply_now",
    ] {
        assert!(agent.contains(m), "agent push client policy handler missing: {m}");
    }
    for m in ["\"disassoc\"", "\"deauth\"", "\"local-deauth\"", "\"inactive-deauth\""] {
        assert!(agent.contains(m), "agent must forward hostapd real-time disconnect event: {m}");
    }
    let users_src = include_str!("users.rs");
    assert!(users_src.contains("at_ms.saturating_sub(activity) > ACTIVE_WINDOW_MS") &&
            !users_src.contains("fn session_associated"),
            "client visibility must expire stale rows without an association exemption");
    let lib_src = include_str!("lib.rs");
    assert!(lib_src.contains("at_ms.saturating_sub(act.activity_ms()) > stale_ms") &&
            !lib_src.contains("!associated && at_ms.saturating_sub"),
            "stale expiry must not exempt associations without AP/liveness evidence");
    let users = include_str!("users.rs");
    assert!(users.contains("push_pb_to_agents(") &&
            users.contains("\"/v1/agent/client_action\"") &&
            users.contains("\"/v1/agent/blacklist\""),
            "controller must push kick/reauth/blacklist changes over the agent bus");
    let unban = agent.find("Clear bans for entries removed").expect("unban loop");
    let unban_end = agent[unban..].find("g_blacklist_n = w;").map_or(agent.len(), |o| unban + o);
    assert!(agent[unban..unban_end].contains("iface_has_ban(g_ifaces[j].id, ap->mac)"),
            "unblacklisting must clear bans only on BSSes that have one, not del_client every BSS");
    let header = include_str!("../../ap/agent/src/client_policy.h");
    assert!(header.contains("client_policy_mac") &&
            header.contains("client_policy_reban_due") &&
            header.contains("client_policy_ban_timing_ok") &&
            header.contains("CLIENT_POLICY_BAN_TIME_MS"),
            "client policy host-testable helpers missing");
    let ui = include_str!("ui.rs");
    for m in ["/v1/ui/blacklist", "client_action", "kick", "reauth"] {
        assert!(ui.contains(m), "UI client policy route missing: {m}");
    }
    let js = include_str!("ui/ui.js");
    for m in ["kick-sta", "reauth-sta", "toggle-blacklist-sta", "loadBlacklist", "addBlacklist"] {
        assert!(js.contains(m), "UI client policy control missing: {m}");
    }
    let html = include_str!("ui.html");
    for m in ["Client blacklist", "kick-sta", "reauth-sta", "sta-blacklist-btn"] {
        assert!(html.contains(m), "UI client policy markup missing: {m}");
    }
}

#[test]
fn dynamic_vlan_agent_and_dataplane_contract() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    assert!(agent.contains("dynamic_vlans"), "profile allowlist input missing");
    assert!(
        agent.contains("dynamic_vlan && !controller_handshake"),
        "hostapd dynamic_vlan must be AP-authenticated only"
    );
    assert!(
        agent.contains("uci set wireless.%s.vlan_no_bridge='1'"),
        "hostapd must not auto-bridge dynamic VLAN interfaces"
    );
    assert!(
        agent.contains("uci set wireless.%s.vlan_file='%s'"),
        "hostapd vlan_file option missing"
    );
    assert!(
        agent.contains("/etc/wavetail/dvlan-%s.vlan"),
        "allowlist vlan_file path missing"
    );
    assert!(
        agent.contains("dvif_wait"),
        "agent must wait for dynamic VLAN AP_VLAN netdevs"
    );
    assert!(
        agent.contains("O_NOFOLLOW") && agent.contains("rename(dvtmp, dvpath)"),
        "dynamic VLAN vlan_file must be written atomically without following symlinks"
    );
    assert!(
        agent.contains("ferror(fdv)"),
        "dynamic VLAN vlan_file write errors must be checked"
    );
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(
        script.contains("/sys/class/net/w[0-9]d*"),
        "dynamic VLAN interfaces need the same BUM flood policy as BSS ports"
    );
    let ts = include_str!("../src/tunnel_state.rs");
    assert!(ts.contains("dynamic_vlans"), "controller desired VLANs must include allowlist");
    assert!(ts.contains("split_trunk"), "split-MAC TAP must be a multi-VLAN trunk");
    let dp = include_str!("../src/dataplane.rs");
    assert!(dp.contains("strip_tap_vlan_in_place"), "TAP VLAN tag stripping missing");
    assert!(dp.contains("uplink_emit_with_vlan"), "uplink VLAN tagging missing");
    assert!(dp.contains("effective_client_vlan"), "per-client VLAN filtering missing");
    assert!(
        dp.contains("client_tagged") && dp.contains("Strip any client-supplied outer"),
        "client-supplied 802.1Q tags must be stripped before TAP injection"
    );
    assert!(
        dp.contains("read_split_default_vlan_opt"),
        "split0.vlan readers must retain last known-good PVID"
    );
    let ts2 = include_str!("../src/tunnel_state.rs");
    assert!(ts2.contains("write_file_atomic"), "split0.vlan must be written atomically");
    let proxy = include_str!("../src/proxy_io.rs");
    assert!(proxy.contains("send_to_client_iface"), "client reply VLAN tagging missing");
    let proto = include_str!("../src/dp_protocol.rs");
    assert!(proto.contains("pub vlan: u16"), "worker crypto snapshot must carry client VLAN");
    let rad = include_str!("../src/radius.rs");
    assert!(rad.contains("parse_tunnel_vlan"), "RFC 2868 tunnel parser missing");
}


#[test]
fn controller_vlan_port_configuration_contract() {
    let fleet = include_str!("../src/fleet.rs");
    assert!(fleet.contains("controller_port"), "VLAN controller-port config missing");
    let cfg = include_str!("../src/config.rs");
    assert!(cfg.contains("controller-port") && cfg.contains("invalid controller-port"),
        "controller-port validation missing");
    let cli = include_str!("../src/bin/wavetail.rs");
    assert!(cli.contains("controller-port"), "wavetail controller-port option missing");
    let ts = include_str!("../src/tunnel_state.rs");
    assert!(ts.contains("desired_controller_ports") && ts.contains("reconcile_controller_ports"),
        "controller port reconcile missing");
    assert!(ts.contains("/etc/wavetail/controller-ports.runtime"),
        "controller port runtime tracking missing");
    assert!(ts.contains("bridge vlan add dev {port} vid {vid} pvid untagged"),
        "untagged controller port attachment missing");
    assert!(ts.contains("ip link set {port} master br100"),
        "controller port must join br100, not br-lan");
}

#[test]
fn agent_11k_rrm_neighbor_and_beacon_report_wiring_is_present() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "ieee80211k='1'",
        "bss_transition='1'",
        "rrm_nr_set",
        "neighbor_report",
        "!strcmp(key, \"loc_req\")",
        "!strcmp(key, \"neighbors\")",
        "find_client(mac, false)",
        "client_state *cs = find_client(mac, false)",
    ] {
        assert!(agent.contains(marker), "agent 11k/neighbor wiring missing: {marker}");
    }
    let neighbor = include_str!("../src/neighbor.rs");
    assert!(neighbor.contains("pub fn desired_neighbors_json"));
    assert!(neighbor.contains("\"neighbor_report\": report"));
    let api = include_str!("../src/api.rs");
    assert!(api.contains("neighbor::desired_neighbors_json"));
}

#[test]
fn client_role_acl_nft_is_wired_to_agent_and_desired_state() {
    let api = include_str!("api.rs");
    assert!(api.contains("\"acl_nft\": crate::acl::nft_ruleset"), "desired state must carry acl_nft");
    let agent = include_str!("../../ap/agent/src/agent.c");
    assert!(agent.contains("apply_desired_acl_nft"), "AP agent must apply acl_nft");
    assert!(agent.contains("nft -f /etc/wavetail/acl.nft"), "AP agent must load the nft ruleset");
    assert!(agent.contains("nft delete table bridge wavetail_acl"), "AP agent must remove the ACL table when empty");
    assert!(agent.contains("!strcmp(key, \"acl_nft\")"), "acl_nft must be volatile in desired profile hash");
}

#[test]
fn private_psk_agent_hostapd_and_controller_contract() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "write_private_psk_file",
        "keyid=%s",
        "|wavetail_name=%s",
        "wpa_psk_file",
        "sae_password_file",
        "sae_track_password='64'",
        "private_psks",
        "psk_name",
        "O_EXCL",
        "00:00:00:00:00:00",
        "getgrnam(\"network\")",
        "fchmod(fd, 0640)",
    ] {
        assert!(agent.contains(marker), "agent private PSK wiring missing: {marker}");
    }
    for marker in [
        "relay_wavetail_auth",
        "hostapd_auth_tx_ubus",
        "wavetail_auth_tx",
        "/v1/agent/auth",
        "const char *effective_key = key;",
        "const char *uci_key = key;",
        "controller_handshake && (enc_is_psk(enc) || enc_is_sae(enc))",
        "!controller_handshake && enc_is_psk(enc)",
        "!controller_handshake && enc_is_sae(enc)",
    ] {
        assert!(agent.contains(marker), "agent controller-handshake PPSK marker missing: {marker}");
    }
    assert!(!agent.contains("auth_drain_timer"),
            "wavetail-auth relay must be event-driven, not timer-polled");
    let patch = include_str!("../../ap/hostapd/700-wavetail-controller-handshake.patch");
    for marker in [
        "wavetail_name", "psk_name", "used_pw", "PTK_valid", "sae_passwords",
        "wavetail_auth_tx", "wavetail-auth", "hostapd_ubus_notify_wavetail_auth",
        "WLAN_FC_STYPE_AUTH", "!hapd->conf->wavetail_controller_handshake",
        "!bss->wavetail_controller_handshake",
    ] {
        assert!(patch.contains(marker), "hostapd PPSK patch marker missing: {marker}");
    }
    let api = include_str!("api.rs");
    assert!(api.contains("psk_name"), "controller association report must accept psk_name");
    for marker in [
        "/v1/agent/auth",
        "crate::sae::handle_auth_frame",
        "obj.insert(\"key\".into()",
        "obj.remove(\"private_psks\")",
    ] {
        assert!(api.contains(marker), "controller keyless PPSK/SAE wiring missing: {marker}");
    }
    let sae = include_str!("sae.rs");
    for marker in [
        "derive_pwe_hunt", "derive_pwe_h2e", "confirm_hmac",
        "handle_auth_frame", "SAE_MAX_SESSIONS", "prune_sessions",
        "SAE_RETRANS_PERIOD_MS", "SAE_SYNC_MAX", "spawn_sae_sweeper",
        "sae_retransmit_sweep", "/v1/agent/auth_tx",
    ] {
        assert!(sae.contains(marker), "controller SAE marker missing: {marker}");
    }
    let controller_bin = include_str!("bin/wavetail-controller.rs");
    assert!(controller_bin.contains("spawn_sae_sweeper"),
            "controller main must start the SAE t0 retransmission sweeper");
    let ptk = include_str!("ptk.rs");
    assert!(ptk.contains("eligible_private_psks"), "controller M2 must test eligible PPSKs");
}


#[test]
fn agent_bus_is_nonblocking_and_used_for_auth_and_eap() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    let bus = include_str!("../../ap/agent/src/agent_bus.c");
    let header = include_str!("../../ap/agent/src/agent_bus.h");
    let makefile = include_str!("../../ap/agent/Makefile");
    let build_pkg = include_str!("../../ap/build-package.sh");
    for marker in [
        "agent_bus_init", "agent_bus_request", "agent_bus_request_pb",
        "/v1/agent/auth", "/v1/agent/eapol", "/v1/agent/pmksa/get",
    ] {
        assert!(agent.contains(marker), "agent bus wiring missing: {marker}");
    }
    // Auth and EAPOL paths must not call the synchronous HTTPS helper.
    let relay = agent.rfind("static void relay_wavetail_auth(").expect("relay_wavetail_auth");
    let relay_end = agent[relay..].find("\n}\n").map_or(agent.len(), |o| relay + o);
    let relay_body = &agent[relay..relay_end];
    assert!(relay_body.contains("agent_bus_request") && !relay_body.contains("https_request"),
            "wavetail auth relay must use the async bus, not blocking HTTPS");
    assert!(!agent.contains("eapol_drain_timer") && !agent.contains("eapol_ring"),
            "EAPOL reporting must be event-driven over the async bus");
    assert!(!agent.contains("auth_drain_timer"),
            "wavetail-auth relay must be event-driven, not timer-polled");
    let er = agent.find("static void eapol_report_80211(").expect("eapol_report_80211");
    let er_end = agent[er..].find("\n}\n").map_or(agent.len(), |o| er + o);
    assert!(agent[er..er_end].contains("agent_bus_request") &&
            !agent[er..er_end].contains("https_request"),
            "EAPOL monitor path must enqueue on the async bus without blocking");
    assert!(bus.contains("uloop_fd_add") && bus.contains("SSL_connect") &&
            bus.contains("SSL_ERROR_WANT_READ") && bus.contains("SSL_ERROR_WANT_WRITE"),
            "agent bus client must be a non-blocking uloop/OpenSSL state machine");
    assert!(bus.contains("wavetail_AgentBusMessage_fields") && bus.contains("pb_encode") &&
            bus.contains("BUS_PROTO 1"),
            "agent bus client must speak the protobuf framed protocol");
    assert!(header.contains("agent_bus_request") && header.contains("agent_bus_cb_t") &&
            header.contains("agent_bus_set_push_handler"));
    assert!(agent.contains("agent_push_cb") &&
            agent.contains("/v1/agent/authorize") &&
            agent.contains("/v1/agent/auth_tx"),
            "agent must handle controller bus authorize and SAE auth-tx pushes immediately");
    let dp = include_str!("../src/dataplane.rs");
    assert!(dp.contains("queue_push") && dp.contains("/v1/agent/authorize"),
            "keyed M2 must push authorize over the agent bus, not wait for desired poll");
    assert!(makefile.contains("agent_bus.c") && build_pkg.contains("agent_bus.c") &&
            makefile.contains("agent_bus.pb.c") && makefile.contains("pb_encode.c") &&
            build_pkg.contains("agent_bus.pb.c") && build_pkg.contains("pb_encode.c"),
            "agent_bus.c and nanopb codec must be linked into the agent");
    let harness = include_str!("../../ap/agent/tests/agent_bus_e2e.c");
    let e2e = include_str!("../src/agent_bus_tests.rs");
    assert!(harness.contains("--storm") && harness.contains("/v1/agent/eap") &&
            harness.contains("agent_bus_request") &&
            e2e.contains("/v1/agent/auth") && e2e.contains("/v1/agent/eap"),
            "C agent bus end-to-end harness/tests must cover EAP and SAE auth");
    let unit = include_str!("../../tests/unit.sh");
    assert!(unit.contains("WAVETAIL_AGENT_BUS_HARNESS") &&
            unit.contains("c_agent_bus_e2e_eap_storm_768_full_reauths"),
            "unit.sh must build/run the C agent bus end-to-end tests");
    let ctl_tmpl = include_str!("../../ansible/roles/wavetail/templates/controller.toml.j2");
    let ap_tmpl = include_str!("../../ansible/roles/ap/templates/agent.conf.j2");
    assert!(ctl_tmpl.contains("bus_listen = \"[::]:7446\""),
            "controller must listen on the agent bus port");
    assert!(ap_tmpl.contains("bus_port = 7446"),
            "AP agent config must point at the controller agent bus port");
}

#[test]
fn controller_deploys_restart_serially_with_a_gap() {
    let site = include_str!("../../ansible/site.yml");
    let ctrl_end = site.find("- name: AP configuration").unwrap_or(site.len());
    let ctrl_play = &site[..ctrl_end];
    assert!(ctrl_play.contains("hosts: controllers") &&
            ctrl_play.contains("serial: 1") &&
            ctrl_play.contains("any_errors_fatal: true"),
            "controller play must deploy one controller at a time");
    let handlers = include_str!("../../ansible/roles/wavetail/handlers/main.yml");
    let start = handlers.find("- name: Restart wavetail-controller").expect("controller restart handler");
    let end = handlers[start + 1..]
        .find("\n- name:")
        .map_or(handlers.len(), |o| start + 1 + o);
    let body = &handlers[start..end];
    assert!(body.contains("throttle: 1"),
            "controller restart handler must serialize across hosts");
    assert!(body.contains("systemctl restart wavetail-controller") &&
            body.contains("sleep 35") &&
            body.contains("groups['controllers'] | length"),
            "controller restarts must wait at least 35 seconds between controllers");
}

#[test]
fn internal_certificates_and_control_urls_default_to_ipv6() {
    let pki = include_str!("../../ansible/roles/pki/tasks/main.yml");
    assert!(pki.contains("wavetail_ip6"), "controller certificate SAN must include IPv6");
    assert!(pki.contains("hostvars[item].wavetail_ip6"),
            "AP certificate SAN must include IPv6");
    assert!(pki.contains("pki_regen_leaf") && pki.contains("/etc/wavetail/pki/aps/"),
            "leaf regeneration must refresh AP certificates with the new SANs");
    let inv = include_str!("../../ansible/inventory.yml.example");
    assert!(inv.contains("wavetail_ip6:"), "inventory example must carry IPv6 endpoints");
    for (name, tmpl) in [
        ("controller.toml.j2", include_str!("../../ansible/roles/wavetail/templates/controller.toml.j2")),
        ("syslog.toml.j2", include_str!("../../ansible/roles/wavetail/templates/syslog.toml.j2")),
        ("ui.toml.j2", include_str!("../../ansible/roles/wavetail/templates/ui.toml.j2")),
        ("agent.conf.j2", include_str!("../../ansible/roles/ap/templates/agent.conf.j2")),
    ] {
        assert!(tmpl.contains("wavetail_ip6 | default("),
                "{name} must prefer IPv6 over IPv4");
        assert!(tmpl.contains("':' in "), "{name} must bracket IPv6 URLs");
    }
}

#[test]
fn ath12k_uses_hw_crypto_with_per_bss_override_and_ghash_ce() {
    let ap = include_str!("../../ansible/roles/ap/tasks/main.yml");
    assert!(ap.contains("crypto_mode=0"),
            "ath12k must boot with hardware WLAN crypto; raw BSSes opt out per-BSS");
    assert!(ap.contains("cfr_enable_bmap=7"),
            "ath12k must enable CFR for all radio chipsets so bearing capture works");
    assert!(ap.contains("90-crypto-ghash-ce") && ap.contains("ghash-ce.ko"),
            "ARMv8 GHASH CE must be loaded for IPsec ESP GCM");
    let patch = include_str!("../../ap/ath12k/0004-wavetail-perbss-crypto.patch");
    assert!(patch.contains("arg->hw_crypto_disabled = ath12k_wavetail_bssid_is_raw(arvif->bssid)") &&
            patch.contains("arg.hw_crypto_disabled = ath12k_wavetail_bssid_is_raw(arvif->bssid)"),
            "raw split-MAC BSSes must disable hardware crypto per BSS");
    assert!(patch.contains("set_bit(ATH12K_GROUP_FLAG_RAW_MODE, &ag->flags)"),
            "hardware crypto mode must keep RAW_MODE set for wavetail raw split-MAC");
}

#[test]
fn ath12k_bearing_capture_probes_pdevs_and_requests_phase() {
    let src = include_str!("../../ap/agent/src/bearing_capture.c");
    assert!(src.contains("capture_ath12k_cfr_pdev"),
            "ath12k CFR capture must probe per-pdev");
    assert!(src.contains("while (out->count == 0 && (pe = readdir(pd)) != NULL)"),
            "ath12k CFR capture must iterate the wiphy pdevs to find the owning radio");
    assert!(src.contains("BEARING_CAPTURE_MAX_OBS"),
            "CFR/CSI capture must collect a bounded multi-capture batch");
    assert!(src.contains("BEARING_CFR_STATION_ARM \"1 0 0 1\\n\""),
            "ath12k CFR capture must use NULL frame with phase (method 1)");
}

#[test]
fn agent_client_poll_is_a_30s_full_sweep_not_a_500ms_auth_timer() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    let poll_start = agent.find("static void poll_clients(void)").expect("poll_clients");
    let poll_rest = &agent[poll_start..];
    let poll_end = poll_rest.find("static void client_poll_tick").expect("client_poll_tick");
    let poll_body = &poll_rest[..poll_end];
    assert!(poll_body.contains("for (int i = 0; i < g_iface_count; i++)"),
            "client poll must sweep every hostapd BSS in one cycle");
    assert!(!poll_body.contains("poll_sched_next"),
            "client poll must not be driven by the 500ms policy tick");
    let tick_rest = &poll_rest[poll_end..];
    let tick_end = tick_rest.find("static void policy_tick").expect("policy_tick");
    let client_tick = &tick_rest[..tick_end];
    assert!(client_tick.contains("uloop_timeout_set(timer, 30000)"),
            "client poll must run every 30 seconds");
}

#[test]
fn agent_poll_copies_ubus_message_strings_before_nested_invoke() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    let clients_start = agent.find("static void clients_cb(").expect("clients_cb");
    let clients_rest = &agent[clients_start..];
    let clients_end = clients_rest.find("\n}\n").expect("clients_cb end");
    let clients = &clients_rest[..clients_end];
    let collect = clients.find("blobmsg_for_each_attr(cattr, tb[CL_CLIENTS], rem)")
        .expect("clients_cb collect pass");
    let post_call = clients.find("post_assoc(cc->iface, pc->mac, pc->authorized")
        .expect("clients_cb post_assoc call");
    assert!(collect < post_call, "clients_cb must collect msg fields before nested ubus calls");
    for marker in [
        "struct polled_client {",
        "char mac[18];",
        "bool authorized;",
        "bool has_signal;",
        "int32_t signal;",
        "bool rrm;",
        "copy_str(pc->mac, sizeof(pc->mac), mac_attr);",
        "pc->authorized =",
        "pc->has_signal =",
        "pc->signal =",
        "pc->rrm = client_rrm_capable(c[C_RRM]);",
    ] {
        let pos = clients.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
        assert!(pos < post_call,
                "clients_cb must copy/extract {marker} before post_assoc nested ubus calls");
    }
    assert!(!clients[post_call..].contains("blobmsg_for_each_attr") &&
            !clients[post_call..].contains("tb[CL_CLIENTS]"),
            "clients_cb must not touch the ubus message after post_assoc nested ubus calls");
    assert!(!clients.contains("post_assoc(cc->iface, mac_attr"),
            "clients_cb must not pass a pointer into the ubus message to post_assoc");

    let post_start = agent.rfind("static void post_assoc(").expect("post_assoc definition");
    let post_rest = &agent[post_start..];
    let post_end = post_rest.find("\n}\n").expect("post_assoc end");
    let post = &post_rest[..post_end];
    let nested = post.find("sta_key_info(ifname, mac").expect("post_assoc sta_key_info");
    for marker in [
        "char ifname_buf[IFNAMSIZ];",
        "char mac_buf[18];",
        "copy_str(ifname_buf, sizeof(ifname_buf), ifname);",
        "copy_str(mac_buf, sizeof(mac_buf), mac);",
        "ifname = ifname_buf;",
        "mac = mac_buf;",
    ] {
        let pos = post.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
        assert!(pos < nested,
                "post_assoc must copy {marker} before nested ubus calls");
    }
}

#[test]
fn agent_bus_requests_use_worker_tasks_not_threads_runtimes_or_forks() {
    let bus = include_str!("agent_bus.rs");
    assert!(!bus.contains("spawn_blocking"),
            "agent bus requests must run on Tokio workers, not blocking-pool threads");
    assert!(!bus.contains("thread_local!"),
            "agent bus must not create a runtime per worker thread");
    assert!(!bus.contains("new_current_thread"),
            "agent bus must not create per-request runtimes");
    assert!(!bus.contains("Command::new") && !bus.contains("fork("),
            "agent bus must not fork/spawn a process per request");
    assert!(bus.contains("tokio::spawn(async move {\n                    let out = crate::api::route("),
            "agent bus must spawn async request tasks on the worker runtime");
    assert!(!bus.contains("block_in_place"),
            "agent bus must not park Tokio workers on blocking EAP exchanges");
}

#[test]
fn controller_threads_and_eap_relay_are_bounded_async_workers() {
    let main = include_str!("bin/wavetail-controller.rs");
    assert!(main.contains("const MAX_BLOCKING_THREADS: usize = 3"),
            "controller blocking pool must be bounded below 4 threads");
    assert!(main.contains(".max_blocking_threads(MAX_BLOCKING_THREADS)"),
            "controller runtime must apply the blocking thread bound");
    assert!(!main.contains("#[tokio::main]"),
            "controller main must build the bounded runtime explicitly");
    assert!(main.contains("capture_runtime_handle()"),
            "controller main must capture the runtime handle before dataplane threads start");
    let relay = include_str!("eap_relay.rs");
    assert!(relay.contains("tokio::net::UdpSocket::bind"),
            "EAP relay upstream sockets must be async Tokio sockets");
    assert!(relay.contains("tokio::time::timeout(remaining, sock.recv"),
            "EAP relay exchange must await with an async timeout");
    assert!(!relay.contains("eap-exchange"),
            "EAP relay must not spawn a thread per client exchange");
    assert!(!relay.contains("eap-acct"),
            "accounting sweep must run as an async task, not a dedicated thread");
    assert!(relay.contains("handle.spawn(async move {") &&
            relay.contains("let out = handle_eap_response_inner("),
            "dataplane EAP dispatch must spawn async tasks on the runtime");
    let ansible = include_str!("../../ansible/roles/wavetail/tasks/main.yml");
    assert!(ansible.contains("LimitNOFILE=65536"),
            "controller service must allow 1024-client EAP sessions and sockets");
}

#[test]
fn eap_reactor_fuses_exchange_completion() {
    let relay = include_str!("eap_relay.rs");
    for marker in [
        "struct FusedEapJob",
        "struct FusedEapPending",
        "fn enqueue_fused_eap",
        "fn prepare_fused_eap_job",
        "fn finish_fused_eap",
        "eap_queue: Mutex<Vec<FusedEapJob>>",
        "completed_fused: Vec<(usize, FusedEapPending, Result<Vec<u8>, String>)>",
        "Two-phase completion",
    ] {
        assert!(relay.contains(marker), "fused EAP reactor marker missing: {marker}");
    }
    let submit_async = relay
        .find("pub fn submit_async(")
        .expect("submit_async definition");
    let submit_body = &relay[submit_async..];
    let submit_end = submit_body.find("\npub fn submit_blocking").unwrap_or(submit_body.len());
    assert!(submit_body[..submit_end].contains("enqueue_fused_eap"),
            "dataplane submit_async must enqueue fused reactor jobs");
    assert!(relay.contains("fused_owned_submit_completes_on_reactor_and_returns_frames"),
            "fused reactor completion path needs a test");
}

#[test]
fn peer_sync_uses_prost_multiconn_and_typed_updates() {
    let transport = include_str!("transport.rs");
    let peer = include_str!("peer.rs");
    let peer_proto = include_str!("../../proto/peer.proto");
    let peer_pb = include_str!("peer_pb.rs");
    for marker in [
        "pub(crate) const PEER_CONNS: usize = 4;",
        "write_frame_proto",
        "read_frame_detect",
        "drain_pending_typed",
        "flush_pending_updates",
        "peer_proto_tx_frames",
        "legacy_json_peer_frame_is_read_and_new_hello_keeps_compat_fields",
    ] {
        assert!(transport.contains(marker), "prost multi-connection peer transport marker missing: {marker}");
    }
    for marker in [
        "message_to_proto",
        "message_from_proto",
        "message_to_legacy_json",
        "message_from_legacy_json",
        "apply_remote_typed",
        "snapshot_typed",
        "proto_round_trip_all_typed_values",
    ] {
        assert!(peer.contains(marker), "typed prost peer sync marker missing: {marker}");
    }
    assert!(peer_proto.contains("message PeerMessage") &&
            peer_proto.contains("message PeerStateValue") &&
            peer_proto.contains("message PeerPmkRecord") &&
            peer_proto.contains("oneof kind"),
            "peer protobuf schema must carry typed state values");
    assert!(peer_pb.contains("pub struct PeerMessage") &&
            peer_pb.contains("pub struct PeerStateValue"),
            "generated prost peer codec missing");
    assert!(!transport.contains("let body = serde_json::to_vec(msg)"),
            "peer steady-state wire must not JSON-serialize whole messages");
}

#[test]
fn l2tun_rps_spreads_rx_over_all_online_cpus() {
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("online_cpu_mask()"), "online CPU mask helper missing");
    assert!(script.contains("online_cpu_count()"), "online CPU count helper missing");
    assert!(script.contains("/sys/devices/system/cpu/online"),
            "RPS mask must derive from online CPUs, not a fixed core count");
    assert!(script.contains("1 << cpu"), "RPS mask must include every online CPU");
    assert!(script.contains("[ \"$(online_cpu_count)\" -gt 2 ]"),
            "multi-CPU RPS must not disturb 2-core mt76 CPU0/CPU1 steering");
    assert!(script.contains("set_rps_all()"), "multi-CPU RPS helper missing");
    assert!(script.contains("queues/rx-*/rps_cpus"),
            "RPS helper must cover every RX queue on the device");
    assert!(script.contains("set_rps_all eth0"),
            "underlay RX must be steered across CPUs");
    assert!(script.matches("set_rps_all \"l2tun${vid}\"").count() >= 2,
            "decapsulated VXLAN/GRE tunnel RX must be steered across CPUs");
    assert!(script.matches("set_rps_all \"$dev\"").count() >= 2,
            "fallback VXLAN/GRE tunnel RX must be steered across CPUs");
}

#[test]
fn ath12k_dp_irqs_spread_over_online_cpus() {
    let script = include_str!("../../ap/tunnel-setup.sh");
    assert!(script.contains("spread_wlan_irqs()"), "ath12k DP IRQ spreading helper missing");
    assert!(script.contains("pci[0-9]+_wlan_dp_"),
            "ath12k DP MSI vector discovery missing");
    assert!(script.contains("/proc/irq/$irq/smp_affinity_list"),
            "ath12k DP IRQ affinity write missing");
    assert!(script.contains("set -- $cpus"), "online CPU list for IRQ spreading missing");
    assert!(script.matches("spread_wlan_irqs").count() >= 3,
            "IRQ spreading must be invoked by tunnel reconciliation");
    assert!(script.contains("set_rps_all \"$1\""),
            "BSS/capture RPS must spread over all online CPUs on >2-core APs");
}

#[test]
fn mt76_wavetail_patch_hunk_counts_match_content() {
    for (name, patch) in [
        ("999-wavetail-nokey.patch", include_str!("../../ap/mt76/999-wavetail-nokey.patch")),
        ("1000-wavetail-mt7915-csi.patch", include_str!("../../ap/mt76/1000-wavetail-mt7915-csi.patch")),
    ] {
        let lines: Vec<&str> = patch.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            if !line.starts_with("@@ -") {
                i += 1;
                continue;
            }
            let header = line;
            let rest = &header[4..];
            let (old_part, rest) = rest.split_once(" +").expect("hunk header old/new");
            let (new_part, _) = rest.split_once(" @@").expect("hunk header tail");
            let (_, old_count) = old_part.split_once(',').expect("old count");
            let (_, new_count) = new_part.split_once(',').expect("new count");
            let expect_old: usize = old_count.parse().expect("old count number");
            let expect_new: usize = new_count.parse().expect("new count number");
            let mut got_old = 0usize;
            let mut got_new = 0usize;
            i += 1;
            while i < lines.len()
                && !lines[i].starts_with("@@ -")
                && !lines[i].starts_with("--- ")
            {
                match lines[i].as_bytes().first().copied() {
                    Some(b' ') => { got_old += 1; got_new += 1; }
                    Some(b'-') => got_old += 1,
                    Some(b'+') => got_new += 1,
                    Some(b'\\') => {}
                    _ => break,
                }
                i += 1;
            }
            assert_eq!(got_old, expect_old,
                "{name}: hunk {header} old line count mismatch");
            assert_eq!(got_new, expect_new,
                "{name}: hunk {header} new line count mismatch");
        }
    }
}

#[test]
fn mt76_csi_patch_and_agent_sequence_are_present() {
    let patch = include_str!("../../ap/mt76/1000-wavetail-mt7915-csi.patch");
    for marker in [
        "MCU_EXT_EVENT_CSI_REPORT = 0xc2",
        "MCU_EXT_CMD_CSI_CTRL = 0xc2",
        "mt7915_mcu_set_csi",
        "mt7915_mcu_report_csi",
        "cmd == MCU_EXT_CMD(CSI_CTRL)",
        "mt7915_vendor_csi_ctrl",
        "mt7915_vendor_csi_ctrl_dump",
        "if (idx < ETH_ALEN)",
        "if (nla_len(cur) < 1)",
        "GFP_ATOMIC",
        "MTK_VENDOR_ATTR_CSI_CTRL_DUMP_NUM",
        "err = 1;",
    ] {
        assert!(patch.contains(marker), "mt76 CSI patch missing: {marker}");
    }
    let cfr = include_str!("../../ap/agent/src/cfr_obs.h");
    assert!(cfr.contains("if (len < sizeof(h) + 4u)"),
        "CFR parser must reject records shorter than header+end magic");
    let agent = include_str!("../../ap/agent/src/bearing_capture.c");
    let header = include_str!("../../ap/agent/src/bearing_capture.h");
    assert!(header.contains("BEARING_FRAME_TYPE_QOS_DATA 34u"),
        "QoS Data frame-type filter value missing");
    for marker in [
        "MT76_CSI_CFG_STA_FILTER",
        "MT76_CSI_CFG_FRAME_TYPE",
        "MT76_CSI_CFG_OUTPUT_EVENT",
        "mt76_collect_pairs",
        "Remove any connac3 station filters",
        "MT76_CSI_MAX_TARGET_RECS",
        "ctx->target_counts",
    ] {
        assert!(agent.contains(marker), "agent mt76 CSI capture missing: {marker}");
    }
    let connac2 = agent.find("if (!layout.connac3)").expect("connac2 CSI setup");
    let frame = agent.find("MT76_CSI_CFG_FRAME_TYPE, 0,").expect("frame-type setup");
    let event = agent.find("MT76_CSI_CFG_OUTPUT_EVENT, 1, 0,").expect("event output setup");
    let start = agent.find("&layout, 1, 0, 0, 0,").expect("CSI start");
    let sta_filter = agent.find("MT76_CSI_CFG_STA_FILTER, 1, 1,").expect("connac3 station filter");
    assert!(connac2 < frame && frame < event && event < start,
        "agent must configure frame-type filter and event output before starting CSI");
    assert!(start < sta_filter,
        "connac2 must not program a station MAC filter before starting CSI");
}

#[test]
fn active_ap_sounding_is_wired() {
    let proto = include_str!("../../proto/agent_bus.proto");
    for marker in [
        "message DesiredSounding",
        "repeated DesiredSounding sounding = 23",
    ] {
        assert!(proto.contains(marker), "sounding proto missing: {marker}");
    }
    let options = include_str!("../../proto/agent_bus.options");
    assert!(options.contains("wavetail.DesiredState.sounding max_count:16"));
    let api = include_str!("../../controller/src/api.rs");
    for marker in [
        "crate::sounding::ap_sounding_links",
        "\"sounding\": sounding",
        "crate::agent_bus_pb::DesiredSounding",
    ] {
        assert!(api.contains(marker), "controller sounding wiring missing: {marker}");
    }
    let ui = include_str!("../../controller/src/ui.rs");
    assert!(ui.contains("crate::sounding::verify_representative_bssids"),
        "floor verify must target the active-sounding BSSID");
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "#include \"sounding.h\"",
        "sounding_apply(root)",
        "sounding_init()",
        "m->sounding_count",
        "!strcmp(key, \"sounding\")",
        "macs, nmacs, BEARING_FRAME_TYPE_QOS_DATA)",
    ] {
        assert!(agent.contains(marker), "agent sounding wiring missing: {marker}");
    }
    assert!(!agent.contains("multi_band ? BEARING_FRAME_TYPE_BEACON"),
        "wildcard verify must capture QoS Data sounding frames");
    let sounding = include_str!("../../ap/agent/src/sounding.c");
    for marker in [
        "SOUNDING_PROBE_ETHERTYPE",
        "sounding_build_wpa_config",
        "sounding_build_probe_frame",
        "wpa_supplicant",
        "SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK",
        "PACKET_IGNORE_OUTGOING",
        "sounding_apply",
        "sounding_is_sta_mac",
    ] {
        assert!(sounding.contains(marker), "agent sounding implementation missing: {marker}");
    }
    assert!(include_str!("../../ap/build-package.sh").contains("sounding.c"));
    assert!(include_str!("../../ap/agent/Makefile").contains("sounding.c"));
}

#[test]
fn agent_background_csi_sweep_and_whitelist_are_wired() {
    let agent = include_str!("../../ap/agent/src/agent.c");
    for marker in [
        "bearing_bg_tick",
        "bearing_capture_background_request",
        "bearing_capture_busy",
        "st->weak = g_cfg.all_clients",
        "locate_after = now + 30",
        "uloop_timeout_set(&bearing_bg_timer, 1000)",
    ] {
        assert!(agent.contains(marker), "agent weak/background CSI marker missing: {marker}");
    }
    let capture = include_str!("../../ap/agent/src/bearing_capture.c");
    for marker in [
        "BEARING_BG_TIMEOUT_MS 400",
        "BEARING_IDLE_COOLDOWN_MS 30000",
        "BEARING_BG_MAX_CLIENTS 8",
        "capture_mt76_csi_multi",
        "bg_seen_recent",
        "idle_sweep",
        "bearing_capture_background_request",
    ] {
        assert!(capture.contains(marker), "background CSI capture marker missing: {marker}");
    }
}
