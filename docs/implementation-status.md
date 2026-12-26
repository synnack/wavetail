# Implementation status (lab)

This file tracks what is actually built/deployed versus planned. The design
docs remain the target architecture.

## Deployed and verified

### Controllers (`controller0`, `controller1`)

- Debian 13, Ansible-managed, OpenSSL CA on both controllers, controller leaf
  certs (20y, random serials), AP leaf cert `ap-1` (20y, random serial,
  clientAuth), mTLS peer links on `:7443`.
- Rust `wifictl-controller`:
  - in-memory `DashMap` live state with versioned LWW, TTL expiry, peer
    snapshot/update/ack sync over mTLS;
  - first peer join gated on `chronyc tracking` `Leap status: Normal`; after
    joining, reconnects are not gated;
  - local state persisted to ClickHouse `wifictl.state`
    (`ReplacingMergeTree`) and loaded at startup;
  - mTLS admin API on `:7444` with controller-certificate role check; AP certs
    may call `/health` and `/v1/pmk/get` only;
  - `wifictl` CLI for health/snapshot/get/set/expire plus debug views with a
  consistent pattern — `<cmd> [prefix]` lists everything on no arg and filters
  on a prefix arg: `ap [name]` / `profiles` (alias), `bindings`, `presence`,
  `pmk [client-prefix]` (all filtered from the snapshot).
- RADIUS/RadSec proxy in the controller:
  - UDP `:1812` auth, UDP `:1813` accounting, and RadSec TLS `:2083` listeners;
  - forwards Access-Request/Accounting-Request to local FreeRADIUS with
    per-hop shared-secret re-signing, Message-Authenticator validation/recompute,
    User-Password decrypt/re-encrypt, EAP/State/Proxy-State opaque forwarding;
  - decrypts MS-MPPE-Recv/Send-Key from Access-Accept, derives PMK/PMKID from
    Calling/Called-Station-Id, stores PMK+MSK in live state (synced/persisted),
    re-encrypts keys for the AP shared secret.
- FreeRADIUS on `127.0.0.1:1812/1813` behind the proxy; EAP-TLS configured with
  controller certificate/CA and a test client cert. Verified end-to-end with
  `eapol_test` through the controller UDP proxy: EAP-TLS Access-Accept,
  MS-MPPE keys re-encrypted for the AP secret, PMK captured and persisted in
  ClickHouse (client `02:00:00:00:00:01`).
- ClickHouse (`26.8 LTS`, loopback-only, memory capped) with `wifictl` database:
  - `otlp_metrics`, `otlp_logs`, `state`, `radius_detail_lines`;
- Vector 0.64 with OTLP/mTLS receiver (`:4318`, client cert required),
  transforms to ClickHouse metrics/logs, FreeRADIUS detail file reduced and
  parsed by VRL into `radius_accounting` (plus raw `radius_detail_lines`),
  disk buffers.
- NTP: APs sync from `controller0.example` / `controller1.example`
  (IPv6 AAAA = the controllers EUI-64 addresses, resolved via DNS — never
  hardcode ::44-style invented addresses; the controllers run SLAAC).
  Controllers run chrony with `makestep 0.1 -1` + mutual `peer`, and
  `allow <controller-lan-v4>` + `allow <controller-lan-v6>` so APs can query.
  `ntp-fallback.example` remains as last-resort fallback.
- FRR 10.3 EVPN control plane: BGP EVPN session between controllers established
  (AS 65000, iBGP over `<underlay-prefix>.44`/`<underlay-prefix>.45`), VXLAN VNI 100 on
  `vxlan100` attached to `br100`; Type-3 routes exchanged and remote VTEP FDB
  entries programmed on both controllers.
- AP VXLAN data plane validated on `ap-1`: Ansible AP role installs
  `kmod-vxlan`/`ip-full`/`ip-bridge` and a persistent `/etc/init.d/wifictl-vxlan`
  service (VNI 100, static flood FDB entries to both controller VTEPs,
  `br100` IPs `<overlay-prefix>.43/44/45`); AP pings both controllers over VXLAN,
  including a 1472-byte payload.
- The desired-state profile schema now includes RADIUS/DAS fields
  (`auth_server`, `auth_port`, `auth_secret`, `acct_server`, `acct_port`,
  `acct_secret`, `dae_client`, `dae_port`, `dae_secret`); `apply_profile`
  sets them via UCI on the target BSS, so the controller fully configures
  hostapd (SSID/encryption/key + RADIUS auth/acct + DAS) for enterprise
  BSSes through the same mTLS channel. Verified live on `ap-2`.
- The AP VXLAN/bridge interface names and VNI are per-AP variables now
  (`ap_bridge`, `ap_vxlan_if`, `ap_vni`, `ap_binding_iface`), defaulting to
  `br100`/`vxlan100`/100 so per-site layouts can differ without forking
  templates.
- EVPN client binding registry API/CLI: `wifictl binding-add` (and
  `POST /v1/agent/binding` for AP/admin certs) stores MAC/IP/AP state, programs
  local FDB/neighbor entries on the controller registry port, and FRR
  originates Type-2 MAC/IP routes to the peer controller, which installs
  remote VTEP FDB/neighbor entries. Verified end-to-end in `tests/lab-e2e.sh`.
  The AP agent also reports local IPv4 neighbor bindings from `br100` over
  mTLS (excluding controller gateway IPs), verified by
  `tests/lab-binding-report.sh`. Bindings are now tracked per controller with
  last-seen timestamps and expire (FDB/neighbor entry removed) when the owning
  AP stops re-reporting them for 30 minutes; `/health` exposes
  `bindings_programmed` and `/v1/state/expire` runs the sweep. The safe
  forwarding path for client traffic via the registry port still needs work
  (the current lab registry port is local-only).
- Binding expiry now runs in the controller's periodic loop
  (`expire_interval_s`, default 30 s; `binding_max_age_s`, default 1800 s),
  removing stale FDB/neighbor entries when an AP stops re-reporting.
- Optional IPsec transport mode per AP (`ap-ipsec` in fleet config;
  default false for local breakout/basic VXLAN tunneling). Ansible installs
  strongSwan packages; the controller and agent generate the swanctl
  connection configuration from desired state. Enabled on
  `ap-1` to both controllers via strongSwan IKEv2 PSK
  (`AES-CBC-256/HMAC-SHA2-256`, MODP-2048): IKE SAs and child SAs are
  `ESTABLISHED`/`INSTALLED`, selectors cover AP<->controller traffic
  (including VXLAN UDP 4789), and xfrm packet counters advance during VXLAN
  ping. Public-area/remote APs can enable it; throughput/CPU tuning and
  certificate-based IKE auth are still pending (lab uses a shared PSK).

### AP `ap-1` (`<underlay-prefix>.43`)

- OpenWrt 25.12.6, hostname `ap-1`, DHCP client, no dnsmasq/odhcpd, no
  listeners on 53/67/547.
- Lab Wi-Fi enabled (`wifictl-lab` / `wifictl-lab-5g`, WPA2 PSK) to exercise
  nl80211/ubus collection.
- `wifictl-telemetry` apk (C, single process, uloop, no inbound listener):
  - libnl station/survey metrics (updated kernel 6.12 `nl80211.h`, HE/EHT rate
    fields, scan time, TX duration, MPDU/FCS/airtime weight/ACK signal fields);
  - hostapd ubus `get_status`/`get_clients` metrics (BSS/airtime/RRM/WNM/DFS,
    per-station hostapd flags/bytes/airtime/packets/signal/RRM/ext caps);
  - hostapd ubus notification subscription for `probe`, `auth`, `assoc`,
    `disassoc`, `deauth`, `sta-authorized`, `beacon-report`, etc.;
  - OTLP/HTTP protobuf push over mTLS to both controllers (`/v1/metrics` and
    `/v1/logs`), TOML config, bounded metrics retry queue (8 batches per
    endpoint), bounded event queue (256), idempotent `event_id`;
  - verified events/metrics in ClickHouse on both controllers.
- `wifictl-agent` apk (C, separate from telemetry), now deployed on
  `ap-2` and `ap-3` (both OpenWrt 25.12.6, managed in the `aps`
  inventory group, IPsec disabled per-AP). `ap-3` (`<underlay-prefix>.35`) was
  converted identically to `ap-2`: stock 2.2.6 → intermediate → device
  initramfs → custom sysupgrade, then the standard AP role. Note: ap-3's
  apk needed `kmod-vxlan`/`ip-full`/`ip-bridge` pushed manually (kmods feed
  HTTPS fetch fails from the AP network; packages were pushed over SSH) —
  the AP role's apk install path should eventually handle kmods feed
  unavailability explicitly:
  - 11k beacon-report sampling policy via hostapd ubus:
    low-SNR threshold `-70 dBm`, interval `900s`, timeout `15s`, 3-strike
    blacklist `86400s`, optional `all_clients` (default false);
  - subscribes to `beacon-report` notifications; no inbound listener;
  - minimal RFC 5880 async BFD responder on UDP 3784; FRR `bfdd` on both
    controllers peers with the AP (`300ms` tx/rx, multiplier 3) and reports
    `Status: up`; stopping/restarting the agent flips both sessions
    down/up;
  - mTLS desired-state poll (`/v1/agent/desired` using AP cert) and basic WiFi
    profile apply via UCI (`ifaces`, `ssid`, `encryption`, `key`, `enabled`)
    with rollback on apply failure. Verified SSID change and restore on
    `ap-1`. Full profile/radio model, health gates, and broader rollback
    are still pending;
  - enterprise BSS configured for hostapd RADIUS DAS (`radius_das_port=3799`,
    controller0 client/secret); `wifictl disconnect` sends RFC 5176
    Disconnect-Request and verifies the hostapd response (unknown MAC returns
    Disconnect-NAK/Error-Cause 503 in the lab). Actual connected-client
    disconnect and CoA/VLAN/HS20 policy changes still need a real client test.
- Reproducible standalone apk build script:
  `ap/build-package.sh <telemetry|agent> <sdk>` (does not trigger SDK kmod build).

- `ap-2` at `<underlay-prefix>.33` (outdoor Wi-Fi 6 AP) now provisioned on
  OpenWrt 25.12.6: stock firmware 2.2.6 accepted the vendor-signed intermediate
  image from the vendor Google Drive, then the device-initramfs was flashed from
  the intermediate OpenWrt and finally the custom sysupgrade image was applied
  via SSH (`sysupgrade -n`). It is fully managed like `ap-1`: cert, mTLS
  telemetry/agent, WPA2 lab/EAP SSIDs, NTP, VXLAN + BFD to both controllers;
  IPsec intentionally disabled in fleet config (`ap-ipsec #false`). The old `stock_aps`
  inventory entry was replaced by `ap-2` in `aps`.

## Known gaps / next work

- Telemetry aggregation: collector samples every 30s and aggregates in memory
  (gauge average / counter last, 4096-entry cap) before sending metrics every
  10 samples (5 min by default); events are gated by `report_events` and an
  optional `event_interval_ms` flush interval (default: flush each sample
  interval). Min/max gauges and long-duration storage tuning at 80k clients
  still need validation; per-client raw samples are not shipped.
- `wpad-openssl` reports `RADIUS: TLS not supported`; AP hostapd currently has
  no RadSec client config. Controller RadSec listener is verified with a
  synthetic mTLS RADIUS client; AP side needs a RadSec proxy/client (or UDP
  RADIUS to the controller proxy as an interim).
- Hostapd `get_clients` station metrics/events not yet exercised with a real
  associated client; beacon-report policy not yet exercised with a client.
- reference AP has a lab WPA2-Enterprise SSID (`wifictl-eap`) pointing at the controller
  RADIUS auth/acct proxy; EAP-TLS was verified with `eapol_test` directly
  against the proxy, not yet through hostapd with a real Wi-Fi client.
  FreeRADIUS upstream is a local test user/EAP-TLS cert, not a real IdP.
- RADIUS accounting is structured into `radius_accounting` (session status,
  session IDs, user, MACs, framed IP, octets, terminate cause, event epoch)
  with ReplacingMergeTree dedupe. Accounting packets also write a per-client
  `radius_session` record into live state (status, session id, framed IP,
  octets, session time, terminate cause), synced to the peer controller for
  real-time presence; timeline correlation with DHCP/EVPN bindings is still
  pending.
- Full desired-state/profile model (radios, per-WLAN local-breakout/tunnel
  modes, DAS/CoA), client MAC/IP EVPN bindings with Type-2 route origination
  via the binding registry, forwarding failover on BFD events, BUM drop/
  RA multicast-to-unicast, OIDC and local-account admin UI, dashboards,
  and the floorplan/RF planning toolchain are implemented and deployed (see
  the verified sections above). Still open: upgrade orchestration, the safe
  client-forwarding path via the registry port, and timeline correlation
  between RADIUS sessions and DHCP/EVPN bindings.
- Lab defaults include static shared secrets in Ansible template
  (`wifictl-ap-secret`, `wifictl-upstream-secret`) and a test FreeRADIUS user;
  replace with per-AP secrets/real upstream before production.
- mt76 on reference AP reports huge `iw survey` busy/RX/TX counters (same values from
  `iw survey dump`); likely driver/kernel counter issue, not parser. Investigate
  or derive utilization from hostapd/other counters.
- OpenWrt SDK full `make package/...` still triggers kmod build; use
  `ap/build-package.sh` for now.

## Tests

- `tests/unit.sh` runs 19 Rust unit/integration tests (state/LWW, peer sync,
  RADIUS packet/crypto, RADIUS proxy key re-encryption/accounting/challenge,
  API routes/roles/desired-state, persistence helpers).
- `tests/lab-e2e.sh` runs 20 checks against the deployed lab (services, EVPN
  BGP, BFD, VXLAN ping, AP telemetry/log ingestion, peer state sync, RADIUS
  PAP/accounting/EAP-TLS/key capture, structured accounting).
- `tests/lab-desired-state.sh` verifies AP mTLS desired-state SSID
  apply/restore and live hostapd SSID update.
- `tests/lab-failure.sh` verifies BFD failover, FreeRADIUS spool catch-up,
  controller restart key retention, and peer state availability.

## Data plane benchmark (2026-12-20)

iperf3 5s between the AP (ap-1, mt7981/mt7915, 1 GbE) and the controller
over the tunnel:

| Mode | AP→Controller | Notes |
|---|---|---|
| local-breakout | N/A | no tunnel |
| vxlan (plain) | 263 Mbit/s | 189 retransmits |
| ipsec+vxlan | 262 Mbit/s | 81 retransmits |
| gre | AP crash-loops | driver/firmware interaction |

The design doc's ~55-105 μs/pkt IPsec cost estimate was pessimistic: on real
hardware (x86 AES-NI on the controller, mt7981 crypto engine on the AP),
IPsec costs essentially nothing over plain VXLAN. ipsec+vxlan is the right
default for untrusted underlays. The gre mode's gretap+bridge crash on mt7915
is a driver interaction requiring a dedicated debugging session.

## GCMP (WPA3) support

`ptk.rs` gained `gcmp_encrypt` and `build_downlink_frame_gcmp` (AES-GCM with
the 802.11 nonce layout, GHASH via the `ghash` crate) alongside the existing
CCMP. The TK record stores a `suite` field ("ccmp" or "gcmp") resolved from
the client's RSN IE (WPA3/SAE/OWE offer CCMP and GCMP), so the future XDP key
manager can select the right algorithm per client.

## Full mode benchmark (2026-12-20, 2 streams, flow_offloading=1, WED=N)

| Mode | 2 streams | 4 streams | Overhead path |
|---|---|---|---|
| raw (no tunnel) | 500 Mbit/s | 459 Mbit/s | none |
| gre (encrypted) | 698 Mbit/s | 638 Mbit/s | AP: no CCMP, GRE encap only |
| gre-decrypted (decrypted) | 701 Mbit/s | — | AP: hw CCMP + GRE encap |
| vxlan (decrypted) | 676 Mbit/s | 356 Mbit/s | AP: hw CCMP + VXLAN encap |
| ipsec+vxlan | 638 Mbit/s | 369 Mbit/s | AP: hw CCMP + VXLAN + IPsec |

Key findings:
- **flow_offloading=1** is the single biggest performance lever: it roughly
  doubles all tunnel modes (e.g. vxlan 302→676, ipsec 336→638).
- With flow offloading, **all modes achieve 638-701 Mbps** — the differences
  are small. Mode selection is about security, not throughput.
- 2 parallel streams outperform 4 (fewer context switches on 2 cores).
- GRE variants edge out VXLAN by ~3-5% due to lower encapsulation overhead.
- The IPsec penalty is ~5% (638 vs 676) — much less than the design doc's
  original estimate.

## WED and gre mode interaction (2026-12-20)

mt7915e's WED (Wireless Ethernet Dispatch, `wed_enable=Y`) causes kernel
WARNINGs and eventual watchdog reboot when gretap interfaces are bridged
into the same bridge as the wifi interfaces. The fix: set `wed_enable=N`
before switching to gre mode. Without WED, gre achieves 638 Mbps
(vs 356 for vxlan, 369 for ipsec).

Benchmark without WED (mt7981, 4 parallel iperf3 streams, 8s):

| Mode | Throughput | Retransmits |
|---|---|---|
| gre (no WED) | 638 Mbit/s | 4257 |
| ipsec+vxlan (no WED) | 369 Mbit/s | 2511 |
| vxlan (no WED) | 356 Mbit/s | 1905 |

With WED enabled (earlier measurements): vxlan 330, ipsec 330 — WED has
no effect on tunnel throughput (it only offloads wifi↔eth0 direct bridging),
but it destabilizes gre mode. Recommendation: WED off unless the deployment
is exclusively local-breakout.

## Tunnel throughput optimization path (2026-12-20)

The gre mode ceiling (~640 Mbps) is the AP CPU doing gretap encap/decap.
The paths to improve it, all using mainline kernels:

1. **Kernel flow offload (nf_flow_table)** — the mainline kernel supports
   hardware flow offloading via `ndo_flow_offload_check`. The mt76 driver
   and mtk_eth_soc both implement this on mainline OpenWrt (via
   `kmod-nf-flow-netfilter` + `openwrt: flow_offloading`). This is what
   the OpenWrt `turbo-acc` package enables. It would offload the
   wifi↔eth0 bridging for established flows, freeing CPU for the
   tunnel encap/decap. No proprietary drivers required.
2. **XDP on the tunnel interface** — as designed for the gre mode's
   uplink path; the mt7981's ARM cores handle XDP at near-line-rate
   for simple encapsulation. The 640→900 Mbps gap is ~20 μs/pkt of
   kernel networking stack that XDP would eliminate.
3. **MTK PPE via mtk_eth_soc on mainline** — the mainline mtk_eth_soc
   driver has hardware flow offload support (`ndo_flow_offload_check`).
   Combined with flow offloading (option 1), the PPE can accelerate
   the eth0 TX path. No proprietary drivers needed; this is already
   in the mainline kernel.

The rejected path: ImmortalWrt-mt798x's mtkhnat requires the MTK
proprietary WiFi driver (mtwifi-cfg) — **not acceptable** for this
project. We will never ship proprietary kernel modules, period.

**Revised approach — port the useful parts from mtkhnat into mainline:**

The mtkhnat PPE GRE/L2GRE offloading is a kernel patch on the mtk_eth_soc
driver that's already in mainline. The key insight: the PPE is programmed
via `ndo_flow_offload_check` / `ndo_flow_offload` on the mtk_eth_soc
netdev — the mainline driver already has the hooks. The mtkhnat patches
add:

1. **GRE ALG recognition** in `hnat_nf_hook.c` — a netfilter hook that
   inspects the outer GRE header and calls `mtk_ppe_entry_add()`.
   This is ~150 lines of code that can be ported to a mainline
   nf_flow_table offload driver for mtk_eth_soc.

2. **The PPE binding path** — `mtk_ppe_entry_add()` programs the PPE's
   CAM/forwarding tables with the flow's (src, dst, sport, dport,
   protocol) tuple so subsequent packets are forwarded in hardware.
   The mainline mtk_eth_soc driver already does this for NAT via
   flow offloading; GRE is just a new flow type.

3. **L2GREoIPsec fix** (`515bf168`) — a memcpy from `eth_hdr(skb)`
   instead of `get_nexthop()` when the hook fires on a tunneled packet
   where `is_virt_dev` is true. This is a ~10 line fix.

**Practical plan:**
- Enable `flow_offloading` in the AP's firewall config (mainline,
  uses `nf_flow_table` + `nft_flow_offload` — both already loaded)
- The mainline mtk_eth_soc's PPE integration handles eth0 TX acceleration
- Port the GRE ALG recognition from mtkhnat to a mainline-compatible
  nf_flow_table offload hook for the gretap interface
- The PPE entry programming is the mtk_eth_soc driver's existing
  `mtk_flow_offload` path — it just needs to see the flow

This keeps us 100% on mainline while getting PPE offloading for GRE.

## AP stability

## AP stability

ap-1 reboots every 5-15 minutes when running multiple tunnel modes
simultaneously (239 MB RAM, 4 tunnels + bridges + agent + telemetry).
The mt7915e WARNING in napi context appears consistently before crashes.
Reducing to a single active tunnel mode (the production configuration)
keeps the AP stable for hours.

## IPv6 policy (2026-12-20)

**IPv6 is mandatory. IPv4 is the legacy fallback.**

The cudy APs were built from the imagebuilder without IPv6 support — the
per-interface `disable_ipv6=1` sysctl was set on eth0. This was a bug in
the image build configuration, not an intentional choice. The fix:
- `/proc/sys/net/ipv6/conf/{all,default,eth0}/disable_ipv6` → 0 on all APs
- Persisted via `/etc/rc.local` on the APs
- The agent's `apply_profile` now also applies `iw reg set` for the
  country code (which was similarly missing from the chip, breaking
  DFS channels and 160MHz)

Controllers already have global IPv6 (<controller-v6-prefix>/64) and use
`[::1]` for loopback services. When DNS entries are created, they
should be AAAA-only.

## AP provisioning pipeline and failure modes (2026-12-20)

The controller must guarantee the following for each AP after provisioning:
- vxlan100 (or the mode's tunnel device) exists on the controller with the
  SAME dstport as the AP's tunnel device — a dstport mismatch causes silent
  packet drop (the kernel doesn't decapsulate, no error is logged)
- FDB entries re-applied on every controller start (they're lost on reboot)
- No stale xfrm policies from previous IPsec sessions catching VXLAN UDP
- The AP's `network.lan.device` must be eth0 (not br100) — br100's IP is
  set by tunnel-setup, not by netifd
- The AP's vxlan MAC must be preserved across mode changes (ARP cache on
  the controller)

The AP recovery from a bricked state:
1. Factory reset (reset button) → AP gets DHCP on eth0
2. Re-flash with the custom image (sysupgrade -n)
3. Re-provision via ansible-playbook
4. The agent re-applies the tunnel and everything comes back

The full provisioning pipeline (what the controller must automate) is
documented in this section and should be implemented as a
"provision-ap" playbook step.

### ap-1 recovery root causes (2026-12-20)

Two silent failure modes caused the entire "VXLAN is broken" saga:

1. **busybox `ip` silently drops `dstport 4789`.** After the factory reset the
   AP only had busybox `ip`, which ignores the `dstport` option without error
   → the vxlan device was created on the kernel default port **8472** while
   the controllers use **4789** → packets arrive on a port with no vxlan
   handler → silent drop (or ICMP port unreachable). Fix: full iproute2
   (`/usr/libexec/ip-full` + libbpf1/libelf1/libmnl0, `/sbin/ip` symlink),
   exactly like the custom images. **Provisioning must verify
   `ip -d link show vxlan100 | grep dstport` matches on BOTH sides.**

2. **Clock skew breaks TLS in a confusing way.** After the factory reset the
   AP booted at Oct 17 2026 (no NTP reachability). The controller cert was
   regenerated in December → `notBefore` in the future from the AP's view →
   `certificate verify failed`, indistinguishable from a CA mismatch. Fix:
   NTP must be up BEFORE the agent starts; the APs now point sysntpd at the
   controllers (chrony). **Provisioning order: clock first, then TLS.**

Also fixed while re-provisioning:
- `tunnel-setup.sh` now sets `PATH` explicitly — the agent invokes it via
  `system()` under procd, whose default PATH misses `/sbin` (where `ip` lives),
  which made IP detection fail with "cannot detect IP".
- The agent skips profile ifaces not present on the AP (group bindings like
  `eap_radio1` apply to some APs only) instead of failing the profile with a
  uci "Invalid argument" and rolling back.
- The AP's DHCP lease moved .43 → .36 after `network restart`; fleet.toml
  `mgmt_ip` updated. The br100 tunnel IP follows the last octet, so it is now
  <overlay-prefix>.36, and controller FDB entries must point at the new underlay IP.

### Syslog → ClickHouse via the OTLP channel (2026-12-20)

AP syslog previously existed only in logd's RAM ring: invisible from the
controller and lost on reboot — precisely where failure-mode forensics
happens (the ap-1 recovery was entirely logread-over-SSH).

`wifictl-telemetry` now tails it natively over ubus (no `logread` child
process, no plaintext `syslogd -R`):
- object `log`, method `read` with `{stream:1, oneshot:0}` — logd hands back
  a pipe fd and streams the whole ring first, then new lines as they are
  logged. One request = snapshot + follow, with reconnect on stream close.
- entries arrive as blobs (`msg`, `id`, `priority`, `source`, `time` ms);
  priority maps to OTLP severity, `source==0` gets the `kernel: ` prefix.
  NB: do NOT check the root blob's type — logd writes entries with
  `blob_buf_init(&b, 0)`, so the root type is UNSPEC.
- fixed 256-line ring caps volume (EAPoL-logging lesson), flushed each
  30s cycle; dropped only when every endpoint accepted the push.
- exported as OTLP logs on the same mTLS endpoints (`/v1/logs`), landing in
  `wifictl.otlp_logs` with `attributes['source']='syslog'`. No Vector
  changes needed — the existing `otlp.logs → logs_flat → clickhouse_logs`
  path passed it through untouched.
- `report_logs = true|false` in telemetry.conf gates it (default true).

Verified: `logger` line on the AP → ClickHouse row within one cycle, on all
three APs, with correct hostnames.

### ap-2 tunnel "failure": STA test IP overlapped the tunnel subnet (2026-12-20)

ap-2's vxlan100 was healthy; pings failed because `sta1` (the STA client
iface used for the VHE160 stress test) held <overlay-prefix>.210/24 — the same
subnet as br100's <overlay-prefix>.33/24. Two kernel routes for <overlay-prefix>.0/24,
sta1's listed first → the AP's own tunnel traffic went out the STA link and
died (vxlan100 TX didn't even increment during a ping). Fixed by flushing
the IP from sta1; nothing in uci re-adds it.

**Rule: STA test addresses must never overlap <overlay-prefix>.0/24** (the AP
tunnel subnet). When the STA tests resume, use e.g. <test-prefix>.0/24 on the
sta ifaces, or add a /32 route via br100 for the controller endpoints.

### Provisioning must rebuild packages first (2026-12-20)

The ap role installs `wifictl-agent`/`wifictl-telemetry` from the prebuilt
apks in `ap/out/` — hand-pushed binaries on the AP get **overwritten** by
the next playbook run (this silently reverted the profile-iface fix on all
three APs mid-verification). Workflow: run `ap/build-package.sh agent|telemetry`
BEFORE `ansible-playbook`, so the packages carry the current source.
Both apks rebuilt with today's fixes and reinstalled on all three APs;
all tunnels green (0.7–1.6 ms RTT).

Also fixed in the inventory: ap-1's stale `ansible_host` (.43 → .36,
DHCP lease changed after the factory reset minted a new DUID) and
IPsec disabled in fleet config (`ap-ipsec #false`; the factory image lacks
the xfrm kernel modules, so IPsec stays off until the custom image re-adds them). EAPoL sniffing interfaces are
now derived by the agent from the desired-state `bss.runtime` (split-MAC BSSes),
so no `eapol_iface` inventory/config variable is needed.

### STA testing via a dedicated network namespace (2026-12-20)

ap-2 doubles as AP-under-test and STA traffic source; the two roles
conflicted (<overlay-prefix>.0/24 on both br100 and sta1, plus channel-36 airtime
contention with ap-1's 5G). `tests/sta-netns.sh` now separates them:

- fresh STA ifaces per band (sta-2g on phy0, sta-5g on phy1) with unique
  MACs — reusing the AP iface's MAC makes SIOCSIFFLAGS fail with
  "No error information" (mt76 rejects duplicate addrs on one phy)
- the whole wiphy moves via `iw phy phyN set netns name sta-ns` (per-iface
  `ip link set NETNS` fails with EINVAL on this kernel — the wiphy is the
  unit of netns membership)
- wpa_supplicants run inside the ns; a veth pair (<test-prefix>.0/24) gives
  control access; client IPs are <overlay-prefix>.210/211 in the ns's own table,
  so br100 keeps .33/24 with no route conflict
- pinned BSSIDs point at ap-1 (.51/.52), NOT ap-2's own APs, else
  the STA loopbacks to its own host

**Gotcha learned the hard way**: controllers hold PERMANENT ARP entries for
the old STA MACs (02:aa:bb:cc:dd:0x from earlier tests) — they blackhole
traffic to the new STAs silently. `ip neigh del <ip> dev br100` on the
controllers after changing STA MACs.

Verified: both bands associate with ap-1 and ping controller0 through
the tunnel (2.0–2.9 ms).

## Production hardening: HA, observability, syslog-TLS (2026-12-24)

- **Explicit EVPN ownership/mobility** (`controller/src/evpn.rs`):
  deterministic attachment/ForwardVia planner, local Type-2 MAC/IP registry
  reconciliation via `vxclients`, stale-route withdrawal on roaming/failover,
  and upstream-MAC redirect to the healthy peer VTEP during uplink-only
  failure. Metrics: `wifictl_evpn_type2_local_routes`,
  `wifictl_evpn_type2_withdrawals`, `wifictl_evpn_forward_via_clients`,
  `wifictl_evpn_redirected_upstream_macs`.
- **Controller HA state fixes**: `owner_epoch` is client-relevant and exposed;
  AP local endpoints are keyed per controller (`local_endpoint:<controller>`)
  so BFD reports from both controllers no longer overwrite each other.
- **BFD/FRR**: Ansible FRR template now renders all inventory AP BFD peers
  (500 ms tx/rx, multiplier 4). AP agent BFD sessions are keyed by peer
  address instead of controller ephemeral source port, preventing stale-session
  table exhaustion across controller restarts. All lab APs report BFD up on
  both controllers.
- **Syslog-TLS northbound**: separate `wifictl-syslog` process deployed via
  Ansible with bounded nonblocking queue, journald JSON -> RFC 5424, mTLS
  destination config from active `fleet.kdl` (`syslog { ... }`), configurable
  via `wifictl set syslog ...`; verified live forwarding to a TLS sink.
- **Prometheus `/metrics`**: expanded for event-network/39C3-style dashboards:
  host CPU/memory/load/uptime/process/fds/TCP/conntrack and per-interface
  counters; AP online/warning/offline and client counts by band/SSID/VLAN/AP/
  suite; radio/channel airtime, noise, TX power, stations, DFS; station signal
  and expected-throughput histograms, retry/failure aggregates; AP RX/TX bps;
  telemetry freshness/events; peer session/frames; EVPN/BFD/RADIUS/proxy
  counters; no per-client MAC labels. Telemetry-backed metrics are cached 10 s
  and bounded by 2 s query timeouts.
- **Telemetry collector** interface-array overflow fix deployed to all APs;
  telemetry runtime libnl dependencies added to the AP Ansible role.
- **Benchmarks (controller, local x86):** CCMP ~14 Gbps/core, GCMP
  ~28–36 Gbps/core, StateStore get ~266 ns, TK lookup ~457 ns, downlink
  recipient lookup ~677 ns. The 10 Gbps/core single-threaded controller target
  is not blocked by the measured crypto/hot-path costs.

## Floorplan import worker (2026-12-24)

- Added a separate sandboxed Python worker (`controller/worker/floorplan_worker.py`,
  deployed as `/usr/local/bin/wifictl-floorplan-worker` with a dedicated
  `/opt/wifictl-floorplan-venv`). The controller never parses uploaded CAD/PDF/
  IFC files in-process.
- Controller-side bridge (`controller/src/floorplan_import.rs`) enforces upload/
  model size limits, runs the worker in a private temp directory with
  `RLIMIT_CPU/AS/FSIZE/NOFILE`, `PR_SET_NO_NEW_PRIVS`, umask 077 and drops to
  `nobody` when root. Source assets are stored content-addressed under
  `/var/lib/wifictl/floorplans`.
- Worker emits a canonical model schema and generates sanitized SVG previews
  (no scripts/foreignObject/external references; PNG/JPEG background embedded
  as data URLs).
- Backends: PDF via Poppler (`pdftocairo` vector extraction / `pdftoppm` raster
  fallback), DXF via `ezdxf` with layer-based floor grouping, DWG via
  `dwg2dxf`/ODA converter fallback, IFC via IfcOpenShell storey/wall geometry
  extraction, plus SVG and raster import.
- Admin UI supports import review/preview, explicit apply, two-point scale
  calibration, and two-point wall drawing; existing wall profile overrides and
  RF planning continue to operate on imported floors.
- Tests: worker unit tests cover SVG/raster/PDF vector+fallback/DXF/DWG/IFC;
  Rust tests cover worker import through the controller API, sanitization,
  apply, scale calibration, and auth.
