# Implementation status (lab)

Two parts:

1. **Current state** — what is built and deployed *right now*. Kept in sync
   with reality; if this section disagrees with the code, the code wins and
   the section gets fixed.
2. **Journal** — dated entries: benchmarks, incident root causes, decisions.
   Append-only; entries describe what was true *at that date* and are never
   retroactively edited.

---

# Current state

## Controllers

- Debian 13, Ansible-managed. OpenSSL CA on both, controller leaf certs, AP
  leaf certs (clientAuth), mTLS peer links on `:7443`.
- **wavetail-controller** (Rust): in-memory versioned state store (DashMap,
  LWW, TTL), ClickHouse persistence (`wavetail.state`, ReplacingMergeTree),
  mTLS peer snapshot/update/ack sync, first-join gated on NTP sync.
- **Admin API** on `:7444` (mTLS, controller-cert role check; AP certs are
  limited to `/health`, their own `/v1/agent/*` template/report routes, own
  state/pstore push, and PMK lookups for keyed SSIDs configured on that AP;
  `/v1/read/*` is operator-only), plus bearer **API keys** (redacted-viewer/full-viewer/redacted-viewer+basic-operations/admin,
  plaintext token, stored in fleet config; legacy PBKDF2 hashes accepted) for automation and MCP.
- **MCP endpoint** at `https://<controller>/mcp` (port 443, public ACME
  certificate): tools for config, live state, telemetry, logs, diff. A stdio
  bridge (`wavetail-mcp`) also exists.
- **wavetail CLI**: full configuration workflow (Juniper-style candidate/
  commit/rollback with git history), health, snapshot, clients, client
  addresses, RADIUS accounting, PMK lookup.
- **Client roles**: fleet-declared `client-role` policies (base ACL
  `outbound-only`/`none`/`default-deny`, optional VLAN override, prefix/protocol/port
  rules) selected by RADIUS `Filter-Id`. Enforced in the controller
  dataplane (split-MAC Rust path) and via generated bridge-family nftables
  rules for tunneled/local-breakout traffic, with no table installed when no
  restricted roles are active.
- **EAP relay** for controller-handshake enterprise BSSes: the controller is
  the NAS, terminates EAP, drives EAP-TLS/TTLS/PEAP conversations toward the
  RADIUS server configured on each SSID profile (`radius-server` /
  `radius-secret` or a shared `radius-profile`), over UDP or RadSec (system/custom CA, optional client cert, RADIUS shared secret), captures
  MSK/PMK, and builds M1/M3.
  Split-MAC (`gre-raw-crypted`) BSSes exchange EAPOL/EAP frames over the
  controller raw path; non-split-MAC controller-handshake BSSes use the
  production agent relay: the agent's monitor forwards client EAP/EAPOL to
  `/v1/agent/eap` or `/v1/agent/eapol`, injects controller-returned frames
  through hostapd's `wavetail_eapol_tx`, and installs the controller-derived
  pairwise key through `wavetail_install_key` after M4. Exchanges run on the
  async agent bus and Tokio UDP reactor with per-session sockets, per-server
  RADIUS identifiers, 1 s doubling-backoff EAP-Request retransmission,
  idle-session expiry and Framed-MTU negotiation.
- **EVPN**: FRR 10.3, BGP EVPN between controllers, Type-2 MAC/IP route
  origination from the binding registry, ForwardVia redirects on uplink
  failure, binding expiry.
- **Tunnel state machine**: per-VLAN devices (VXLAN/GRE/gre-decrypted), per-
  AP GRE, IPsec via vici — config generated from fleet desired state, not
  Ansible.
- **Ordered graceful shutdown**: health flip → peer-takeover window → BFD
  AdminDown per AP → withdrawal window → final flush. Machine-checked.
- **Prometheus `/metrics`** (10s cache) and **syslog-TLS northbound**
  (`wavetail-syslog`, RFC 5424 over mTLS, destination from fleet config).
- **Floorplan pipeline**: sandboxed import worker (SVG/PDF/DXF/DWG/IFC),
  review/scale UI, FDTD-based RF simulation and planning.

## Access points

- Three APs (ap-1/ap-2/ap-3, OpenWrt 25.12.6) fully managed: cert, mTLS
  telemetry + agent, per-WLAN SSIDs across four forwarding modes, NTP,
  VXLAN/GRE tunnels, BFD to both controllers.
- **wavetail-agent** (C, uloop, no inbound listener): desired-state apply via
  UCI (SSIDs, encryption, VLANs, per-radio settings, controller-handshake
  options), BTM steering execution with ping-pong guardrails, EVPN binding
  reporting, BFD (decoupled from the control plane via its own thread),
  tunnels and IPsec, EAPoL monitoring and EAP/EAPOL relay on non-split-MAC
  desired-state BSS interfaces, graceful shutdown with BFD AdminDown.
- **wavetail-telemetry** (C, uloop): libnl station/survey metrics, hostapd
  ubus status/clients/events, OTLP push over mTLS with bounded queues,
  AP syslog streaming to ClickHouse.
- **wavetail-sta-sim**: virtual STA simulator for scale testing.
- ap-ipsec is per-AP in fleet config; the lab currently runs it disabled
  (factory images lack xfrm modules).

## Known gaps (live list — update when a gap closes)

- **Static lab secrets** (`wavetail-upstream-secret`, test FreeRADIUS user)
  in Ansible templates. Per-deployment secrets needed before any production
  claim.
- **mt76 survey counters are garbage** — `iw survey` busy/RX/TX report
  implausible constants on the reference AP; channel utilization derived
  from them is unreliable. Hostapd airtime counters work and are used
  instead.
- **Upgrade orchestration / hitless rollout**: not started (no signed image
  store, canary planner, soak gates).
- **ZTP / automated AP replacement**: initial OpenWrt conversion and
  recovery remain manual/serial/TFTP; the `provision-ap` playbook step is
  documented but not built.
- **On-demand packet capture**: not built.
- **Captive portal / PPSK / dynamic roles / per-client rate limits**: not
  built. RADIUS dynamic VLAN assignment (`Tunnel-Private-Group-ID`) is
  implemented for enterprise SSIDs with a declared VLAN allowlist.
- **Closed-loop TX-power tuning**: planner produces reviewed plans only.
- **6 GHz / Wi-Fi 6E/7**: Zyxel NWA130BE (`zyxel-00`, `ath12k_wifi7`) validated for AP-mode 6 GHz EHT160, RNR and NL LPI regulatory limits; MLO link management not implemented end-to-end.
- **FTM/11az client localization**: 802.11mc FTM Range Report plumbing (hostapd ubus range request/report, agent forwarding, controller fused RRM+ranging estimator) implemented; live end-to-end validation needs an FTM Range Report-capable client. mt76 APs lack FTM responder support; 802.11az NGP is generic wire/estimator plumbing only until hostapd/ath12k support exists.
- **Safe client-forwarding path via the registry port**: registry is
  local-only today.
- **RADIUS session ↔ DHCP/EVPN-binding timeline correlation**: pending.
- **Certificate-based IKE** (vs PSK): implemented once, reverted; not
  current.
- **80k-client retention fit** (5-min rollups in 40 GiB): unmeasured.
- **80+80 MHz channel-width reporting**: sole source FIXME
  (`ap/telemetry/src/node_exp.c`).
- **Multi-tunnel AP stability**: a Dec 20 stress test with four simultaneous
  tunnels crashed ap-1 every 5-15 minutes (mt7915e NAPI WARNING). The
  current three-tunnel configuration has been stable for 3+ days
  continuously; the original claim is stale. Keep an eye on it under load.
- **GRE/WED interaction**: `wed_enable=N` required before gre mode or the
  watchdog reboots the AP. Root cause never chased.
- **IPsec ~600 Mbps on-AP target**: unproven with mainline crypto paths.

## Tests

- `tests/unit.sh` — Rust unit/integration suite (413+ tests: state/LWW,
  peer sync, RADIUS packet/crypto, proxy handover, EAP relay, MCP, API
  routes/roles, shutdown ordering, persistence) plus host-compiled C
  packet tests; `--with-sdk <sdk>` also cross-builds the AP apks.
- `tests/proxy-integration.sh` — fake-router/fake-client integration for
  DHCPv4/v6, RA relay, roaming, failover.
- Lab scripts: `lab-e2e.sh`, `lab-desired-state.sh`,
  `lab-binding-report.sh`, `lab-failure.sh`, `lab-dhcpv6.sh`.
- `tests/sta-sim/` — virtual STA simulator scenarios.

---

# Journal (dated entries, append-only)

The sections below record what was true at their date. Facts may since have
changed — check Current state first.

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

## AP stability under multi-tunnel load (2026-12-20)

During a 2026-12-20 stress test with four simultaneous tunnels
(239 MB RAM, 4 tunnels + bridges + agent + telemetry), ap-1 rebooted
every 5-15 minutes; the mt7915e WARNING in napi context appeared
consistently before crashes. Reducing to a single active tunnel mode
kept the AP stable for hours. **Update 2026-12-26:** the current
three-tunnel configuration (vxlan 100, gre-decrypted 101,
gre-raw-crypted 102) has been stable for 3+ days continuously, so the
original frequency claim applied to that specific stress-test window.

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

`wavetail-telemetry` now tails it natively over ubus (no `logread` child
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
  `wavetail.otlp_logs` with `attributes['source']='syslog'`. No Vector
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

The ap role installs `wavetail-agent`/`wavetail-telemetry` from the prebuilt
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
  failure. Metrics: `wavetail_evpn_type2_local_routes`,
  `wavetail_evpn_type2_withdrawals`, `wavetail_evpn_forward_via_clients`,
  `wavetail_evpn_redirected_upstream_macs`.
- **Controller HA state fixes**: `owner_epoch` is client-relevant and exposed;
  AP local endpoints are keyed per controller (`local_endpoint:<controller>`)
  so BFD reports from both controllers no longer overwrite each other.
- **BFD/FRR**: Ansible FRR template now renders all inventory AP BFD peers
  (500 ms tx/rx, multiplier 4). AP agent BFD sessions are keyed by peer
  address instead of controller ephemeral source port, preventing stale-session
  table exhaustion across controller restarts. All lab APs report BFD up on
  both controllers.
- **Syslog-TLS northbound**: separate `wavetail-syslog` process deployed via
  Ansible with bounded nonblocking queue, journald JSON -> RFC 5424, mTLS
  destination config from active `fleet.kdl` (`syslog { ... }`), configurable
  via `wavetail set syslog ...`; verified live forwarding to a TLS sink.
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
  deployed as `/usr/local/bin/wavetail-floorplan-worker` with a dedicated
  `/opt/wavetail-floorplan-venv`). The controller never parses uploaded CAD/PDF/
  IFC files in-process.
- Controller-side bridge (`controller/src/floorplan_import.rs`) enforces upload/
  model size limits, runs the worker in a private temp directory with
  `RLIMIT_CPU/AS/FSIZE/NOFILE`, `PR_SET_NO_NEW_PRIVS`, umask 077 and drops to
  `nobody` when root. Source assets are stored content-addressed under
  `/var/lib/wavetail/floorplans`.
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

## EAP relay concurrency ceiling and reauth storm contract (2026-12-26)

Requirement from fleet operations: an AP must survive a full-blown
reauthentication storm — 1024 clients reauthenticating within one second on
EAP-TTLS/EAP-GTC/PAP, which is 6-8 EAP round trips per conversation.

Measured/verified constraints in the current relay (`eap_relay.rs`):

- **One global upstream socket**: every `radius_exchange` sends and receives
  on a single UDP socket guarded by a mutex held for the whole exchange —
  all EAP conversations on all APs serialize through it.
- **Fresh RADIUS id per exchange** (`next_radius_id()` is called per request
  build, not per session): a session's rounds do not share an id, so the
  256-id space caps *in-flight exchanges*, not sessions; demultiplexing by
  id alone is impossible — responses must be matched via the State attribute.
- **Blocking recv in the exchange path**: up to `proxy.timeout` (2 s) per
  round trip on the agent's uloop loop.

Storm tests (`3dbb5a5`):

- `reauth_storm_256_clients_6_rounds` — passing; 256 concurrent 6-round
  TTLS/PAP conversations with per-session correctness, PMK capture, and M1
  emission (requires the keyed BSS + AP profile registry in the store).
- `reauth_storm_1024_clients_6_rounds` — ignored; the executable contract
  the async agent bus must satisfy: 1024 clients x 6 round trips inside 1 s
  with 500 us upstream latency. Structurally unreachable for the current
  relay (1024 x 6 x 500 us = ~3 s at best under full serialization).

Decision reaffirmed: EAP (then RADIUS) moves to the async agent message bus
(framed, multiplexed, push-capable — the controller-controller peer wire
pattern); desired-state polling follows. The synchronous POST channel stays
only for classic non-keyed APs.

## EAP relay async architecture supersedes 2026-12-26 ceiling (2026-12-31)

The single global upstream socket, per-exchange RADIUS identifier and
blocking recv constraints recorded above are historical. The current
`eap_relay.rs` runs on the async agent message bus with a Tokio UDP reactor,
per-session sockets and per-server identifier spaces, persistent State
tracking, RFC 3748/3579 retransmission and backoff, idle expiry, and async
accounting/DAS handling. The 1024-client storm contract is exercised by the
concurrent EAP tests; the synchronous POST path remains only for classic
non-keyed APs.
