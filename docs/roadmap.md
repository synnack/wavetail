# Roadmap and validation plan

This project should be staged. Each phase must have hardware evidence and
failure tests before the next phase depends on it. The baseline is a single
4 GiB RAM / 40 GiB disk controller VM; the second controller is optional and
there is no witness/quorum node.

## Phase 0 - Lab and capability matrix (do this first)

Goal: find out what the APs can actually do before committing to the design.

For each AP model (reference AP, legacy MIPS AP (16 MB flash), legacy MIPS AP (more RAM)), record:

- OpenWrt release/image, kernel, available flash/RAM after install.
- `iw list`, `iw phy`, hostapd build options, driver/firmware version.
- 802.11r FT-PSK and FT-EAP; 802.11k neighbor/beacon report; 802.11v BTM.
- WPA3-SAE/Enterprise/PMKSA caching/OKC behavior with Android, iOS, Windows,
  Linux and at least one IoT client.
- RadSec client, OTLP/HTTP or gRPC, VXLAN, IPsec/WireGuard throughput and CPU.
- `sysupgrade` behavior and recovery path (TFTP/serial/OEM web); verify whether
  any A/B rollback exists.
- Smallest working AP agent/collector size and runtime memory on each target
  (OpenWrt-native or minimal Rust; do not assume Rust is required).
- BFD support on the AP (FRR `bfdd` or a tiny BFD responder) and CPU cost.
- Behavior over a flat/unmanaged-switch L2 underlay with no switch VLANs,
  IGMP/MLD snooping, DHCP snooping, or port security.
- 1500-byte inner IPv4 and IPv6 packets over a 1500-byte/1492-byte underlay
  with IPsec transport mode + VXLAN and a remote AP; verify MTU-fit warning
  when underlay/path MTU < required tunnel MTU (50/70 plain VXLAN, 92/112 with
  IPsec transport), jumbo zero-fragmentation path, outer
  fragmentation/reassembly fallback, and no client MTU reduction (TCP, UDP/QUIC,
  ICMPv6).
- BUM-drop feasibility on each AP: drop broadcast/unknown-unicast/multicast;
  convert only RA to unicast; forward known unicast RA refreshes/replies;
  zero RA throttling under load; DHCP/ARP/ND proxy behavior.
- IPsec throughput on reference AP (~600 Mbps = 150+450) and triple-band 6 GHz AP
  (~1 GbE practical = ~940 Mbps; radio sum ~1,050 = 150+450+450) tunneled traffic
  per AP with inner 1500-byte IPv4/IPv6 MTU over outer MTU >=1492, AES-GCM, CPU
  headroom. 1 GbE is sufficient for triple-band; 2.5 GbE optional. Old MIPS APs
  are exempt from IPsec re-encryption.
- No Vector/Beats/Logstash/OTel Collector on any AP; keep AP collector/agent in
  C, separate OpenWrt apk `wavetail-telemetry` rewritten from
  `EventInfra/ap_node_exporter` (dynamic shared OpenSSL/libnl); push OTLP over
  mTLS (no Prometheus scrape/per-MAC Prometheus series), single process event
  loop (no fork per connection), event capture, no inbound HTTP exposure.
  Audit old code/nl80211 header for HE/EHT/MLO, airtime, scan time, BSS color,
  events/IP bindings; measure CPU/RAM/flash.
- 6 GHz target validation: affordable OpenWrt PoE AP with AP-mode 6 GHz, RNR in
  2.4/5 GHz Beacon and Probe Response (co-located/non-colocated),
  controller-pushed neighbor DB, NL channels, ~1 GbE practical triple-band IPsec,
  and a fleet-scale installation/recovery path.
- Scale prototype: 400 dual-radio APs / 80k clients with 5-minute quality
  rollups, 15-minute raw 11k retention, 30-day quality retention; measure
  40 GiB ClickHouse fit.

Deliverable: a filled capability matrix and a decision on which APs are
"full" vs "legacy" tier.

## Phase 1 - Single controller foundation

- One controller VM: 4 GiB RAM, 40 GiB disk, 2-4 vCPU. Debian, Ansible base
  hardening, nftables, NTP/DNS, OOB/IPMI where available, UPS.
- OpenSSL-issued certificates distributed over a secure channel (no step-ca,
  no ACME), mTLS, OIDC/RBAC (external OIDC or lightweight internal OIDC),
  audit logging.
- Rust controller in-memory DashMap for user/session/current keys with
  peer-publish over mTLS (no Raft/KeyDB); ClickHouse single node
  (telemetry/logs/accounting/history), Vector, FreeRADIUS/RadSec. No
  SQLite/PostgreSQL/KeyDB replication.
- No etcd, Keeper, Patroni, witness, or ClickHouse cluster.
- Off-host backups and restore tests; verify the resource envelope under load.

Acceptance: all required functions run within 4 GiB/40 GiB; reboot preserves
current keys; a controller restart does not lose the key DB; telemetry and
accounting are bounded by TTL/disk limits.

## Phase 1b - Optional second controller (no witness)

> Locked HA/failover/high-density design: `docs/high-availability.md`.

- Active/active forwarding: both controllers forward client traffic. Start with
  per-AP/per-VLAN sharding across the pair; optionally test anycast VTEP + EVPN
  anycast gateway for per-flow ECMP.
- BFD between APs and both controllers; AP moves the failed path to the
  survivor. Test BFD + IKE DPD/WireGuard keepalive, controller VM kill, VPP
  process kill, and underlay failure.
- No Raft/PostgreSQL/SQLite/KeyDB: each controller runs local in-memory
  DashMap for live state/keys and publishes mutations to the neighbor over mTLS
  (versioned/idempotent, bounded retry backlog, reconnect anti-entropy; monitor
  NTP, test split-brain, AP-local PMKSA/FT cache + reauth fallback). No
  witness/quorum. ClickHouse local, not replicated; telemetry/accounting gap on
  failover is accepted.
- Test network partition/rejoin: no shared DB primary/fencing; **first join**
  only after `chronyc tracking` reports synchronized on both controllers
  (external NTP first, peer second); after joining, ongoing merges are not
  gated on NTP status and clock divergence is alerted/investigated. Latest state
  wins; existing associations survive via AP cache and missing keys re-auth
  cleanly. Unsynchronized controller stays local and does not initial-merge.

Acceptance: kill one controller; BFD detects within the configured target
(e.g. sub-second to a few seconds), AP traffic moves to the survivor, existing
associations survive via AP-local cache, missing keys re-auth cleanly, and
rejoin first-join merge occurs only when both controllers report synchronized
via `chronyc tracking`; after joining, merges continue and converge by latest
timestamp without fencing. Single-controller mode still works with the second
VM absent.

## Phase 2 - AP agent, provisioning, profiles, UI

- Separate `wavetail-telemetry` apk in C (read-only): libnl metrics preferred +
  ubus hostapd-only data/notifications, OTLP/mTLS push, event capture and
  completeness audit. Separate `wavetail-agent` apk for policy/control:
  enrollment/desired-state/UCI/hostapd/health/rollback, beacon-report request
  policy (low-SNR every 15 min, 3-strike blacklist; optional all-clients mode
  disabled for high density), BTM, BFD, EVPN bindings. Prefer OpenWrt-native/C
  pieces on 16 MB APs; use a small Rust binary only where it fits and adds
  value.
- OpenWrt ImageBuilder base images with C packages baked in for reference AP and legacy
  APs; no Python/Ansible runtime on APs. Ansible/controller agent handles
  config/upgrades; bench-flash/serial/TFTP only for initial stock conversion and
  brick recovery.
- Inventory, SSID profiles, WLAN/radio profiles (configurable channel width
  20/40/80/160/320; OFDMA/MU-MIMO default on; no 11b rates; min rate 6/12 Mbps
  profiles; DTIM default 5), site/AP groups, admin UI and CLI; AP
  discovery/enrollment with one-time tokens.

Acceptance: one AP enrolls from a clean image, applies a profile, reports health,
and recovers from a deliberately bad config.

## Phase 3 - Telemetry, RADIUS, and keys

- Curated telemetry -> OTLP -> Vector -> ClickHouse with TTL/rollups/backpressure.
- FreeRADIUS/RadSec proxy, upstream integration, PMK/FT coordination in local
  DashMap with peer-publish; AP-local cache + reauth fallback for restart/failover
  (optional snapshot/export for restart continuity).
- FreeRADIUS detail/spool -> Vector -> ClickHouse for accounting (best effort;
  dedupe where practical). No custom Rust ingest pipeline.
- Client session timeline: auth (RADIUS/hostapd), association/connection,
  disconnect reason/roam, IPv4 DHCP/lease, IPv6 DHCPv6/SLAAC/ND, with timings;
  user/current state in ClickHouse (optional Redis for live lookups), event
  history in ClickHouse via Vector; live state/keys in DashMap.
- RADIUS CoA/Disconnect (RFC 5176); DHCP snooping on controllers for tunneled
  VLANs; airtime telemetry (no DPI/application visibility).
- Target: 40k clients rejoin within ~1 second; load-test FreeRADIUS/Vector/
  ClickHouse/upstream IdP.
- Dashboards for APs, clients, channel utilization, auth/accounting health.

Acceptance: stop the controller mid-accounting; no crash, bounded spool, and
telemetry catches up or is deliberately dropped. Restart preserves current keys.
A test client's auth -> assoc -> IPv4 -> IPv6 diagnostic timeline is correlated
using hostapd/RADIUS and first EVPN Type-2 IPv4/IPv6 bindings as proxies where
exact DHCP/SLAAC timestamps are unavailable; no fabricated timestamps and no key
material in the event timeline/ClickHouse.

## Phase 4 - Channel policy, 11k, monitoring

- Policy compiler with regulatory/DFS/width/overlap constraints.
- Channel planner with dry-run/diff, approval, one-radio-at-a-time apply,
  neighbor-overlap preservation, rollback.
- Controller-generated 11k neighbor reports/RNR via hostapd/ubus; sampled client
  beacon reports where supported.
- Alerts for AP down, utilization, retries, RADIUS failures, controller health.

Acceptance: apply a high-density and a low-density policy in the lab; clients
remain connected through rolling changes; bad plan can be rolled back.

## Phase 4b - Positioning and Tx-power tuning (shadow first)

- AP floorplan/RF quality view, per-AP/band calibration, RCPI/RSSI path-loss
  model, 3+ AP lateration with confidence/fallback to cell/zone; optional quick
  scan of a selected AP with maintenance-window warning (no continuous
  off-channel scans).
- Rotating/sampled beacon-report requests; aggregate 5-minute/zone quality
  data; raw reports 15 min prod/7 days dev; position data privacy/retention.
- Aggregate Tx-power recommendations (raise/lower/skip) with overlap, cell-edge,
  retry/airtime, hysteresis, 1-3 dB steps, one radio at a time, rollback.
- Normal auto-tune at most once/day; event-driven exceptions for batch upgrades
  on one channel (neighbors increase power) and single-AP failure (direct
  neighbors increase power), restored after the event.
- Shadow/recommend-only mode first; compare recommendations with real coverage
  and client behavior before any auto-apply.

Acceptance: in a known-position lab, estimates are directionally useful (not
fake-precise); daily tuning and event-driven power compensation work without
breaking neighbor overlap or causing ping-pong; recommendations are explainable
and reversible.

## Phase 5 - Upgrade orchestration

- Signed image store, canary/rolling planner, coverage-aware concurrency limits,
  soak windows, health gates, pause/resume, recovery runbook. Use 1/5/9/13
  2.4 GHz color groups as upgrade groups (one color at a time); no hitless
  single-AP upgrade.
- Controller upgrades: single-controller maintenance window; two-controller
  upgrade standby first, then failover/upgrade primary. Back up keys first.

Acceptance: upgrade a multi-AP lab with overlapping coverage without losing all
coverage; simulate failed boot and recover via documented path.

## Phase 6 - Conservative 11v BTM (and optional 6 GHz)

- Use `usteer`/hostapd in passive mode or a thin policy hook; shadow/log-only
  mode first.
- Enable for allowlisted clients/SSIDs with hysteresis, cooldowns, no forced
  disassociation, response logging.
- Add 6 GHz APs only if required; validate 6 GHz capability detection before
  enabling any 6 GHz steering.

Acceptance: no client is steered more than once per cooldown; rejected BTM
requests do not cause disconnect; rollback is a single policy toggle.

## Phase 7 - EVPN/VXLAN data plane and VPP spike

> Locked HA/failover/high-density design: `docs/high-availability.md`.

- Lab topology: APs -> IPsec/WireGuard -> VXLAN -> controllers/FRR EVPN over
  flat/unmanaged-switch L2 (no switch VLAN/snooping/port-security features).
- Test active/active forwarding: per-AP/network sharding and (optionally) anycast
  VTEP/EVPN anycast gateway; BFD failover and TCP session continuity.
- Test ARP/ND suppression with DHCP lease/ARP/ND/neighbor learning (no switch
  DHCP snooping); test ProxyARP/ProxyNDP and selective broadcast/multicast
  handling without switch IGMP/MLD snooping.
- Test BUM drop by default: no broadcast/unknown-unicast/multicast flooding;
  `disable_dgaf=1` + controller per-client unicast RA spoofed from the real
  router on per-client timers; only known unicast RA refreshes/replies pass;
  zero RA throttling; DHCP relay/proxy and EVPN ARP/ND proxy keep clients
  working; mDNS/SSDP dropped by default, later optional controller whitelist/
  mDNS service (whitelist/static table), SSDP never.
- Test RNR/11k neighbor distribution from controller over L3/NAT: direct
  neighbors only, correct co-located 6 GHz bit, RNR in Beacon + Probe Response,
  no AP-to-AP broadcast dependency. Test ubus `rrm_beacon_req`/`beacon-report`
  policy: low-SNR every 15 min, 3-strike blacklist, optional all-clients mode
  off in high density.
- Measure throughput/CPU on reference AP and old APs; test controller failure and
  1500-byte inner IPv4/IPv6 MTU over a 1500-byte underlay with IPsec/VXLAN
  (remote AP), including outer fragmentation/reassembly. No client MTU change
  is acceptable.
- Optional VPP spike: 1-2 worker cores, small memory budget; validate dynamic
  FRR EVPN -> VPP programming or choose static/controller-programmed FDB.
  Validate the 40 Gbps / 30k-client scale path separately from the 4 GiB/40 GiB
  control plane.
- Underlay tests over IPv4-only, IPv6-only, dual-stack, routed/NAT, outer MTU
  1492; no L2/broadcast discovery dependency.
- Per-WLAN tunnel mode: verify local breakout and tunneled overlays per WLAN
  profile.

Acceptance: documented throughput/failure behavior; no ARP/ND black holes; BFD
failover works; 1500-byte IPv4/IPv6 client MTU works over IPsec/VXLAN on a
1500-byte underlay; BUM is dropped by default; `disable_dgaf=1` works with
controller per-client unicast RA spoofed from the real router on per-client
timers, zero throttling; known unicast RA refreshes/replies pass; IP inventory
has a clear accuracy/privacy policy.

## Future - NixOS controller

Debian + Ansible is the current target. Later add a NixOS controller
module/flake (systemd services, OpenSSL cert generation, KeyDB/ClickHouse/
Vector/FreeRADIUS/controller binaries, no containers) as a reproducible
alternative to the Debian playbooks. Not a blocker for the current build.

## Phase 8 - Hardening and production rollout

- Security review, penetration test of API/UI/RADIUS/agent enrollment.
- Backup/restore and disaster recovery drills.
- Canary site, then staged rollout; capacity/retention review.
- Runbooks for AP recovery, certificate rotation, controller failover, ClickHouse
  disk pressure, upstream RADIUS outage.

## Minimum test matrix

| Area | reference AP | legacy MIPS AP (16 MB flash) | legacy MIPS AP (more RAM) |
|---|---|---|---|
| OpenWrt install/upgrade/recovery | required | required | required |
| AP agent/collector size/RAM | required | required | required |
| 11r FT-PSK / FT-EAP | required | required | required |
| 11k neighbor + beacon reports | required | best effort | best effort |
| 11v BTM send/response | required | best effort | best effort |
| WPA3 / PMKSA caching / OKC | required | test | test |
| RadSec + accounting | required | required | required |
| OTLP telemetry overhead | required | measure | measure |
| VXLAN + IPsec/WireGuard throughput | required | measure | measure |
| BFD + failover | required | required | required |
| Active/active forwarding | required | test | test |
| Underlay IPv4/IPv6, MTU 1492, no L2 assumption | required | required | required |
| 1500 MTU IPv4/IPv6 over IPsec/VXLAN | required | required | required |
| IPsec ~600 Mbps reference AP / ~1 GbE triple-band | required | not required | not required |
| BUM drop + RA-only unicast, no throttling | required | required | required |
| RNR + 11k neighbor reports from controller | required | required | required |
| Sampled beacon reports -> position estimate | required | test | test |
| Tx-power recommendation shadow mode | required | test | test |
| Client auth/assoc/IPv4/IPv6 timeline | required | required | required |
| RADIUS CoA / DHCP snooping (tunnel) | required | required | required |
| 40k rejoin <= ~1s load test | required | n/a | n/a |
| Floorplan/RF view + quick scan | required | n/a | n/a |
| CLI operations | required | required | required |
| ProxyARP/NDP + broadcast handling | required | test | test |
| No Vector/Beats/OTel Collector on AP | required | required | required |
| 6 GHz AP + RNR in Beacon/Probe Response | n/a | n/a | n/a (new model) |
