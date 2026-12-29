# AP telemetry audit: `ap_node_exporter` -> `wavetail-telemetry`

Status: rewrite implemented in `ap/telemetry` and deployed on `ap-1`; see `docs/implementation-status.md` for verified gaps. Source reviewed: `EventInfra/ap_node_exporter`
(`node_exp.c`, `nl80211.h`, old LEDE Makefile), copied as reference only.
Target: separate OpenWrt apk `wavetail-telemetry` in C, read-only collector,
OTLP over mTLS push, single-process event loop, dynamic shared OpenSSL/libnl.

## What the old exporter covers

- Station dump via nl80211: signal, signal_avg, beacon_signal_avg, connected/
  inactive time, RX/TX bytes/packets, TX retries/failed, beacon loss, RX beacons,
  RX drop misc, time offset, RX duration, expected throughput, authorized/
  authenticated/associated, short preamble, WME, MFP, TDLS, BSS params, TID
  stats, bitrates/MCS/VHT MCS/VHT NSS/channel width/short GI, per-chain signal.
- Survey dump: channel noise, active/busy/ext_busy/RX/TX time, active frequency,
  active channel noise/busy/RX/TX time.
- No ubus, no events, no beacon reports, no OTLP, no TLS/auth, no config/service
  packaging; HTTP server on fixed port 9100 with fork-per-connection.

## Missing / outdated for the design

- **Modern nl80211 header/attributes:** the bundled `nl80211.h` is ~10 years old.
  Update from the target kernel/OpenWrt headers before coding.
- **Wi-Fi 6/6E/7 station data:** HE/EHT MCS/NSS/GI/width, per-link MLO stats and
  link IDs, newer EHT capabilities.
- **Airtime:** per-client measured airtime (hostapd ubus `airtime.rx/tx`),
  airtime weight/metrics, TX duration, scan time (`SURVEY_INFO_TIME_SCAN`), BSS
  color/spatial reuse, newer RX MPDU/retry/AMPDU counters where exposed.
- **Hostapd-only state/data via ubus:** `get_clients` (auth/assoc/authorized/
  preauth/capabilities/RRM/extended caps/signature/AID/airtime/rates/bytes/
  signal), `get_status` (BSS/RRM/WNM counters, DFS CAC, BSS airtime/utilization),
  WPS status, auth/assoc/beacon-report notifications.
- **11k client beacon reports:** subscribe to ubus `beacon-report`; request via
  control agent `rrm_beacon_req` (low-SNR every 15 min, 3-strike blacklist,
  optional all-clients mode off in high density). Not raw frames.
- **Events/timeline:** association/authentication/disconnect/roam transitions,
  RADIUS/EVPN IP binding correlation; no event stream in old code.
- **IP/EVPN bindings:** AP registers IPv4/IPv6 bindings in EVPN; telemetry
  correlates first EVPN Type-2 bindings as IP-assignment proxy.
- **OTLP/mTLS:** push OTLP over mTLS to both controllers; no Prometheus scrape,
  no inbound HTTP, no fork-per-connection; bounded local buffers/retry;
  idempotent event IDs.
- **Service/config:** OpenWrt procd service, UCI/config file, package Makefile
  with dynamic libnl/libubus/libubox/OpenSSL (and OTLP/HTTP transport), no
  Vector/Beats/OTel Collector on AP.
- **Architecture split:** telemetry is read-only; policy/control (profiles,
  beacon requests, BTM, BFD, EVPN, upgrades) stays in `wavetail-agent`.

## Data source split

- **libnl (preferred):** continuous raw driver/radio/station/survey counters.
- **ubus (hostapd-only):** per-client hostapd state/capabilities/airtime,
  RRM/WNM/DFS counters, BSS airtime/utilization, beacon-report/auth/assoc
  notifications, WPS status; control agent uses ubus control methods.
- Correlate by MAC/BSSID/timestamp; don't duplicate hostapd policy state from
  nl80211.

## Acceptance checks for rewrite

- Compiles as a standalone OpenWrt apk for aarch64 and old MIPS; shared libs,
  no static linking.
- Single process; no fork-per-connection; no listeners on 53/67/547 or inbound
  HTTP.
- libnl metrics + ubus read/subscriptions produce expected OTLP batches over
  mTLS to both controllers; buffers/retries bounded.
- Beacon-report request/blacklist/all-clients policy works via ubus with control
  agent; no continuous polling in high density.
- Measure CPU/RAM/flash on reference AP and 16 MB MIPS; verify no DHCP/DNS server.
