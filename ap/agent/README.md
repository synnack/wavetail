# wavetail-agent

Tiny OpenWrt AP control agent (separate apk from `wavetail-telemetry`).

Current implementation: 802.11k client beacon-report sampling policy via
hostapd ubus:

- Samples low-SNR RRM-capable clients every `interval_s` (default 900s).
- Optional `all_clients = true`; disabled by default for high density.
- Three-strike blacklist (`strikes`, `blacklist_s`) for missing/unusable
  beacon reports.
- No inbound network listener; single-process `uloop` event loop.

Configuration: `/etc/wavetail/agent.conf` (TOML), service
`/etc/init.d/wavetail-agent` (UCI `wavetail-agent.main.enabled`).

The agent applies desired-state profiles over the mTLS channel (SSIDs,
encryption, VLANs, per-radio settings, RADIUS/DAS), executes BTM steering
requests, reports EVPN IP bindings and BFD peer health, and manages tunnels
and IPsec. All originally planned capabilities are implemented — see
`docs/implementation-status.md` for the verified detail.
