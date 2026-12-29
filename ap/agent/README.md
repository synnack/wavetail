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

### Upgrading from the pre-rename wifictl layout

APs provisioned before the wifictl → wavetail rename carry
`/etc/wifictl`, the old `wifictl-agent` service and a patched mt76 module
whose netdev/params still use the `wifictl_*` names. To upgrade:

1. Install the apk (`apk add ./wavetail-agent-0.1.0-r1.apk`), then run
   `/etc/init.d/wavetail-agent start` — its first action is
   `/usr/sbin/wavetail-migrate`, which stops and disables the old
   `wifictl-*` services, moves `/etc/wifictl` (persisted MACs, runtime
   state, PKI) to `/etc/wavetail`, and swaps the uci config files. It is
   idempotent and shipped in every wavetail AP package.
2. Swap the patched mt76 module if it still logs
   `pre-rename mt76 module still loaded` (see the live kmod swap
   procedure): the module must be rebuilt with the renamed patch so its
   netdev is `wavetail0` and its params `wavetail_*`. `tunnel-setup`
   tolerates either module generation in the meantime.
   `ap/kmod-swap.sh <ap-host>` performs the whole swap with no reboot.
   It clears any `l2tun*/inject` pointers first — they hold a netdev
   reference that would otherwise hang `rmmod mt7915e` in D-state
   forever — then follows the rule-9 order (agent stop, wifi down,
   unload verified, insmod with `wavetail_nokey=Y`, wifi up, agent
   start) and enables the init links the apk does not create.
3. Controllers: the `base` role runs `migrate-from-wifictl.sh` before the
   `pki` role, preserving the CA, AP certificates and `fleet.kdl`, and
   removing the old `wifictl-*` services and binaries.

The agent applies desired-state profiles over the mTLS channel (SSIDs,
encryption, VLANs, per-radio settings, RADIUS/DAS), executes BTM steering
requests, reports EVPN IP bindings and BFD peer health, and manages tunnels
and IPsec. All originally planned capabilities are implemented — see
`docs/implementation-status.md` for the verified detail.
