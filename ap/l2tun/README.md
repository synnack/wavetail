# l2tun — lean L2 GRE/VXLAN fast path

Experimental mainline-friendly AP fast path for split-MAC/plain tunnels.
It is a small GPL net_device driver that prepends a preconfigured outer
Ethernet/IP/GRE (TEB, optional key) or Ethernet/IP/UDP/VXLAN header to an
inner Ethernet frame and transmits on a lower net_device, bypassing
bridge/gretap/vxlan/IP-output per-packet overhead.

Key properties:

- Flow selection uses only the inner **L2 source MAC** (6 bytes).
  - `gre` raw split-MAC: client MAC is the Ethernet source set by mt76.
  - `gre-plain` and `vxlan`: client MAC is the inner Ethernet source.
  - No IP 5-tuple or decrypted payload is needed.
- Two peers per tunnel device: `peer0` / `peer1`.
  - Both active: deterministic FNV hash of the source MAC selects one peer,
    so every flow from a client sticks to the same controller (no MAC moves
    between controllers in dual-tunnel/failover setups).
  - One active: failover/standby uses the active peer.
- Supports IPv4 and IPv6 outer headers and both GRE (raw `0x88B5` and plain
  `802.3`) and VXLAN (VNI, UDP/4789) encapsulations.
- Optional `decap` netdev: registers an `rx_handler` on an existing
  gretap/vxlan netdev and reinjects decapsulated frames as RX on the l2tun
  netdev (so the l2tun netdev can be the bridge port for gre-plain/vxlan
  while the existing kernel tunnel handles decapsulation).

The lab configuration is via per-netdev sysfs attributes (`lower`, `decap`,
`peer0`, `peer1`). This is deliberately small for prototyping; the netdev
and template logic is isolated so the configuration ABI can be moved to
rtnetlink attributes before upstreaming.

Build with the OpenWrt SDK kernel build dir:

```sh
make -C $KDIR ARCH=arm64 CROSS_COMPILE=$TC/aarch64-openwrt-linux-musl- \
     M=$PWD/ap/l2tun modules
```

Do not install under `/lib/modules` while testing (rule 9); keep the `.ko`
in `/etc/wifictl/kmods/l2tun/` and `insmod` it explicitly.
