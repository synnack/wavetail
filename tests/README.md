# Tests

- `tests/unit.sh` — local Rust unit/integration tests (`cargo test`) covering
  live state/LWW, peer sync, RADIUS packet/crypto, proxy key re-encryption,
  API routing/roles, and persistence helpers, plus host-compiled agent
  local-breakout ARP/ND/DHCP proxy packet tests and the local client-to-client
  bridge hairpin ping test. With `--with-sdk <sdk>` it also cross-builds both
  AP apks via `ap/build-package.sh`.
- `tests/client-to-client-hairpin.sh` — local network-namespace integration
  test for the shared bridge-port topologies: controller `split0` TAP and AP
  wireless BSS port (`wifi0`). Two clients behind one bridge port must ping
  each other in both directions with bridge hairpin on (and fail with it off),
  with production BUM flood flags disabled. Run by `tests/unit.sh` by default.
- `tests/proxy-integration.sh` — local fake-router/fake-client integration
  tests for DHCPv4, DHCPv6/OtherConfig DNS, exact-copy RA relay, ownership
  failures, roaming, controller uplink-down, and AP tunnel/BFD-down.
- `tests/lab-e2e.sh` — end-to-end checks against the deployed lab
  (`controller-a`, `controller-b`, `ap-1`, `ap-2`): services, EVPN BGP, BFD, VXLAN
  ping, AP telemetry ingestion to both controllers, peer state sync, RADIUS
  PAP/accounting/EAP-TLS through the controller proxy, PMK capture, and
  structured FreeRADIUS accounting ingest to ClickHouse.
- `tests/lab-dataplane.sh` — real data-plane checks across tunnel modes
  (`local`, `vxlan`, `greplain`, `splitmac`): switches lab STA clients to each
  mode, verifies client-to-client pings in both directions, AP l2tun active
  peers, large pings, and reverse TCP tunnel transfers exercising l2tun
  decapsulation GSO. Uses `STA0`/`STA1` (plus optional interface/SSID overrides)
  and `CTL0`/`CTL1`/`AP`.
- `tests/lab-full.sh` — runs the complete lab suite: `lab-e2e.sh`,
  `lab-desired-state.sh`, `lab-binding-report.sh`, `lab-failure.sh`, and
  `lab-dataplane.sh`.
- `tests/lab-desired-state.sh` — changes the 2.4 GHz lab SSID through the
  controller state API, verifies the AP agent applies it over mTLS and hostapd
  advertises it, then restores the original SSID.
- `tests/lab-binding-report.sh` — adds a temporary IPv4 neighbor on the AP
  bridge, verifies the agent reports it to the controller and FRR originates /
  the peer controller installs the Type-2 MAC/IP route, then removes the
  temporary neighbor.
- `tests/lab-failure.sh` — failure-injection: BFD down/up on AP agent
  stop/start, FreeRADIUS spool catch-up after Vector restart, controller
  restart key retention, peer state availability after restart.

Run:

```sh
./tests/unit.sh
./tests/proxy-integration.sh
./tests/lab-e2e.sh
./tests/lab-desired-state.sh
./tests/lab-binding-report.sh
./tests/lab-failure.sh
```
