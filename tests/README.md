# Tests

- `tests/unit.sh` — local Rust unit/integration tests (`cargo test`) covering
  live state/LWW, peer sync, RADIUS packet/crypto, proxy key re-encryption,
  API routing/roles, and persistence helpers, plus host-compiled agent
  local-breakout ARP/ND/DHCP proxy packet tests. With `--with-sdk <sdk>` it
  also cross-builds both AP apks via `ap/build-package.sh`.
- `tests/proxy-integration.sh` — local fake-router/fake-client integration
  tests for DHCPv4, DHCPv6/OtherConfig DNS, exact-copy RA relay, ownership
  failures, roaming, controller uplink-down, and AP tunnel/BFD-down.
- `tests/lab-e2e.sh` — end-to-end checks against the deployed lab
  (`controller0`, `controller1`, `u6plus-01`, `cudy-00`): services, EVPN BGP, BFD, VXLAN
  ping, AP telemetry ingestion to both controllers, peer state sync, RADIUS
  PAP/accounting/EAP-TLS through the controller proxy, PMK capture, and
  structured FreeRADIUS accounting ingest to ClickHouse.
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
