# Tests

- `tests/unit.sh` — local Rust unit/integration tests (`cargo test`) covering
  live state/LWW, peer sync, RADIUS packet/crypto, proxy key re-encryption,
  API routing/roles, and persistence helpers. With `--with-sdk <sdk>` it also
  cross-builds both AP apks via `ap/build-package.sh`.
- `tests/lab-e2e.sh` — end-to-end checks against the deployed lab
  (`controller0`, `controller1`, `u6plus-01`): services, EVPN BGP, BFD, VXLAN
  ping, AP telemetry ingestion to both controllers, peer state sync, RADIUS
  PAP/accounting/EAP-TLS through the controller proxy, PMK capture, and
  FreeRADIUS detail ingest to ClickHouse.

Run:

```sh
./tests/unit.sh
./tests/lab-e2e.sh
```
