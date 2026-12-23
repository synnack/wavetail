#!/bin/sh
# Local fake-router/fake-client integration tests for the controller proxy
# slow path: DHCPv4, DHCPv6 (including OtherConfig/DNS), exact-copy RA relay,
# ownership failures, roaming, uplink-down, AP tunnel/BFD-down, and RA cache
# sync. No lab VMs or root privileges required.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
cargo test --manifest-path controller/Cargo.toml proxy_integration_tests -- --nocapture
