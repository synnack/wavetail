#!/bin/sh
# Local unit/integration tests that do not require the lab VMs.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
echo "== Agent local breakout proxy packet tests =="
lb_tmp="/tmp/opencode/wifictl-lb-proxy-test.$$"
trap 'rm -f "$lb_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$lb_tmp" \
  ap/agent/tests/lb_proxy_test.c ap/agent/src/lb_proxy_pkt.c
"$lb_tmp"
arp_tmp="/tmp/opencode/wifictl-arp-snoop-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$arp_tmp" \
  ap/agent/tests/arp_snoop_test.c ap/agent/src/arp_snoop_pkt.c
"$arp_tmp"
echo "== Floorplan import worker tests =="
if [ -x /opt/wifictl-floorplan-venv/bin/python ]; then
  /opt/wifictl-floorplan-venv/bin/python controller/worker/test_worker.py
else
  python3 controller/worker/test_worker.py
fi
echo "== Rust tests =="
cargo test --manifest-path controller/Cargo.toml
if [ "${1:-}" = "--with-clickhouse" ]; then
  ch="${2:?usage: $0 --with-clickhouse http://host:port}"
  echo "== ClickHouse persist roundtrip =="
  WIFICTL_TEST_CLICKHOUSE="$ch" cargo test --manifest-path controller/Cargo.toml persist::roundtrip
fi
if [ "${1:-}" = "--with-sdk" ]; then
  sdk="${2:?usage: $0 --with-sdk /path/to/openwrt-sdk}"
  echo "== AP package build smoke test =="
  ./ap/build-package.sh telemetry "$sdk" >/dev/null
  ./ap/build-package.sh agent "$sdk" >/dev/null
  echo "AP apk builds OK"
fi
