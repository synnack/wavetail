#!/bin/sh
# Local unit/integration tests that do not require the lab VMs.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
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
