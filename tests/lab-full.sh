#!/usr/bin/env bash
# Full lab test suite: everything that local unit/integration tests cannot
# cover (real AP radio/driver, controller tunnels, EVPN/BFD, RADIUS/EAP,
# proxy services, failure injection, and client-to-client data plane).
set -u
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
fails=0

run_suite() {
    local script="$1"
    echo "================ $script ================"
    if "$root/tests/$script"; then
        echo "SUITE PASS: $script"
    else
        echo "SUITE FAIL: $script" >&2
        fails=$((fails + 1))
    fi
}

run_suite lab-e2e.sh
run_suite lab-desired-state.sh
run_suite lab-binding-report.sh
run_suite lab-failure.sh
run_suite lab-dataplane.sh

echo
if [ "$fails" -eq 0 ]; then
    echo "ALL LAB SUITES PASSED"
else
    echo "$fails LAB SUITE(S) FAILED"
    exit 1
fi
