#!/usr/bin/env bash
# Failure-injection tests against the deployed lab.
# Verifies: BFD failover, FreeRADIUS spool/catch-up, controller restart key retention.
set -u
CTL0="${CTL0:-controller-a.example.net}"
CTL1="${CTL1:-controller-b.example.net}"
AP="${AP:-192.0.2.101}"
SSH_KNOWN_HOSTS="${SSH_KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$SSH_KNOWN_HOSTS")
run() { local host="$1"; shift; ssh "${SSH_OPTS[@]}" "root@$host" "$@"; }
fails=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }

# --- Test 1: BFD failover (stop agent on AP → BFD down → restart → BFD up)
run "$AP" '/etc/init.d/wifictl-agent stop' >/dev/null 2>&1
sleep 4
bfd_down="$(run "$CTL0" 'vtysh -c "show bfd peers" 2>/dev/null' || true)"
if echo "$bfd_down" | grep -A10 "peer $AP" | grep -q "Status: down"; then
  pass "BFD goes down when AP agent stops"
else
  fail "BFD should be down after AP agent stop"
fi
run "$AP" '/etc/init.d/wifictl-agent start' >/dev/null 2>&1
sleep 4
bfd_up="$(run "$CTL0" 'vtysh -c "show bfd peers" 2>/dev/null' || true)"
if echo "$bfd_up" | grep -A10 "peer $AP" | grep -q "Status: up"; then
  pass "BFD recovers when AP agent restarts"
else
  fail "BFD should recover after AP agent restart"
fi

# --- Test 2: FreeRADIUS spool/catch-up
# Send accounting while Vector is stopped; restart Vector; verify rows appear
acct_before="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.radius_accounting"')"
run "$CTL0" 'systemctl stop vector' >/dev/null 2>&1
sleep 1
run "$CTL0" 'printf "User-Name = wifictl-test\nAcct-Status-Type = Start\nAcct-Session-Id = fail-inject\nCalling-Station-Id = aa:bb:cc:dd:ee:ff\n" | radclient -x 192.0.2.10:1813 acct wifictl-ap-secret >/dev/null 2>&1'
sleep 2
run "$CTL0" 'systemctl start vector' >/dev/null 2>&1
caught_up=0
for _ in $(seq 1 15); do
  sleep 1
  acct_now="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.radius_accounting WHERE acct_session_id = '\''fail-inject'\''"')"
  if [ "${acct_now:-0}" -gt 0 ]; then caught_up=1; break; fi
done
[ "$caught_up" -eq 1 ] && pass "FreeRADIUS spool catches up after Vector restart" || fail "FreeRADIUS spool did not catch up"

# --- Test 3: controller restart preserves keys
key_client="failover-$(date +%s)"
run "$CTL0" "/usr/local/bin/wifictlctl set-field '$key_client' test_key '\"preserved\"'" >/dev/null
sleep 2
run "$CTL0" 'systemctl restart wifictl-controller' >/dev/null 2>&1
sleep 4
val="$(run "$CTL0" "/usr/local/bin/wifictlctl get-field '$key_client' test_key" || true)"
if echo "$val" | grep -q '"preserved"'; then
  pass "controller restart preserves state keys"
else
  fail "controller restart lost state keys: $val"
fi

# --- Test 4: peer state survives controller0 restart
# The peer client reconnects asynchronously; poll rather than a single read.
peer_ok=0
for _ in $(seq 1 30); do
  sleep 1
  peer_val="$(run "$CTL1" "/usr/local/bin/wifictlctl get-field '$key_client' test_key" || true)"
  if echo "$peer_val" | grep -q '"preserved"'; then peer_ok=1; break; fi
done
[ "$peer_ok" -eq 1 ] && pass "peer controller still has state after controller0 restart" || fail "peer controller lost state after controller0 restart"

echo
if [ "$fails" -eq 0 ]; then echo "ALL FAILURE-INJECTION TESTS PASSED"; else echo "$fails FAILURE-INJECTION TEST(S) FAILED"; exit 1; fi
