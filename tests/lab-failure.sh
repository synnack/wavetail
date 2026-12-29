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
run "$AP" '/etc/init.d/wavetail-agent stop' >/dev/null 2>&1
sleep 4
bfd_down="$(run "$CTL0" 'vtysh -c "show bfd peers" 2>/dev/null' || true)"
if echo "$bfd_down" | grep -A10 "peer $AP" | grep -q "Status: down"; then
  pass "BFD goes down when AP agent stops"
else
  fail "BFD should be down after AP agent stop"
fi
run "$AP" '/etc/init.d/wavetail-agent start' >/dev/null 2>&1
sleep 4
bfd_up="$(run "$CTL0" 'vtysh -c "show bfd peers" 2>/dev/null' || true)"
if echo "$bfd_up" | grep -A10 "peer $AP" | grep -q "Status: up"; then
  pass "BFD recovers when AP agent restarts"
else
  fail "BFD should recover after AP agent restart"
fi

# --- Test 2: FreeRADIUS spool/catch-up
# Send accounting while Vector is stopped; restart Vector; verify rows appear
acct_before="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wavetail.radius_accounting"')"
run "$CTL0" 'systemctl stop vector' >/dev/null 2>&1
sleep 1
run "$CTL0" 'printf "User-Name = wavetail-test\nAcct-Status-Type = Start\nAcct-Session-Id = fail-inject\nCalling-Station-Id = aa:bb:cc:dd:ee:ff\n" | radclient -x 192.0.2.10:1813 acct wavetail-ap-secret >/dev/null 2>&1'
sleep 2
run "$CTL0" 'systemctl start vector' >/dev/null 2>&1
caught_up=0
for _ in $(seq 1 15); do
  sleep 1
  acct_now="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wavetail.radius_accounting WHERE acct_session_id = '\''fail-inject'\''"')"
  if [ "${acct_now:-0}" -gt 0 ]; then caught_up=1; break; fi
done
[ "$caught_up" -eq 1 ] && pass "FreeRADIUS spool catches up after Vector restart" || fail "FreeRADIUS spool did not catch up"

# --- Test 3: controller restart preserves keys and completes rejoin in <=30s
key_client="failover-$(date +%s)"
run "$CTL0" "/usr/local/bin/wavetailctl set-field '$key_client' test_key '\"preserved\"'" >/dev/null
sleep 2
rejoin_start="$(date +%s)"
run "$CTL0" 'systemctl restart wavetail-controller' >/dev/null 2>&1
rejoin_ok=0
val=""
for _ in $(seq 1 30); do
  val="$(run "$CTL0" "/usr/local/bin/wavetailctl get-field '$key_client' test_key" || true)"
  if echo "$val" | grep -q '"preserved"'; then rejoin_ok=1; break; fi
  sleep 1
done
rejoin_elapsed=$(( $(date +%s) - rejoin_start ))
if [ "$rejoin_ok" -eq 1 ] && [ "$rejoin_elapsed" -le 30 ]; then
  pass "controller restart preserves state keys (rejoin ${rejoin_elapsed}s <= 30s)"
else
  fail "controller restart lost state keys or exceeded 30s rejoin: ${rejoin_elapsed}s $val"
fi

# --- Test 4: peer state survives controller0 restart
peer_ok=0
peer_val=""
for _ in $(seq 1 30); do
  peer_val="$(run "$CTL1" "/usr/local/bin/wavetailctl get-field '$key_client' test_key" || true)"
  if echo "$peer_val" | grep -q '"preserved"'; then peer_ok=1; break; fi
  sleep 1
done
[ "$peer_ok" -eq 1 ] && pass "peer controller still has state after controller0 restart" || fail "peer controller lost state after controller0 restart: $peer_val"

# --- Test 5: a restarted controller must rejoin the peer and resync in <=30s
# controller0 is down while controller1 receives a key, so controller0's local
# ClickHouse cannot have it; only peer snapshot rejoin can restore it.
peer_key="peer-rejoin-$(date +%s)"
run "$CTL0" 'systemctl stop wavetail-controller' >/dev/null 2>&1
run "$CTL1" "/usr/local/bin/wavetailctl set-field '$peer_key' test_key '\"from-peer\"'" >/dev/null
sleep 1
rejoin_start="$(date +%s)"
run "$CTL0" 'systemctl start wavetail-controller' >/dev/null 2>&1
peer_rejoin_ok=0
peer_rejoin_val=""
for _ in $(seq 1 30); do
  peer_rejoin_val="$(run "$CTL0" "/usr/local/bin/wavetailctl get-field '$peer_key' test_key" || true)"
  if echo "$peer_rejoin_val" | grep -q '"from-peer"'; then peer_rejoin_ok=1; break; fi
  sleep 1
done
peer_rejoin_elapsed=$(( $(date +%s) - rejoin_start ))
if [ "$peer_rejoin_ok" -eq 1 ] && [ "$peer_rejoin_elapsed" -le 30 ]; then
  pass "restarted controller rejoins peer state within 30s (took ${peer_rejoin_elapsed}s)"
else
  fail "restarted controller did not rejoin peer state within 30s (${peer_rejoin_elapsed}s): $peer_rejoin_val"
  run "$CTL0" 'systemctl start wavetail-controller' >/dev/null 2>&1 || true
fi

echo
if [ "$fails" -eq 0 ]; then echo "ALL FAILURE-INJECTION TESTS PASSED"; else echo "$fails FAILURE-INJECTION TEST(S) FAILED"; exit 1; fi
