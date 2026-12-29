#!/usr/bin/env bash
# Verify AP agent binding reporting -> controller EVPN Type-2 route.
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

mac="02:aa:bb:cc:dd:03"
ip="192.0.2.120"
cleanup() { run "$AP" "ip neigh del $ip dev br100 2>/dev/null || true" >/dev/null 2>&1 || true; }
trap cleanup EXIT
run "$AP" "ip neigh replace $ip lladdr $mac dev br100 nud permanent" >/dev/null
run "$AP" '/etc/init.d/wavetail-agent restart' >/dev/null 2>&1
ok0=0; ok1=0
for _ in $(seq 1 20); do
  sleep 1
  evpn0="$(run "$CTL0" 'vtysh -c "show bgp l2vpn evpn" 2>/dev/null' || true)"
  evpn1="$(run "$CTL1" 'vtysh -c "show bgp l2vpn evpn" 2>/dev/null' || true)"
  if grep -Fq "[2]:[0]:[48]:[$mac]:[32]:[$ip]" <<<"$evpn0"; then ok0=1; fi
  if grep -Fq "[2]:[0]:[48]:[$mac]:[32]:[$ip]" <<<"$evpn1"; then ok1=1; fi
  [ "$ok0" -eq 1 ] && [ "$ok1" -eq 1 ] && break
done
[ "$ok0" -eq 1 ] && pass "controller0 originates agent-reported Type-2 route" || fail "controller0 Type-2 route missing"
[ "$ok1" -eq 1 ] && pass "controller1 receives agent-reported Type-2 route" || fail "controller1 Type-2 route missing"
fdb1="$(run "$CTL1" 'bridge fdb show dev vxlan100 2>/dev/null' || true)"
if grep -Fq "$mac dst 192.0.2.10" <<<"$fdb1"; then pass "controller1 installs remote FDB entry"; else fail "controller1 remote FDB entry missing"; fi
cleanup
trap - EXIT
if [ "$fails" -eq 0 ]; then echo "BINDING REPORT TEST PASSED"; else echo "$fails BINDING REPORT CHECK(S) FAILED"; exit 1; fi
