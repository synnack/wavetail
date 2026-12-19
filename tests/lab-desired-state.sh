#!/usr/bin/env bash
# Verify AP desired-state profile distribution/apply/restore over mTLS.
set -u
CTL0="${CTL0:-controller0.synnack.net}"
AP="${AP:-10.255.5.43}"
SSH_KNOWN_HOSTS="${SSH_KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$SSH_KNOWN_HOSTS")
run() { local host="$1"; shift; ssh "${SSH_OPTS[@]}" "root@$host" "$@"; }
fails=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }

orig_ssid="$(run "$AP" 'uci -q get wireless.default_radio0.ssid')"
test_ssid="wifictl-e2e-$(date +%s | tail -c 5)"
profile() {
  local ssid="$1"
  printf '{"ifaces":"default_radio0","ssid":"%s","encryption":"psk2","key":"wifictl-lab-test-key","tunnel_mode":"vxlan","enabled":true}' "$ssid"
}
# The agent applies per-interface records (profile:<iface>) resolved from
# fleet.toml; the legacy single "profile" field is only a fallback.
field="profile:default_radio0"
cleanup() {
  run "$CTL0" "/usr/local/bin/wifictlctl set-field ap:u6plus-01 $field '$(profile "$orig_ssid")'" >/dev/null 2>&1 || true
  run "$AP" '/etc/init.d/wifictl-agent restart' >/dev/null 2>&1 || true
  sleep 8
}
trap cleanup EXIT

run "$CTL0" "/usr/local/bin/wifictlctl set-field ap:u6plus-01 $field '$(profile "$test_ssid")'" >/dev/null
run "$AP" '/etc/init.d/wifictl-agent restart' >/dev/null 2>&1
ok=0
for _ in $(seq 1 20); do
  sleep 1
  cur="$(run "$AP" 'uci -q get wireless.default_radio0.ssid' || true)"
  if [ "$cur" = "$test_ssid" ]; then ok=1; break; fi
done
[ "$ok" -eq 1 ] && pass "desired-state SSID applied" || fail "desired-state SSID not applied (got: ${cur:-empty})"
live="$(run "$AP" 'iw dev 2>/dev/null' || true)"
if grep -Fq "ssid $test_ssid" <<<"$live"; then pass "hostapd live SSID updated"; else fail "hostapd live SSID not updated"; fi

run "$CTL0" "/usr/local/bin/wifictlctl set-field ap:u6plus-01 $field '$(profile "$orig_ssid")'" >/dev/null
run "$AP" '/etc/init.d/wifictl-agent restart' >/dev/null 2>&1
ok=0
for _ in $(seq 1 20); do
  sleep 1
  cur="$(run "$AP" 'uci -q get wireless.default_radio0.ssid' || true)"
  if [ "$cur" = "$orig_ssid" ]; then ok=1; break; fi
done
[ "$ok" -eq 1 ] && pass "desired-state SSID restored" || fail "desired-state SSID not restored (got: ${cur:-empty})"
trap - EXIT

if [ "$fails" -eq 0 ]; then echo "DESIRED-STATE TEST PASSED"; else echo "$fails DESIRED-STATE CHECK(S) FAILED"; exit 1; fi
