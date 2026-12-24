#!/usr/bin/env bash
# End-to-end checks against the deployed lab controllers/AP.
# Override hosts with CTL0/CTL1/AP if needed.
set -u
CTL0="${CTL0:-controller0.synnack.net}"
CTL1="${CTL1:-controller1.synnack.net}"
AP="${AP:-10.255.5.43}"
SSH_KNOWN_HOSTS="${SSH_KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$SSH_KNOWN_HOSTS")
fails=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
run() { local host="$1"; shift; ssh "${SSH_OPTS[@]}" "root@$host" "$@"; }
expect_contains() {
  local desc="$1" haystack="$2" needle="$3"
  if grep -Fq -- "$needle" <<<"$haystack"; then pass "$desc"; else fail "$desc (missing: $needle)"; fi
}

# Services and control plane
for host in "$CTL0" "$CTL1"; do
  out="$(run "$host" 'systemctl is-active wifictl-controller vector clickhouse-server freeradius frr 2>&1')"
  if [ "$(grep -c '^active$' <<<"$out")" -eq 5 ]; then pass "$host services active"; else fail "$host services active: $out"; fi
  bfd="$(run "$host" 'vtysh -c "show bfd peers json" 2>/dev/null | jq -r ".[].status" 2>/dev/null' || true)"
  expect_contains "$host BFD peer up" "$bfd" "up"
  bgp="$(run "$host" 'vtysh -c "show bgp l2vpn evpn summary json" 2>/dev/null | jq -r ".peers[] | .state" 2>/dev/null' || true)"
  expect_contains "$host EVPN BGP Established" "$bgp" "Established"
done

# AP processes/listeners and VXLAN data plane
ap_ps="$(run "$AP" 'ps w | grep -E "wifictl-(telemetry|agent)" | grep -v grep' || true)"
expect_contains "AP telemetry running" "$ap_ps" "wifictl-telemetry"
expect_contains "AP agent running" "$ap_ps" "wifictl-agent"
ap_listen="$(run "$AP" 'netstat -lntup 2>/dev/null | grep -E ":53 |:67 |:547 " || true' || true)"
if [ -z "$ap_listen" ]; then pass "AP has no DNS/DHCP listeners"; else fail "AP has DNS/DHCP listeners: $ap_listen"; fi
vx_ping="$(run "$AP" 'ping -c 1 -W 2 10.255.100.44 2>&1; ping -c 1 -W 2 10.255.100.45 2>&1' || true)"
if [ "$(grep -c '0% packet loss' <<<"$vx_ping")" -eq 2 ]; then pass "AP VXLAN ping to both controllers"; else fail "AP VXLAN ping: $vx_ping"; fi
ap_ipsec="$(run "$AP" 'swanctl --list-sas 2>/dev/null' || true)"
expect_contains "AP IPsec SAs established" "$ap_ipsec" "ESTABLISHED"
expect_contains "AP IPsec transport mode" "$ap_ipsec" "TRANSPORT"
for host in "$CTL0" "$CTL1"; do
  ctl_ipsec="$(run "$host" 'swanctl --list-sas 2>/dev/null' || true)"
  expect_contains "$host IPsec SA established" "$ctl_ipsec" "ESTABLISHED"
done

# Telemetry logs: restart collector to emit collector_started, wait for both controllers
before0="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.otlp_logs"')"
before1="$(run "$CTL1" 'clickhouse-client --query "SELECT count() FROM wifictl.otlp_logs"')"
run "$AP" '/etc/init.d/wifictl-telemetry restart' >/dev/null 2>&1
ok0=0; ok1=0
for _ in $(seq 1 20); do
  sleep 1
  now0="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.otlp_logs"')"
  now1="$(run "$CTL1" 'clickhouse-client --query "SELECT count() FROM wifictl.otlp_logs"')"
  [ "$now0" -gt "$before0" ] && ok0=1
  [ "$now1" -gt "$before1" ] && ok1=1
  [ "$ok0" -eq 1 ] && [ "$ok1" -eq 1 ] && break
done
[ "$ok0" -eq 1 ] && pass "telemetry logs ingested on controller0" || fail "telemetry logs missing on controller0"
[ "$ok1" -eq 1 ] && pass "telemetry logs ingested on controller1" || fail "telemetry logs missing on controller1"
rec="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.otlp_logs WHERE event_id != '\'''\'' AND host = '\''u6plus-01'\''"')"
if [ "${rec:-0}" -gt 0 ]; then pass "telemetry logs carry event_id/host"; else fail "telemetry logs missing event_id/host"; fi

# Peer state sync
client="e2e-$(date +%s)"
run "$CTL0" "/usr/local/bin/wifictlctl set-field '$client' ap '\"ok\"' 60000" >/dev/null
sleep 1
peer_val="$(run "$CTL1" "/usr/local/bin/wifictlctl get-field '$client' ap")"
expect_contains "controller state syncs to peer" "$peer_val" '"ok"'

# EVPN client binding registry -> explicit Type-2 ownership reconciliation on
# the owner controller, propagated to the peer by FRR.
bind="$(run "$CTL0" '/usr/local/bin/wifictl binding-add 10.255.5.43 02:aa:bb:cc:dd:01 10.255.100.201' || true)"
expect_contains "controller binding registry accepts MAC/IP" "$bind" '"programmed":true'
sleep 3
evpn0="$(run "$CTL0" 'vtysh -c "show bgp l2vpn evpn" 2>/dev/null' || true)"
expect_contains "controller0 originates EVPN Type-2 MAC/IP" "$evpn0" '[2]:[0]:[48]:[02:aa:bb:cc:dd:01]:[32]:[10.255.100.201]'
evpn1="$(run "$CTL1" 'vtysh -c "show bgp l2vpn evpn" 2>/dev/null' || true)"
expect_contains "controller1 receives EVPN Type-2 MAC/IP" "$evpn1" '[2]:[0]:[48]:[02:aa:bb:cc:dd:01]:[32]:[10.255.100.201]'
fdb1="$(run "$CTL1" 'bridge fdb show dev vxlan100 2>/dev/null' || true)"
expect_contains "controller1 installs remote VTEP FDB for client" "$fdb1" '02:aa:bb:cc:dd:01 dst 10.255.5.44'
metrics0="$(run "$CTL0" 'curl -sS --noproxy "*" --cacert /etc/wifictl/pki/ca.crt --cert /etc/wifictl/pki/controller.crt --key /etc/wifictl/pki/controller.key https://10.255.5.44:7444/metrics' || true)"
expect_contains "EVPN metrics exposed" "$metrics0" 'wifictl_evpn_type2_local_routes'

# RADIUS PAP auth through controller proxy
pap="$(run "$CTL0" 'printf "User-Name = wifictl-test\nUser-Password = wifictl-test-pass\n" | radclient -x 10.255.5.44:1812 auth wifictl-ap-secret 2>&1' || true)"
expect_contains "RADIUS PAP Access-Accept through proxy" "$pap" "Access-Accept"

# RADIUS accounting through proxy and Vector detail ingest
acct="$(run "$CTL0" 'printf "User-Name = wifictl-test\nAcct-Status-Type = Start\nAcct-Session-Id = e2e-acct\nCalling-Station-Id = aa:bb:cc:dd:ee:ff\n" | radclient -x 10.255.5.44:1813 acct wifictl-ap-secret 2>&1' || true)"
expect_contains "RADIUS accounting response through proxy" "$acct" "Accounting-Response"
acct_ok=0
for _ in $(seq 1 15); do
  sleep 1
  acct_now="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.radius_accounting WHERE acct_session_id='\''e2e-acct'\'' AND acct_status='\''Start'\''"')"
  if [ "${acct_now:-0}" -gt 0 ]; then acct_ok=1; break; fi
done
[ "$acct_ok" -eq 1 ] && pass "FreeRADIUS detail parsed by Vector into ClickHouse accounting" || fail "structured RADIUS accounting not ingested"

# RADIUS Disconnect (hostapd DAS) reachable; unknown MAC returns NAK/503
das="$(run "$CTL0" '/usr/local/bin/wifictlctl disconnect 10.255.5.43 02:00:00:00:00:99 3799 wifictl-ap-secret || true' || true)"
expect_contains "hostapd RADIUS DAS responds" "$das" '"result":"Disconnect-NAK"'
expect_contains "DAS error cause session-not-found" "$das" '"error_cause":503'

# RADIUS accounting presence recorded in live state and synced to peer
run "$CTL0" 'printf "User-Name = wifictl-test\nAcct-Status-Type = Start\nAcct-Session-Id = e2e-presence\nCalling-Station-Id = aa:bb:cc:dd:ee:ff\nFramed-IP-Address = 10.255.100.202\n" | radclient -x 10.255.5.44:1813 acct wifictl-ap-secret >/dev/null 2>&1'
sleep 2
presence="$(run "$CTL1" '/usr/local/bin/wifictlctl get-field aa:bb:cc:dd:ee:ff radius_session' || true)"
expect_contains "RADIUS accounting presence synced to peer" "$presence" '"status":"Start"'

# EAP-TLS through controller proxy + PMK capture
cat > /tmp/e2e-eap.conf <<'EOF'
network={
  key_mgmt=IEEE8021X
  eap=TLS
  identity="wifictl-eap-client"
  ca_cert="/etc/wifictl/pki/ca.crt"
  client_cert="/etc/wifictl/pki/eap-client.crt"
  private_key="/etc/wifictl/pki/eap-client.key"
  eapol_flags=0
}
EOF
ssh "${SSH_OPTS[@]}" "root@$CTL0" 'cat > /tmp/e2e-eap.conf' < /tmp/e2e-eap.conf
pmk_before="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.state WHERE kind='\''pmk'\'' AND k1='\''02:00:00:00:00:01'\''"')"
eap="$(run "$CTL0" 'eapol_test -c /tmp/e2e-eap.conf -a 10.255.5.44 -p 1812 -s wifictl-ap-secret -t 30 2>&1' || true)"
expect_contains "EAP-TLS succeeds through controller proxy" "$eap" "SUCCESS"
expect_contains "EAP-TLS MS-MPPE keys re-encrypted for AP" "$eap" "MPPE keys OK: 1"
pmk_ok=0
for _ in $(seq 1 10); do
  sleep 1
  pmk_after="$(run "$CTL0" 'clickhouse-client --query "SELECT count() FROM wifictl.state WHERE kind='\''pmk'\'' AND k1='\''02:00:00:00:00:01'\''"')"
  if [ "${pmk_after:-0}" -gt "${pmk_before:-0}" ]; then pmk_ok=1; break; fi
done
[ "$pmk_ok" -eq 1 ] && pass "EAP PMK captured/persisted" || fail "EAP PMK not captured/persisted"

echo
if [ "$fails" -eq 0 ]; then echo "ALL LAB E2E CHECKS PASSED"; else echo "$fails LAB E2E CHECK(S) FAILED"; exit 1; fi
