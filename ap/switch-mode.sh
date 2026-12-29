#!/bin/sh
# switch-mode.sh <mode> — set tunnel-mode on all profiles through wavetail,
# commit via the controller API (peer sync + tunnel reconcile + agent
# desired-state update). Waits for the agent to apply.
MODE="$1"
: "${CTL:?set CTL to the controller address}"
: "${AP_HOST:?set AP_HOST to the AP under test}"
: "${AP_HOSTS:?set AP_HOSTS to the STA-test AP addresses}"
: "${OVERLAY_PREFIX:?set OVERLAY_PREFIX to the overlay network prefix}"
TUNNEL_IP="${TUNNEL_IP:-${OVERLAY_PREFIX}.${CTL##*.}}"
timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@$CTL "
  tmp=\$(mktemp);
  wavetail show configuration > \$tmp;
  sed -i 's/tunnel-mode \"[^\"]*\"/tunnel-mode \"$MODE\"/g' \$tmp;
  wavetail load override \$tmp && wavetail commit;
  rm -f \$tmp
" 2>&1 | tail -2
echo "waiting 45s for agent to apply $MODE..."
sleep 90
timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts root@$AP_HOST "logread | grep 'tunnel mode set' | tail -1; ip -br addr show br100" 2>&1 | head -3
# Re-fresh all 4 STA sessions (wifi reload invalidates supplicant keys)
for host in $AP_HOSTS; do
  printf '%s\n' 'kill $(cat /var/run/wpa-sta-2g.pid) 2>/dev/null; kill $(cat /var/run/wpa-sta-5g.pid) 2>/dev/null; sleep 1; /usr/libexec/ip-full netns exec ns-2g wpa_supplicant -Dnl80211 -i sta-2g -c /tmp/wpa-2g.conf -B -P /var/run/wpa-sta-2g.pid; /usr/libexec/ip-full netns exec ns-5g wpa_supplicant -Dnl80211 -i sta-5g -c /tmp/wpa-5g.conf -B -P /var/run/wpa-sta-5g.pid' | timeout 30 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts root@$host "cat > /tmp/r.sh && sh /tmp/r.sh" 2>&1 | head -1
done
sleep 8
# The AP's ethernet driver blackholes fresh UDP flows for a few minutes
# after tunnel recreation. Poll until the tunnel answers (max 10 min).
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if timeout 10 ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new root@$AP_HOST "ping -c 1 -W 2 $TUNNEL_IP >/dev/null 2>&1" 2>/dev/null; then
    echo "tunnel up after ~$((i * 30))s"
    break
  fi
  sleep 30
done
