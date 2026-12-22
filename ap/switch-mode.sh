#!/bin/sh
# switch-mode.sh <mode> — set tunnel-mode on all profiles in fleet.kdl,
# push to both controllers, reload ctl0 (reconcile + agent desired-state
# update). Waits for the agent to apply.
MODE="$1"
F=/home/wilco/src/wificontroller/ansible/files/fleet.kdl
SED="s/tunnel-mode=\"[^\"]*\"/tunnel-mode=\"$MODE\"/g"
sed -i "$SED" "$F"
for ctl in 10.255.5.44; do
  cat "$F" | timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@$ctl "cat > /etc/wifictl/fleet.kdl && echo fleet-pushed" 2>&1 | tail -1
done
# reload ctl0: re-reads fleet, updates the store, reconciles tunnels, and
# the AP's agent picks up the new desired state on its next poll (~30s)
timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@10.255.5.44 "wifictl reload 2>&1 | head -1" 2>&1 | head -2
echo "waiting 45s for agent to apply $MODE..."
sleep 90
timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts root@10.255.5.36 "logread | grep 'tunnel mode set' | tail -1; ip -br addr show br100" 2>&1 | head -3
# Re-fresh all 4 STA sessions (wifi reload invalidates supplicant keys)
for host in 10.255.5.193 10.255.5.194; do
  printf '%s\n' 'kill $(cat /var/run/wpa-sta-2g.pid) 2>/dev/null; kill $(cat /var/run/wpa-sta-5g.pid) 2>/dev/null; sleep 1; /usr/libexec/ip-full netns exec ns-2g wpa_supplicant -Dnl80211 -i sta-2g -c /tmp/wpa-2g.conf -B -P /var/run/wpa-sta-2g.pid; /usr/libexec/ip-full netns exec ns-5g wpa_supplicant -Dnl80211 -i sta-5g -c /tmp/wpa-5g.conf -B -P /var/run/wpa-sta-5g.pid' | timeout 30 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts root@$host "cat > /tmp/r.sh && sh /tmp/r.sh" 2>&1 | head -1
done
sleep 8
# The AP's ethernet driver blackholes fresh UDP flows for a few minutes
# after tunnel recreation. Poll until the tunnel answers (max 10 min).
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if timeout 10 ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new root@10.255.5.36 "ping -c 1 -W 2 10.255.100.44 >/dev/null 2>&1" 2>/dev/null; then
    echo "tunnel up after ~$((i * 30))s"
    break
  fi
  sleep 30
done
