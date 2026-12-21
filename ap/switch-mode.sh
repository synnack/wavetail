#!/bin/sh
# switch-mode.sh <mode> — set tunnel_mode on all profiles in fleet.toml,
# push to both controllers, reload ctl0 (reconcile + agent desired-state
# update). Waits for the agent to apply.
MODE="$1"
F=/home/wilco/src/wificontroller/ansible/files/fleet.toml
SED="s/^tunnel_mode = .*/tunnel_mode = \"$MODE\"/"
sed -i "$SED" "$F"
for ctl in 10.255.5.44; do
  cat "$F" | timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@$ctl "cat > /etc/wifictl/fleet.toml && echo fleet-pushed" 2>&1 | tail -1
done
# reload ctl0: re-reads fleet, updates the store, reconciles tunnels, and
# the AP's agent picks up the new desired state on its next poll (~30s)
timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@10.255.5.44 "wifictl reload 2>&1 | head -1" 2>&1 | head -2
echo "waiting 45s for agent to apply $MODE..."
sleep 45
timeout 20 ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts root@10.255.5.36 "logread | grep 'tunnel mode set' | tail -1; ip -br addr show br100" 2>&1 | head -3
