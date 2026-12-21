#!/bin/sh
# Provision 4 STA ifaces across both cudys, inside netns, with unique MACs.
# cd00 (19d9): .210 (2g) / .211 (5g) — MACs 02:00:00:00:00:10 / :11
# cd01 (18ef): .212 (2g) / .213 (5g) — MACs 02:00:00:00:00:12 / :13
# Usage: provision-stas.sh <2g-ip> <5g-ip> <2g-mac> <5g-mac>
set -x
IP=/usr/libexec/ip-full
IP_2G="$1"; IP_5G="$2"; MAC_2G="$3"; MAC_5G="$4"

# Kill old supplicants
for p in /var/run/wpa-sta-2g.pid /var/run/wpa-sta-5g.pid; do
  [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null
done
killall wpa_supplicant 2>/dev/null

# Create STAs in the MAIN netns (wiphy lives there), then move into netns
$IP netns list | grep -q ns-2g || $IP netns add ns-2g
$IP netns list | grep -q ns-5g || $IP netns add ns-5g

# Move each wiphy into its netns (iw set netns needs a PID resident in it)
move_phy() { # <phy> <netns>
  local phy="$1" ns="$2" pid i
  $IP netns exec "$ns" sleep 300 &
  pid=$!
  # wait until the resident process is actually IN the target netns
  for i in 1 2 3 4 5; do
    [ "$($IP netns identify "$pid" 2>/dev/null)" = "$ns" ] && break
    sleep 1
  done
  iw phy "$phy" set netns "$pid"
  kill "$pid" 2>/dev/null
}

# Only move if the phy is still in the main netns (visible to iw here)
iw phy | grep -q "Wiphy phy0" && move_phy phy0 ns-2g
iw phy | grep -q "Wiphy phy1" && move_phy phy1 ns-5g

# Create STAs INSIDE the netns (wiphy now lives there)
$IP netns exec ns-2g iw phy phy0 interface add sta-2g type managed addr "$MAC_2G" || exit 1
$IP netns exec ns-5g iw phy phy1 interface add sta-5g type managed addr "$MAC_5G" || exit 1

$IP netns exec ns-2g $IP link set lo up
$IP netns exec ns-2g $IP link set sta-2g up
$IP netns exec ns-2g $IP addr flush dev sta-2g
$IP netns exec ns-2g $IP addr add "$IP_2G/24" dev sta-2g

$IP netns exec ns-5g $IP link set lo up
$IP netns exec ns-5g $IP link set sta-5g up
$IP netns exec ns-5g $IP addr flush dev sta-5g
$IP netns exec ns-5g $IP addr add "$IP_5G/24" dev sta-5g

printf 'ctrl_interface=/var/run/wpa_supplicant\nnetwork={\n  ssid="wifictl-lab"\n  psk="wifictl-lab-test-key"\n  key_mgmt=WPA-PSK\n}\n' > /tmp/wpa-2g.conf
printf 'ctrl_interface=/var/run/wpa_supplicant\nnetwork={\n  ssid="wifictl-lab-5g"\n  psk="wifictl-lab-test-key"\n  key_mgmt=WPA-PSK\n}\n' > /tmp/wpa-5g.conf

$IP netns exec ns-2g wpa_supplicant -Dnl80211 -i sta-2g -c /tmp/wpa-2g.conf -B -P /var/run/wpa-sta-2g.pid
$IP netns exec ns-5g wpa_supplicant -Dnl80211 -i sta-5g -c /tmp/wpa-5g.conf -B -P /var/run/wpa-sta-5g.pid

sleep 10
echo "=== 2g link:"; $IP netns exec ns-2g iw dev sta-2g link | head -3
echo "=== 5g link:"; $IP netns exec ns-5g iw dev sta-5g link | head -3
echo "=== 2g ping ctl0:"; $IP netns exec ns-2g ping -c 2 -W 3 10.255.100.44 2>&1 | tail -1
echo "=== 5g ping ctl0:"; $IP netns exec ns-5g ping -c 2 -W 3 10.255.100.44 2>&1 | tail -1
