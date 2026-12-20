#!/bin/sh
# Move ONLY the STA traffic into a netns, keeping the AP role intact:
# - create a dedicated STA iface per band (sta-2g on phy0, sta-5g on phy1)
#   with unique MACs
# - move each wiphy into sta-ns, run supplicants inside, assign client IPs
# - move the wiphys back afterwards (wifictl agent keeps its mon0)
# - the veth pair gives the ns a control channel
set -e
export PATH=/usr/sbin:/sbin:/usr/bin:/bin
NS=sta-ns

# stop host-side supplicants on STA ifaces
for p in $(ps w | grep "wpa-sta" | grep -v grep | awk '{print $1}'); do kill -9 $p 2>/dev/null; done
ip netns del $NS 2>/dev/null || true
mkdir -p /var/run/netns
ip netns add $NS

# fresh dedicated STA ifaces with unique MACs (last octet +2 on each band's AP MAC)
iw phy phy0 interface add sta-2g type managed addr 80:af:ca:e4:19:da
iw phy phy1 interface add sta-5g type managed addr 82:af:ca:e4:19:db

# move both wiphys into the ns (this carries their ifaces)
iw phy phy0 set netns name $NS
iw phy phy1 set netns name $NS

# control veth
ip link add veth-sta type veth peer name veth-ns
ip link set veth-ns netns $NS
ip addr add 10.255.101.1/24 dev veth-sta
ip link set veth-sta up
ip netns exec $NS ip addr add 10.255.101.2/24 dev veth-ns
ip netns exec $NS ip link set veth-ns up
ip netns exec $NS ip link set lo up

# client IPs inside the ns (tunnel subnet, no conflict now: it's a separate table)
ip netns exec $NS ip link set sta-2g up
ip netns exec $NS ip link set sta-5g up
ip netns exec $NS ip addr add 10.255.100.210/24 dev sta-2g
ip netns exec $NS ip addr add 10.255.100.211/24 dev sta-5g

# supplicants inside the ns
ip netns exec $NS sh -c 'wpa_supplicant -Dnl80211 -i sta-2g -c /tmp/wpa-sta0.conf -B'
ip netns exec $NS sh -c 'wpa_supplicant -Dnl80211 -i sta-5g -c /tmp/wpa-sta1.conf -B'

echo "=== ns ifaces:"
ip netns exec $NS ip -br addr show | grep -E "sta-|veth"
echo "=== associations:"
ip netns exec $NS sh -c 'iw dev sta-2g link | head -2; iw dev sta-5g link | head -2'
