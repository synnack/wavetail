#!/bin/sh
# tunnel-setup: reconcile tunnel interfaces to the desired data plane mode.
# Idempotent: only creates/modifies what differs from the current state.
# Preserves MAC addresses across recreations to keep ARP caches valid.
#
# Usage:
#   tunnel-setup teardown
#   tunnel-setup vxlan <ctl1> <ctl2> [vni]
#   tunnel-setup ipsec <ctl1> <ctl2> [vni]
#   tunnel-setup gre   <ctl1> <ctl2>
#
# Design: the bridge (br100) and its IP are NEVER touched — only tunnel
# devices are created/destroyed. The vxlan MAC is preserved so ARP entries
# on the controllers stay valid across mode switches.

# The agent invokes us via system() under procd, which has a minimal PATH
# that misses /sbin (where the ip applet lives). Set it explicitly.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
export PATH

detect_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}'
}

ensure_bridge() {
    ip link show br100 >/dev/null 2>&1 || {
        ip link add br100 type bridge
        ip link set br100 up
    }
    # Ensure the tunnel IP exists on the bridge
    MYIP=$(detect_ip)
    [ -n "$MYIP" ] || return 1
    ip addr show dev br100 | grep -q "10.255.100.${MYIP##*.}/24" || \
        ip addr add "10.255.100.${MYIP##*.}/24" dev br100 2>/dev/null
    # netifd rebuilds br100 at boot with only the wifi ports — re-assert tunnel
    # membership on EVERY invocation, not just at device creation, or the tunnel
    # silently drops off the bridge after any reboot/wifi reload.
    for t in vxlan100 gre100 gre101; do
        if ip link show "$t" >/dev/null 2>&1; then
            ip link set "$t" master br100 2>/dev/null
            ip link set "$t" up 2>/dev/null
        fi
    done
    # Firewall: client frames transit br100 (tunnel) and br-lan (local) —
    # OpenWrt's default forward policy REJECTs traffic between un-zoned
    # interfaces. Idempotent, named section; no-op if it already exists.
    if ! uci -q get firewall.cfg_tunnel >/dev/null 2>&1; then
        uci set firewall.cfg_tunnel=zone
        uci set firewall.cfg_tunnel.name='tunnel'
        uci set firewall.cfg_tunnel.input='ACCEPT'
        uci set firewall.cfg_tunnel.output='ACCEPT'
        uci set firewall.cfg_tunnel.forward='ACCEPT'
        uci set firewall.cfg_tunnel.device='br100'
        uci -q add_list firewall.cfg_tunnel.network='tunnel'
        uci commit firewall
        /etc/init.d/firewall reload 2>/dev/null
    fi
}

# Get the MAC of an interface (or empty if it doesn't exist)
get_mac() {
    cat "/sys/class/net/$1/address" 2>/dev/null
}

# Delete a tunnel but preserve its MAC for recreation
del_preserve_mac() {
    local ifname="$1"
    if ip link show "$ifname" >/dev/null 2>&1; then
        OLD_MAC=$(get_mac "$ifname")
        ip link del "$ifname" 2>/dev/null
    else
        OLD_MAC=""
    fi
    # Persist across reboots/wifi reloads: a changed tunnel MAC blackholes
    # every peer's ARP cache until it re-resolves.
    if [ -n "$OLD_MAC" ]; then
        mkdir -p /etc/wifictl 2>/dev/null
        echo "$OLD_MAC" > "/etc/wifictl/${ifname}.mac"
    fi
}

# Return the persistent MAC for an interface (file), else empty
persistent_mac() {
    cat "/etc/wifictl/$1.mac" 2>/dev/null
}

# Create a vxlan device, reusing the previous MAC if available
create_vxlan() {
    local vni="$1" myip="$2" preserve_mac="$3"
    if [ -n "$preserve_mac" ]; then
        ip link add vxlan100 address "$preserve_mac" type vxlan id "$vni" local "$myip" dstport 4789 nolearning
    else
        ip link add vxlan100 type vxlan id "$vni" local "$myip" dstport 4789 nolearning
    fi
    ip link set vxlan100 master br100
    ip link set vxlan100 up
}

create_gre() {
    local myip="$1" remote="$2" ifname="$3" preserve_mac="$4"
    if [ -n "$preserve_mac" ]; then
        ip link add "$ifname" address "$preserve_mac" type gretap local "$myip" remote "$remote"
    else
        ip link add "$ifname" type gretap local "$myip" remote "$remote"
    fi
    ip link set "$ifname" master br100
    ip link set "$ifname" up
}

# Ensure the vxlan FDB has entries for the given controller IPs
ensure_vxlan_fdb() {
    # ONLY the primary controller gets an FDB entry. A dual-homed AP
    # (bridged) with tunnels to two unbonded controllers is a broadcast
    # loop unless the controllers run ESI-LAG — which they don't. The
    # standby stays cold (no FDB entry, no forwarding) until failover
    # re-runs this script with the roles swapped.
    local vni="$1"; shift
    local primary="$1"
    [ -n "$primary" ] || return 0
    bridge fdb show dev vxlan100 2>/dev/null | grep -q "dst $primary" || \
        bridge fdb append 00:00:00:00:00:00 dst "$primary" dev vxlan100 2>/dev/null
    # Remove any other permanent entries (stale/loop-forming)
    for dst in $(bridge fdb show dev vxlan100 2>/dev/null | grep "dst " | grep "00:00:00:00:00:00" | awk '{print $NF}'); do
        [ "$dst" = "$primary" ] || bridge fdb del 00:00:00:00:00:00 dev vxlan100 dst "$dst" 2>/dev/null
    done
}

# Check if a vxlan100 exists with the given VNI and controller peers,
# AND is a bridge port in br100. netifd can rebuild the device at boot
# leaving it unbridged (RX "otherhost" drops) — membership must be checked
# so the agent re-asserts it instead of no-op'ing.
vxlan_matches() {
    local vni="$1"; shift
    ip link show vxlan100 >/dev/null 2>&1 || return 1
    ip -d link show vxlan100 2>/dev/null | grep -q "vxlan id $vni " || return 1
    [ -d /sys/class/net/vxlan100/brport ] || return 1
    for ctl in "$@"; do
        bridge fdb show dev vxlan100 2>/dev/null | grep -q "dst $ctl" || return 1
    done
    return 0
}

# Check if a gretap pair exists with the given remote IPs,
# AND is a bridge port in br100 (same netifd rebuild hazard).
gre_matches() {
    local ctl1="$1" ctl2="$2"
    ip link show gre100 >/dev/null 2>&1 || return 1
    ip -d link show gre100 2>/dev/null | grep -q "remote $ctl1 " || return 1
    [ -d /sys/class/net/gre100/brport ] || return 1
    if [ -n "$ctl2" ]; then
        ip link show gre101 >/dev/null 2>&1 || return 1
        ip -d link show gre101 2>/dev/null | grep -q "remote $ctl2 " || return 1
        [ -d /sys/class/net/gre101/brport ] || return 1
    fi
    return 0
}

# Remove interfaces that don't belong to the desired mode
cleanup_extras() {
    local keep="$1" # vxlan|gre|gre-plain
    case "$keep" in
        vxlan)
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            ;;
        gre|gre-plain)
            ip link del vxlan100 2>/dev/null
            ;;
    esac
}

MYIP=$(detect_ip)
[ -n "$MYIP" ] || { echo "tunnel-setup: cannot detect IP" >&2; exit 1; }

case "$1" in
    teardown)
        ip link del vxlan100 2>/dev/null
        ip link del gre100 2>/dev/null
        ip link del gre101 2>/dev/null
        ;;
    vxlan|ipsec)
        cleanup_extras vxlan
        # $2=vni $3=ctl1 $4=ctl2
        VNI="${2:-100}"
        CTL1="${3:-}"; CTL2="${4:-}"
        ensure_bridge

        if vxlan_matches "$VNI" "$CTL1" "$CTL2"; then
            : # already correct, no-op
        else
            # Preserve the MAC so ARP caches on the controllers stay valid
            OLD_MAC=$(get_mac vxlan100)
            [ -n "$OLD_MAC" ] || OLD_MAC=$(persistent_mac vxlan100)
            ip link del vxlan100 2>/dev/null
            create_vxlan "$VNI" "$MYIP" "$OLD_MAC"
        fi
        ensure_vxlan_fdb "$VNI" "$CTL1" "$CTL2"

        # ipsec mode additionally ensures swanctl is running
        if [ "$1" = "ipsec" ]; then
            /etc/init.d/swanctl start 2>/dev/null || true
        fi
        ;;
    gre)
        cleanup_extras gre
        CTL1="${2:-}"; CTL2="${3:-}"
        ensure_bridge
        # WED (Wireless Ethernet Dispatch) on mt7915/mt7981 interacts badly with
        # gretap bridges — causes kernel WARNINGs and eventually a watchdog
        # reboot. If WED is enabled, warn the operator.
        if [ -f /sys/module/mt7915e/parameters/wed_enable ] && \
           grep -q "^Y$" /sys/module/mt7915e/parameters/wed_enable 2>/dev/null; then
            echo "tunnel-setup: WARNING: WED is enabled; gre mode on mt7915 requires wed_enable=N" >&2
        fi

        if gre_matches "$CTL1" "$CTL2"; then
            : # already correct
        else
            OLD_MAC_100=$(get_mac gre100)
            OLD_MAC_101=$(get_mac gre101)
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            create_gre "$MYIP" "$CTL1" "gre100" "$OLD_MAC_100"
            [ -n "$CTL2" ] && create_gre "$MYIP" "$CTL2" "gre101" "$OLD_MAC_101"
        fi
        # Remove vxlan if present (mode switch)
        ip link del vxlan100 2>/dev/null
        ;;
    gre-plain)
        cleanup_extras gre
        # Same datapath as vxlan (AP decrypts, plaintext in tunnel) but with
        # GRE encapsulation (~24 bytes overhead vs ~50 for VXLAN).
        CTL1="${2:-}"; CTL2="${3:-}"
        ensure_bridge
        if gre_matches "$CTL1" "$CTL2"; then
            :
        else
            OLD_MAC_100=$(get_mac gre100)
            OLD_MAC_101=$(get_mac gre101)
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            create_gre "$MYIP" "$CTL1" "gre100" "$OLD_MAC_100"
            [ -n "$CTL2" ] && create_gre "$MYIP" "$CTL2" "gre101" "$OLD_MAC_101"
        fi
        ip link del vxlan100 2>/dev/null
        ;;
    *)
        echo "usage: $0 {teardown|vxlan|ipsec|gre|gre-plain} ..." >&2
        exit 1
        ;;
esac
echo "tunnel-setup: $1 done"
