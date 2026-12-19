#!/bin/sh
# tunnel-setup: create/destroy tunnel interfaces per data plane mode.
# Usage:
#   tunnel-setup teardown
#   tunnel-setup vxlan <ctl1> <ctl2> [vni]
#   tunnel-setup ipsec <ctl1> <ctl2> [vni]
#   tunnel-setup gre   <ctl1> <ctl2>
# The AP's own IP is auto-detected from the default route.

detect_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null | grep -o 'src [0-9.]*' | awk '{print $2}'
}

setup_vxlan() {
    VNI="${1:-100}"
    MYIP=$(detect_ip)
    [ -n "$MYIP" ] || return 1
    ip link show vxlan100 >/dev/null 2>&1 || {
        ip link add vxlan100 type vxlan id "$VNI" local "$MYIP" dstport 4789 nolearning
        ip link set vxlan100 master br100 2>/dev/null
        ip link set vxlan100 up
    }
    shift
    for ctl in "$@"; do
        [ -n "$ctl" ] || continue
        bridge fdb show dev vxlan100 2>/dev/null | grep -q "dst $ctl" || \
            bridge fdb append 00:00:00:00:00:00 dst "$ctl" dev vxlan100 2>/dev/null
    done
}

setup_gre() {
    MYIP=$(detect_ip)
    [ -n "$MYIP" ] || return 1
    CTL1="${1:-}"; CTL2="${2:-}"
    [ -n "$CTL1" ] || return 1
    # Primary GRE to the first controller; a second gretap to the secondary
    # is added when it becomes primary (BFD-driven failover is future work;
    # for now both tunnels exist and br100 floods).
    ip link show gre100 >/dev/null 2>&1 || {
        ip link add gre100 type gretap local "$MYIP" remote "$CTL1"
        ip link set gre100 master br100 2>/dev/null
        ip link set gre100 up
    }
    if [ -n "$CTL2" ]; then
        ip link show gre101 >/dev/null 2>&1 || {
            ip link add gre101 type gretap local "$MYIP" remote "$CTL2"
            ip link set gre101 master br100 2>/dev/null
            ip link set gre101 up
        }
    fi
}

teardown() {
    ip link del vxlan100 2>/dev/null
    ip link del gre100 2>/dev/null
    ip link del gre101 2>/dev/null
}

case "$1" in
    teardown)
        teardown
        ;;
    vxlan)
        # $2=vni $3=ctl1 $4=ctl2
        ip link show br100 >/dev/null 2>&1 || ip link add br100 type bridge
        ip link set br100 up 2>/dev/null
        teardown
        setup_vxlan "${2:-100}" "$3" "$4"
        ;;
    ipsec)
        # Same as vxlan; swanctl (installed via ap_ipsec) encrypts the underlay
        ip link show br100 >/dev/null 2>&1 || ip link add br100 type bridge
        ip link set br100 up 2>/dev/null
        teardown
        setup_vxlan "${2:-100}" "$3" "$4"
        /etc/init.d/swanctl start 2>/dev/null || true
        ;;
    gre)
        ip link show br100 >/dev/null 2>&1 || ip link add br100 type bridge
        ip link set br100 up 2>/dev/null
        teardown
        setup_gre "$2" "$3"
        ;;
    *)
        echo "usage: $0 {teardown|vxlan|ipsec|gre} ..." >&2
        exit 1
        ;;
esac
echo "tunnel-setup: $1 done"
