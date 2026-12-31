#!/bin/sh
# Local integration test for client-to-client forwarding through a shared
# bridge port (controller split0 TAP and AP wireless BSS port topologies).
#
# Two client namespaces are attached behind one bridge port, matching a
# controller-handshake split-MAC client population on split0 or multiple clients
# sharing one wireless BSS bridge port in vxlan/greplain modes. A small L2
# relay emulates the dataplane uplink/downlink around that shared port.
#
# Production disables generic BUM flooding on these ports, so the test
# pre-populates client neighbor entries and verifies known-unicast ICMP echo
# (ping) in both directions. With bridge hairpin off ping must fail; with
# hairpin on it must pass. No lab VMs are required.
set -eu

if [ "${WAVETAIL_HAIRPIN_INNER:-}" != "1" ]; then
    if ! unshare -Urn true 2>/dev/null; then
        echo "FAIL: unshare -Urn is required for client-to-client hairpin integration test" >&2
        exit 1
    fi
    for hairpin_case in split0 wifi0; do
        unshare -Urn env WAVETAIL_HAIRPIN_INNER=1 WAVETAIL_HAIRPIN_CASE="$hairpin_case" \
            sh "$0" "$@"
    done
    echo "client-to-client bridge hairpin ping OK (split0 + wifi0)"
    exit 0
fi

for tool in ip bridge nsenter python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "FAIL: required tool missing: $tool" >&2
        exit 1
    fi
done

hairpin_case="${WAVETAIL_HAIRPIN_CASE:-split0}"
case "$hairpin_case" in
    split0) bridge_port="split0" ;;
    wifi0) bridge_port="wifi0" ;;
    *)
        echo "FAIL: unknown hairpin case: $hairpin_case" >&2
        exit 1
        ;;
esac

tmpdir=$(mktemp -d /tmp/opencode/wavetail-hairpin.XXXXXX)
client_a_pid=""
client_b_pid=""
relay_pid=""
cleanup() {
    [ -n "$relay_pid" ] && kill "$relay_pid" 2>/dev/null || true
    [ -n "$client_a_pid" ] && kill "$client_a_pid" 2>/dev/null || true
    [ -n "$client_b_pid" ] && kill "$client_b_pid" 2>/dev/null || true
    rm -rf "$tmpdir"
}
trap cleanup EXIT INT TERM

cat > "$tmpdir/relay.py" <<'PY'
#!/usr/bin/env python3
import select
import socket
import sys

ETH_P_ALL = 3
MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")
BROADCAST = b"\xff" * 6


def open_sock(ifname):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                         socket.htons(ETH_P_ALL))
    sock.bind((ifname, 0))
    sock.setblocking(False)
    return sock


def main():
    hub, client_a, client_b = sys.argv[1], sys.argv[2], sys.argv[3]
    sock_hub = open_sock(hub)
    sock_a = open_sock(client_a)
    sock_b = open_sock(client_b)
    socks = [sock_hub, sock_a, sock_b]
    while True:
        ready, _, _ = select.select(socks, [], [], 30)
        if not ready:
            return 0
        for sock in ready:
            while True:
                try:
                    data, addr = sock.recvfrom(65535)
                except BlockingIOError:
                    break
                if addr[2] == socket.PACKET_OUTGOING:
                    continue
                if len(data) < 6:
                    continue
                if sock is sock_hub:
                    dst = data[:6]
                    is_multicast = bool(dst[0] & 1)
                    if dst == MAC_A or dst == BROADCAST or is_multicast:
                        sock_a.send(data)
                    if dst == MAC_B or dst == BROADCAST or is_multicast:
                        sock_b.send(data)
                else:
                    sock_hub.send(data)


if __name__ == "__main__":
    sys.exit(main())
PY

cat > "$tmpdir/ping.py" <<'PY'
#!/usr/bin/env python3
import os
import socket
import struct
import sys
import time


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return (~total) & 0xffff


def main():
    dst = sys.argv[1]
    ident = os.getpid() & 0xffff
    seq = 1
    payload = b"wavetail-hairpin-ping"
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    csum = checksum(header + payload)
    header = struct.pack("!BBHHH", 8, 0, csum, ident, seq)
    packet = header + payload
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.settimeout(1.0)
    sock.sendto(packet, (dst, 0))
    deadline = time.time() + 1.0
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            break
        if addr[0] != dst:
            continue
        ihl = (data[0] & 0x0f) * 4
        if len(data) < ihl + 8:
            continue
        icmp_type, code, _, reply_ident, reply_seq = struct.unpack(
            "!BBHHH", data[ihl:ihl + 8])
        if (icmp_type == 0 and code == 0 and
                reply_ident == ident and reply_seq == seq):
            print("reply from", dst)
            return 0
    print("no reply from", dst)
    return 1


if __name__ == "__main__":
    sys.exit(main())
PY

move_to_netns() {
    iface="$1"
    target_pid="$2"
    attempts=0
    while ! ip link set "$iface" netns "$target_pid" 2>/dev/null; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 100 ]; then
            echo "FAIL: could not move $iface to netns $target_pid" >&2
            exit 1
        fi
        sleep 0.05
    done
}

ip link add br100 type bridge
ip link add "$bridge_port" type veth peer name hub0
ip link set "$bridge_port" master br100
ip link set "$bridge_port" up
ip link set hub0 up
ip link set br100 up
bridge link set dev "$bridge_port" flood off bcast_flood off mcast_flood off

unshare -n sleep 60 &
client_a_pid=$!
unshare -n sleep 60 &
client_b_pid=$!

ip link add ca type veth peer name ca0
ip link add cb type veth peer name cb0
move_to_netns ca "$client_a_pid"
move_to_netns cb "$client_b_pid"
ip link set ca0 up
ip link set cb0 up

nsenter -t "$client_a_pid" -n sh -c '
    set -e
    ip link set lo up
    ip link set ca address 02:00:00:00:00:01
    ip addr add 192.0.2.1/24 dev ca
    ip link set ca up
    ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 nud permanent dev ca
'
nsenter -t "$client_b_pid" -n sh -c '
    set -e
    ip link set lo up
    ip link set cb address 02:00:00:00:00:02
    ip addr add 192.0.2.2/24 dev cb
    ip link set cb up
    ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:01 nud permanent dev cb
'

python3 "$tmpdir/relay.py" hub0 ca0 cb0 &
relay_pid=$!
sleep 0.3

bridge link set dev "$bridge_port" hairpin off
if nsenter -t "$client_a_pid" -n python3 "$tmpdir/ping.py" 192.0.2.2 >/dev/null 2>&1; then
    echo "FAIL: $bridge_port client-to-client ping succeeded with hairpin off" >&2
    exit 1
fi

bridge link set dev "$bridge_port" hairpin on
if ! nsenter -t "$client_a_pid" -n python3 "$tmpdir/ping.py" 192.0.2.2; then
    echo "FAIL: $bridge_port client A -> client B ping failed with hairpin on" >&2
    exit 1
fi
if ! nsenter -t "$client_b_pid" -n python3 "$tmpdir/ping.py" 192.0.2.1; then
    echo "FAIL: $bridge_port client B -> client A ping failed with hairpin on" >&2
    exit 1
fi

echo "client-to-client bridge hairpin ping OK ($hairpin_case)"
