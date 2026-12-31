#!/bin/sh
# Unit test for tests/lab-sta-mode.sh using fake netns/ip/wpa/udhcpc tools.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
script="$root/tests/lab-sta-mode.sh"

tmp=$(mktemp -d /tmp/opencode/wavetail-lab-sta-test.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/state"
log="$tmp/state/calls.log"
: > "$log"

if grep -q 'sleep' "$script"; then
    echo "FAIL: lab-sta-mode.sh must not use sleep" >&2
    exit 1
fi
grep -q 'wpa_cli .* -a ' "$script" || {
    echo "FAIL: lab-sta-mode.sh must run an event action script" >&2
    exit 1
}

cat > "$tmp/fake-udhcpc-default.sh" <<'EOF'
#!/bin/sh
echo "udhcpc-default $1 $interface" >> "$LAB_TEST_LOG"
exit 0
EOF
chmod 755 "$tmp/fake-udhcpc-default.sh"

cat > "$tmp/bin/ip" <<'EOF'
#!/bin/sh
echo "ip $*" >> "$LAB_TEST_LOG"
if [ "$1" = "netns" ] && [ "$2" = "list" ]; then
    printf 'ns-2g\nns-5g\n'
    exit 0
fi
if [ "$1" = "netns" ] && [ "$2" = "exec" ]; then
    ns="$3"
    shift 3
    LAB_NETNS="$ns" exec "$@"
fi
if [ "$1" = "link" ] && [ "$2" = "show" ] && [ "$3" = "dev" ]; then
    case "$4" in
        sta-2g) [ "${LAB_NETNS:-}" = "ns-2g" ] && exit 0 || exit 1 ;;
        sta-5g) [ "${LAB_NETNS:-}" = "ns-5g" ] && exit 0 || exit 1 ;;
        *) exit 1 ;;
    esac
fi
if [ "$1" = "-6" ] && [ "$2" = "addr" ] && [ "$3" = "show" ]; then
    echo "2: sta-2g    inet6 fe80::ca:ff:fe00:1/64 scope link"
    exit 0
fi
if [ "$1" = "-4" ] && [ "$2" = "-o" ] && [ "$3" = "addr" ] && [ "$4" = "show" ]; then
    case "$6" in
        sta-2g) echo "2: sta-2g    inet 10.255.100.210/24 brd 10.255.100.255 scope global sta-2g" ;;
        sta-5g) echo "3: sta-5g    inet 10.255.100.211/24 brd 10.255.100.255 scope global sta-5g" ;;
        *) exit 1 ;;
    esac
    exit 0
fi
if [ "$1" = "route" ] && [ "$2" = "show" ] && [ "$3" = "default" ] && [ "$4" = "dev" ]; then
    echo "default via 10.255.100.1 dev $5"
    exit 0
fi
if [ "$1" = "-4" ] && [ "$2" = "route" ] && [ "$3" = "show" ] && [ "$4" = "dev" ]; then
    echo "10.255.100.0/24 dev $5 scope link"
    exit 0
fi
exit 0
EOF
chmod 755 "$tmp/bin/ip"

cat > "$tmp/bin/wpa_supplicant" <<'EOF'
#!/bin/sh
echo "wpa_supplicant $*" >> "$LAB_TEST_LOG"
exit 0
EOF
chmod 755 "$tmp/bin/wpa_supplicant"

cat > "$tmp/bin/wpa_cli" <<'EOF'
#!/bin/sh
iface=""
action=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i) iface="$2"; shift 2 ;;
        -a) action="$2"; shift 2 ;;
        -p|-P) shift 2 ;;
        *) shift ;;
    esac
done
echo "wpa_cli action=$action iface=$iface" >> "$LAB_TEST_LOG"
"$action" "$iface" CONNECTED
exit 0
EOF
chmod 755 "$tmp/bin/wpa_cli"

cat > "$tmp/bin/udhcpc" <<'EOF'
#!/bin/sh
iface=""
dscript=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i) iface="$2"; shift 2 ;;
        -s) dscript="$2"; shift 2 ;;
        *) shift ;;
    esac
done
echo "udhcpc iface=$iface script=$dscript" >> "$LAB_TEST_LOG"
interface="$iface" "$dscript" deconfig
interface="$iface" "$dscript" bound
exit 0
EOF
chmod 755 "$tmp/bin/udhcpc"

cat > "$tmp/bin/odhcp6c" <<'EOF'
#!/bin/sh
echo "odhcp6c $*" >> "$LAB_TEST_LOG"
exit 0
EOF
chmod 755 "$tmp/bin/odhcp6c"

cat > "$tmp/bin/nft" <<'EOF'
#!/bin/sh
echo "nft $*" >> "$LAB_TEST_LOG"
exit 0
EOF
chmod 755 "$tmp/bin/nft"

out=$(
    LAB_STA_TMPDIR="$tmp/state" \
    UDHCPC_SCRIPT="$tmp/fake-udhcpc-default.sh" \
    LAB_TEST_LOG="$log" \
    PATH="$tmp/bin:$PATH" \
    bash "$script" sta-2g wifictl-gre-2g 86:f3:d5:4f:32:62 \
        sta-5g wifictl-gre-5g aa:f3:d5:4f:32:63 wifictl-lab-test-key 2>&1
)
printf '%s\n' "$out"

printf '%s\n' "$out" | grep -Fqx 'RESULT sta-2g 10.255.100.210 10.255.100.1' || {
    echo "FAIL: missing 2g RESULT" >&2
    exit 1
}
printf '%s\n' "$out" | grep -Fqx 'RESULT sta-5g 10.255.100.211 10.255.100.1' || {
    echo "FAIL: missing 5g RESULT" >&2
    exit 1
}
grep -Fq 'ip netns exec ns-2g wpa_supplicant' "$log" || {
    echo "FAIL: 2g wpa_supplicant did not run in its netns" >&2
    exit 1
}
grep -Fq 'ip netns exec ns-5g wpa_supplicant' "$log" || {
    echo "FAIL: 5g wpa_supplicant did not run in its netns" >&2
    exit 1
}
grep -Fq 'wpa_cli action=' "$log" || {
    echo "FAIL: event action monitor was not started" >&2
    exit 1
}
grep -Fq 'odhcp6c -s /bin/true -Nnone' "$log" || {
    echo "FAIL: router solicitation client was not started" >&2
    exit 1
}
grep -Fq 'udhcpc iface=sta-2g' "$log" || {
    echo "FAIL: 2g DHCP client was not started" >&2
    exit 1
}
grep -Fq 'udhcpc iface=sta-5g' "$log" || {
    echo "FAIL: 5g DHCP client was not started" >&2
    exit 1
}
echo "lab-sta-mode event-driven test OK"
