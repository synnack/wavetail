#!/bin/sh
# Unit test for ap/radio-mode.sh using fake netns/ip/iw/wifi/init tools.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
script="$root/ap/radio-mode.sh"

tmp=$(mktemp -d /tmp/opencode/wavetail-radio-mode-test.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
state="$tmp/state"
mkdir -p "$state/sys/main" "$state/sys/ns-2g" "$state/sys/ns-5g" \
         "$state/band" "$state/pidns" "$state/init" "$state/bin" "$state/proc" \
         "$state/run/hostapd" "$state/run/wpa_supplicant"
log="$state/calls.log"
: > "$log"

# Two radios: phy14 is 2g, phy15 is 5g, both initially in main.
: > "$state/sys/main/phy14"
: > "$state/sys/main/phy15"
printf '2g\n' > "$state/band/phy14"
printf '5g\n' > "$state/band/phy15"

cat > "$state/bin/ip" <<'EOF'
#!/bin/sh
state="$LAB_TEST_STATE"
echo "ip $*" >> "$state/calls.log"
if [ "$1" = "netns" ] && [ "$2" = "list" ]; then
    for d in "$state"/sys/*; do
        n=$(basename "$d")
        [ "$n" = "main" ] || echo "$n"
    done
    exit 0
fi
if [ "$1" = "netns" ] && [ "$2" = "add" ]; then
    mkdir -p "$state/sys/$3"
    exit 0
fi
if [ "$1" = "netns" ] && [ "$2" = "del" ]; then
    rm -rf "$state/sys/$3"
    exit 0
fi
if [ "$1" = "netns" ] && [ "$2" = "identify" ]; then
    [ -f "$state/pidns/$3" ] && cat "$state/pidns/$3"
    exit 0
fi
if [ "$1" = "netns" ] && [ "$2" = "pids" ]; then
    exit 0
fi
if [ "$1" = "netns" ] && [ "$2" = "exec" ]; then
    ns="$3"
    shift 3
    echo "$ns" > "$state/pidns/$$"
    LAB_NETNS="$ns" RADIO_MODE_SYS_IEEE80211="$state/sys/$ns" exec "$@"
fi
exit 0
EOF
chmod 755 "$state/bin/ip"

cat > "$state/bin/iw" <<'EOF'
#!/bin/sh
state="$LAB_TEST_STATE"
echo "iw ${LAB_NETNS:-main} $*" >> "$state/calls.log"
if [ "$1" = "phy" ] && [ "$3" = "info" ]; then
    case "$(cat "$state/band/$2" 2>/dev/null)" in
        2g) echo "Band 1:" ;;
        5g) echo "Band 2:" ;;
    esac
    exit 0
fi
if [ "$1" = "phy" ] && [ "$3" = "set" ] && [ "$4" = "netns" ]; then
    phy="$2"
    pid="$5"
    src="${LAB_NETNS:-main}"
    if [ -f "$state/pidns/$pid" ]; then
        dst=$(cat "$state/pidns/$pid")
    else
        dst=main
    fi
    mv "$state/sys/$src/$phy" "$state/sys/$dst/$phy"
    exit 0
fi
exit 0
EOF
chmod 755 "$state/bin/iw"

cat > "$state/bin/wifi" <<'EOF'
#!/bin/sh
echo "wifi $*" >> "$LAB_TEST_STATE/calls.log"
exit 0
EOF
chmod 755 "$state/bin/wifi"

for svc in wavetail-agent wavetail-telemetry wavetail-sta-sim wpad; do
    cat > "$state/init/$svc" <<EOF
#!/bin/sh
echo "$svc \$*" >> "\$LAB_TEST_STATE/calls.log"
exit 0
EOF
    chmod 755 "$state/init/$svc"
done

cat > "$tmp/lab-sta-mode.sh" <<'EOF'
#!/bin/sh
echo "lab-sta-mode $*" >> "$LAB_TEST_STATE/calls.log"
exit 0
EOF
chmod 755 "$tmp/lab-sta-mode.sh"

cat > "$state/bin/fake-sta-sim" <<'EOF'
#!/bin/sh
state="$LAB_TEST_STATE"
echo "sta-sim ${LAB_NETNS:-main} $*" >> "$state/calls.log"
read -r psk || true
echo "sta-sim-psk $psk" >> "$state/calls.log"
exit 0
EOF
chmod 755 "$state/bin/fake-sta-sim"

run_mode() {
    LAB_TEST_STATE="$state" \
    RADIO_MODE_INIT_DIR="$state/init" \
    RADIO_MODE_SYS_IEEE80211="$state/sys/main" \
    RADIO_MODE_TMP="$state/tmp" \
    RADIO_MODE_PROC_DIR="$state/proc" \
    RADIO_MODE_RUN_DIR="$state/run" \
    LAB_STA_MODE_SCRIPT="$tmp/lab-sta-mode.sh" \
    STA_2G_MAC=02:ca:00:00:00:11 \
    STA_5G_MAC=02:ca:00:00:00:12 \
    PATH="$state/bin:$PATH" \
    sh "$script" "$@"
}

mkdir -p "$state/tmp"

run_mode sta-netns wifictl-gre-2g 86:f3:d5:4f:32:62 \
    wifictl-gre-5g aa:f3:d5:4f:32:63 wifictl-lab-test-key
grep -Fq 'wifi down' "$log" || { echo "FAIL: sta-netns did not stop AP wifi" >&2; exit 1; }
grep -Fq 'wavetail-agent stop' "$log" || { echo "FAIL: agent not stopped" >&2; exit 1; }
[ -f "$state/sys/ns-2g/phy14" ] || { echo "FAIL: 2g phy not moved to ns-2g" >&2; exit 1; }
[ -f "$state/sys/ns-5g/phy15" ] || { echo "FAIL: 5g phy not moved to ns-5g" >&2; exit 1; }
grep -Fq 'iw ns-2g phy phy14 interface add sta-2g type managed addr 02:ca:00:00:00:11' "$log" || {
    echo "FAIL: sta-2g not created with requested MAC" >&2
    exit 1
}
grep -Fq 'iw ns-5g phy phy15 interface add sta-5g type managed addr 02:ca:00:00:00:12' "$log" || {
    echo "FAIL: sta-5g not created with requested MAC" >&2
    exit 1
}
grep -Fq 'lab-sta-mode sta-2g wifictl-gre-2g 86:f3:d5:4f:32:62 sta-5g wifictl-gre-5g aa:f3:d5:4f:32:63 wifictl-lab-test-key' "$log" || {
    echo "FAIL: lab-sta-mode not called with target args" >&2
    exit 1
}

: > "$log"
STA_2G_FREQ=2437 STA_5G_FREQ=5180 STA_SIM_BIN="$state/bin/fake-sta-sim" \
STA_SIM_CLIENTS=7 STA_SIM_START_MS=123 STA_SIM_SUITE=psk3 STA_SIM_MIC=cmac \
    run_mode sta-sim wifictl-gre-2g 86:f3:d5:4f:32:62 \
    wifictl-gre-5g aa:f3:d5:4f:32:63 wifictl-lab-test-key
grep -Fq 'iw ns-2g phy phy14 interface add mon2 type monitor' "$log" || {
    echo "FAIL: 2g monitor not created" >&2
    exit 1
}
grep -Fq 'iw ns-5g phy phy15 interface add mon5 type monitor' "$log" || {
    echo "FAIL: 5g monitor not created" >&2
    exit 1
}
grep -Fq 'iw ns-2g dev mon2 set freq 2437' "$log" || {
    echo "FAIL: 2g monitor frequency not set" >&2
    exit 1
}
grep -Fq 'iw ns-5g dev mon5 set freq 5180' "$log" || {
    echo "FAIL: 5g monitor frequency not set" >&2
    exit 1
}
for _ in 1 2 3 4 5 6 7 8 9 10; do
    grep -Fq 'sta-sim ns-2g -i mon2 -p - -B 2g -b 86:f3:d5:4f:32:62 -s wifictl-gre-2g -n 7 -r 123 -k psk3 -m cmac' "$log" &&
    grep -Fq 'sta-sim ns-5g -i mon5 -p - -B 5g -b aa:f3:d5:4f:32:63 -s wifictl-gre-5g -n 7 -r 123 -k psk3 -m cmac' "$log" &&
    grep -Fq 'sta-sim-psk wifictl-lab-test-key' "$log" && break
    sleep 0.05
done
grep -Fq 'sta-sim ns-2g -i mon2 -p - -B 2g -b 86:f3:d5:4f:32:62 -s wifictl-gre-2g -n 7 -r 123 -k psk3 -m cmac' "$log" || {
    echo "FAIL: 2g sta-sim not started correctly" >&2
    exit 1
}
grep -Fq 'sta-sim ns-5g -i mon5 -p - -B 5g -b aa:f3:d5:4f:32:63 -s wifictl-gre-5g -n 7 -r 123 -k psk3 -m cmac' "$log" || {
    echo "FAIL: 5g sta-sim not started correctly" >&2
    exit 1
}
grep -Fq 'sta-sim-psk wifictl-lab-test-key' "$log" || {
    echo "FAIL: sta-sim psk not passed on stdin" >&2
    exit 1
}

: > "$log"
sleep 300 &
fake_sim_pid=$!
mkdir -p "$state/proc/$fake_sim_pid"
printf '%s' "wavetail-sta-sim 300" > "$state/proc/$fake_sim_pid/cmdline"
run_mode agent
state_after=$(awk '{print $3}' "/proc/$fake_sim_pid/stat" 2>/dev/null || echo Z)
[ "$state_after" = "Z" ] || {
    echo "FAIL: stale sta-sim process was not cleaned up" >&2
    kill -9 "$fake_sim_pid" 2>/dev/null || true
    exit 1
}
wait "$fake_sim_pid" 2>/dev/null || true
[ -f "$state/sys/main/phy14" ] || { echo "FAIL: 2g phy not returned to main" >&2; exit 1; }
[ -f "$state/sys/main/phy15" ] || { echo "FAIL: 5g phy not returned to main" >&2; exit 1; }
[ ! -d "$state/sys/ns-2g" ] || { echo "FAIL: ns-2g not deleted" >&2; exit 1; }
[ ! -d "$state/sys/ns-5g" ] || { echo "FAIL: ns-5g not deleted" >&2; exit 1; }
grep -Fq 'wifi up' "$log" || { echo "FAIL: agent mode did not restore wifi" >&2; exit 1; }
grep -Fq 'wpad start' "$log" || { echo "FAIL: wpad not restarted" >&2; exit 1; }
grep -Fq 'wavetail-agent start' "$log" || { echo "FAIL: agent not started" >&2; exit 1; }
grep -Fq 'wavetail-telemetry start' "$log" || { echo "FAIL: telemetry not started" >&2; exit 1; }

echo "radio-mode test OK"
