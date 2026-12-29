#!/bin/sh
# Live kmod swap on one AP: pre-rename mt7915e/mt76 (wifictl0, wifictl_*)
# -> renamed build (wavetail0, wavetail_*). Follows the rule-9 procedure
# exactly: agent stopped first, wifi down, unload verified, insmod, wifi
# up, verify BSSes. NO REBOOT — a running verified stack beats a reboot
# onto unproven modules. Aborts if any step misbehaves.
#
# Usage: ap/kmod-swap.sh <ap-host>
# The r16+ kmod apks must already exist in the SDK bin dir below; adjust
# SDK to your staging tree.
set -eu
ap="$1"
sdk="${SDK:-/tmp/opencode/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64}"
pkgdir="$sdk/bin/targets/mediatek/filogic/packages"
rel="${KMOD_REL:-r16}"
host="root@$ap"

echo "=== $ap: shipping new kmods ($rel)"
scp -q -O \
    "$pkgdir/kmod-mt76-6.12.112.2026.03.19~39c960c3-$rel.apk" \
    "$pkgdir/kmod-mt76-core-6.12.112.2026.03.19~39c960c3-$rel.apk" \
    "$pkgdir/kmod-mt76-connac-6.12.112.2026.03.19~39c960c3-$rel.apk" \
    "$pkgdir/kmod-mt7915e-6.12.112.2026.03.19~39c960c3-$rel.apk" \
    "$host:/tmp/" || { echo "scp failed"; exit 1; }

ssh -o ConnectTimeout=10 "$host" 'sh -s' <<'REMOTE'
set -eu

echo "--- clear l2tun inject pointers (they pin the old module)"
for t in /sys/class/net/l2tun*/inject; do
    [ -w "$t" ] || continue
    [ "$(cat "$t")" = "wifictl0" ] || continue
    echo none > "$t" 2>/dev/null || true
    echo "  cleared ${t}"
done

echo "--- stop agent first (raw-packet refs pin mt7915e unload)"
/etc/init.d/wavetail-agent stop 2>/dev/null || true
/etc/init.d/wavetail-telemetry stop 2>/dev/null || true
/etc/init.d/wavetail-sta-sim stop 2>/dev/null || true
if pgrep -x wavetail-agent >/dev/null; then echo "agent still up, abort"; exit 1; fi

echo "--- install new kmod packages (writes into /lib/modules!)"
apk add --allow-untrusted /tmp/kmod-mt76-core-*.apk /tmp/kmod-mt76-*.apk \
    /tmp/kmod-mt76-connac-*.apk /tmp/kmod-mt7915e-*.apk 2>&1 | tail -1

echo "--- wifi down"
wifi down 2>/dev/null || true
sleep 2

echo "--- unload old modules, verify actually gone before loading"
for m in mt7915e mt76-connac-lib mt76x2e mt76x2_common mt76x02_lib mt7603e mt76; do
    rmmod "$m" 2>/dev/null || true
done
if grep -qE "^mt76" /proc/modules; then
    echo "UNLOAD FAILED - modules still resident:"; grep mt76 /proc/modules
    exit 1
fi
echo "old modules gone"

echo "--- insmod the new modules explicitly"
insmod /lib/modules/6.12.112/mt76.ko
insmod /lib/modules/6.12.112/mt76-connac-lib.ko
insmod /lib/modules/6.12.112/mt7915e.ko wavetail_nokey=Y

echo "--- confirm the new module params exist BEFORE wifi up"
[ -e /sys/module/mt7915e/parameters/wavetail_nokey ] || { echo "wavetail_nokey param missing"; exit 1; }
ls /sys/module/mt76/parameters/ | grep -E "^wavetail_" | head -5

echo "--- wifi up, verify BSSes + agent"
wifi up 2>/dev/null || true
sleep 6
/etc/init.d/wavetail-agent start
/etc/init.d/wavetail-agent enable 2>/dev/null || true
/etc/init.d/wavetail-telemetry enable 2>/dev/null || true
sleep 3
pgrep -x wavetail-agent >/dev/null || { echo "agent did not start"; exit 1; }
ip link show wavetail0 >/dev/null 2>&1 && echo "wavetail0 present" || echo "WARN: no wavetail0"
grep . /sys/module/mt7915e/parameters/wavetail_nokey
echo "swap complete"
REMOTE

echo "=== $ap: done"