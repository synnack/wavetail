#!/bin/sh
# Exercises the wifictl -> wavetail migration scripts in sandboxes:
# - controller: file moves preserve PKI/fleet bytes, old services and
#   binaries are torn down, marker files do not re-run backfills, the run
#   is idempotent, and a fresh host is a no-op
# - AP: old init scripts are stopped and disabled, configs and .mac state
#   move, uci files are copied to their new names
# - tunnel-setup tolerates both module generations (data_dev/mt76_param)
# - the deployed-RADIUS-secret extraction used by the wavetail role
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Controller migration
# ---------------------------------------------------------------------------
T=$(mktemp -d /tmp/opencode/wavetail-migrate-ctl.XXXXXX)
trap 'rm -rf "$T"' EXIT

mkdir -p "$T/etc/wifictl/pki" "$T/var/lib/wifictl/fleet" \
    "$T/var/lib/wifictl/floorplans" "$T/var/lib/wifictl/huginn-muninn" \
    "$T/var/lib/wifictl/oui" "$T/var/log/wifictl" \
    "$T/usr/local/bin" "$T/etc/systemd/system" "$T/opt/wifictl-floorplan-venv"
echo CA-SENTINEL > "$T/etc/wifictl/pki/ca.key"
echo FLEET-SENTINEL > "$T/etc/wifictl/fleet.kdl"
echo SECRET-SENTINEL > "$T/etc/wifictl/ui-session-secret"
echo gitdir > "$T/var/lib/wifictl/fleet/HEAD"
touch "$T/var/lib/wifictl-channel-live-backfill-v1"
touch "$T/etc/systemd/system/wifictl-controller.service" \
    "$T/etc/systemd/system/wifictl-ui.service" \
    "$T/etc/systemd/system/wifictl-huginn-update.timer" \
    "$T/etc/systemd/system/wifictl-underlay.service" \
    "$T/etc/systemd/system/wifictl-vxlan.service"
touch "$T/usr/local/bin/wifictl-controller" "$T/usr/local/bin/wifictl"
touch "$T/etc/sysctl.d-x" 2>/dev/null || true
mkdir -p "$T/etc/sysctl.d"
touch "$T/etc/sysctl.d/99-wifictl-splitmac.conf"
touch "$T/opt/wifictl-floorplan-venv/bin"

cat > "$T/systemctl-stub" <<'EOF'
#!/bin/sh
echo "$@" >> "${SYSTEMCTL_LOG:?}/log"
exit 0
EOF
chmod 755 "$T/systemctl-stub"
mkdir -p "$T/logdir"

ROOT="$T" SYSTEMCTL="$T/systemctl-stub" SYSTEMCTL_LOG="$T/logdir" \
    sh ansible/roles/base/files/migrate-from-wifictl.sh

[ "$(cat "$T/etc/wavetail/pki/ca.key")" = CA-SENTINEL ] || fail "CA key not preserved byte-for-byte"
[ "$(cat "$T/etc/wavetail/fleet.kdl")" = FLEET-SENTINEL ] || fail "fleet.kdl not preserved"
[ "$(cat "$T/etc/wavetail/ui-session-secret")" = SECRET-SENTINEL ] || fail "ui-session-secret not preserved"
[ -e "$T/var/lib/wavetail/fleet/HEAD" ] || fail "fleet git dir not moved"
[ -e "$T/var/lib/wavetail/huginn-muninn" ] || fail "huginn dir not moved"
[ -e "$T/var/lib/wavetail/floorplans" ] || fail "floorplans not moved"
[ -e "$T/var/lib/wavetail/oui" ] || fail "oui not moved"
[ -e "$T/var/lib/wavetail-channel-live-backfill-v1" ] || fail "backfill marker not moved"
[ -e "$T/var/log/wavetail" ] || fail "log dir not moved"
[ ! -e "$T/etc/wifictl" ] && [ ! -e "$T/var/lib/wifictl" ] && [ ! -e "$T/var/log/wifictl" ] \
    || fail "old layout still present after migration"
[ ! -e "$T/usr/local/bin/wifictl-controller" ] || fail "old controller binary not removed"
[ ! -e "$T/etc/systemd/system/wifictl-controller.service" ] || fail "old unit file not removed"
[ ! -e "$T/etc/sysctl.d/99-wifictl-splitmac.conf" ] || fail "old sysctl drop-in not removed"
[ ! -e "$T/opt/wifictl-floorplan-venv" ] || fail "old floorplan venv not removed"
[ -e "$T/var/lib/wavetail/.migrated-from-wifictl" ] || fail "migration marker not written"
grep -q "stop wifictl-controller.service" "$T/logdir/log" || fail "old controller service not stopped"
grep -q "disable wifictl-huginn-update.timer" "$T/logdir/log" || fail "old huginn timer not disabled"
grep -q "disable wifictl-vxlan.service" "$T/logdir/log" || fail "old vxlan service not disabled"

# Idempotence: a second run changes nothing and does not duplicate.
before=$(ls -d "$T/etc/wavetail" "$T/var/lib/wavetail" | sort | md5sum)
ROOT="$T" SYSTEMCTL="$T/systemctl-stub" SYSTEMCTL_LOG="$T/logdir" \
    sh ansible/roles/base/files/migrate-from-wifictl.sh
[ "$(cat "$T/etc/wavetail/pki/ca.key")" = CA-SENTINEL ] || fail "second run corrupted CA key"
after=$(ls -d "$T/etc/wavetail" "$T/var/lib/wavetail" | sort | md5sum)
[ "$before" = "$after" ] || fail "second run changed the layout"

# Fresh host: no-op that must not create a config dir.
F=$(mktemp -d /tmp/opencode/wavetail-migrate-fresh.XXXXXX)
mkdir -p "$F/var/lib" "$F/usr/local/bin"
ROOT="$F" SYSTEMCTL="$F/nothing" sh ansible/roles/base/files/migrate-from-wifictl.sh
[ ! -e "$F/etc/wavetail" ] || fail "fresh host got a wavetail config dir"
[ ! -e "$F/usr/local/bin/wifictl" ] || fail "fresh host disturbed"
rm -rf "$F"

# ---------------------------------------------------------------------------
# AP migration
# ---------------------------------------------------------------------------
A=$(mktemp -d /tmp/opencode/wavetail-migrate-ap.XXXXXX)
mkdir -p "$A/etc/wifictl/pki" "$A/etc/config" "$A/etc/init.d" "$A/usr/sbin"
echo OLD-CONF > "$A/etc/wifictl/agent.conf"
echo RUNTIME > "$A/etc/wifictl/vlans.runtime"
echo MAC > "$A/etc/wifictl/00:11:22:33:44:55.mac"
echo APKEY > "$A/etc/wifictl/pki/ap.key"
printf 'config agent main\n\toption enabled 1\n' > "$A/etc/config/wifictl-agent"
for svc in agent telemetry; do
    printf '#!/bin/sh\necho "%%s" "$@" >> "%s/initd.log"\n' "$A" > "$A/etc/init.d/wifictl-$svc"
    chmod 755 "$A/etc/init.d/wifictl-$svc"
done
touch "$A/usr/sbin/wifictl-agent" "$A/usr/sbin/wifictl-telemetry"

ROOT="$A" sh ap/migrate-from-wifictl.sh

[ "$(cat "$A/etc/wavetail/agent.conf")" = OLD-CONF ] || fail "AP agent.conf not preserved"
[ "$(cat "$A/etc/wavetail/vlans.runtime")" = RUNTIME ] || fail "AP runtime state not moved"
[ "$(cat "$A/etc/wavetail/00:11:22:33:44:55.mac")" = MAC ] || fail "AP .mac record not moved"
[ "$(cat "$A/etc/wavetail/pki/ap.key")" = APKEY ] || fail "AP pki not preserved"
[ "$(cat "$A/etc/config/wavetail-agent")" = "config agent main
	option enabled 1" ] || fail "uci config not copied to new name"
[ ! -e "$A/etc/config/wifictl-agent" ] || fail "old uci config not removed"
[ ! -e "$A/etc/init.d/wifictl-agent" ] && [ -z "$(ls "$A"/usr/sbin/wifictl-* 2>/dev/null)" ] \
    || fail "old AP init script or binary still present"
grep -q "stop" "$A/initd.log" || fail "old AP service not stopped"
grep -q "disable" "$A/initd.log" || fail "old AP service not disabled"

# Idempotence.
ROOT="$A" sh ap/migrate-from-wifictl.sh
[ "$(cat "$A/etc/wavetail/agent.conf")" = OLD-CONF ] || fail "second AP run corrupted config"

# The AP init scripts must invoke the migration before the daemon starts.
for init in ap/agent/files/etc/init.d/wavetail-agent \
            ap/telemetry/files/etc/init.d/wavetail-telemetry \
            ap/sta-sim/files/etc/init.d/wavetail-sta-sim; do
    grep -q "wavetail-migrate" "$init" || fail "$init does not invoke wavetail-migrate"
done

# Every package ships the migration helper.
grep -q "wavetail-migrate" ap/build-package.sh || fail "build-package.sh does not ship wavetail-migrate"

# ---------------------------------------------------------------------------
# tunnel-setup: both module generations tolerated
# ---------------------------------------------------------------------------
grep -q "data_dev()" ap/tunnel-setup.sh || fail "tunnel-setup has no data_dev fallback"
grep -q "mt76_param()" ap/tunnel-setup.sh || fail "tunnel-setup has no mt76_param fallback"
grep -q "wifictl0" ap/tunnel-setup.sh || fail "tunnel-setup does not tolerate the pre-rename netdev"
# Direct writes to renamed module params outside mt76_param would break on
# pre-rename modules.
if grep -nE 'echo [^>]*> /sys/module/mt[0-9a-z]*/parameters/wavetail_' ap/tunnel-setup.sh | \
    grep -v mt76_param; then
    fail "tunnel-setup writes renamed module params without the mt76_param fallback"
fi
sh -n ap/tunnel-setup.sh || fail "tunnel-setup.sh syntax error"

# ---------------------------------------------------------------------------
# Deployed RADIUS secret extraction (wavetail role, rename survival)
# ---------------------------------------------------------------------------
R=$(mktemp -d /tmp/opencode/wavetail-migrate-radius.XXXXXX)
cat > "$R/controller.toml" <<'EOF'
radius_ap_secret = "wifictl-ap-secret"
radius_upstream_secret = "wifictl-upstream-secret"
EOF
out=$(sed -n 's/^radius_ap_secret *= *"\([^"]*\)".*/ap \1/p; s/^radius_upstream_secret *= *"\([^"]*\)".*/upstream \1/p' "$R/controller.toml")
echo "$out" | grep -qx "ap wifictl-ap-secret" || fail "deployed ap secret not extracted"
echo "$out" | grep -qx "upstream wifictl-upstream-secret" || fail "deployed upstream secret not extracted"
rm -rf "$R"

echo "migration tests: all passed"
