#!/bin/sh
# Migrate an AP from the pre-rename wifictl layout to wavetail.
#
# Installed as /usr/sbin/wavetail-migrate by the agent, telemetry and
# sta-sim packages and invoked from their init scripts before the daemon
# starts; also safe to run by hand. It:
#
#   - stops and disables the old wifictl-* init scripts and removes their
#     binaries, so the old and new agents never fight over the radios
#   - moves /etc/wifictl (agent.conf, runtime state, .mac records, pki) to
#     /etc/wavetail so persisted MACs and tunnel state survive
#   - copies the uci config files to their new names and drops the old ones
#   - warns when the pre-rename mt76 module is still loaded: its netdev and
#     module params keep the wifictl_* names until the module is swapped
#
# Idempotent: a second run changes nothing. ROOT is overridable so tests
# can exercise the script in a sandbox.
set -eu

ROOT="${ROOT:-}"

for svc in agent telemetry sta-sim; do
    if [ -x "$ROOT/etc/init.d/wifictl-$svc" ]; then
        "$ROOT/etc/init.d/wifictl-$svc" stop >/dev/null 2>&1 || true
        "$ROOT/etc/init.d/wifictl-$svc" disable >/dev/null 2>&1 || true
        rm -f "$ROOT/etc/init.d/wifictl-$svc"
    fi
done

# The old static VXLAN boot script re-created vxlan100 to both controllers
# at every boot on top of whatever tunnel mode the agent applies — a bridging
# loop waiting to happen (tunnels are agent-managed now).
rm -f "$ROOT/etc/init.d/wifictl-vxlan" "$ROOT/etc/rc.d/S20wifictl-vxlan" \
      "$ROOT/etc/rc.d/wifictl-vxlan" 2>/dev/null || true

# /etc/wifictl -> /etc/wavetail. Plain move when the destination does not
# exist yet; otherwise merge file by file, keeping whatever is already in
# place (the deploy writes fresh configs there).
if [ -d "$ROOT/etc/wifictl" ]; then
    if [ ! -d "$ROOT/etc/wavetail" ]; then
        mkdir -p "$ROOT/etc"
        mv "$ROOT/etc/wifictl" "$ROOT/etc/wavetail"
    else
        for item in "$ROOT/etc/wifictl"/*; do
            [ -e "$item" ] || continue
            name=${item##*/}
            if [ ! -e "$ROOT/etc/wavetail/$name" ]; then
                mv "$item" "$ROOT/etc/wavetail/$name"
            fi
        done
        # Everything skipped above lost to an identical-or-newer destination
        # file, so whatever remains has no value; remove it all.
        rm -rf "$ROOT/etc/wifictl"
    fi
fi

for svc in agent telemetry sta-sim; do
    if [ -f "$ROOT/etc/config/wifictl-$svc" ]; then
        if [ ! -f "$ROOT/etc/config/wavetail-$svc" ]; then
            cp "$ROOT/etc/config/wifictl-$svc" "$ROOT/etc/config/wavetail-$svc"
        fi
        rm -f "$ROOT/etc/config/wifictl-$svc"
    fi
done

for bin in wifictl-agent wifictl-ap-info wifictl-telemetry wifictl-sta-sim; do
    rm -f "$ROOT/usr/sbin/$bin"
done

# The pre-rename patched mt76 module names its netdev wifictl0 and its
# parameters wifictl_*; the renamed module uses wavetail0/wavetail_*.
# Userspace tolerates either (see tunnel-setup), but say loudly which one
# is loaded so the operator knows a module swap is still pending.
if [ -d /sys/module/mt7915e/parameters ] && \
   [ -e /sys/module/mt7915e/parameters/wifictl_tunnel_iface ] && \
   [ ! -e /sys/module/mt7915e/parameters/wavetail_tunnel_iface ]; then
    echo "wavetail-migrate: pre-rename mt76 module still loaded (wifictl0 netdev, wifictl_* params); swap it per the kmod procedure" >&2
fi
