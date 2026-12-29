#!/bin/sh
# One-shot migration from the pre-rename wifictl layout to wavetail.
#
# The project rename changed every installed path (binaries, unit names,
# /etc/wifictl, /var/lib/wifictl), so re-deploying without this script would
# run old and new daemons side by side, strand fleet.kdl, and mint a fresh
# PKI that no AP can authenticate against. This script:
#
#   - stops and removes the old wifictl-* services, binaries and drop-ins
#   - moves /etc/wifictl (pki, fleet.kdl, session secrets, runtime state)
#     to /etc/wavetail so the CA, AP certificates and fleet config survive
#   - moves /var/lib/wifictl state (fleet git history, floorplans, huginn,
#     oui) and the clickhouse backfill marker so nothing re-runs
#   - removes the stale pre-rename floorplan venv (its shebangs embed the
#     old path, so it must be recreated rather than moved)
#
# Idempotent: a second run changes nothing. ROOT and SYSTEMCTL are
# overridable so tests can exercise the script in a sandbox.
set -eu

ROOT="${ROOT:-}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"

stop_disable() {
    for unit in "$@"; do
        "$SYSTEMCTL" stop "$unit" >/dev/null 2>&1 || true
        "$SYSTEMCTL" disable "$unit" >/dev/null 2>&1 || true
    done
}

# Old units from the wifictl role set; harmless when already absent.
stop_disable \
    wifictl-controller.service \
    wifictl-ui.service \
    wifictl-syslog.service \
    wifictl-huginn-update.service \
    wifictl-huginn-update.timer \
    wifictl-underlay.service \
    wifictl-vxlan.service

removed_units=""
for unit_file in "$ROOT"/etc/systemd/system/wifictl-*.service \
                 "$ROOT"/etc/systemd/system/wifictl-*.timer; do
    [ -e "$unit_file" ] || continue
    rm -f "$unit_file"
    removed_units=1
done
if [ -n "$removed_units" ]; then
    "$SYSTEMCTL" daemon-reload >/dev/null 2>&1 || true
fi

for bin in wifictl wifictl-controller wifictl-dp-worker wifictl-mcp \
           wifictl-ui wifictl-syslog wifictl-huginn-update \
           wifictl-floorplan-worker; do
    rm -f "$ROOT/usr/local/bin/$bin"
done
# dpkg-style backups from earlier manual installs (wifictl.<pid>.<date>~,
# wifictl.<date>.bak, wifictl.bak.<epoch>, and any other wifictl* strays).
for stray in "$ROOT"/usr/local/bin/wifictl*; do
    [ -e "$stray" ] || continue
    case "${stray##*/}" in
        wifictl) rm -f "$stray" ;;
    esac
    rm -f "$stray"
done

# Old sysctl drop-ins from the pre-rename base role (superseded by the
# 99-wavetail-*.conf files).
rm -f "$ROOT"/etc/sysctl.d/99-wifictl-*.conf
# Old IKE drop-in: the controller now writes wavetail.conf; leaving the old
# file behind would load every connection twice.
rm -f "$ROOT/etc/swanctl/conf.d/wifictl.conf"
# The pre-rename floorplan venv bakes /opt/wifictl-floorplan-venv into its
# shebangs; the role recreates the venv under the new name.
rm -rf "$ROOT/opt/wifictl-floorplan-venv"

# /etc/wifictl -> /etc/wavetail. Plain move when the destination does not
# exist yet (the common case); otherwise merge file by file, keeping
# whatever the wavetail role already wrote there.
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

for dir in fleet floorplans huginn-muninn oui; do
    if [ -d "$ROOT/var/lib/wifictl/$dir" ]; then
        mkdir -p "$ROOT/var/lib/wavetail"
        if [ ! -e "$ROOT/var/lib/wavetail/$dir" ]; then
            mv "$ROOT/var/lib/wifictl/$dir" "$ROOT/var/lib/wavetail/$dir"
        fi
    fi
done
rmdir "$ROOT/var/lib/wifictl" 2>/dev/null || true

if [ -f "$ROOT/var/lib/wifictl-channel-live-backfill-v1" ] && \
   [ ! -f "$ROOT/var/lib/wavetail-channel-live-backfill-v1" ]; then
    mv "$ROOT/var/lib/wifictl-channel-live-backfill-v1" \
       "$ROOT/var/lib/wavetail-channel-live-backfill-v1"
fi

if [ -d "$ROOT/var/log/wifictl" ] && [ ! -d "$ROOT/var/log/wavetail" ]; then
    mv "$ROOT/var/log/wifictl" "$ROOT/var/log/wavetail"
fi

mkdir -p "$ROOT/var/lib/wavetail"
touch "$ROOT/var/lib/wavetail/.migrated-from-wifictl"
