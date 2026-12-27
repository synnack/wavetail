#!/bin/sh
# Exercise the deployed renderer without touching the host network.
set -eu
sh -n ap/tunnel-setup.sh
tmp=$(mktemp -d /tmp/opencode/wifictl-transport-test.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^ipsec_config() {/,/^}/p' ap/tunnel-setup.sh > "$tmp/render"
sed -n '/^raw_chunk_size() {/,/^}/p' ap/tunnel-setup.sh >> "$tmp/render"
. "$tmp/render"
secrets=$tmp/secrets
PROTECTION=none
[ "$(raw_chunk_size 192.0.2.1 1492)" = 1440 ]
PROTECTION=ipsec
[ "$(raw_chunk_size 192.0.2.1 1492)" = 1400 ]
PROTECTION=wireguard
[ "$(raw_chunk_size 192.0.2.1 1492)" = 1360 ]
[ "$(raw_chunk_size 2001:db8::1 1492)" = 1340 ]
PROTECTION=none
detect_underlay_ip() {
    case "$1" in
        *:*) echo 2001:db8::1 ;;
        *) echo 192.0.2.1 ;;
    esac
}
ipsec_config > "$tmp/conf" <<EOF
2001:db8::2 0123
192.0.2.2 abcd
EOF
grep -Fq 'local_ts = [2001:db8::1]/128[udp/4789]' "$tmp/conf"
grep -Fq 'remote_ts = 192.0.2.2/32[47]' "$tmp/conf"
grep -Fq 'id-1 = 192.0.2.2' "$tmp/conf"
grep -Fq 'secret = 0xabcd' "$tmp/conf"
for id in 18000 18001 18002 18003; do
    grep -Fq "reqid = $id" "$tmp/conf"
done
if ipsec_config </dev/null >/dev/null; then exit 1; fi
