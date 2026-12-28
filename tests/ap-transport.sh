#!/bin/sh
# Exercise the deployed renderer without touching the host network.
set -eu
sh -n ap/tunnel-setup.sh
tmp=$(mktemp -d /tmp/opencode/wifictl-transport-test.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^ipsec_config() {/,/^}/p' ap/tunnel-setup.sh > "$tmp/render"
sed -n '/^install_ipsec_certs() {/,/^}/p' ap/tunnel-setup.sh >> "$tmp/render"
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
# A fake PKI so the credential-symlink step runs hermetically.
mkdir -p "$tmp/pki" "$tmp/swan"
printf -- 'CERT\n' > "$tmp/pki/ap.crt"
printf -- 'KEY\n' > "$tmp/pki/ap.key"
printf -- 'CA\n' > "$tmp/pki/ca.crt"
export WIFICTL_PKI_DIR="$tmp/pki" WIFICTL_SWANCTL_DIR="$tmp/swan"
ipsec_config > "$tmp/conf" <<EOF
2001:db8::2 -
192.0.2.2 -
EOF
grep -Fq 'local_ts = [2001:db8::1]/128[udp/4789]' "$tmp/conf"
grep -Fq 'remote_ts = 192.0.2.2/32[47]' "$tmp/conf"
# IKE authenticates by certificate: no PSKs anywhere in the render.
grep -Fq 'auth = pubkey' "$tmp/conf"
grep -Fq 'certs = ap.crt' "$tmp/conf"
if grep -Fq 'auth = psk' "$tmp/conf"; then exit 1; fi
if grep -Eq 'secret|id-1' "$tmp/conf"; then exit 1; fi
# Credentials are symlinks into the (test) PKI, all three installed.
[ "$(readlink "$tmp/swan/x509/ap.crt")" = "$tmp/pki/ap.crt" ]
[ "$(readlink "$tmp/swan/private/ap.key")" = "$tmp/pki/ap.key" ]
[ "$(readlink "$tmp/swan/x509ca/ca.crt")" = "$tmp/pki/ca.crt" ]
for id in 18000 18001 18002 18003; do
    grep -Fq "reqid = $id" "$tmp/conf"
done
# No PKI -> config refuses to render (nothing to authenticate with).
mv "$tmp/pki/ca.crt" "$tmp/pki/ca.bak"
if ipsec_config </dev/null >/dev/null 2>&1; then exit 1; fi
mv "$tmp/pki/ca.bak" "$tmp/pki/ca.crt"
# No peers -> empty but successful.
ipsec_config </dev/null | grep -Fq 'connections {'
