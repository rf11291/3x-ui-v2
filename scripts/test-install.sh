#!/bin/bash
# Exercise the installer helpers without installing packages, changing services, or opening ports.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
unset XUI_PANEL_PORT
for helper in is_port_in_use select_panel_port gen_random_string; do
    source <(sed -n "/^${helper}() {/,/^}/p" "$root/install.sh")
done
ss() { echo 'LISTEN 0 128 127.0.0.1:20001 0.0.0.0:*'; }
is_port_in_use 20001
! is_port_in_use 20002
for invalid in 0 65536 2096 20001 -1 09 bad; do
    if XUI_PANEL_PORT="$invalid" select_panel_port 2>/dev/null; then exit 1; fi
done
[[ "$(XUI_PANEL_PORT=65430 select_panel_port)" == 65430 ]]
for i in {1..12}; do
    port=$(select_panel_port </dev/null)
    ((port>=20000 && port<=29999 && port!=20001))
done
for size in 12 20 24; do
    value=$(gen_random_string "$size")
    [[ ${#value} == "$size" ]]
done
arch() { echo amd64; }
fetch_asset() { cp "dist/$1" "$2"; }
mkdir -p x-ui/bin dist
touch x-ui/x-ui x-ui/bin/xray-linux-amd64
asset=x-ui-linux-amd64.tar.gz
tar czf "dist/$asset" x-ui
(cd dist && sha256sum "$asset" > SHA256SUMS)
for script in install.sh update.sh; do
    source <(sed -n '/^download_release_asset() {/,/^}/p' "$root/$script")
    download_release_asset "$asset" "$work/verified"
    cmp "dist/$asset" verified
    if download_release_asset x-ui-linux-arm64.tar.gz "$work/verified"; then exit 1; fi
    echo tamper >> "dist/$asset"
    if download_release_asset "$asset" "$work/rejected" 2>/dev/null; then exit 1; fi
    [[ ! -e rejected ]]
    cp verified "dist/$asset"
done
