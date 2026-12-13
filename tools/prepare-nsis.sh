#!/usr/bin/env bash
# Unpack the pinned compiler into private, disposable build storage. No root,
# package installation, maintainer hooks or shared cache. Optional offline
# directory contains the same two .deb files, verified identically.
set -euo pipefail
umask 077
dir="${1:?pass a new temporary directory}"
offline="${2:-}"
if [[ -n "$offline" ]]; then
  offline="$(cd -- "$offline" && pwd -P)"
fi
mkdir -- "$dir"
cd "$dir"
unpack() {
  local file="$1" digest="$2" source="$3"
  if [[ -n "$source" ]]; then
    cp -- "$source/$file" "$file"
  else
    curl --proto '=https' --fail --show-error --silent --max-time 90 --retry 2 \
      --output "$file" "https://deb.debian.org/debian/pool/main/n/nsis/$file"
  fi
  printf '%s  %s\n' "$digest" "$file" | sha256sum --check -
  dpkg-deb --extract "$file" root
}
unpack nsis_3.11-1_amd64.deb e6eb6ffb70f0df09e95dedb2d2cf55ad3c2679f7c2ae357d0c00cc4c83178690 "$offline"
unpack nsis-common_3.11-1_all.deb 103a3284c1a5356efa0aba90fdfc391c3cde8e7df8726377cef0f98471584047 "$offline"
NSISDIR="$PWD/root/usr/share/nsis" "$PWD/root/usr/bin/makensis" -VERSION
