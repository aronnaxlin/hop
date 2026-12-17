#!/usr/bin/env bash
# Turns goreleaser's hop archives (hop_VERSION_OS_ARCH.tar.gz or .zip) into
# the layout build.sh takes: BIN_DIR/hop-OS-ARCH[.exe], and BIN_DIR/third_party.
#
# usage: packaging/unpack.sh ARCHIVE_DIR BIN_DIR
set -euo pipefail

archives=${1:?usage: unpack.sh ARCHIVE_DIR BIN_DIR}
bins=${2:?BIN_DIR}
mkdir -p "$bins"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

n=0
for a in "$archives"/hop_*.tar.gz "$archives"/hop_*.zip; do
  [ -f "$a" ] || continue
  base=$(basename "$a")
  base=${base%.tar.gz}
  base=${base%.zip}
  plat=${base##*_}             # the arch: hop_0.1.0_linux_amd64 -> amd64
  rest=${base%_*}
  os=${rest##*_}               # and the OS
  rm -rf "${tmp:?}"/*
  case "$a" in
    *.zip) unzip -q "$a" -d "$tmp" ;;
    *) tar xzf "$a" -C "$tmp" ;;
  esac
  if [ "$os" = windows ]; then
    cp "$tmp/hop.exe" "$bins/hop-$os-$plat.exe"
  else
    cp "$tmp/hop" "$bins/hop-$os-$plat"
    chmod +x "$bins/hop-$os-$plat"
  fi
  if [ ! -d "$bins/third_party" ] && [ -d "$tmp/third_party" ]; then
    cp -R "$tmp/third_party" "$bins/"
  fi
  n=$((n + 1))
done
if [ "$n" = 0 ]; then
  echo "unpack.sh: no hop archives in $archives" >&2
  exit 1
fi
echo "unpacked $n archives into $bins"
