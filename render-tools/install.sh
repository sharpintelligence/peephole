#!/bin/sh
set -eu
architecture=$1
destination=$2
pins=$(dirname "$0")/pins
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$destination"
while read -r tool _ pinned checksum address; do
    [ "$pinned" = "$architecture" ] || continue
    wget -q -O "$work/$tool.tar.gz" "$address"
    echo "$checksum  $work/$tool.tar.gz" | sha256sum -c - >/dev/null
    mkdir "$work/$tool"
    tar -xzf "$work/$tool.tar.gz" -C "$work/$tool"
    find "$work/$tool" -type f -name "$tool" -exec install -m 0755 {} "$destination/$tool" \;
    [ -x "$destination/$tool" ]
done <"$pins"
[ -x "$destination/helm" ] && [ -x "$destination/kustomize" ]
