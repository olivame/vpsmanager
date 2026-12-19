#!/usr/bin/env bash
# Publish only the CLI files. No manager restart or access to its secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${1:-/var/lib/vpsmanager/downloads}
files=(vps-linux-amd64 vps-linux-arm64 vps-darwin-arm64 vps-windows-amd64.exe)
if [[ -f bin/vps-release.json ]]; then
    files+=(vps-release.json)
    for file in "${files[@]}"; do
        [[ -s bin/$file ]] || { echo "Missing release file $file" >&2; exit 1; }
    done
elif [[ -e "$dest/vps-release.json" ]]; then
    echo 'Refusing to replace a signed release with a development build' >&2
    exit 1
fi
install -d -m 0755 "$dest"
# Replace each file atomically, advertising the new version last.
stage=$(mktemp -d "$dest/.publish.XXXXXXXX")
trap 'rm -f "$stage"/vps-*; rmdir "$stage"' EXIT
for file in "${files[@]}"; do
    [[ -f bin/$file ]] || continue
    mode=0755
    if [[ $file == vps-release.json ]]; then mode=0644; fi
    install -m "$mode" "bin/$file" "$stage/$file"
done
for file in "${files[@]}"; do
    if [[ -f "$stage/$file" ]]; then mv -f "$stage/$file" "$dest/$file"; fi
done
