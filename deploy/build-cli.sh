#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if (( $# != 0 && $# != 2 )); then
    echo "Usage: $0 [vMAJOR.MINOR.PATCH /absolute/path/to/release-ed25519.pem]" >&2
    exit 2
fi

output=bin
version=${1:-dev}
flags='-s -w'
if (( $# == 2 )); then
    number='(0|[1-9][0-9]*)'
    [[ $version =~ ^v$number\.$number\.$number$ ]] || { echo 'Invalid release version' >&2; exit 2; }
    key=$2
    [[ $key == /* && -f $key && -r $key ]] || { echo 'Expected a readable absolute key path' >&2; exit 2; }
    key=$(realpath "$key")
    case "$key" in
        "$(pwd -P)"/*|/var/lib/vpsmanager/downloads/*)
            echo 'Keep the release key outside the project and download directory' >&2
            exit 2 ;;
    esac
    pub=$(openssl pkey -in "$key" -pubout -outform DER | openssl base64 -A)
    # Check the Ed25519 SubjectPublicKeyInfo header before building the CLI.
    [[ $pub == MCowBQYDK2VwAyEA* && ${#pub} == 60 ]] || { echo 'Expected an Ed25519 signing key' >&2; exit 2; }
    flags+=" -X main.cliVersion=$version -X main.releasePublicKey=$pub"
elif [[ -e bin/vps-release.json ]]; then
    output=bin/dev
fi
mkdir -p "$output"
stage=$(mktemp -d "$output/.build.XXXXXXXX")
trap 'rm -f "$stage"/vps-* "$stage"/payload "$stage"/signature; rmdir "$stage"' EXIT
files=(vps-linux-amd64 vps-linux-arm64 vps-darwin-arm64 vps-windows-amd64.exe)
for file in "${files[@]}"; do
    platform=${file#vps-}
    arch=${platform#*-}
    CGO_ENABLED=0 GOOS="${platform%%-*}" GOARCH="${arch%.exe}" \
        go build -trimpath -ldflags="$flags" -o "$stage/$file" ./cmd/vps
    chmod 0755 "$stage/$file"
done
if (( $# == 2 )); then
    {
        printf '{"version":"%s","sha256":{' "$version"
        sep=''
        for file in "${files[@]}"; do
            hash=$(openssl dgst -sha256 -r "$stage/$file" | cut -d' ' -f1)
            printf '%s"%s":"%s"' "$sep" "$file" "$hash"
            sep=,
        done
        printf '}}'
    } > "$stage/payload"
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$stage/payload" -out "$stage/signature"
    payload=$(openssl base64 -A -in "$stage/payload")
    signature=$(openssl base64 -A -in "$stage/signature")
    printf '{"payload":"%s","signature":"%s"}\n' "$payload" "$signature" > "$stage/vps-release.json"
    files+=(vps-release.json)
fi
for file in "${files[@]}"; do mv "$stage/$file" "$output/$file"; done
echo "Built vps $version in $output/"
