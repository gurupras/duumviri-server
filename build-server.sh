#!/bin/sh
# Builds the play server as static binaries for Linux (amd64, arm64) and Windows.
# usage: build-server.sh OUTPUT_DIRECTORY
# Needs Go 1.25 or later. Go's caches stay wherever GOPATH, GOMODCACHE and GOCACHE say;
# with CACHE_LIMIT_MB set, the build refuses to start if they hold more than that.
set -eu
[ $# = 1 ] || { echo "usage: $0 OUTPUT_DIRECTORY"; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")"
if [ -n "${CACHE_LIMIT_MB:-}" ]; then
    used=0
    for dir in "$(go env GOCACHE)" "$(go env GOMODCACHE)"; do
        [ ! -d "$dir" ] || used=$((used + $(du -sm "$dir" | cut -f1)))
    done
    [ "$used" -le "$CACHE_LIMIT_MB" ] || { echo "Go caches hold $used MB, over the $CACHE_LIMIT_MB MB limit"; exit 1; }
fi
go vet ./...
for target in linux/amd64 linux/arm64 windows/amd64; do
    system=${target%/*} machine=${target#*/}
    suffix=
    [ "$system" != windows ] || suffix=.exe
    CGO_ENABLED=0 GOOS=$system GOARCH=$machine go build -trimpath -ldflags=-s\ -w \
        -o "$out/playserver-$system-$machine$suffix" .
done
ls -l "$out"
