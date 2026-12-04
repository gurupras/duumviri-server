#!/bin/sh
# Builds the test client on Linux (or macOS).
# usage: build.sh LIBJUICE_DIRECTORY OUTPUT_DIRECTORY
set -eu
[ $# = 2 ] || { echo "usage: $0 LIBJUICE_DIRECTORY OUTPUT_DIRECTORY"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
juice=$(cd "$1" && pwd)
mkdir -p "$2/objects"
out=$(cd "$2" && pwd)
cc=${CC:-cc}
for source in "$juice"/src/*.c; do
    $cc -O2 -std=gnu11 -DUSE_NETTLE=0 -DJUICE_STATIC -DRELEASE=1 -U_FORTIFY_SOURCE \
        -Dsendto=pp_sendto -Drecvfrom=pp_recvfrom -I"$juice/include/juice" -I"$juice/include" \
        -c "$source" -o "$out/objects/juice-$(basename "$source" .c).o"
done
for source in ppclient.c netcut.c blake2b.c kcp/ikcp.c; do
    $cc -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -DJUICE_STATIC -I"$juice/include" -I"$here" \
        -c "$here/$source" -o "$out/objects/$(basename "$source" .c).o"
done
# LDFLAGS=-static gives a program that runs on other Linux systems too
$cc ${LDFLAGS:-} "$out"/objects/*.o -o "$out/ppclient" -pthread
rm -rf "$out/objects"
ls -l "$out/ppclient"
