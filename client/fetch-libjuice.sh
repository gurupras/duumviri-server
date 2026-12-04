#!/bin/sh
# Gets libjuice (Mozilla Public License 2.0) at the version the client was tried with.
# usage: fetch-libjuice.sh DIRECTORY   (must not exist yet)
set -eu
[ $# = 1 ] && [ ! -e "$1" ] || { echo "usage: $0 NEW_DIRECTORY"; exit 2; }
git -c advice.detachedHead=false clone -q --depth 1 --branch v1.7.6 https://github.com/paullouisageneau/libjuice "$1"
[ "$(git -C "$1" rev-parse HEAD)" = 9924b454794e00237192c799b7d07d9c7b00af2e ] ||
    { echo "that is not the expected libjuice"; exit 1; }
