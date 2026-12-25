#!/usr/bin/env bash
# Prints the version the next release gets: one patch above the newest v* tag,
# or the version in Cargo.toml when that is higher. So a push needs no version
# change, and a bigger step is made by raising the number in Cargo.toml.
# A commit that already has a release keeps its version. Needs all tags.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

versions() { sed -nE 's/^v([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' | sort -V | tail -n 1; }

here="$(git tag --points-at HEAD | versions)"
if [ -n "$here" ]; then
    echo "$here"
    exit
fi

next="$(sed -nE 's/^version = "([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' Cargo.toml | head -n 1)"
[ -n "$next" ] || { echo "No version in Cargo.toml" >&2; exit 1; }
last="$(git tag | versions)"
if [ -n "$last" ]; then
    bumped="${last%.*}.$((${last##*.} + 1))"
    next="$(printf '%s\n' "$next" "$bumped" | sort -V | tail -n 1)"
fi
echo "$next"
