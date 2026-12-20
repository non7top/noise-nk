#!/bin/sh
# Installs the packed tarball into an empty project and runs scripts/smoke.mjs against it.
set -eu

root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tarball=$(npm pack --silent --pack-destination "$work")
cp "$root/scripts/smoke.mjs" "$work/smoke.mjs"
cd "$work"
npm init -y >/dev/null
npm install --silent --no-audit --no-fund "./$tarball"
node smoke.mjs
