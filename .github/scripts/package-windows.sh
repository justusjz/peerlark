#!/bin/bash
# Build peerlark.exe and package it: assets/peerlark-<version>-windows-x86_64.zip,
# and its SBOM next to it (.spdx.json). Run with bash (Git Bash) on a
# Windows runner, by the release workflow and, to keep it working, by CI,
# after install-tools.sh. Prints the package's name on its last line.
#
# weft.exe is the same file, for setups from before the rename: a zip has no
# symlinks that Windows would make. peerlark.exe is self-contained: the C runtime is linked statically
# (.cargo/config.toml), and Wintun's DLL is embedded (vendor/wintun), so
# Wintun's license goes along. As close to reproducible as the tools allow:
# fixed file order and times (the commit's).
set -euo pipefail
version="$1"
name="peerlark-$version-windows-x86_64"
cargo auditable build --release --locked >&2
rm -rf "assets" "$name"
mkdir "assets" "$name"
cp target/release/peerlark.exe LICENSE README.md "$name/"
cp target/release/peerlark.exe "$name/weft.exe"
cp vendor/wintun/LICENSE.txt "$name/LICENSE-wintun.txt"
stamp=$(git log -1 --format=%cd --date=format:%Y%m%d%H%M.%S)
touch -t "$stamp" "$name"/*
# 7-Zip (on the runners): one file after the other, in this order
(cd "$name" && 7z a -tzip -mx=9 -bd "../assets/$name.zip" peerlark.exe weft.exe LICENSE LICENSE-wintun.txt README.md >&2)
"$(dirname "$0")/sbom.sh" "$name/peerlark.exe" "assets/$name.spdx.json" "$version"
sha512sum "assets/$name.zip" >&2
echo "$name"
