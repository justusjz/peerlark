#!/bin/bash
# Build the desktop app for macOS as a universal binary (Intel and Apple
# silicon) and its installer, assets/peerlark-desktop-<version>-macos.pkg (see
# desktop/macos/package.sh), with its SBOM next to it (.spdx.json). Run on a
# macOS runner, by the release workflow and by CI, after install-tools.sh.
# Prints the package's name on its last line.
#
#   package-desktop-macos.sh <version> <peerlark, universal>
set -euo pipefail
version="$1" peerlark="$2"
name="peerlark-desktop-$version-macos"
# as LSMinimumSystemVersion in package.sh
export MACOSX_DEPLOYMENT_TARGET=12.0
lipo "$peerlark" -verify_arch x86_64 arm64
for target in x86_64-apple-darwin aarch64-apple-darwin; do
    rustup target add "$target" >&2
    (cd desktop && cargo auditable build --release --locked --target "$target" >&2)
done
work=$(mktemp -d)
cp "$peerlark" "$work/peerlark"
lipo -create -output "$work/peerlark-desktop" desktop/target/*-apple-darwin/release/peerlark-desktop
chmod 755 "$work"/*
desktop/macos/package.sh "$version" "$work/peerlark" "$work/peerlark-desktop" >&2
"$(dirname "$0")/sbom.sh" "$work" "assets/$name.spdx.json" "$version"
rm -r "$work"
shasum -a 512 "assets/$name.pkg" >&2
echo "$name"
