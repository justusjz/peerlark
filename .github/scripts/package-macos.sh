#!/bin/bash
# Build peerlark for macOS as a universal binary (Intel and Apple silicon) and
# package it: assets/peerlark-<version>-macos.tar.gz, and its SBOM next to it
# (.spdx.json). Run on a macOS runner, by the release workflow and, to keep
# it working, by CI, after install-tools.sh. Prints the package's name on
# its last line.
#
# As close to reproducible as macOS's tools allow: fixed file order, owner
# and times (the commit's), no extended attributes, and no name or time in
# the gzip header.
set -euo pipefail
version="$1"
name="peerlark-$version-macos"
targets=(x86_64-apple-darwin aarch64-apple-darwin)
# the oldest macOS that Rust supports on Apple silicon, for both
export MACOSX_DEPLOYMENT_TARGET=11.0
for target in "${targets[@]}"; do
    rustup target add "$target" >&2
    cargo auditable build --release --locked --target "$target" >&2
done
rm -rf "assets" "$name"
mkdir "assets" "$name"
lipo -create -output "$name/peerlark" target/*-apple-darwin/release/peerlark
lipo -info "$name/peerlark" >&2
ln -s peerlark "$name/weft"
cp LICENSE README.md "$name/"
chmod 755 "$name/peerlark"
chmod 644 "$name/LICENSE" "$name/README.md"
stamp=$(date -r "$(git log -1 --format=%ct)" +%Y%m%d%H%M.%S)
touch -t "$stamp" "$name/peerlark" "$name/LICENSE" "$name/README.md"
touch -h -t "$stamp" "$name/weft"
touch -t "$stamp" "$name"
# bsdtar: the directory without recursing, then its files in a fixed order
tar --format ustar --uid 0 --gid 0 --numeric-owner --no-xattrs --no-mac-metadata \
    -cf - -n "$name" "$name/LICENSE" "$name/README.md" "$name/peerlark" "$name/weft" \
    | gzip -9n > "assets/$name.tar.gz"
# from the universal binary, which has both architectures' lists
"$(dirname "$0")/sbom.sh" "$name/peerlark" "assets/$name.spdx.json" "$version"
shasum -a 512 "assets/$name.tar.gz" >&2
echo "$name"
