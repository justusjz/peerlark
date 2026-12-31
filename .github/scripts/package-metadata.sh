#!/bin/bash
# What apt and dnf have to know about one release's packages (names, versions,
# dependencies, sizes, hashes, and where they are), taken from its .deb and
# .rpm files. Each release has it as peerlark-<version>-package-metadata.tar.gz,
# so that later ones can list its packages without downloading them (see
# package-index.sh). Not signed itself: it's attested, as every file is.
#
#   signing-tools.sh .github/scripts/package-metadata.sh <tag> <directory with the packages> <output.tar.gz>
#
# The .rpms have to be signed already (see sign-packages.sh). RELEASES_URL is where the releases' files
# are, only set by the test (scripts/e2e/package-repository.sh).
set -euo pipefail
tag="$1"
packages="$2"
output="$3"
releases="${RELEASES_URL:-https://github.com/justusjz/peerlark/releases/download}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/pool/$tag" "$work/metadata/apt" "$work/metadata/rpm"
cp "$packages"/*.deb "$packages"/*.rpm "$work/pool/$tag/"
# apt: the paths are relative to where mirrors.txt says the .debs are
(cd "$work/pool" && dpkg-scanpackages --multiversion . 2>"$work/log") \
    | sed 's,^Filename: \./,Filename: ,' > "$work/metadata/apt/Packages" \
    || { cat "$work/log" >&2; exit 1; }
# rpm: each package has the URL it's relative to
createrepo_c --quiet --no-database --general-compress-type gz \
    --baseurl "$releases/" -o "$work/metadata/rpm" "$work/pool"

# every package is in it
debs=$(find "$work/pool" -name '*.deb' | wc -l)
rpms=$(find "$work/pool" -name '*.rpm' | wc -l)
listed_debs=$(grep -c '^Filename: ' "$work/metadata/apt/Packages")
listed_rpms=$(zcat "$work"/metadata/rpm/repodata/*-primary.xml.gz | grep -c '<location ')
if [ "$debs" != "$listed_debs" ] || [ "$rpms" != "$listed_rpms" ]; then
    echo "$listed_debs of $debs .debs and $listed_rpms of $rpms .rpms are in the metadata" >&2
    exit 1
fi
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$work/metadata" -czf "$output" apt rpm
