#!/bin/bash
# The apt and dnf repositories' indexes, signed, from the metadata of all the
# releases they list (see package-metadata.sh). Each release has them as
# peerlark-<version>-repository.tar.gz, which GitHub Pages serves (see
# pages.yml); the packages stay where they are, on the releases:
#
#   apt/mirrors.txt     tells apt to get the index from Pages, and the
#                       packages from the releases
#   apt/dists/stable    apt's index, signed (InRelease)
#   rpm/repodata        dnf's index, signed (repomd.xml.asc)
#   rpm/peerlark.repo   dnf's configuration, and peerlark-zypper.repo
#                       zypper's
#
#   signing-tools.sh .github/scripts/package-index.sh <output.tar.gz> <metadata.tar.gz>...
#
# They're signed with RSA only (see signing-keys.sh): dnf can't check the
# hybrid's signature of an index yet, nor can apt.
# The indexes don't expire: a release's files can't change anymore, so
# neither can its index, until there's a newer release. PAGES_URL and
# RELEASES_URL are only set by the test (scripts/e2e/package-repository.sh).
set -euo pipefail
output="$1"
shift
pages="${PAGES_URL:-https://peerlark.dev}"
releases="${RELEASES_URL:-https://github.com/justusjz/peerlark/releases/download}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

. "$(dirname "$0")/signing-keys.sh"

site="$work/site"
dist="$site/apt/dists/stable"
mkdir -p "$dist" "$site/rpm"
repos=()
n=0
for metadata in "$@"; do
    n=$((n + 1))
    mkdir "$work/$n"
    tar -xzf "$metadata" -C "$work/$n" apt rpm
    cat "$work/$n/apt/Packages" >> "$work/Packages"
    # entries end with an empty line
    echo >> "$work/Packages"
    repos+=(--repo "file://$work/$n/rpm")
done

# apt
for arch in amd64 arm64; do
    dir="main/binary-$arch"
    mkdir -p "$dist/$dir/by-hash/SHA256"
    awk -v RS= -v ORS='\n\n' -v arch="$arch" \
        '$0 ~ "(^|\n)Architecture: (" arch "|all)(\n|$)"' "$work/Packages" > "$dist/$dir/Packages"
    test -s "$dist/$dir/Packages"
    gzip -9nk "$dist/$dir/Packages"
    # by their hashes too: Pages' caches can still have the last release's
    # Packages when they have this InRelease already
    for file in Packages Packages.gz; do
        cp "$dist/$dir/$file" "$dist/$dir/by-hash/SHA256/$(sha256sum "$dist/$dir/$file" | cut -d' ' -f1)"
    done
done
{
    cat <<EOF
Origin: Peerlark
Label: Peerlark
Suite: stable
Codename: stable
Date: $(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')
Architectures: amd64 arm64
Components: main
Description: Peerlark's releases
Acquire-By-Hash: yes
SHA256:
EOF
    # (in a subshell: the arguments and docs/keys can be relative paths)
    (cd "$dist" && for file in main/binary-*/Packages main/binary-*/Packages.gz; do
        echo " $(sha256sum "$file" | cut -d' ' -f1) $(stat -c %s "$file") $file"
    done)
} > "$work/Release"
clearsign_rsa "$work/Release" "$dist/InRelease"
# (a tab before the type)
printf '%s\t%s\n' "$pages/apt/" type:index "$releases/" type:deb > "$site/apt/mirrors.txt"

# rpm: with --all, every version, not only the newest
mergerepo_c --all --no-database --compress-type gz "${repos[@]}" --outputdir "$site/rpm" >&2
sign_rsa "$site/rpm/repodata/repomd.xml" "$site/rpm/repodata/repomd.xml.asc"
# the packages have both signatures, so dnf needs both keys
cat > "$site/rpm/peerlark.repo" <<EOF
[peerlark]
name=Peerlark
baseurl=$pages/rpm/
enabled=1
repo_gpgcheck=1
gpgcheck=1
gpgkey=$pages/keys/peerlark-rsa.asc
       $pages/keys/peerlark-pqc.asc
EOF
# zypper doesn't know the packages' own URLs (xml:base): it looks for them
# where the index is, and then at the next baseurl. Their paths are right
# there, too
awk -v releases="$releases/" '{ print } /^baseurl=/ { print "        " releases }' \
    "$site/rpm/peerlark.repo" > "$site/rpm/peerlark-zypper.repo"

# nothing got lost on the way
debs=$(grep -c '^Filename: ' "$work/Packages")
rpms=$(for i in $(seq "$n"); do zcat "$work/$i"/rpm/repodata/*-primary.xml.gz; done | grep -c '<location ')
listed_debs=$(cat "$dist"/main/binary-*/Packages | grep -c '^Filename: ')
listed_rpms=$(zcat "$site"/rpm/repodata/*-primary.xml.gz | grep -c '<location ')
echo "$n releases: $listed_debs .debs, $listed_rpms .rpms" >&2
if [ "$debs" != "$listed_debs" ] || [ "$rpms" != "$listed_rpms" ]; then
    echo "expected $debs .debs, $rpms .rpms" >&2
    exit 1
fi
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$site" -czf "$output" apt rpm
