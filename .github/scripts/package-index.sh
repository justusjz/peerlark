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
#   rpm/peerlark.repo   dnf's configuration
#   */peerlark.asc      the public key
#
#   package-index.sh <output.tar.gz> <metadata.tar.gz>...
#
# Signs with the only secret key in GnuPG's keyring. Needs createrepo-c.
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

key=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "sec" { sec = 1 } sec && $1 == "fpr" { print $10; sec = 0 }')
if [ "$(printf '%s\n' "$key" | grep -c .)" != 1 ]; then
    echo "there must be one secret key to sign with, not: ${key:-none}" >&2
    exit 1
fi
sign() { gpg --batch --yes --local-user "$key" --digest-algo SHA512 "$@"; }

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
    cd "$dist"
    for file in main/binary-*/Packages main/binary-*/Packages.gz; do
        echo " $(sha256sum "$file" | cut -d' ' -f1) $(stat -c %s "$file") $file"
    done
} > "$work/Release"
sign --clearsign --output "$dist/InRelease" "$work/Release"
# (a tab before the type)
printf '%s\t%s\n' "$pages/apt/" type:index "$releases/" type:deb > "$site/apt/mirrors.txt"

# rpm: with --all, every version, not only the newest
mergerepo_c --all --no-database --compress-type gz "${repos[@]}" --outputdir "$site/rpm" >&2
sign --armor --detach-sign --output "$site/rpm/repodata/repomd.xml.asc" "$site/rpm/repodata/repomd.xml"
# gpgcheck is for signatures in the packages, which have none: the signed
# index has their hashes, as apt's does
cat > "$site/rpm/peerlark.repo" <<EOF
[peerlark]
name=Peerlark
baseurl=$pages/rpm/
enabled=1
repo_gpgcheck=1
gpgcheck=0
gpgkey=$pages/rpm/peerlark.asc
EOF

for dir in apt rpm; do
    gpg --batch --armor --export "$key" > "$site/$dir/peerlark.asc"
done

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
