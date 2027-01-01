#!/bin/bash
# The apt and dnf repositories, as a release makes them (sign-packages.sh,
# package-metadata.sh, package-index.sh and sign-checksums.sh, with keys of
# new-signing-keys.sh): two versions of the packages, with a stand-in for the
# binaries, their index from one place (as from GitHub Pages) and the packages
# from another (as from the releases). In Debian, Ubuntu, Fedora, RHEL
# (AlmaLinux) and openSUSE: the newest version is installed, downgraded, and upgraded
# again; an index that somebody changed is refused, and by dnf an .rpm that
# isn't signed (zypper trusts the index's hash). Needs docker, nfpm, python3 and a network (for the images).
#
#   scripts/e2e/package-repository.sh
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/../.."
scripts="$PWD/.github/scripts"
GIT_DIR=$(git rev-parse --absolute-git-dir)
export GIT_DIR
work=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server"; rm -rf "$work"' EXIT
www="$work/www"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
export RELEASES_URL="http://127.0.0.1:$port/releases" PAGES_URL="http://127.0.0.1:$port/pages"

tools() { "$scripts/signing-tools.sh" "$@"; }
tools "$scripts/new-signing-keys.sh" "$work/keys" >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
PACKAGES_RSA_KEY=$(cat "$work/keys/PACKAGES_RSA_KEY")
PACKAGES_PQC_KEY=$(cat "$work/keys/PACKAGES_PQC_KEY")
export PACKAGES_RSA_KEY PACKAGES_PQC_KEY KEYS_DIR="$work/keys/public"

# the package scripts write to assets/ of the directory they run in
mkdir -p "$work/src" "$www/releases" "$www/pages"
cp -r --parents LICENSE README.md dist docs desktop/linux desktop/assets/fonts "$work/src"
for version in 0.0.1 0.0.2; do
  printf '#!/bin/sh\necho %s\n' "$version" > "$work/binary"
  (
    cd "$work/src"
    "$scripts/package-linux.sh" "$version" "$work/binary" amd64
    "$scripts/package-linux.sh" "$version" "$work/binary" arm64
    "$scripts/package-desktop.sh" "$version" "$work/binary" amd64
  ) >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
  mv "$work/src/assets" "$www/releases/v$version"
  if [ "$version" = 0.0.1 ]; then
    mkdir "$work/unsigned"
    cp "$www/releases/v$version"/peerlark-0.0.1-1.x86_64.rpm "$work/unsigned/"
  fi
  tools "$scripts/sign-packages.sh" "$www/releases/v$version"/*.rpm >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
  # a second time, as when the job is run again: still one of each
  tools "$scripts/sign-packages.sh" "$www/releases/v$version"/*.rpm >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
  [ "$(grep -c 'Signature.*: OK$\|signature.*: OK$' "$work/log")" = 6 ] || { cat "$work/log"; echo "FAIL: not two signatures each"; exit 1; }
  tools "$scripts/package-metadata.sh" "v$version" "$www/releases/v$version" "$work/$version.tar.gz"
done

# with relative paths, as in release.yml
relative=$(realpath --relative-to=. "$work")
KEYS_DIR="$relative/keys/public" tools .github/scripts/package-index.sh "$relative/repository.tar.gz" "$relative"/0.0.*.tar.gz
tar -xzf "$work/repository.tar.gz" -C "$www/pages"
cp -r "$work/keys/public" "$www/pages/keys"
# a release's SHA512SUMS, as the README checks it
(cd "$www/releases/v0.0.2" && sha512sum -- * > "$work/SHA512SUMS")
tools "$scripts/sign-checksums.sh" "$work/SHA512SUMS" >/dev/null 2>&1
pqc() { tools sq verify --signer-file "$KEYS_DIR/peerlark-pqc.asc" --signature-file "$work/SHA512SUMS.pqc.asc" "$work/SHA512SUMS"; }
rsa() { tools sh -c 'gpg --import "$1" && gpg --verify "$2.asc" "$2"' sh "$KEYS_DIR/peerlark-rsa.asc" "$work/SHA512SUMS"; }
pqc >/dev/null 2>&1 && rsa >/dev/null 2>&1 || { echo "FAIL: SHA512SUMS isn't signed"; exit 1; }
echo >> "$work/SHA512SUMS"
if pqc >/dev/null 2>&1 || rsa >/dev/null 2>&1; then echo "FAIL: a changed SHA512SUMS is taken"; exit 1; fi

# an index with an .rpm that isn't signed: signed itself, only dnf's
# gpgcheck is against it
mkdir -p "$www/unsigned/releases/v0.0.1" "$www/unsigned/pages"
cp "$work/unsigned"/*.rpm "$www/releases/v0.0.1"/*.deb "$www/unsigned/releases/v0.0.1/"
RELEASES_URL="http://127.0.0.1:$port/unsigned/releases" \
  tools "$scripts/package-metadata.sh" v0.0.1 "$www/unsigned/releases/v0.0.1" "$work/unsigned.tar.gz"
PAGES_URL="http://127.0.0.1:$port/unsigned/pages" \
  tools "$scripts/package-index.sh" "$work/unsigned-repository.tar.gz" "$work/unsigned.tar.gz"
tar -xzf "$work/unsigned-repository.tar.gz" -C "$www/unsigned/pages"
cp -r "$KEYS_DIR" "$www/unsigned/pages/keys"
# the same, but changed after it was signed
cp -r "$www/pages" "$www/changed"
sed -i 's,/pages/,/changed/,' "$www/changed/apt/mirrors.txt" "$www/changed/rpm"/*.repo
sed -i 's/^Description: .*/Description: changed/' "$www/changed/apt/dists/stable/InRelease"
sed -i 's/<revision>/<revision>1/' "$www/changed/rpm/repodata/repomd.xml"

python3 -m http.server --bind 127.0.0.1 --directory "$www" "$port" >"$work/http.log" 2>&1 &
server=$!

cat > "$work/apt.sh" <<EOF
set -eu
fail() { echo "FAIL: \$1"; exit 1; }
is() { [ "\$(dpkg-query -W -f '\${Version}' peerlark)" = "\$1-1" ] && [ "\$(peerlark)" = "\$1" ] || fail "\$2: not \$1"; }
# nothing from the distribution's own repositories
rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/*
mkdir -p /etc/apt/keyrings
cp /www/pages/keys/peerlark-rsa.asc /etc/apt/keyrings/peerlark.asc
source() { echo "deb [signed-by=/etc/apt/keyrings/peerlark.asc] mirror+http://127.0.0.1:$port/\$1/apt/mirrors.txt stable main" > /etc/apt/sources.list.d/peerlark.list; }
source changed
if apt-get update; then fail "a changed index is taken"; fi
source pages
apt-get update
apt-get install -y peerlark
is 0.0.2 install
apt-get install -y --allow-downgrades peerlark=0.0.1-1
is 0.0.1 downgrade
apt-get upgrade -y
is 0.0.2 upgrade
# what's installed and what's in the index are the same to apt
apt-get upgrade -y | grep -q '^0 upgraded, 0 newly installed' || fail "it's upgraded again"
apt-cache show peerlark-desktop=0.0.2-1 | grep -q '^Depends: peerlark (>= 0.0.2)' || fail "no desktop app"
EOF
cat > "$work/rpm.sh" <<EOF
set -eu
fail() { echo "FAIL: \$1"; exit 1; }
is() { [ "\$(rpm -q --qf '%{VERSION}' peerlark)" = "\$1" ] && [ "\$(peerlark)" = "\$1" ] || fail "\$2: not \$1"; }
dnf() { command dnf -y --setopt=reposdir=/etc/yum.repos.d "\$@"; }
rm -f /etc/yum.repos.d/*
cp /www/unsigned/pages/rpm/peerlark.repo /etc/yum.repos.d/
if dnf install peerlark; then fail "an unsigned package is taken"; fi
dnf clean all
cp /www/changed/rpm/peerlark.repo /etc/yum.repos.d/
if dnf install peerlark; then fail "a changed index is taken"; fi
dnf clean all
cp /www/pages/rpm/peerlark.repo /etc/yum.repos.d/
dnf install peerlark
is 0.0.2 install
dnf downgrade peerlark-0.0.1
is 0.0.1 downgrade
dnf upgrade
is 0.0.2 upgrade
dnf repoquery --requires peerlark-desktop-0.0.2 | grep -q '^peerlark >= 0.0.2' || fail "no desktop app"
# by hand, with both keys: they're there, dnf imported them
dnf remove peerlark
rpm -i /www/releases/v0.0.2/peerlark-0.0.2-1.x86_64.rpm
is 0.0.2 rpm
EOF

cat > "$work/zypper.sh" <<EOF
set -eu
fail() { echo "FAIL: \$1"; exit 1; }
is() { [ "\$(rpm -q --qf '%{VERSION}' peerlark)" = "\$1" ] && [ "\$(peerlark)" = "\$1" ] || fail "\$2: not \$1"; }
zypper() { command zypper --non-interactive --gpg-auto-import-keys \$ZYPPER "\$@"; }
# (nothing from the distribution's own repositories, which a service adds)
command zypper --non-interactive modifyservice --all --disable
use() { mkdir "/\$1"; ZYPPER="--reposd-dir /\$1 --cache-dir /\$1/cache"; zypper addrepo "http://127.0.0.1:$port/\$1/rpm/peerlark-zypper.repo"; }
use changed
if zypper refresh && zypper install peerlark; then fail "a changed index is taken"; fi
use pages
zypper refresh
zypper install peerlark
is 0.0.2 install
zypper install --oldpackage peerlark=0.0.1
is 0.0.1 downgrade
zypper update
is 0.0.2 upgrade
EOF

check() { # image, script
  if docker run --rm --network host -e DEBIAN_FRONTEND=noninteractive -v "$www:/www:ro" -v "$work/$2:/test.sh:ro" \
    "$1" sh /test.sh >"$work/log" 2>&1; then
    echo "$1: ok"
  else
    cat "$work/log"
    echo "FAIL: $1"
    exit 1
  fi
}
# the oldest ones there's support for, and new ones
for image in ubuntu:22.04 debian:12 debian:13; do
  check "docker.io/library/$image" apt.sh
done
for image in almalinux:8 almalinux:9 almalinux:10 fedora:43 fedora:45; do
  check "docker.io/library/$image" rpm.sh
done
for image in leap:15.6 leap:16.0 tumbleweed; do
  check "docker.io/opensuse/$image" zypper.sh
done
