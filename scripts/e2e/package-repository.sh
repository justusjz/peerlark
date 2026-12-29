#!/bin/bash
# The apt and dnf repositories, as a release makes them (package-metadata.sh
# and package-index.sh): two versions of the packages, with a stand-in for the
# binaries, their index from one place (as from GitHub Pages) and the packages
# from another (as from the releases). In Debian, Ubuntu, Fedora and RHEL (AlmaLinux): the newest
# version is installed, downgraded, and upgraded again; an index somebody
# changed is refused. Needs podman, nfpm, dpkg-dev, createrepo-c, gpg, python3
# and a network (for the images).
#
#   scripts/e2e/package-repository.sh
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/../.."
scripts="$PWD/.github/scripts"
GIT_DIR=$(git rev-parse --absolute-git-dir)
export GIT_DIR
work=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server"; GNUPGHOME="$work/gnupg" gpgconf --kill all || true; rm -rf "$work"' EXIT
www="$work/www"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
export RELEASES_URL="http://127.0.0.1:$port/releases" PAGES_URL="http://127.0.0.1:$port/pages"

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
  "$scripts/package-metadata.sh" "v$version" "$www/releases/v$version" "$work/$version.tar.gz"
done

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
# as for the releases: only the subkey's secret key, the primary's is offline
gpg --batch --quiet --passphrase '' --quick-generate-key 'Test <test@example.invalid>' nistp384/ecdsa cert never
key=$(gpg --batch --with-colons --list-keys | awk -F: '$1 == "fpr" { print $10; exit }')
gpg --batch --quiet --passphrase '' --quick-add-key "$key" nistp384/ecdsa sign never
gpg --batch --armor --export-secret-subkeys "$key" > "$work/subkey.asc"
gpgconf --kill all
rm -rf "$GNUPGHOME"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$work/subkey.asc"
"$scripts/package-index.sh" "$work/repository.tar.gz" "$work"/0.0.*.tar.gz
tar -xzf "$work/repository.tar.gz" -C "$www/pages"
# the same, but changed after it was signed
cp -r "$www/pages" "$www/changed"
sed -i 's,/pages/,/changed/,' "$www/changed/apt/mirrors.txt" "$www/changed/rpm/peerlark.repo"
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
cp /www/pages/apt/peerlark.asc /etc/apt/keyrings/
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
rm -f /etc/yum.repos.d/*
cp /www/changed/rpm/peerlark.repo /etc/yum.repos.d/
if dnf -y install peerlark; then fail "a changed index is taken"; fi
dnf clean all
cp /www/pages/rpm/peerlark.repo /etc/yum.repos.d/
dnf -y install peerlark
is 0.0.2 install
dnf -y downgrade peerlark-0.0.1
is 0.0.1 downgrade
dnf -y upgrade
is 0.0.2 upgrade
dnf -y repoquery --requires peerlark-desktop-0.0.2 | grep -q '^peerlark >= 0.0.2' || fail "no desktop app"
EOF

check() { # image, script
  if podman run --rm --network host -e DEBIAN_FRONTEND=noninteractive -v "$www:/www:ro" -v "$work/$2:/test.sh:ro" \
    "$1" sh /test.sh >"$work/log" 2>&1; then
    echo "$1: ok"
  else
    cat "$work/log"
    echo "FAIL: $1"
    exit 1
  fi
}
# the oldest that the desktop app runs on, and new ones
check docker.io/library/ubuntu:22.04 apt.sh
check docker.io/library/debian:12 apt.sh
check docker.io/library/debian:13 apt.sh
check docker.io/library/fedora:43 rpm.sh
check docker.io/library/almalinux:9 rpm.sh
