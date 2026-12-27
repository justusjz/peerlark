#!/bin/sh
# The desktop app's packages in a container with systemd: they install with
# Peerlark's, the service runs, and stops when they're removed. In Debian
# with the .deb, in Fedora with the .rpm. Needs podman and a network.
#
#   scripts/e2e/desktop-package.sh <directory with the four packages> [<with 0.3.3's>]
#
# With those of 0.3.3, the last ones of Weft, as an upgrade from them.
set -eu
ASSETS=$(realpath "$1")
OLD=${2:+$(realpath "$2")}
HERE=$(dirname "$(realpath "$0")")
C=
trap '[ -z "$C" ] || podman kill "$C" >/dev/null' EXIT

check() { # image, install, remove
  C=$(podman run -d --rm --systemd=always --privileged -v "$ASSETS:/assets:ro" -v "$HERE:/e2e:ro" \
    -v "${OLD:-$ASSETS}:/old:ro" "$1")
  inside() { podman exec "$C" sh -ec "$1"; }
  for _ in $(seq 50); do inside 'systemctl is-system-running --wait' >/dev/null 2>&1 && break; sleep 0.2; done
  if [ -n "$OLD" ]; then
    inside "$(echo "$2" | sed 's,/assets/peerlark,/old/weft-vpn,g')" >/dev/null
    inside 'systemctl is-active weft-service && systemctl is-enabled weft-service' >/dev/null ||
      { echo "FAIL: 0.3.3 does not run"; exit 1; }
    # the old app goes on with the new peerlark alone
    inside "$(echo "$2" | sed 's, /assets/peerlark-desktop[^ ]*,,')" >/dev/null
    inside 'systemctl restart weft-service && [ -x /usr/bin/weft-desktop ] && peerlark version >/dev/null' ||
      { echo "FAIL: the old app does not go with the new peerlark"; exit 1; }
  fi
  inside "$2" >/dev/null
  inside 'for _ in $(seq 50); do [ -S /run/weft-service/service.sock ] && break; sleep 0.2; done
    systemctl is-enabled peerlark-service >/dev/null && systemctl is-active weft-service >/dev/null ||
      { journalctl -u peerlark-service; echo "FAIL: the service does not run"; exit 1; }
    systemd-analyze verify /usr/lib/systemd/system/peerlark-service.service
    python3 -I /e2e/service_request.py "{\"command\": \"networks\"}" "r[\"networks\"]"
    peerlark-desktop --version && weft-desktop --version
    ldd /usr/bin/peerlark-desktop | grep "not found" && exit 1
    # those it opens when it starts, with X11 and with Wayland
    for lib in libEGL.so.1 libGL.so.1 libX11.so.6 libX11-xcb.so.1 libXcursor.so.1 libXi.so.6 \
        libxkbcommon.so.0 libxkbcommon-x11.so.0 libwayland-client.so.0 libwayland-egl.so.1; do
      /sbin/ldconfig -p | grep -q "$lib" || { echo "FAIL: $lib is missing"; exit 1; }
    done
    desktop-file-validate /usr/share/applications/dev.peerlark.Peerlark.desktop
    test -f /usr/share/polkit-1/actions/dev.nefario.weft.policy
    # both names are the one service, and nothing is left of the old app
    [ "$(systemctl show -p MainPID weft-service)" = "$(systemctl show -p MainPID peerlark-service)" ]
    [ "$(find /etc/systemd/system -name "*-service.service")" = \
      /etc/systemd/system/multi-user.target.wants/peerlark-service.service ] ||
      { echo "FAIL: $(find /etc/systemd/system -name "*-service.service")"; exit 1; }
    left=$(find /etc/xdg /usr/share -name "dev.nefario.*" ! -name "*.policy")
    [ -z "$left" ] || { echo "FAIL: $left"; exit 1; }'
  inside "$3" >/dev/null
  inside '! systemctl is-active -q peerlark-service && [ ! -e /usr/bin/peerlark-desktop ] && [ ! -L /usr/bin/weft-desktop ]' ||
    { echo "FAIL: it is still there"; exit 1; }
  podman kill "$C" >/dev/null
  C=
}

podman build -q -t weft-package-deb - >/dev/null <<'IMAGE'
FROM docker.io/library/debian:12
RUN apt-get update -q && apt-get install -qy systemd systemd-sysv dbus python3 desktop-file-utils
CMD ["/sbin/init"]
IMAGE
check weft-package-deb \
  'apt-get install -qy /assets/peerlark_*.deb /assets/peerlark-desktop_*.deb' \
  'apt-get remove -qy peerlark-desktop'
echo "Debian: ok"
podman build -q -t weft-package-rpm - >/dev/null <<'IMAGE'
FROM docker.io/library/fedora:43
RUN dnf -y -q install systemd python3 desktop-file-utils && dnf clean all
CMD ["/sbin/init"]
IMAGE
check weft-package-rpm \
  'dnf -y -q install --nogpgcheck /assets/peerlark-[0-9]*.rpm /assets/peerlark-desktop-*.rpm' \
  'dnf -y -q remove peerlark-desktop'
echo "Fedora: ok"
