#!/bin/sh
# The rename to Peerlark, on upgrades: a node runs as weft@home from the
# packages of 0.3.3, the last ones of Weft; then the new packages take their
# place. The node goes on undisturbed, is peerlark@home from then on, and
# starts with the computer; its files stay where they are. A new
# installation has the new directories. In Debian with the .deb, in Fedora
# with the .rpm. Needs podman (no root) and a network.
#
#   scripts/e2e/rename.sh <directory with the new packages> [<with 0.3.3's>]
#
# Without 0.3.3's, they're downloaded.
set -eu
if [ "$1" != --inside ]; then
  NEW=$(realpath "$1")
  WORK=$(mktemp -d)
  trap 'podman kill $(cat "$WORK"/*.id 2>/dev/null) >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
  OLD=${2:-}
  if [ -z "$OLD" ]; then
    OLD=$WORK
    for file in weft-vpn_0.3.3-1_amd64.deb weft-vpn-0.3.3-1.x86_64.rpm; do
      curl -sSfLo "$OLD/$file" "https://github.com/justusjz/weft/releases/download/v0.3.3/$file"
    done
  fi
  OLD=$(realpath "$OLD")
  podman build -q -t weft-rename-deb - >/dev/null <<'IMAGE'
FROM docker.io/library/debian:12
RUN apt-get update -qq && apt-get install -yqq systemd systemd-sysv iproute2 procps && apt-get clean
CMD ["/sbin/init"]
IMAGE
  podman build -q -t weft-rename-rpm - >/dev/null <<'IMAGE'
FROM docker.io/library/fedora:43
RUN dnf -y -q install --setopt=install_weak_deps=False systemd iproute procps-ng && dnf clean all
CMD ["/sbin/init"]
IMAGE
  check() { # kind
    C=$(podman run -d --systemd=always --network none --cap-add NET_ADMIN,NET_RAW,IPC_LOCK,SYS_ADMIN \
      --device /dev/net/tun --security-opt label=disable -v "$NEW:/new:ro" -v "$OLD:/old:ro" \
      -v "$(realpath "$0"):/rename.sh:ro" "weft-rename-$1")
    echo "$C" >"$WORK/$1.id"
    for step in upgrade boot remove fresh; do
      for _ in $(seq 100); do
        case $(podman exec "$C" systemctl is-system-running 2>/dev/null) in
          running | degraded) break ;;
        esac
        sleep 0.2
      done
      podman exec "$C" sh /rename.sh --inside "$1" $step || return 1
      # a computer that restarts
      [ $step != upgrade ] || podman restart -t 5 "$C" >/dev/null
    done
    podman rm -f -t 1 "$C" >/dev/null
    echo "$1: PASS"
  }
  check deb & DEB=$!
  check rpm & RPM=$!
  FAILED=0
  wait $DEB || FAILED=1
  wait $RPM || FAILED=1
  exit $FAILED
fi

KIND=$2 STEP=$3
fail() {
  echo "$KIND, $STEP: FAIL: $*"
  journalctl --no-pager -n 20 -u 'weft@*' -u 'peerlark@*'
  exit 1
}
is() { # what, found, wanted
  [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"
}
install() { # directory, package
  case $KIND in
    deb) dpkg -i "$1"/$2_*_amd64.deb ;;
    rpm) rpm -U --nosignature "$1"/$2-[0-9]*.x86_64.rpm ;;
  esac >/tmp/install.log 2>&1 || fail "$(cat /tmp/install.log)"
}
installed() { # it took the other one's place
  case $KIND in
    deb) list=$(dpkg-query -f '${db:Status-Status} ${Package}\n' -W '*weft*' '*peerlark*' 2>/dev/null |
      sed -n 's/^installed //p' | tr '\n' ' ') ;;
    rpm) list=$(rpm -qa --qf '%{NAME} ' '*weft*' '*peerlark*') ;;
  esac
  is "packages" "$list" "peerlark "
}
uninstall() {
  case $KIND in deb) dpkg -r peerlark ;; rpm) rpm -e peerlark ;; esac >/dev/null 2>&1
}
running() { # what
  for _ in $(seq 50); do
    peerlark status --network home >/tmp/status 2>&1 && return
    sleep 0.1
  done
  fail "$1: no answer: $(cat /tmp/status)"
}
show() { systemctl show -p "$2" --value "$1"; }

case $STEP in
  upgrade)
    install /old weft-vpn
    cd /etc/weft
    {
      weft ca --unencrypted --name test
      weft keygen --out node
      weft sign --ca-key ca.key --valid-for 1d --public-key node.pub --name node --addresses fd00::1/64
    } >/tmp/keys.log 2>&1 || fail "$(cat /tmp/keys.log)"
    config() { # port, name
      printf 'listen = "[::]:%s"\ncertificate = "/etc/weft/node.crt"\nkey = "/etc/weft/node.key"\n' "$1"
      # not enough of the limit for it in a container
      printf 'ca = ["/etc/weft/ca.crt"]\nlock_memory = false\nlocal_api = "/run/weft/%s.sock"\n' "$2"
    }
    # one made by hand, and one where weft enroll puts them
    mkdir -p home /var/lib/weft/lab
    config 4242 home >home/config.toml
    config 4243 lab >/var/lib/weft/lab/config.toml
    # as `systemctl edit` makes them
    for unit in weft@ weft@home; do
      mkdir "/etc/systemd/system/$unit.service.d"
      printf '[Service]\nEnvironment=%s=1\n' "$(echo "$unit" | tr -d @)" \
        >"/etc/systemd/system/$unit.service.d/$unit.conf"
    done
    systemctl daemon-reload
    systemctl enable --now weft@home 2>/dev/null
    for _ in $(seq 50); do weft status --network home >/dev/null 2>&1 && break; sleep 0.1; done
    PID=$(show weft@home MainPID)
    weft status --network home | grep -q "^Weft\|^weft" || fail "0.3.3 doesn't run"

    install /new peerlark
    installed
    for unit in weft@home peerlark@home; do
      is "$unit runs" "$(systemctl is-active $unit)" active
      is "$unit's process" "$(show $unit MainPID)" "$PID"
      is "$unit is enabled" "$(systemctl is-enabled $unit)" enabled
      is "$unit's settings" "$(show $unit Environment | tr ' ' '\n' | sort | xargs)" "weft=1 wefthome=1"
    done
    # the new command talks to the old node
    running "after the upgrade"
    systemd-analyze verify /usr/lib/systemd/system/peerlark@.service || fail "the unit has mistakes"
    systemctl reload peerlark@home || fail "it doesn't reload"
    systemctl restart weft@home
    running "after a restart"
    grep -q ^peerlark /tmp/status || fail "still the old one: $(cat /tmp/status)"
    is "nodes" "$(pgrep -fc '[p]eerlark run --network home')" "$(pgrep -fc 'peerlark run')"
    # without a name: the one node running, whose socket is in /run/weft
    peerlark status >/tmp/status 2>&1 || fail "not found: $(cat /tmp/status)"
    # the other one, by the new name, with a socket as new networks have it
    sed -i 's,/run/weft/,/run/peerlark/,' /var/lib/weft/lab/config.toml
    systemctl start peerlark@lab
    for _ in $(seq 50); do peerlark status --network lab >/tmp/status 2>&1 && break; sleep 0.1; done
    peerlark status >/tmp/status 2>&1 && fail "it chose one of two"
    grep -q /run/peerlark/lab.sock /tmp/status && grep -q /run/weft/home.sock /tmp/status ||
      fail "not both: $(cat /tmp/status)"
    is "the network in /var/lib/weft" "$(systemctl is-active weft@lab)" active
    systemctl stop weft@lab
    [ -f /etc/weft/home/config.toml ] && [ -f /var/lib/weft/lab/config.toml ] || fail "files are gone"
    ;;
  boot)
    running "after a boot"
    is "enabled" "$(systemctl is-enabled peerlark@home)" enabled
    is "the other one" "$(systemctl is-active peerlark@lab)" inactive
    systemctl disable --now weft@home 2>/dev/null
    is "still enabled" "$(find /etc/systemd/system -name '*@home.service')" ""
    is "stopped" "$(systemctl is-active peerlark@home)" inactive
    ;;
  remove)
    uninstall
    [ -f /etc/weft/home/config.toml ] && [ -f /var/lib/weft/lab/config.toml ] || fail "files are gone"
    find /usr/bin /usr/lib/systemd | grep -E 'weft|peerlark' && fail "files are left"
    rm -r /etc/weft /var/lib/weft
    rm -rf /etc/peerlark /var/lib/peerlark
    ;;
  fresh)
    # nothing in the old directories: the new ones take their place
    install /old weft-vpn
    install /new peerlark
    installed
    for dir in /etc/peerlark /var/lib/peerlark; do
      is "$dir" "$(stat -c %a $dir)" 700
    done
    [ ! -e /etc/weft ] && [ ! -e /var/lib/weft ] || fail "the old directories are left"
    ;;
esac
