#!/bin/sh
# End-to-end test of a node in several networks at once: two enrollment
# servers with a CA each (and their own lighthouses), "home" and "work",
# and a device that enrolls with both, and runs as one node with one TUN
# device. It joins and leaves them while it runs:
#
#   cargo build --release
#   cargo build --release --features server --bin peerlark-server
#   unshare -Urn scripts/e2e/networks.sh target/release/peerlark
#
# The server is the peerlark-server next to peerlark, or $SERVER_BIN. Needs
# openssl. DEV_SANDBOX=false runs the device without the sandbox.
set -e
BIN=$(realpath "$1")
SERVER_BIN=$(realpath "${SERVER_BIN:-$(dirname "$BIN")/peerlark-server}")
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
# never the host's systemd-resolved
export PATH="$DIR/fake:$PATH" RESOLVECTL_LOG="$WORK/resolvectl.log"
FAILED=
fail() { echo "FAIL: $*"; FAILED=1; }

PIDS=
trap 'kill $PIDS 2>/dev/null || true; wait' EXIT
# namespaces for the two servers (10.9.0.1 and .2) and the device (.3)
ip link add br0 type bridge
ip link set br0 up
i=1
for name in home work device; do
  unshare -n sleep 1000 &
  eval "NS_$name=$!"
  PIDS="$PIDS $!"
  sleep 0.2
  ip link add "v$i" type veth peer name eth0 netns "$!"
  ip link set "v$i" master br0 up
  nsenter -t "$!" -n -- sh -c \
    "ip addr add 10.9.0.$i/24 dev eth0; ip link set eth0 up; ip link set lo up"
  i=$((i + 1))
done
in_ns() {
  eval "PID=\$NS_$1"
  shift
  nsenter -t "$PID" -n -- "$@"
}
# the same in the background: $! is the program itself
start_in_ns() {
  eval "PID=\$NS_$1"
  shift
  exec nsenter -t "$PID" -n -- "$@"
}

# TLS for both servers, from a test CA the device trusts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls-ca.key \
  -out tls-ca.pem -days 2 -subj "/CN=e2e TLS CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key \
  -out tls.csr -subj "/CN=e2e" 2>/dev/null
printf "subjectAltName=IP:10.9.0.1,IP:10.9.0.2\nbasicConstraints=CA:FALSE\n" > tls.ext
openssl x509 -req -in tls.csr -CA tls-ca.pem -CAkey tls-ca.key -CAcreateserial \
  -out tls.pem -days 2 -extfile tls.ext 2>/dev/null
export SSL_CERT_FILE="$WORK/tls-ca.pem"
# both are only here, whatever proxy the environment has
export NO_PROXY=10.9.0.1,10.9.0.2 no_proxy=10.9.0.1,10.9.0.2

# a server: its name, its underlay address, its network, and a network
# behind its lighthouse
server() {
  "$BIN" ca --unencrypted --name "$1" --networks "$3" --out "$1-ca" >/dev/null 2>&1
  cat > "$1.toml" <<CONF
url = "https://$2:8443"
listen = "$2:8443"
tls_certificate = "$WORK/tls.pem"
tls_key = "$WORK/tls.key"
ca = "$WORK/$1-ca.crt"
ca_key = "$WORK/$1-ca.key"
state = "$WORK/$1-server"
admin = "$WORK/$1-server.sock"
networks = ["$3"]
certificate_lifetime = "1d"
poll_interval = "1h"

[[routes]]
prefix = "$4"
CONF
  "$SERVER_BIN" import --config "$1.toml" --state "$1-server" --secret-file "$1-secret"
  start_in_ns "$1" "$SERVER_BIN" run --state "$1-server" --secret-file "$1-secret" \
    --admin "$WORK/$1-server.sock" --listen "$2:8443" --tls-certificate tls.pem --tls-key tls.key \
    --lighthouse --lighthouse-endpoint "$2:4242" --lighthouse-listen 0.0.0.0:4242 \
    --lighthouse-lock-memory false --lighthouse-local-api "$WORK/$1-lh.sock" 2>"$1-server.log" &
  PIDS="$PIDS $!"
}
for name in home work; do head -c 32 /dev/urandom | base64 > "$name-secret"; done
server home 10.9.0.1 10.42.0.0/24 10.77.0.0/16
server work 10.9.0.2 10.43.0.0/24 10.77.0.0/16
for i in 1 2; do
  for _ in $(seq 1 300); do
    in_ns device curl -s --noproxy '*' -o /dev/null "https://10.9.0.$i:8443/" --cacert tls-ca.pem && break
    sleep 0.1
  done
done
enroll() {
  "$SERVER_BIN" code --admin "$WORK/$1-server.sock" --name device |
    in_ns device "$BIN" enroll --state "$WORK/$1" --yes >"$1-enroll.out" 2>&1 ||
    fail "enrolling with $1: $(cat "$1-enroll.out")"
}
enroll home
enroll work

cat > home-only.toml <<CONF
name = "home"
enrollment = "$WORK/home"
listen = "0.0.0.0:4242"
lock_memory = false
sandbox = ${DEV_SANDBOX:-true}
local_api = "$WORK/device.sock"
CONF
(cat home-only.toml; printf '\n[[networks]]\nname = "work"\nenrollment = "%s"\n' "$WORK/work") > both.toml
device() {
  start_in_ns device "$BIN" run --config device.toml 2>>device.log &
  DEVICE=$!
  PIDS="$PIDS $DEVICE"
  for i in $(seq 1 100); do [ -S device.sock ] && break; sleep 0.1; done
}
peerlark() { "$BIN" "$@" --config device.toml 2>&1; }
reaches() { in_ns device ping -c 1 -W "${2:-3}" "$1" >/dev/null 2>&1; }
# the lighthouses have the first address of their networks
HOME_NODE=10.42.0.1
WORK_NODE=10.43.0.1

cp home-only.toml device.toml
device
reaches $HOME_NODE || reaches $HOME_NODE || fail "home doesn't answer"
reaches $WORK_NODE 1 && fail "reaches work without being in it"

echo "== joins the second network while running"
cp both.toml device.toml
peerlark reload || fail "the reload failed"
reaches $WORK_NODE || reaches $WORK_NODE || fail "work doesn't answer"
reaches $HOME_NODE || fail "home doesn't answer anymore"
peerlark status > status.out
grep -q "enrollment:  home, https://10.9.0.1:8443" status.out || fail "no enrollment home"
grep -q "enrollment:  work, https://10.9.0.2:8443" status.out || fail "no enrollment work"

echo "== each network's server"
peerlark refresh > refresh.out && fail "refreshed, but which one?"
grep -q "home, work" refresh.out || fail "without a name: $(cat refresh.out)"
peerlark refresh --network home | grep -q "nothing new" || fail "refreshing home"

echo "== the same route and zone in both"
# enrolling with --yes accepted what each one offers: the first one has them
in_ns device ip route show 10.77.0.0/16 | grep -q . || fail "no route"
grep -q "the network home routes it, too" status.out || fail "whose route is it? $(cat status.out)"
peerlark reject 10.77.0.0/16 > reject.out && fail "rejected a route both offer"
grep -q "several networks offer" reject.out || fail "the same route: $(cat reject.out)"
peerlark reject 10.77.0.0/16 --network home | grep -q "rejected 10.77.0.0/16" || fail "rejecting"
grep -q 'accepted_routes.*10.77' work/accepted.toml || fail "rejected for work, too"
peerlark status > status.out
grep -q "routes it, too" status.out && fail "home still has the route"
in_ns device ip route show 10.77.0.0/16 | grep -q . || fail "no route through work"
# names: each network's lighthouse answers for its own
peerlark accept internal --network work > zone.out || fail "taking the zone over: $(cat zone.out)"
grep -q "not those of the network home" zone.out || fail "not taken over: $(cat zone.out)"
peerlark status | grep -q "the network work has it" || fail "home still has the zone: $(peerlark status)"

echo "== removed from one: the other goes on"
"$SERVER_BIN" remove --admin "$WORK/work-server.sock" device
peerlark refresh --network work > removed.out || true
grep -q "removed" removed.out || fail "not removed: $(cat removed.out)"
sleep 1
kill -0 $DEVICE 2>/dev/null || fail "the node stopped: $(tail -3 device.log)"
[ ! -e work/key ] || fail "work's key is still there"
reaches $HOME_NODE || fail "home doesn't answer after leaving work"
reaches $WORK_NODE 1 && fail "still reaches work"
in_ns device ip addr | grep -q 10.43 && fail "still has work's address"
peerlark status | grep -q "not in this network for now: .*removed" || fail "status doesn't say so"

echo "== a restart"
kill $DEVICE
wait $DEVICE || true
rm -f device.sock
device
reaches $HOME_NODE || reaches $HOME_NODE || fail "home doesn't answer after the restart"

echo "== enrolled again: back in it"
rm -r work
enroll work
peerlark reload || fail "the reload after enrolling again failed"
reaches $WORK_NODE || reaches $WORK_NODE || fail "work doesn't answer again"

echo "== the first one goes: the second one stays"
"$SERVER_BIN" remove --admin "$WORK/home-server.sock" device
peerlark refresh --network home >/dev/null || true
sleep 1
kill -0 $DEVICE 2>/dev/null || fail "the node stopped: $(tail -3 device.log)"
reaches $WORK_NODE || fail "work doesn't answer after leaving home"
reaches $HOME_NODE 1 && fail "still reaches home"

echo "== removed from both: the node stops"
"$SERVER_BIN" remove --admin "$WORK/work-server.sock" device
peerlark refresh --network work >/dev/null || true
for i in $(seq 1 50); do kill -0 $DEVICE 2>/dev/null || break; sleep 0.1; done
kill -0 $DEVICE 2>/dev/null && fail "still running"
grep -q "removed this device" device.log || fail "no reason: $(tail -3 device.log)"

if [ -n "$FAILED" ]; then
  echo "== device.log"
  cat device.log
  exit 1
fi
rm -rf "$WORK"
echo "OK"
