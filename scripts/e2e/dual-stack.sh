#!/bin/sh
# End-to-end test of AltPaths ("Second Address Family" in
# docs/wire-format.md): a lighthouse L in this shell's network namespace
# ("the internet") with IPv4 and IPv6, and nodes A and B, each behind its
# own router namespace, which masquerades IPv4 and lets IPv6 in only as
# answers. A only has IPv4; B has both, and its tunnel to L uses IPv6. So A
# can only connect to B directly if L learns B's public IPv4 address, too.
# The addresses of "the internet" must not be private ones: B would take
# them for a local network, and prefer them. Needs no root, only user
# namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/dual-stack.sh target/release/peerlark
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out l >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key l.pub --name l --addresses fd00::1/64 --groups test >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::2/64 --groups test >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::3/64 --groups test >/dev/null
for n in l a b; do
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
report_interval = 2
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
CONF
done
echo 'am_lighthouse = true' >> l.toml
for n in a b; do
  echo 'lighthouses = ["fd00::1"]' >> $n.toml
done
cat >> a.toml <<CONF
[hosts]
"fd00::1" = ["198.18.0.1:4242"]
CONF
cat >> b.toml <<CONF
[hosts]
"fd00::1" = ["198.18.0.1:4242", "[2001:db8::1]:4242"]

[[inbound]]
proto = "icmp"
CONF

ns() { unshare -n sleep 1000 >/dev/null 2>&1 & echo $!; }
RA=$(ns); RB=$(ns); A=$(ns); B=$(ns)
sleep 0.2
inns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
# the internet: L at 198.18.0.1 (on lo, reached through its interfaces
# 198.18.1.1 and 198.18.2.1, so it must answer from the address packets
# arrived at), routers A and B at 198.18.1.2 and 198.18.2.2
ip link add l-ra type veth peer name ra-wan; ip link set ra-wan netns $RA
ip link add l-rb type veth peer name rb-wan; ip link set rb-wan netns $RB
ip addr add 198.18.0.1/32 dev lo
ip addr add 2001:db8::1/128 dev lo
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip addr add 198.18.1.1/24 dev l-ra; ip link set l-ra up
ip addr add 198.18.2.1/24 dev l-rb; ip link set l-rb up
for side in a b; do
  if [ $side = a ]; then R=$RA; N=$A; i=1; else R=$RB; N=$B; i=2; fi
  ip link add r$side-lan type veth peer name $side-eth
  ip link set r$side-lan netns $R; ip link set $side-eth netns $N
  inns $R ip link set lo up
  inns $R ip addr add 198.18.$i.2/24 dev r$side-wan; inns $R ip link set r$side-wan up
  inns $R ip addr add 192.168.$i.1/24 dev r$side-lan; inns $R ip link set r$side-lan up
  inns $R ip route add default via 198.18.$i.1
  # internet latency, which hole punching needs (see nat.sh)
  tc qdisc add dev l-r$side root netem delay 10ms
  inns $R tc qdisc add dev r$side-wan root netem delay 10ms
  inns $R sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  inns $R nft add table ip nat
  inns $R nft add chain ip nat post '{ type nat hook postrouting priority 100; }'
  inns $R nft add rule ip nat post oifname r$side-wan masquerade
  inns $N ip link set lo up
  inns $N ip addr add 192.168.$i.2/24 dev $side-eth; inns $N ip link set $side-eth up
done
inns $A ip route add default via 192.168.1.1
# B's IPv6, through its router
ip -6 addr add 2001:db8:9::1/64 dev l-rb nodad
ip -6 route add 2001:db8:2::/64 via 2001:db8:9::2
inns $RB sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
inns $RB ip -6 addr add 2001:db8:9::2/64 dev rb-wan nodad
inns $RB ip -6 addr add 2001:db8:2::1/64 dev rb-lan nodad
inns $RB ip -6 route add default via 2001:db8:9::1
inns $RB nft add table ip6 filter
inns $RB nft add chain ip6 filter forward '{ type filter hook forward priority 0; }'
inns $RB nft add rule ip6 filter forward ct state established,related accept
inns $RB nft add rule ip6 filter forward iifname rb-wan drop
inns $B ip -6 addr add 2001:db8:2::2/64 dev b-eth nodad
inns $B ip -6 route add default via 2001:db8:2::1

stop() { pkill -f "[p]eerlark.* run --config" || true; kill $RA $RB $A $B 2>/dev/null || true; }
trap stop EXIT
fail() { echo "FAILED: $*"; for n in l a b; do echo "--- $n.log"; cat $n.log; done; exit 1; }
status() { "$BIN" status --config "$1"; }
peer() { "$BIN" status --config "$1" peer "$2"; }

"$BIN" run --config l.toml 2>l.log &
inns $B "$BIN" run --config b.toml 2>b.log &
for i in 1 2 3 4 5 6 7 8 9 10; do
  grep -q "tunnel established" b.log && break
  sleep 0.5
done
# only now, so that B's tunnel to L is over IPv6
inns $B ip route add default via 192.168.2.1
inns $A "$BIN" run --config a.toml 2>a.log &
sleep 5
echo "--- L sees B at both addresses, through a tunnel that stays on IPv6"
status b.toml | grep '^reports:'
for i in 1 2 3 4 5 6; do
  peer l.toml b | grep -qF '[2001:db8:2::2]:4242' || fail "B's tunnel to L moved"
  sleep 0.5
done
status b.toml | grep '^reports:' | grep -F '198.18.2.2:4242' | grep -qF '[2001:db8:2::2]:4242' ||
  fail "B isn't seen at both"
echo "--- A connects to B over IPv4"
inns $A ping -6 -c 5 -i 0.3 -W 3 fd00::3 | tail -2
peer a.toml b
peer a.toml b | grep '^path:' | grep -qF '198.18.2.2:4242' || fail "not directly"
grep -i panic l.log a.log b.log && fail "a node panicked"
echo "all good"
