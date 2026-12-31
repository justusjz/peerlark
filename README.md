# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/peerlark-dark.svg"><img src="docs/assets/peerlark.svg" alt="" width="40" height="40" align="top"></picture> Peerlark

Peerlark is an overlay network, similar to [Nebula](https://github.com/slackhq/nebula).
It establishes encrypted and authenticated connections between all peers in the network.
Trust is established using a central certificate authority, and peers discover each other
using lighthouses. In contrast to Nebula, Peerlark uses a custom handshake protocol using
post-quantum cryptography, both for key encapsulation (ML-KEM-1024 + P-384) and signatures
(ML-DSA-65 + P-384). This makes Peerlark resistant against attacks from quantum computers,
both now (against harvest now, decrypt later) and once they actually exist (to protect
authentication).

Peerlark was called Weft until December 2026. Some things still have the old name (packages,
images, directories, systemd units, the website); they follow step by step, and the commands
`weft` and `weft-server` keep working until a breaking release.

More about what Peerlark is for, how it compares to Nebula, WireGuard and Tailscale, and the
documentation: [peerlark.dev](https://peerlark.dev).

> [!NOTE]
> Peerlark is young: it's before 1.0, and it hasn't had an independent security review yet. It's
> robust in most areas already, though: the handshake is proven secure in a symbolic Tamarin model
> ([verification/weft.spthy](verification/weft.spthy)), the code that handles what peers send is
> fuzzed, it has been through several security reviews of our own, and it runs in production in
> a few places. Whether it fits what you need is yours to judge; the protocol is documented in
> full in [docs/wire-format.md](docs/wire-format.md).

## Quick Start

The easiest way to a network is Peerlark's enrollment server, in Docker: it holds the network's CA,
runs its lighthouse, and has a web interface where you invite devices. Each device enrolls with
an invite and renews its certificate by itself. On a machine with a domain name:

```
curl -O https://peerlark.dev/compose/compose.yaml
sed -i 's/weft.example.com/weft.your-domain.org/' compose.yaml
(umask 077; head -c 32 /dev/urandom | base64 > server.secret)
docker compose up -d
docker compose logs peerlark  # a link to the web interface, to set the network up
```

Then invite devices in the web interface, and enroll them with `peerlark enroll` (Linux, macOS,
Windows, FreeBSD) or the Android app. The [quick start](https://peerlark.dev/quick-start.html)
has the details; [docs/enrollment-server.md](docs/enrollment-server.md) describes the server.

## Features

- Post-quantum handshake (ML-KEM-1024 + P-384, ML-DSA-65 + P-384), designed for crypto agility,
  with a reliable transport for its large messages
- Optional smaller and conservative algorithms (ML-KEM-768 + X25519, ML-DSA-44 + Ed25519;
  eFrodoKEM-976 + P-384, also with HQC; sntrup1277 + HQC; SLH-DSA + ECDSA-P-384) for networks
  that don't want to rely on cyclotomic lattices, on lattices at all, or on 256-bit elliptic
  curves
- Fast multithreaded data plane: even a single TCP connection is spread across cores, with
  GSO/GRO on both sides (about 20 Gbit/s for one connection on a single machine)
- Lighthouses for finding peers, also directly in local networks, and hole punching through NATs; static peers by IP address or
  host name
- Relays for nodes behind NATs that hole punching can't get through, with automatic fallback
  and return to direct connections
- IPv6 and IPv4 in the overlay, and external routes: networks behind a node (e.g. a site's LAN)
  reachable through it
- A stateful firewall (inbound and outbound rules by certificate group or address prefix),
  dropping or rejecting what it doesn't allow
- Path MTU discovery for each path (probing, started early by Packet Too Big), so tunnels
  work over paths with a smaller MTU without lowering it everywhere
- ECN without revealing the inner packets' ECN field
- A blocklist for certificates and keys that shouldn't be trusted anymore, even though a CA
  signed them
- Reloading the configuration, firewall rules, certificates, CAs and the blocklist on `SIGHUP`
  or with `peerlark reload` (a local API for root), closing tunnels to peers that aren't trusted
  anymore
- `peerlark status`: the node and its peers (state, path, tunnel parameters, traffic and rates with `--watch`), counters, firewall rule hits, hostmaps and relays, also as JSON
- Hardening: memory locked (no keys in swap) and kept out of core dumps, the CA key encrypted with
  a passphrase, and the running node in a separate process, sandboxed (hardly any capabilities, Landlock
  and seccomp, no file access)
- A single static binary, also as a Docker image built from scratch

Peerlark runs on Linux, and experimentally on Windows, macOS and FreeBSD (see
[docs/configuration.md](docs/configuration.md)). There's a desktop app for Linux,
macOS, Windows and FreeBSD ([docs/desktop.md](docs/desktop.md)), an Android app (see
[android/README.md](android/README.md)), and the code of an iOS app, which nobody has run on a
device yet and which isn't published (see [ios/README.md](ios/README.md)).

The configuration is described in [docs/configuration.md](docs/configuration.md), the wire format
and protocol in [docs/wire-format.md](docs/wire-format.md).

## Installing

Each [release](https://github.com/justusjz/peerlark/releases) has a static Linux binary,
`peerlark-1.2.3-x86_64-linux-musl.tar.gz` (x86-64) and `peerlark-1.2.3-aarch64-linux-musl.tar.gz`
(arm64), along with the macOS, Windows, FreeBSD and Android builds. Until 0.3.3, their names started
with `weft`.

For Debian, Ubuntu, Fedora, RHEL and openSUSE there are package repositories, for x86-64 and arm64, with the
releases from 0.3.5 on (until that's out, they don't exist yet: install a release's package by hand,
as below). The packages have the same binary and the systemd unit (`peerlark@.service`,
see `dist/systemd`), and no dependencies, so they work on any distribution with systemd. On Debian and
Ubuntu:

```
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/peerlark.asc https://peerlark.dev/keys/peerlark-rsa.asc
echo "deb [signed-by=/etc/apt/keyrings/peerlark.asc] mirror+https://peerlark.dev/apt/mirrors.txt stable main" |
  sudo tee /etc/apt/sources.list.d/peerlark.list
sudo apt update
sudo apt install peerlark
```

On Fedora and RHEL:

```
sudo curl -fsSLo /etc/yum.repos.d/peerlark.repo https://peerlark.dev/rpm/peerlark.repo
sudo dnf install peerlark
```

On openSUSE:

```
sudo zypper addrepo https://peerlark.dev/rpm/peerlark-zypper.repo
sudo zypper install peerlark
```

Updates come with the system's then. Older versions stay available: `sudo apt install
peerlark=1.2.3-1`, `sudo dnf downgrade peerlark-1.2.3`, or
`sudo zypper install --oldpackage peerlark=1.2.3`. The repositories' indexes are signed, and have
the packages' hashes; the packages themselves come from the releases on GitHub, and can also be
downloaded there and installed by hand. The `.rpm` packages are signed too, with the two keys below;
`rpm -i` on Fedora 45 and newer needs both (`sudo rpmkeys --import <URL>`):

```
sudo apt install ./peerlark_1.2.3-1_amd64.deb      # arm64: peerlark_1.2.3-1_arm64.deb
sudo dnf install ./peerlark-1.2.3-1.x86_64.rpm     # arm64: peerlark-1.2.3-1.aarch64.rpm
```

The desktop app for Linux (beta, x86-64) is a package of its own, `peerlark-desktop`, in the same
repositories, see [docs/desktop.md](docs/desktop.md). Both take the place of `weft-vpn` and
`weft-vpn-desktop`, as they were called until 0.3.3; networks stay as they are. For Windows and macOS, the
desktop app has installers (beta, not signed), which include `peerlark`.

On Arch Linux, the AUR has it as `peerlark`, and the enrollment server as `peerlark-server`.

Releases are immutable: once published, their files can't change. `SHA512SUMS` lists every file's
checksum, each file (`SHA512SUMS` too) has a signed build provenance, and each build an SBOM
(`.spdx.json`) listing the crates in it.

From 0.3.5 on, `SHA512SUMS` has two signatures. The better one is a post-quantum hybrid (ML-DSA-87 and
Ed448, valid only if both are), which needs a recent
[`sq`](https://sequoia-pgp.org) with post-quantum support; the other one is RSA-4096, for `gpg`. The keys
are [peerlark-pqc.asc](https://peerlark.dev/keys/peerlark-pqc.asc) and
[peerlark-rsa.asc](https://peerlark.dev/keys/peerlark-rsa.asc), also in `docs/keys`:

```
sq verify --signer-file peerlark-pqc.asc --signature-file SHA512SUMS.pqc.asc SHA512SUMS
gpg --import peerlark-rsa.asc && gpg --verify SHA512SUMS.asc SHA512SUMS
sha512sum -c --ignore-missing SHA512SUMS
```

The provenance says that the release workflow built what you downloaded, from this version's tag. Its
own signature is only ECDSA with P-256, so check one of the signatures above too:

```
gh attestation verify SHA512SUMS --repo justusjz/peerlark \
  --signer-workflow justusjz/peerlark/.github/workflows/release.yml --source-ref refs/tags/v1.2.3
sha512sum -c --ignore-missing SHA512SUMS
```

Older releases have no provenance for `SHA512SUMS`: check the file itself there, with the same
options (`gh attestation verify weft-0.3.0-x86_64-linux-musl.tar.gz --repo ...`). Up to 0.3.3, the
repository was `justusjz/weft`: use that name in both options for them.

## Manual Setup

Without the enrollment server (see Quick Start), a network is set up by hand: a CA, keys and
certificates, and a configuration file on each node.

Keys are generated where they are used and never leave that machine: the CA's key stays on the
CA, and each node's key stays on the node. Only public keys and certificates travel.

```
# on the CA (once): asks for a passphrase, writes ca.key (secret, encrypted with the passphrase)
# and ca.crt (for every node's `ca` setting). --networks: what it may sign for (any without it)
peerlark ca --name "Example CA" --networks fd00::/64

# on the node: writes web1.key (secret, stays here) and web1.pub
peerlark keygen --out web1

# on the CA, with web1.pub copied over: asks for the passphrase, writes web1.crt, to copy back
# to the node. --valid-for is required (e.g. 15m, 12h, 1h30m, 90d)
peerlark sign --ca-key ca.key --public-key web1.pub --name web1 --addresses fd00::2/64 --groups servers --valid-for 365d

# check files (e.g. that the key fingerprints match on both sides)
peerlark print web1.pub
peerlark print web1.crt

# on the node
peerlark run --config /etc/peerlark/config.toml
```

The CA's key is the network's most valuable secret, so `peerlark ca` encrypts it with a passphrase
(Argon2id and ChaCha20-Poly1305), which `peerlark sign` asks for. For scripts, both take
`--passphrase-file`. An unencrypted CA key needs `peerlark ca --unencrypted`; `peerlark sign` still
accepts one, with a warning, and `peerlark encrypt-key --key ca.key --out ca-encrypted.key` encrypts
it. Node keys aren't encrypted: a node has to start without anyone typing a passphrase. These
commands keep keys out of core dumps, and lock their memory if they can (as root or with
`CAP_IPC_LOCK`), warning otherwise: a CA machine should have no swap, or encrypted swap.

`peerlark ca` and `peerlark keygen` take `--algorithm` to choose the signature algorithm: the default
`mldsa65-p384`, the smaller `mldsa44-ed25519`, or the conservative `slhdsa128s-p384` for CAs and
`slhdsa128f-p384` for nodes (see [docs/wire-format.md](docs/wire-format.md), "Algorithms"). The KEM suite is chosen in the
configuration file.

Small networks, like a home VPN, can do without a CA, like WireGuard: each node creates an
unsigned certificate for itself with `peerlark cert` (same options as `peerlark sign`, without
`--ca-key`, and `--valid-for forever` is allowed), and its peers trust it by its ID (see [docs/configuration.md](docs/configuration.md),
"Without a CA").

Optionally, `peerlark psk` creates a pre-shared key for the whole network, as a hedge against broken
public-key cryptography (see [docs/configuration.md](docs/configuration.md), "Pre-Shared Keys").

The node needs `CAP_NET_ADMIN` for its TUN device, and `CAP_IPC_LOCK` to lock its memory, so that
keys can't end up in swap (or root for both); for a full tunnel, also `CAP_NET_RAW`. Without `CAP_IPC_LOCK`, it refuses to start unless
`lock_memory = false` is set. A privileged parent process reads the configuration and its files
and sets everything up; the node itself runs in a process of its own, with hardly any capabilities, in a
sandbox (Landlock and seccomp). See [docs/configuration.md](docs/configuration.md) for the configuration file.

## Docker

Each release (a tag `v1.2.3`) publishes an image with just the static binary, for x86-64 and arm64,
as `ghcr.io/justusjz/peerlark:1.2.3` (also `:1.2` and `:latest`, except for pre-releases). The image
expects the configuration in `/etc/peerlark/config.toml`, and needs the TUN device:

```
docker run -d --name peerlark --cap-add NET_ADMIN --cap-add IPC_LOCK --device /dev/net/tun \
  --network host -v /etc/peerlark:/etc/peerlark:ro ghcr.io/justusjz/peerlark:latest
```

An enrolled node (see `peerlark enroll`) stores renewed certificates and bundles in its state
directory, which has to be writable: mount it separately, e.g. add
`-v /var/lib/peerlark:/var/lib/peerlark`. Peerlark refuses to start if it can't write there.

Until 0.3.3, the images were `ghcr.io/justusjz/weft` and `weft-server`. New versions are published
under these names too, until the next breaking release, and work with a configuration mounted at
`/etc/weft`: change the name whenever it suits.

With the host's network, the node can be reached on its own port. When publishing a port
instead, publish the same port Peerlark listens on (e.g. `-p 4242:4242/udp`): otherwise, outgoing
packets may leave from a different port than the one peers send to.

The enrollment server has an image of its own, `ghcr.io/justusjz/peerlark-server` (the only form
releases publish it in, for x86-64 and arm64; the AUR has a package): the
[quick start](https://peerlark.dev/quick-start.html) has a compose file with it and Caddy
([docs/compose/compose.yaml](docs/compose/compose.yaml)), which `scripts/compose-test.sh` tests
with Podman.

## Building

Peerlark needs a current stable Rust and a C compiler (for aws-lc and the vendored post-quantum code
in `vendor/`). For a static binary, build for musl (with rustup: `rustup target add
x86_64-unknown-linux-musl`, or `aarch64-unknown-linux-musl` on arm64):

```
cargo build --release --target x86_64-unknown-linux-musl
```

The enrollment server is a binary of its own, `peerlark-server`, built with the feature `server`
([docs/enrollment-server.md](docs/enrollment-server.md)). It also needs Node.js 20.19 or later
with npm, for its web interface (`web/`, which `build.rs` builds with npm and embeds in the
binary; `npm ci` fetches the packages pinned in `web/package-lock.json`, without running their
install scripts). Without Node.js, `WEFT_WEB_DIST=<dir>` takes an interface built elsewhere
(`scripts/build-web.sh` builds one into `web/dist`), or `WEFT_WEB=none` builds the server without
it:

```
cargo build --release --features server --bin peerlark-server
```

The Docker images (see Docker) are built from the `Dockerfile` the same way.

## Testing

```
cargo test --release --features server
```

Without `--features server`, the enrollment server's tests are left out. The tests include a
simulated network of complete nodes (with NATs, loss and relays). The scripts in `scripts/e2e/`
run real nodes in network namespaces, without root:

```
cargo build --release
unshare -Urn scripts/e2e/nodes.sh target/release/peerlark 4 5   # two nodes, 4 threads, 5 s of TCP
```

`lighthouse.sh`, `nat.sh` (hole punching through real NATs), `lan.sh` (nodes in one local network),
`dual-stack.sh` (an IPv4-only node and one that prefers IPv6), `relay.sh` (symmetric NATs),
`pmtu.sh` (path MTU discovery), `routes.sh` (external routes), `segments.sh` (multicast and
broadcast in segments), `hostnames.sh` (a lighthouse's DNS server),
`machine.sh` (firewall rules and routes from the enrollment server), `reload.sh`, `restart.sh` (clean shutdown) and `names.sh` (host names in
`[hosts]`) work the same way; `e2e.sh` benchmarks the
data plane alone (build with `--features insecure-test-mode`). `macos.sh` runs a node on macOS,
as root (in CI). `freebsd.sh` runs two nodes on FreeBSD, one in a vnet jail, as root. DNS zones: `resolvconf.sh` (`/etc/resolv.conf`; `unshare -Urnm`), `resolved.sh` and
`networkmanager.sh` with the real `systemd-resolved` and NetworkManager, in containers (need
podman), and `dns_system.py` on macOS, Windows and FreeBSD (changes the machine's DNS settings: in CI). FreeBSD's
tests run in a VM (`scripts/freebsd-vm.sh`, QEMU with KVM, here and in CI):

```
scripts/freebsd-vm.sh start && scripts/freebsd-vm.sh setup && scripts/freebsd-vm.sh sync
scripts/freebsd-vm.sh ssh 'cd weft && cargo test && cargo build --release && scripts/e2e/freebsd.sh target/release/peerlark'
```

## Roadmap

Where Peerlark is going, roughly; nothing here has a date, and the order may change:

- **More direct connections:** laptops move between networks without a pause, and routers open
  ports by themselves where they can.
- **Several networks at once on iOS:** the other systems can be in several networks, with DNS in all of
  them; the iOS app so far in one.
- **Gateways:** machines on other systems than Linux, noticing when the network behind a gateway
  is out of reach, and faster forwarding.
- **Full tunnel on FreeBSD:** all of a computer's traffic through the network, as on the other
  systems.
- **Central management:** firewall rules shared by several machines, more of the enrollment
  server's settings in the web interface, approving new devices, and rotating the CA.
- **Easier to run:** metrics, starting with the system on Windows and macOS, and simpler updates.
- **iOS app:** tried on devices, and published.
- **Independent security review**
