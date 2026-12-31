# Configuring Peerlark

A node is configured with a single TOML file, passed with `peerlark run --config <file>`. This
document describes every setting. For keys and certificates, see the README; for what happens on
the wire, see [wire-format.md](wire-format.md).

## Example

```toml
# The node's identity, from `peerlark keygen` and `peerlark sign` (or `peerlark cert`, see "Without a CA")
certificate = "/etc/peerlark/web1.crt"
key = "/etc/peerlark/web1.key"
# Trusted CAs (several, e.g. while rotating CAs)
ca = ["/etc/peerlark/ca.crt"]

listen = "[::]:4242"

# Lighthouses, which tell nodes where to find each other
lighthouses = ["fd00::1"]

# Peers reachable at fixed addresses (IP addresses or host names), including the lighthouses
[hosts]
"fd00::1" = ["203.0.113.10:4242", "lighthouse.example.org:4242"]

# Accept SSH from admins (pings from everyone are allowed by default, see `allow_icmp`)
[[inbound]]
proto = "tcp"
port = 22
groups = ["admins"]
```

## Settings

All keys except `listen`, `certificate` and `key` are optional, but something must be trusted:
`ca`, `trusted`, or both. An enrolled node has `enrollment` instead of `certificate` and `key`
(see "Enrollment"). Top-level keys must come
before the first table (`[hosts]`, `[[blocked]]`, `[[inbound]]`, `[[outbound]]`), as usual in
TOML.

### Identity and Network

| Key | Default | Meaning |
|-----|---------|---------|
| `listen` | any free port | UDP address and port to listen on, e.g. `"[::]:4242"` (IPv6 and IPv4). Lighthouses and relays must set it. So must a node whose port others have to know: for a port forwarding, a rule in a firewall, or its address in `[hosts]` elsewhere |
| `name` | none | What messages call this network, with several ones (see "Several Networks") |
| `certificate` | (required) | The node's certificate |
| `key` | (required) | The node's private key |
| `ca` | none | Trusted CAs (see "Several CAs") |
| `trusted` | none | IDs of certificates trusted without a CA (see "Without a CA") |
| `enrollment` | none | The directory `peerlark enroll` stored the enrollment in (e.g. `"/var/lib/peerlark/home"`): the node's certificate, key, CAs, blocklist, lighthouses and relays come from there, and from the enrollment server (see "Enrollment") |
| `tun_name` | chosen by the kernel | Name of the TUN device, as the system takes them (on Linux, at most 15 bytes); not starting with `-`, and without `/`, `\` or control characters. In several networks, that of the first one's (see "Several Networks") |
| `mtu` | `1420` | MTU of the TUN device: the largest packet sent through any tunnel. 1420 fills a 1500-byte underlay MTU over IPv6 (40 bytes IPv6, 8 UDP, 32 Peerlark). Paths that take less (e.g. mobile networks) are detected, and get smaller packets automatically (see "Path MTU" in [wire-format.md](wire-format.md)): there's no need to lower it for them |
| `tunnel_lifetime` | `900` | Seconds a tunnel lives before it's replaced by a new handshake (at least 10) |
| `suite` | `"mlkem1024-p384"` | KEM suite for handshakes this node starts: `"mlkem768-x25519"`, `"mlkem1024-p384"`, `"efrodo976-p384"`, `"efrodo976-hqc192-p384"`, `"sntrup1277-hqc192-p384"`, or one of the last four with `-v2` appended (the same suite with the XOR key schedule) or `-v3` appended (the XOR key schedule over the messages themselves rather than their hash; see "Key Schedule" in [wire-format.md](wire-format.md)) |
| `accepted_suites` | all suites | KEM suites accepted for handshakes other nodes start |
| `aeads` | `["aes-256-gcm", "chacha20-poly1305"]`, or only ChaCha without AES hardware | Ciphers for data packets, in order of preference (see below) |
| `psk` | none | The network's pre-shared key file, from `peerlark psk` (see "Pre-Shared Keys") |
| `accepted_psks` | none | Further pre-shared key files accepted from other nodes, e.g. while changing the PSK |
| `require_psk` | `false` | Never set up a tunnel without a pre-shared key (see "Pre-Shared Keys") |
| `require_contact_key` | `false` | Only answer handshakes encrypted with this node's contact key, so that only nodes of the network reach it (see "Hidden Handshakes"); not on lighthouses |
| `lock_memory` | `true` | Lock all memory, so that keys and decrypted packets never end up in swap (see below) |
| `sandbox` | `true` | Run the node in a separate, sandboxed process (see below); `"log"` only logs forbidden system calls; turn off only for debugging |
| `windows_firewall_bypass` | `true` | Windows only: let everything inbound on the TUN adapter past Windows Defender Firewall, so that only the `[[inbound]]` rules decide what peers reach; `false` leaves Defender in charge as a second layer, by the network category (see below) |
| `windows_network_category` | `"private"` | Windows only: the TUN adapter's network category, `"private"`, `"public"` or `"unset"` (left to Windows); Defender's rules for that profile apply to the overlay when `windows_firewall_bypass = false` |
| `log_level` | `"info"` | Least severe log messages to show: `"error"`, `"warn"`, `"info"` or `"debug"` (see "Logs") |
| `local_api` | `"/run/weft/weft.sock"`, on macOS and FreeBSD `"/var/run/weft/weft.sock"`, on Windows `'\\.\pipe\weft'` | The Unix socket (on Windows, named pipe) of the node's local API, for `peerlark reload` (see "Reloading"). Each node on a machine needs its own |

`certificate`, `key`, `ca`, `psk` and `accepted_psks` each take either a file name or the
file's contents (anything starting with `-----BEGIN`), so the whole node can fit into a single
file. File names and inline values can be mixed freely, e.g. an inline certificate and CA with
the key in its own file. On Unix, Peerlark warns when a key or PSK file (or the configuration file
holding one inline) may be read or changed by others than its owner, or is owned by someone
else than root (or the user Peerlark runs as): `chmod 600` it. It's only a warning, since container
platforms often mount secrets readable by everyone in a container where there is nobody else.
TOML's multi-line strings hold them as they are:

```toml
key = """
-----BEGIN WEFT PRIVATE KEY-----
...
-----END WEFT PRIVATE KEY-----
"""
ca = ["""
-----BEGIN WEFT CA-----
...
-----END WEFT CA-----
""", "old-ca.crt"]
```

With an inline key or pre-shared key, the configuration file is itself a secret: Peerlark warns at
startup and on reload if others can read it (`chmod 600` it). Inline values are reloaded with
the rest of the configuration. An inline key is read along with the configuration, just before
Peerlark locks its memory, and the copy read from the file is wiped right after parsing.

Peerlark locks all its memory at startup (about 100 MB, mostly packet buffers), before it reads its key
files, and refuses to start if it can't: that needs `CAP_IPC_LOCK` or root (Docker: `--cap-add
IPC_LOCK`), or a high enough memlock limit. Only on machines where swapping is acceptable (no
swap, or encrypted swap) should `lock_memory = false` be set; Peerlark then warns at startup. Either
way, Peerlark's memory is kept out of core dumps.

With the sandbox (the default, on Linux), Peerlark runs as two processes, both called `peerlark`. A
privileged parent reads the configuration and the files it refers to, creates the TUN device
(one per network, see "Several Networks"), binds the sockets and the local API's socket, and starts the node: the same executable again
(the hidden command `peerlark node`, only for this), handed all of that. The node runs the tunnels.
It drops all capabilities (except `CAP_IPC_LOCK`, while memory is locked, and one to mark the
connections it opens, so that they stay out of the tunnel: `CAP_NET_RAW`, or on kernels before
Linux 5.17, with a warning, `CAP_NET_ADMIN`) and sandboxes itself:
with Landlock (Linux 5.13 or later), it can't open any file (it can still see that one exists, and
how large and whose it is), and with seccomp, it can only make
the system calls it needs while running; any other kills it. Peerlark refuses to start if the node
can't enter the sandbox. The sandbox takes away what root can do and other programs can't. It
doesn't limit whom the node talks to: like any program, it can open connections over IPv4 and IPv6
(only if the configuration needs them: for WebSocket URLs, enrollment, the DNS resolver or the
gateway proxy), also to services on the machine itself, but not to Unix sockets, where services
such as Docker's take root for an administrator. It can't bind new sockets to ports.

The only things the node can ask of the parent are a reload (for `peerlark reload`; `peerlark status` is
answered by the node alone), and for an enrolled node, to store a new key or bundle from the
enrollment server (which the parent checks itself, see "Enrollment"). For a reload, the parent reads the configuration and its files again itself, and
hands them over. The parent handles the
stop signals and `SIGHUP`, stops the node, and exits when the node does: with an error if the
node stopped on its own (e.g. killed by seccomp, which the parent logs as `signal: 31 (SIGSYS)`).
Once the node runs, the parent keeps only `CAP_NET_ADMIN` (to change the TUN devices and
their routes on reload) and, while memory is locked, `CAP_IPC_LOCK`. So the configuration's files can be anywhere,
but file permissions apply to the parent even as root: the files must be readable by the user Peerlark
runs as, e.g. owned by root with mode 600 (a key owned by another user, as with files mounted into
a container from the host, isn't). Peerlark checks this at startup, so that a reload can't fail on it
later.

With `sandbox = false`, Peerlark runs as a single process without the sandbox.

With `sandbox = "log"`, everything stays the same, except that seccomp doesn't kill the node on
a system call outside its allowlist: the node logs it as a warning (`system call outside the seccomp
allowlist`, with the system call's number and arguments, e.g. `syscall=257`; `ausyscall 257`
names it) and then carries it out. Each system call is logged only the first time. This is for
trying the sandbox on a new system or version, before turning it on; please report what it logs.
It needs Linux 5.5 or later (which Landlock's 5.13 already covers).

On Windows (experimental), Peerlark can't lock all its memory so far, so it refuses to start unless
the configuration says `lock_memory = false` (only where the page file is acceptable: none, or an
encrypted disk); the setting will mean what Windows allows once that is supported. The desktop app
writes `lock_memory = false` into the configuration of networks joined with it, on macOS too: turn on
BitLocker or device encryption on such a computer. The sandbox
works as on Linux, with two processes: the node runs in a Less Privileged AppContainer, from
which it can open practically nothing (no files, no registry beyond what Winsock needs to read,
no other processes; it may ask Windows to check the enrollment server's certificate), and in a job object that ends it with the parent and lets it start no
processes and use nothing of the desktop (the clipboard, other programs' windows, the system's settings); Windows has no log mode for that, so `sandbox` is `true` or `false`. The AppContainer
needs read and execute access to `peerlark.exe`, which it has in `Program Files`; elsewhere, grant it
with `icacls peerlark.exe /grant *S-1-15-2-2:RX`. Peerlark needs Administrator rights there, for its TUN
adapter: a Wintun adapter (named after `tun_name`, `weft` by default; a further network's is named after the network, too, e.g. `weft work`), whose driver comes with
`peerlark.exe` and is written to `%ProgramData%\Peerlark` when it starts (or `%ProgramData%\Weft`, where that exists from before the rename). Peerlark keeps that directory (also
`peerlark enroll`'s state directory) for SYSTEM and Administrators only, and resets its access rights
at every start. What is in it must be theirs too: a network's directory or configuration, or one of
the service's files, that belongs to anyone else (an older `peerlark enroll` created the directory with
the access rights of `%ProgramData%`, where every user may add files and folders) is refused, with
an error that names it, until an administrator removes it. Windows sees the adapter as the same
network every time.

Windows Defender Firewall would block peers' handshakes to the listen port, and filter the overlay
besides Peerlark's own rules. So while Peerlark runs, it adds permits beneath Defender (in the Windows
Filtering Platform, removed when Peerlark exits, even if it crashes): always for UDP to the listen
port, which peers must reach (Peerlark authenticates everything itself, and hole punching opens paths
to its peers through any firewall anyway, so a Defender rule on the port couldn't restrict them),
and with `windows_firewall_bypass = true` (the default) for everything inbound on the adapter, so
that, as on Linux, only Peerlark's `[[inbound]]` rules decide what peers reach. With
`windows_firewall_bypass = false`, Defender filters the overlay as a second layer, by the network
category Peerlark sets on the adapter (`windows_network_category`, Private by default; Private still
blocks what no Defender rule for private networks allows, Public almost everything). `/etc/hosts` is
`%SystemRoot%\System32\drivers\etc\hosts` there, the system's DNS servers
are those of its network adapters, and there is no SIGHUP: `peerlark reload` reloads (see "Reloading"), and Ctrl-C,
Ctrl-Break or closing the console stops Peerlark.
Windows has no `SO_REUSEPORT` and Wintun has one queue, so `udp_sockets` and `tun_queues` must be
1. It reports no ICMP Packet Too Big
messages to applications, so path MTU discovery relies on probing alone.

On macOS (experimental, tested only in CI so far), the same holds for `lock_memory`: it must be
`false` (macOS encrypts its swap, so keys swapped out aren't readable from the disk). The sandbox
works with two processes as on Linux: the node stops being root (it becomes `nobody`) and enters a
Seatbelt profile (the mechanism behind macOS's app sandbox) that allows only sockets, and no ports
of its own choosing on them: no files, no programs; there is no log mode, so `sandbox` is `true` or `false`. macOS deprecated the call
behind it (`sandbox_init`) long ago, though it still works and browsers still rely on it; should a
future macOS drop it, the node refuses to start rather than run without its sandbox.
Peerlark needs root for its TUN device, a `utun` device, named by the system unless `tun_name` says
`utun` and a number; it sets its addresses, MTU and routes with `ifconfig` and `route`, and they
go away with it. SIGHUP and `peerlark reload` reload the configuration as on Linux. macOS has no `SO_REUSEPORT` that
spreads peers and `utun` one queue, so `udp_sockets` and `tun_queues` must be 1, and it reports no
ICMP Packet Too Big messages to applications, so path MTU discovery relies on probing alone.

On FreeBSD (experimental; 14.5 and newer, amd64), memory is locked as on Linux (as root), but
the node has no sandbox yet: Peerlark refuses to start unless the configuration says `sandbox =
false`, which will change once FreeBSD's sandbox is supported. Peerlark needs root for its TUN
device, a `tun` device: a new one named by the system (`tun0`, `tun1`, ...) unless `tun_name`
says `tunN` (that device) or another name, which the new device is renamed to. It sets its
addresses, MTU and routes with `ifconfig` and `route`, as on macOS. The device and its routes go
away when Peerlark stops; on FreeBSD 15 and newer also when it crashes (on 14, a crashed node leaves
the device behind, and the next start with the same `tun_name` fails until `ifconfig <name>
destroy` removes it). SIGHUP and `peerlark reload` reload the configuration as on Linux. Peerlark uses one UDP socket there so
far, and a `tun` device has one queue, so `udp_sockets` and `tun_queues` must be 1; as on macOS,
path MTU discovery relies on probing alone.

A tunnel uses the suite of the node that started its handshake, and both peers send through the
same tunnel, whichever started it. So a node that only wants to use `efrodo976-p384` (see
`wire-format.md`, "Algorithms") must also set `accepted_suites = ["efrodo976-p384"]`. Nodes that
use another suite can then no longer start handshakes with it: there is no negotiation and no
fallback. In practice, the whole network should switch. Hidden handshakes (see "Hidden
Handshakes") always use the v3 version of a suite, so such a node should also accept
`efrodo976-p384-v3`: without it, handshakes that others start with the node aren't hidden.

The cipher for data packets is negotiated: the node that starts a handshake offers its `aeads` in
order, and the other node picks the first one it lists as well. AES-256-GCM is much faster than
ChaCha20-Poly1305, but only with hardware support (AES-NI and PCLMULQDQ on x86-64, the AES and
PMULL extensions on ARM64), so by default it is only offered and accepted on such CPUs. If
`aeads` lists it on a CPU without that support, Peerlark refuses to start. `"chacha20-poly1305"` must
always be listed, so that any two nodes can talk to each other.

The node's addresses come from its certificate, which lists them with the prefix lengths of their
addresses (`peerlark sign --addresses fd00::2/64,10.42.0.2/24`): the TUN device gets all of them, and
routes to their networks. A node can have IPv6 addresses, IPv4 addresses, or both; it only
accepts traffic to its own addresses. The first address identifies it, e.g. in logs and when
other nodes name it to each other, so put the node's main address first. Other nodes reach it at any of its addresses, and the
configuration (`[hosts]`, `lighthouses`, `relays`) may name it by any of them, IPv4 ones in the
usual form (`"10.42.0.2" = ["198.51.100.7:4242"]`).

A certificate can also list hostnames, the node's names in the network's DNS (`peerlark sign --hostnames
web1,web`): at most 8, each a single label of lowercase letters, digits and hyphens, without the
zone. Several nodes can share one, for a service that runs on all of them. Only the CA decides who
gets which name, and the certificate's `--name` is just a label. Lighthouses can answer DNS queries
for them (see "Names for Nodes").

### Pre-Shared Keys

A network can have a pre-shared key (PSK) in addition to its CA: a hedge against broken
public-key cryptography. As long as the PSK stays secret, tunnels set up with it stay
confidential even if the KEMs are broken, including recorded traffic decrypted years later (see
`wire-format.md`, "Pre-Shared Keys"). It doesn't help against a compromised node: every node has
the PSK.

```sh
peerlark psk               # writes network.psk (secret): copy it to every node, like a key
peerlark print network.psk # shows its ID, which is safe to compare
```

```toml
psk = "network.psk"
```

With a `psk`, a node sends it in every handshake, and uses it with every peer that has it too.
With peers that don't (e.g. enrolled devices, which get no PSK), it sets up tunnels without it.
A PSK can therefore be rolled out one node at a time, and nodes with it still reach those
without. `peerlark status` shows with how many peers the PSK is used, and `peerlark status peer` whether
it is with one (see "Status").

`require_psk = true` makes a node set up no tunnel without the PSK. Recorded traffic is protected
either way, as long as both nodes used the PSK; what `require_psk` adds is a hedge against
signatures that can be forged: without it, an attacker who can forge them can force a tunnel
without the PSK, and get in the middle. With hash-based signatures (`slhdsa128f-p384`,
`slhdsa128s-p384`), that hedge is worth little, since breaking them most likely breaks the PSK's
protection too. Use it on networks where every node has the PSK, after rolling the PSK out:

1. On every node: `psk = "network.psk"`.
2. Once all nodes have it, if wanted: `require_psk = true`.

Tunnels that were set up without the PSK are closed when `require_psk = true` is applied, and
set up again with it on the next packet.

To change the PSK (e.g. after a node with it was compromised), first make every node accept the
new one, then send it, then drop the old one:

1. On every node: `accepted_psks = ["new.psk"]`.
2. On every node: `psk = "new.psk"` and `accepted_psks = ["old.psk"]`.
3. On every node: remove `accepted_psks`.

Each step can be applied with a reload (see "Reloading"). Finish each step on every node before
starting the next one: otherwise, some nodes can't set up tunnels with each other.

### Hidden Handshakes

Handshakes can be hidden: encrypted, so that those watching the network don't see the nodes'
certificates (names, addresses, groups). Each node has a contact key, which it changes every hour
(and on every start) and reports to the lighthouses; a node that wants to reach it asks them for
that key before every handshake. Peers at fixed addresses (`[hosts]`, including the lighthouses)
get the open (all-zero) key instead: their handshakes are encrypted, but their certificates are
visible to those watching, as without hidden handshakes. There is nothing to set up: nodes use hidden handshakes with every peer that
supports them (see "Hidden Handshake" in [wire-format.md](wire-format.md)).

A node's own certificate reaches no one but the peer it connects to. The certificate of the node
it connects to reaches whoever has that node's contact key, i.e. every node of the network,
since the lighthouses give it out. With the open key, that is everyone, as without hidden
handshakes, which is what `require_contact_key = true` is for:

```toml
require_contact_key = true
```

A node with it answers only handshakes under its contact key: everyone outside the network, and
everyone who has it in `[hosts]`, gets no answer at all. So peers reach it only through the
lighthouses, and it must report to them (`report_interval` above 0).
Lighthouses can't have it, since that is how nodes reach them; Peerlark refuses to start with
both `am_lighthouse` and `require_contact_key`.

Hidden handshakes use the v3 version of the initiator's suite. So a node only reports a contact key
if its `accepted_suites` (all suites by default) have the v3 version of each suite in them (e.g.
`mlkem1024-p384-v3` for `mlkem1024-p384`; `mlkem768-x25519` has none, and is never hidden). If one is
missing, peers start plain handshakes with the node, as before, and it logs a warning that names the
missing suites. With `require_contact_key`, it refuses to start instead.

### Blocking Certificates and Keys

Certificates and keys that shouldn't be trusted anymore, though a CA signed them (e.g. a leaked
key, a lost device), go into `[[blocked]]` entries. Each blocks either one certificate, by its
`id`, or all certificates for a key, by its fingerprint; `peerlark print` shows both:

```toml
# web1's key leaked: blocks all its certificates
[[blocked]]
key = "4f0c...e1"          # "key" from `peerlark print web1.crt`
not_after = 2027-06-01     # optional: when the last of them expires

# only this one certificate (e.g. wrong groups)
[[blocked]]
certificate = "9a3b...07"  # "id" from `peerlark print`
```

| Key | Meaning |
|-----|---------|
| `certificate` | A certificate's ID, 64 hex digits |
| `key` | A key's fingerprint, 64 hex digits |
| `not_after` | Optional, only informational: a date (`2027-06-01`, midnight UTC) or date and time with time zone (`2027-06-01T12:00:00Z`) after which the entry isn't needed anymore, because what it blocks has expired. Peerlark then says on start and reload that it can be removed, but keeps blocking |

An entry has either `certificate` or `key`. Blocking the key is usually the better choice: it
also covers older certificates that are still valid, and any the CA issues for that key by
mistake later. Blocked peers are treated like peers with an invalid certificate: their
handshakes are rejected, and after a reload, existing tunnels to them are closed right away.

Peerlark doesn't start with its own certificate blocked.

### Several CAs

A node can trust several CAs, e.g. to replace one, or to let a partner's nodes in, which have a CA
of their own. Each may then sign certificates for any address, also for one that a node of another
CA has, and the newer certificate gets it (see `wire-format.md`, "Address Collisions"). A CA can be
restricted to its network's addresses instead, when it's made:

```
peerlark ca --name "Example CA" --networks fd00::/64,10.42.0.0/24
```

The networks are in `ca.crt`, next to the CA's name (`peerlark print ca.crt` shows them). A certificate
with any address outside them isn't trusted by the nodes that have this file, whatever its other
addresses. That also goes for a node's own certificate: with one, it doesn't start (`peerlark sign`
doesn't know the networks, and doesn't check them). An existing CA is restricted, or given other
networks, without its key:

```
peerlark restrict-ca --ca ca.crt --networks fd00::/64,10.42.0.0/24 --out ca-restricted.crt
```

Every node needs the new file, in place of the old one: with both in `ca`, the one that allows more
counts. The certificates stay valid as long as their addresses are in the networks. A reload applies
the change, and closes tunnels with peers that aren't trusted anymore. Versions of Peerlark from
before CAs had networks refuse such a file, so update the nodes first.

`ca.crt` isn't signed: like the CA's key in it, the networks are worth as much as the way the file
came to you. Before trusting a partner's CA, look at them with `peerlark print`, or set them
yourself with `peerlark restrict-ca`. Pinned certificates (see "Without a CA") aren't restricted: a pin
is for exactly the addresses the certificate has.

The networks are about addresses only. A CA still gives its nodes any groups it likes, so a rule
for `groups = ["admins"]` also lets in the partner's nodes with that group: use `cidrs` in rules that
aren't for them.

An enrolled node gets its CAs with their networks from the enrollment server, and refuses CAs that
may sign for more than those it has (see "Networks" in [enrollment.md](enrollment.md)).

### Without a CA

Small networks, like a home VPN, can do without a CA, like WireGuard: each node creates its own
certificate, unsigned, and every node lists the IDs of its peers' certificates in `trusted`.

```
# on each node: writes laptop.key (secret) and laptop.pub, then laptop.crt
peerlark keygen --out laptop
peerlark cert --public-key laptop.pub --name laptop --addresses fd00::2/64 --groups admins --valid-for forever
```

`peerlark cert` prints the certificate's ID (`peerlark print laptop.crt` shows it again, with the
certificate's contents). On every peer that should trust the laptop:

```toml
certificate = "/etc/peerlark/server.crt"
key = "/etc/peerlark/server.key"
# laptop, phone
trusted = [
    "9a3b...07",
    "41de...c2",
]
```

A pin trusts exactly that certificate: its key, addresses, groups and expiry. So check them with
`peerlark print` before pinning; whoever's certificate is pinned can use all of its addresses, and is
in all of its groups as far as firewall rules go. The certificate can't change without every peer
pinning the new one: renewing it, changing its addresses or groups, or a new key. That's why
`peerlark cert` accepts `--valid-for forever` (CA-signed certificates must expire): what ends the trust
in a pinned certificate is its peers removing the pin, not its expiry. A duration works too, if
the certificate should stop working by itself. To stop trusting a peer, remove its ID; after a
reload, tunnels with it are closed right away. If its key leaked,
block the key as well (see "Blocking Certificates and Keys"), in case some peer still pins it.

Pins and CAs can be mixed: a pinned certificate may also be CA-signed (it's then trusted whatever
the CA, e.g. after the CA expired or was removed), and nodes with unsigned certificates can talk
to nodes with CA-signed ones, as long as each trusts the other. A pinned certificate keeps its
addresses: a certificate that isn't pinned can't take them over, even a newer one (see
`wire-format.md`, "Address Collisions").

An unsigned certificate is only valid where it's pinned, so a node with one doesn't need to trust
itself. A CA-signed certificate of the node itself must still be valid with its own `ca` or
`trusted` settings, to catch mistakes at startup.

### Enrollment

Instead of getting certificates and keys to a node yourself, a node can enroll with an enrollment
server, which signs its certificate and sends it the network's configuration (see
[enrollment.md](enrollment.md) for the protocol, and [enrollment-server.md](enrollment-server.md)
for Peerlark's own server). The admin gives the user an invite, `weft://enroll?server=…`, and the
user runs `peerlark enroll`, which asks for it:

```
$ peerlark enroll
Invite: weft://enroll?server=https%3A%2F%2Fweft.example.com&ca=sha256:…&code=…
```

(Without a terminal it reads the invite from the first line of standard input. The invite can also
be given as an argument, but then its one-time code is in the process list, which local users can
read, for as long as `peerlark enroll` runs.) `peerlark enroll` shows the server and the CA, generates the node's key (which never leaves the
machine), and enrolls: with the code in the invite, or by signing in, in a browser, and typing the
code the server then shows back into the terminal. Then it asks for the network's name on this
device, suggesting one from the network's own (`--network` names it, `--yes` takes the
suggestion), and makes the network's directory, `/var/lib/peerlark/<name>` (on Windows
`C:\ProgramData\Peerlark\<name>`), which only root can read: the key, the server's signed bundle,
and a configuration, `config.toml`, with a port and local API of its own (so that networks don't
clash) and examples of firewall rules:

```
$ peerlark enroll
...
Name of the network on this device [home]:
The network's configuration is /var/lib/peerlark/home/config.toml.
Start it with:

  systemctl enable --now peerlark@home
```

`peerlark enroll` doesn't start the node: `systemctl enable --now peerlark@home` does (elsewhere
`peerlark run --network home`), after a look at the configuration, perhaps. The configuration is
the device's own from then on, to edit like any other (`peerlark reload` applies changes). The node
stores renewed certificates and new bundles in the directory too, so it must stay writable:
Peerlark refuses to start otherwise (the systemd unit has `StateDirectory=peerlark`). What it stores
there is readable by the user Peerlark runs as only: the keys, and also the bundle and what the user
accepted, which say who's in the network and where its routes go.

With `--state <dir>`, `peerlark enroll` stores only the key and the bundle, in that directory, for a
configuration of one's own, which names it:

```toml
enrollment = "/var/lib/peerlark"
```

(Outside `/var/lib/peerlark` and `/var/lib/weft`, the systemd unit needs the directory added with `ReadWritePaths=`.)
Before networks had directories of their own, this was what `peerlark enroll` did, with
`/var/lib/weft` by default; such configurations keep working, see "Networks" for moving them.

The bundle holds the node's certificate, the CAs, blocked certificates and keys, the lighthouses
and relays, and `[hosts]` entries for them. So an enrolled node can't have `certificate`, `key`,
`ca`, `[[blocked]]`, `lighthouses` or `relays` of its own; everything else stays in its
configuration file: firewall rules, `[[routes]]`, `trusted`, `[hosts]` for other peers (merged
with the bundle's), and the node's own settings. Those are the node's to decide, not the
server's, unless it was enrolled as a machine (see "Machines" below).

While it runs, the node asks the server for a new bundle within a minute of starting, then about
once an hour (the server decides; `peerlark refresh` asks at once, e.g. for a route just added, at
most once a minute and not while the node backs off after errors), and renews its certificate with a new key at about half its lifetime, then reloads by itself. It
keeps working with what it has while the server can't be reached: it warns once its bundle has
expired (bundles are re-signed daily, and expire after a few days), but carries on until its
certificate expires. If the server says the user has to sign in again, the node says so in its
log, and `peerlark reauth` does it: it shows where to sign in, and takes the code the page then shows,
for the running node (through its local API; the node talks to the server). Devices enrolled with
an enrollment code have no user, and can't sign in again. If the server removed the device, the node deletes its keys and stops with an error.

A node whose certificate has expired (e.g. a laptop that was off for weeks) still starts, but
only waits for a new certificate: it renews (which doesn't need the old certificate to be valid,
only the sign-in), without TUN device or tunnels, and `peerlark status` says it's waiting. Once it
has a valid certificate, it starts as usual.

The node talks to the server over HTTPS (TLS 1.3, preferring the post-quantum key exchange
X25519MLKEM768), checked against the system's root certificates (`SSL_CERT_FILE` points to others, except on Windows, which checks certificates itself).
With the sandbox, the node looks up the server's name itself, like the names in `[hosts]` (from the hosts file, then `dns_servers`). The parent checks every bundle against the
stored one before storing it, so that a compromised node can't change the configuration.

#### The Network's Routes and Names

The enrollment server may offer routes: networks behind its own lighthouse (see "Routes" in
[enrollment-server.md](enrollment-server.md)). A device only uses those its user accepted:
`peerlark enroll` asks about the first ones, `peerlark status` lists them all, and

```
peerlark accept 192.168.100.0/24      # traffic to it goes through the network from now on
peerlark reject 192.168.100.0/24      # it doesn't
peerlark accept friends               # take part in the segment "friends" (see Segments)
peerlark accept                       # everything not decided on yet, but nothing public
```

store the decision in `accepted.toml` in the enrollment's directory and reload the node (with
`--network <name>` when several networks run, or when several of a node's networks offer the same). New routes in later bundles wait for a decision;
the node logs once that there are some. The configuration's own `[[routes]]` win over the
network's. A default route (`0.0.0.0/0`, `::/0`) sends all of the device's traffic through the
network (see "Full Tunnel").

DNS zones work the same way: the network may have DNS servers of its own for names like those in
`internal` (see "Split DNS" in [enrollment.md](enrollment.md)), and a device only sends them its
queries once its user accepted the zone, with `peerlark accept internal`. How the system
then looks them up is under "DNS Resolver". Of several nodes on a machine, only one can use zones; one node can use those of
all its networks.

#### Machines

An invite can be for a machine: a device that belongs to nobody, whose firewall and routes the
enrollment server manages (see "Machines" in [enrollment-server.md](enrollment-server.md)).
`peerlark enroll` says so and asks; with `--yes`, it also needs `--machine`. The node remembers it
(`machine = true` in `accepted.toml`; the server can't set it), until it's enrolled again. Then:

- the server's inbound rules are added to the configuration's `[[inbound]]`; `peerlark print` shows
  them, and `peerlark status` that the node is a machine;
- the network's routes are used without `peerlark accept`; `peerlark reject` still turns one off. Networks
  the machine is connected to itself stay direct, and routes containing the address of the
  enrollment server, a lighthouse or a relay are left out unless accepted;
- its DNS zones are used without `peerlark accept`, too;
- `gateway_proxy` is on by default (Linux), so that the server can have it serve networks. Set
  `gateway_proxy = false` to do the forwarding on the system instead (see "External Routes");
- it asks the server for changes about every minute instead of every hour.

### Networks

A node runs one network, and a machine can run several, one node each, by name: `peerlark run
--network home` runs the configuration `/var/lib/peerlark/home/config.toml` (as the systemd unit
`peerlark@home` does), which `peerlark enroll` makes. A configuration made by hand can be
`/etc/peerlark/home/config.toml` instead; `peerlark run` refuses a name with both, rather
than guess. Names are lowercase letters, digits, `-` and `_`. `peerlark run --config <file>` still
runs any file.

`peerlark status`, `peerlark reload`, `peerlark reauth`, `peerlark refresh`, `peerlark accept` and `peerlark reject`
take `--network` too. Without it (or
`--config`, `--local-api`), they talk to the one node running, and with several running, ask
which.

Only one node per machine can have DNS zones, see "On Computers" under "DNS Resolver": for zones in
several networks, one node is in all of them, see "Several Networks".

Before Peerlark was renamed, these directories were `/var/lib/weft` and `/etc/weft`, and the unit
`weft@home`. An existing installation needs no changes: networks in the old directories are found
there, new ones go to `/var/lib/weft` too as long as it exists, and `weft@home` is another name of
`peerlark@home`. To move to the new directories anyway, stop the networks, move `/var/lib/weft` to
`/var/lib/peerlark` (and `/etc/weft` to `/etc/peerlark`), and change the paths in each
`config.toml` (`enrollment`, or `certificate`, `key` and `ca`). On Windows, it's the same with
`C:\ProgramData\weft` and `C:\ProgramData\Peerlark`.

A network enrolled before networks had directories of their own has its configuration in
`/etc/weft` and its enrollment directly in `/var/lib/weft`. To move it into a directory of its own
(not needed: both keep working), e.g. `home`:

```
systemctl stop peerlark@home
mkdir -m 700 /var/lib/weft/home
mv /var/lib/weft/key /var/lib/weft/bundle /var/lib/weft/home/
mv /etc/weft/home/config.toml /var/lib/weft/home/
rmdir /etc/weft/home
```

and in `/var/lib/weft/home/config.toml`, set `enrollment = "/var/lib/weft/home"` (and, to run
other networks beside it, `local_api = "/run/peerlark/home.sock"`), then `systemctl start
peerlark@home`. A node configured by hand (certificate and key files of its own) can move the same
way, its files with it, or stay in `/etc/weft`.

### Several Networks

A node can be in several networks at once, with one process and one UDP port, and a TUN device for each network. The
top of the configuration is the first network; each further one is an entry in `[[networks]]`, with
a certificate, key and CAs of its own:

```toml
name = "home"
certificate = "/etc/peerlark/home.crt"
key = "/etc/peerlark/home.key"
ca = ["/etc/peerlark/home-ca.crt"]
lighthouses = ["fd0a::1"]

[hosts]
"fd0a::1" = ["203.0.113.10:4242"]

[[networks]]
name = "work"
certificate = "/etc/peerlark/work.crt"
key = "/etc/peerlark/work.key"
ca = ["/etc/peerlark/work-ca.crt"]
lighthouses = ["fd0b::1"]
hosts = { "fd0b::1" = ["lighthouse.example.com:4242"] }

# rules for the network work: inside its entry
[[networks.inbound]]
proto = "tcp"
port = 22
groups = ["admins"]
```

Which network an address belongs to is settled by the CAs. So with `[[networks]]`, every CA must be
restricted to its network's addresses (`peerlark ca --networks`, or `peerlark restrict-ca` for one
there is, see "Several CAs"), and no two networks may have addresses in common: Peerlark doesn't start
otherwise, and says which ones do.

The networks have nothing to do with each other:

- Peers only see the node's certificate and addresses in their own network. (Where it is, they can
  compare: it has the same IP address and port in all of them.)
- A network's lighthouses and relays only count for that network's addresses.
- Firewall rules are for one network's peers: a group named in `[[inbound]]` at the top has nothing
  to do with the same group in `work`. Without rules of its own, a network's peers may only ping
  the node.
- Nothing passes from one network into another through the node, whatever its routes and rules say.
  A packet from the node's address in one network to a peer in another is dropped (on Android and
  iOS, it gets the right address, see below), so that no peer sees the others.
- Segments of the same name are separate ones. A program's multicast goes to the network whose
  address it's sent from, that is, whose TUN device it's sent to.

An entry has a `name` (required), `enrollment` or `certificate`, `key`, `ca`, `trusted`, `blocked`, `lighthouses`,
`am_lighthouse`, `report_interval`, `relays`, `am_relay`, `advertise`, `segments`, `psk`,
`accepted_psks`, `require_psk`, `require_contact_key`, `hosts`, `inbound`, `outbound`, `allow_icmp`,
`inbound_action`, `outbound_action`, `tun_name`, `[[networks.dns.forward]]` and `[networks.dns.serve]`, with the same meaning and defaults
as at the top. All other settings are the whole node's.

Each network has a TUN device of its own, with the node's address there and the routes through that
network's gateways. So for every packet, the system chooses the node's address in the right network,
as it does with any network it's connected to. The first network's device has the `tun_name` at the
top; `tun_name` in an entry names that network's, otherwise the system does (on Windows, it's the
first one's name and the network's, e.g. `weft work`). `peerlark run` logs which network has which.
Further devices take no more threads or packet buffers: with `tun_queues`, each thread reads its queue of all of
them. A node that leaves a network removes its device, and the others stay as they are. (Only when
the first network goes, or another one becomes the first, do the next one's addresses and routes
move to the first device.)

Android and iOS have room for one device only, which has all of the node's addresses and routes. There,
the system often can't know which address is right: it chooses any for what's behind a gateway, and
Android always takes the first one for IPv4. Peerlark then puts the
right address in, and the application's into the replies: the peers never
see the node's addresses in other networks. (Two applications that use the same local port for the
same server, each from another of the node's addresses, get in each other's way. That's rare.)

Changes apply on reload, also adding, removing and reordering networks: the others' tunnels stay up.
A network is still the same one, whatever its name and settings, while the node's addresses in it
are. When the node leaves a network, it tells its peers there, closes its tunnels to them and
removes its TUN device. If a network's settings are invalid, the reload fails and
all networks go on as before.

Each network can have DNS zones, which its own servers answer for (see "Split DNS"). The resolver is
the whole node's, so it's turned on at the top:

```toml
[dns]
resolver = true

[[dns.forward]]
zones = ["internal"]
servers = ["fd0a::1"]

# in the entry of the network work
[[networks.dns.forward]]
zones = ["corp"]
servers = ["fd0b::1"]
```

- Servers in the overlay are asked from the node's address in their network. A zone with a server in
  another of the node's networks, or behind a gateway there, is left out: a network has no say in
  what goes to the others.
- If several networks have the same zone, only one can answer for it: the first one of them in the
  configuration. The zone of the others is left out; `peerlark status dns` lists it, with the reason,
  and the log has a warning. To swap them, remove the zone from the one that has it, and reload.
  (`a.internal` and `internal` are different zones: a name goes to the longest one.)
- A zone from an enrollment never takes one from another network by itself: that one keeps it, and
  `peerlark status` shows the enrollment's as left out. `peerlark accept <zone>` then takes it over,
  and `peerlark reject <zone>` gives it back.
- The limits on entries and zones are for all networks together.

`[[routes]]` are at the top, too, for all networks: the gateways in `via` can be in any of them, but
those of one route must be in the same one, whose TUN device it goes to.

A lighthouse in several networks can answer for the names in each of them (see "Names for Nodes"):
`[networks.dns.serve]` in the entry of a network where it has `am_lighthouse = true`. Peers get the
names of their own network only, also where several have the same zone.

#### Several Enrollments

Each network can have an enrollment of its own (see [enrollment.md](enrollment.md)), at the top or in
its entry, or certificates from files:

```toml
name = "home"
enrollment = "/var/lib/peerlark/home"

[[networks]]
name = "work"
enrollment = "/var/lib/peerlark/work"
```

The node asks each network's server for new configurations, renews each certificate, and applies what
comes to that network alone. `peerlark status` lists all of them, with what they offer. `peerlark
reauth` and `peerlark refresh` need `--network <name>` to say which one is meant (so give the first
one a `name`, too); `peerlark accept`
and `peerlark reject` only where several networks offer the same.

An enrollment server is trusted with its own network, not with the others:

- Its lighthouses, relays and their addresses only count within its network's addresses.
- Its routes are left out if they go to another network's addresses, or through a gateway that isn't in
  its own network. A route two networks offer is the first one's that has it accepted.
- For its DNS zones, see above.

If the node can't be in one of the enrolled networks, it goes on without it, and `peerlark status` says
why: the server removed the device, the certificate expired (its server is still asked for a new one,
and the network is back once it came), its CA isn't restricted to networks, or its addresses are also
another network's. In the last two cases, networks without enrollment go first, then the order in the
configuration counts. `[[routes]]` through a network that's left out are left out with it. Only if no
network is left does the node wait for a certificate, or stop, as with a single enrollment.

Enrollments come and go with a reload, too, but the first one needs a restart: only then does the
sandbox let the node connect to enrollment servers.

### Finding Peers

| Key | Default | Meaning |
|-----|---------|---------|
| `dns_servers` | the `nameserver`s in `/etc/resolv.conf` | DNS servers for host names in `[hosts]`: IP addresses, with port 53 unless given (`"192.0.2.53"`, `"[2001:db8::53]:5353"`). Changes need a restart |
| `resolver` in `[dns]` | `false` | Run Peerlark's DNS resolver, for the whole system (Android) or the zones; see "DNS Resolver". An enrolled node's accepted zones turn it on. Changes need a restart, except turning it off, and on again, on computers |
| `zone` in `[dns.serve]` | none | Lighthouses only: answer peers' DNS queries for the nodes' hostnames, which end in this zone (e.g. `"internal"`); see "Names for Nodes". A reload changes the zone; turning it on or off (in several networks: in the first, or the last, that has it) needs a restart |
| `[[dns.forward]]` | none | Zones with servers of their own: `zones`, `servers` (IP addresses), `fallback` (default `true`); see "Split DNS". A reload applies changes to the running resolver: queries waiting for a zone's server start over under the new zones |
| `[hosts]` | none | Fixed underlay addresses of peers, by any of their addresses (see below): IP addresses or host names, each with a port: `"fd00::2" = ["198.51.100.7:4242", "[2001:db8::7]:4242", "weft.example.org:4242"]`. All addresses of a peer are tried at once |
| `lighthouses` | none | Addresses of the lighthouses. Each needs an entry in `[hosts]` |
| `am_lighthouse` | `false` | Whether this node is a lighthouse |
| `report_interval` | `10` | Seconds between Reports to the lighthouses (at most 600), which also keep this node's NAT open towards them; the lighthouses forget the node after three intervals without one. `0`: no Reports, the node only asks the lighthouses where its peers are (e.g. a phone that only connects out, to save battery); then others can't find it through them, and it can't have `relays` or `advertise` |
| `advertise` | none | Underlay addresses to report to the lighthouses in addition to the one they see, e.g. a port forwarding. At most 8, and only addresses that can be sent to (not unspecified, multicast, broadcast or port 0) |

| `[local_discovery]` | on | Find this node's addresses in local networks and report them to the lighthouses, too: `enabled`, `exclude`, `include`; see "Local Networks" |

Peers with an entry in `[hosts]` are contacted there directly. All other peers are looked up at
the lighthouses, which know every node's address as seen from the outside (behind a NAT: the
NAT's address), plus advertised and local addresses. Lighthouses also make nodes behind NATs punch holes
for each other, so most NATs are no obstacle.

### Local Networks

Nodes in the same local network connect to each other there, without the detour through the
router, relays or the internet: each finds the addresses of its network interfaces, and reports
them to the lighthouses. It looks for changes every 2 seconds. When a node joins another
network, its tunnels follow, and tunnels between nodes that are now in the same one move there.

Left out are interfaces whose networks no other computer is in, or that lead somewhere else:
loopback, containers and virtual machines (Docker, Podman, Kubernetes, LXC, libvirt, VirtualBox,
VMware, Hyper-V's internal networks), tunnels and VPNs (Peerlark's own, WireGuard, OpenVPN, ZeroTier),
and mobile data; also link-local addresses, and addresses that `listen` doesn't cover. To change
that:

```toml
[local_discovery]
enabled = true                         # false: report no local addresses
exclude = ["eth1", "192.168.50.0/24"]  # leave these out as well
include = ["docker0"]                  # and these in, though they look virtual
```

Entries of `exclude` and `include` are interface names, in which `*` stands for any characters, or
networks. On Windows, the names are those of the adapters ("Ethernet 2") or their descriptions
("Intel(R) Ethernet ..."). `exclude` wins over `include`. A reload applies all three.

At most 8 addresses are reported, `advertise` first, then private ones. `peerlark status` shows them.
With `enabled = false`, the node still uses what its peers report; and with `report_interval =
0`, it reports nothing at all. Lighthouses, and thereby all nodes of the network that look this one
up, learn its local addresses.

Private addresses repeat: a peer's `192.168.1.5` may be someone else's computer where you are. So
a node only connects to a peer's private addresses if both are likely behind the same router (they
share a public address, or the lighthouse is in their network). Otherwise it connects as usual,
and then tries the private addresses with packets that nobody but the peer can read or answer.
This also goes for private addresses in `advertise`. Those in `[hosts]` are always contacted.

### Host Names

Host names in `[hosts]` are resolved by Peerlark itself, to all their IPv6 and IPv4 addresses, at
most 8 per name: first from `/etc/hosts`, then by asking the DNS servers (`dns_servers`, or the
`nameserver` lines of `/etc/resolv.conf`, on Windows those of the network adapters). Peerlark looks each name up again every 5 minutes, and
sooner when a handshake to the peer fails (at most every 30 seconds); a failed lookup keeps the
addresses from the last one that worked, and is retried with backoff. A name that doesn't resolve
at startup doesn't keep Peerlark from starting: it logs the failure and keeps trying.

Peerlark reads `/etc/hosts` and `/etc/resolv.conf` only once, at startup (the parent, for the
sandboxed node, which can't read files). So changes to them, and to `dns_servers`, need a restart, as does adding
the first host name on reload. Unlike other programs, Peerlark doesn't use the C library's resolver,
so other name services (mDNS, LDAP, `systemd-resolved`'s split DNS) only work through a DNS
server that provides them, such as `systemd-resolved` at `127.0.0.53` (which also answers from
`/etc/hosts`) or Docker's at `127.0.0.11`. Names are always taken as complete: search domains
don't apply.

Plain DNS isn't authenticated: whoever can forge replies can point a name elsewhere, which only
delays connecting (handshakes are authenticated). To make forging harder off the path, besides
the random 16-bit query ID, each query spells the name in random upper and lower case, and a
reply must spell it the same (DNS 0x20); a server that changes the case in three replies in a
row gets lowercase names for an hour. The source port is random too, but chosen once at startup (the sandboxed node
can't open sockets).

Queries go over UDP, with a random ID, to one server at a time: after 2 seconds without an answer,
or after an error, the next one is asked, and a lookup fails once every server was asked twice.
DNS answers aren't authenticated, but that doesn't weaken Peerlark: every handshake authenticates the
peer by its certificate, so a forged answer can only make a peer unreachable, as anyone who can
tamper with the traffic could anyway.

### DNS Resolver

With `resolver = true` in `[dns]`, Peerlark runs a DNS resolver for the system: on Android for all
names, elsewhere only for those in zones with servers of their own (see "Split DNS"):

```toml
[dns]
resolver = true
```

The resolver has fixed addresses outside the overlay: `fd98:fb49:5e44::53` (from a unique local
prefix of its own) and `100.100.100.53`, only for the families the certificate has addresses
of, since applications need an address of the family to reach it. They are routed into the TUN
device, and the system gets them as DNS servers. On Android, every application that goes through
the VPN sends its queries there. Peerlark takes these packets out before routing, so an overlay network or
a route (other than a default route) that covers one of the addresses is an error. The resolver
only answers the node's own applications: a gateway whose served networks cover the addresses
(e.g. `0.0.0.0/0`) drops its peers' packets to them.

Outside the zones, the resolver forwards every query to the resolvers of the network the device
is on (on Android through `DnsResolver.rawQuery`, which also uses that network's Private DNS), and its
answer goes back as it came (others differ, see below). Queries come over UDP or TCP; over UDP, an answer too large for
the application (512 bytes, or what it offers with EDNS, up to 1232) comes back truncated,
without records, for it to ask again over TCP. The resolver takes up to 64 TCP connections at
once, with up to 16 queries each waiting for answers, and closes a connection after 10 seconds
with nothing to do. From a client that doesn't take its answers, it reads no further queries once
16 KiB of them wait, and resets the connection if none of them goes for 30 seconds. At most 256 queries wait for upstream at once, each for 10 seconds at most,
and more fail (SERVFAIL). With Private DNS set to a host name in Android's settings, applications ask
that server over TLS directly, and the resolver gets nothing.

On iOS, only the names in zones with servers of their own (see "Split DNS") go to Peerlark's
resolver; the system asks the network's DNS servers for all others itself, as without a VPN.
Without such zones, `resolver = true` does nothing there. What a zone's servers don't know
(`fallback`) is asked through the system (`DNSServiceQueryRecord`), bound to the underlying
network's interface; Peerlark composes the answer from the records it gives, so that a negative answer
comes without the zone's SOA record, and for some names that don't exist it says "no records"
instead.

#### On Computers

On Linux, macOS, Windows and FreeBSD, Peerlark sets the system's DNS up itself while there are zones, and
undoes it when they're gone or Peerlark stops. Without zones, nothing is set up. Where the system can
ask different servers for different names, Peerlark only gets the queries for the zones' names, and all
others go where they went before, whether Peerlark runs or not:

| System | How | Queries Peerlark gets |
|--------|-----|-------------------|
| Linux with `systemd-resolved`: the only `nameserver` in `/etc/resolv.conf` is `127.0.0.53`, as on Ubuntu and Fedora | the zones and the resolver's addresses for Peerlark's own network interface, with `resolvectl` | the zones' |
| Linux with NetworkManager's `dnsmasq` (`dns=dnsmasq`) | the zones and the resolver's addresses for the `dnsmasq`, in `/etc/NetworkManager/dnsmasq.d/weft.conf` | the zones' |
| Linux and FreeBSD where `resolvconf` writes `/etc/resolv.conf` (openresolv, FreeBSD's, or Debian's) | the resolver's addresses, given to `resolvconf` | all |
| other Linux and FreeBSD systems, also with NetworkManager alone | the resolver's addresses in `/etc/resolv.conf` | all |
| macOS | a resolver for the zones in the system's configuration (`scutil --dns` shows it) | the zones' |
| Windows | rules in the Name Resolution Policy Table (`Get-DnsClientNrptPolicy` shows them) | the zones' |

What a zone's servers don't know (`fallback`), and with `/etc/resolv.conf` everything outside the
zones, Peerlark asks the DNS servers of the system's networks (or `dns_servers`, if set), with plain
DNS. While there are zones, it looks every 5 seconds whether they changed, e.g. because a laptop moved
to another network, and whether something else changed the system's settings, and then sets them up
again.

The system's tools for this (`resolvectl`, `nmcli`, `resolvconf`) are found in `PATH`, but only in
directories that nobody but root, or the user Peerlark runs as, can write to (the directories above
them too): whoever starts Peerlark with another `PATH` can't have it run a program of their own.

**`/etc/resolv.conf`:** Peerlark keeps the file as it was in `/etc/resolv.conf.before-weft` (a symbolic
link stays one), and takes the `search` and `options` lines over. NetworkManager and DHCP clients
may go on writing it: Peerlark takes the servers they write, and puts its own back.
If Peerlark is killed, the file stays, and no name resolves until it's restored: by the systemd unit at once, by the next start
of Peerlark, or by `peerlark restore-dns`. The privileged parent writes it, so `/etc` must be writable for
it, as the systemd unit allows (a unit with `ProtectSystem=strict` of one's own needs
`ReadWritePaths=/etc`, and `/run/resolvconf` for `resolvconf`). A `dnsmasq` on the same machine that programs ask and that takes its servers
from `/etc/resolv.conf`, its default, would ask Peerlark, which asks it: Peerlark then doesn't use zones, and says so; set
`no-resolv` or `resolv-file` in `dnsmasq.conf` (NetworkManager's `dns=dnsmasq` is fine). In a
container, the file is the container's: only programs in it can look the zones' names up.

**`resolvconf`:** Peerlark tells it its resolver, as DHCP clients and VPNs tell it theirs, and leaves the file
alone. openresolv leaves the other servers out meanwhile (`resolvconf -x`); Debian's `resolvconf`
lists them after Peerlark's, for when that doesn't answer. If Peerlark is killed, the entry goes in the same ways as
above, or with a restart of the system. Where the entry has no effect, e.g. because
`name_servers` in `/etc/resolvconf.conf` comes first, or programs ask a DNS server on the same machine that
gets its own servers from `resolvconf`, Peerlark replaces `/etc/resolv.conf` instead.

**NetworkManager:** its `dnsmasq` restarts when Peerlark adds or removes the zones, which takes a moment.
If Peerlark is killed, only the zones' names don't resolve until its file is gone (the systemd unit,
the next start, or `peerlark restore-dns`). Peerlark doesn't give NetworkManager DNS servers for its own
interface: NetworkManager would then manage it, and remove Peerlark's routes. Without the `dnsmasq`, NetworkManager
has no way to ask Peerlark for the zones only, and Peerlark replaces `/etc/resolv.conf`.

**`systemd-resolved`:** the settings belong to the interface, so they're gone with it, also if Peerlark
crashes. Peerlark reads the networks' servers from `/run/systemd/resolve/resolv.conf`, and asks them
without DNS over TLS, also where `systemd-resolved` uses it. DNSSEC is off for the interface, since a
zone that only exists in the network has no signatures that lead to the DNS root; other names aren't
affected.

**macOS:** the settings are gone when Peerlark is, also if it crashes. Programs that don't use the
system's resolver, such as `dig` and `nslookup`, don't see the zones. On a Mac without an IPv6 connection to the
Internet, macOS doesn't ask for names' IPv6 addresses, those of zones neither: there, devices need IPv4
addresses in the network to be found by name.

**Windows:** if Peerlark is killed, its rules stay until its next start, `peerlark restore-dns`, or a restart of
Windows; until then, the zones' names don't resolve, others do. Where a group policy has rules of its own, Windows only
looks at those, so Peerlark adds its rules there. `nslookup` doesn't use the rules, `Resolve-DnsName` does. The sandboxed
node can't ask DNS servers on the same machine (`127.0.0.1`): Windows doesn't let it.

Where Peerlark can't set the system up, `peerlark status` lists the network's zones as left out, with the
reason, and a configuration with `resolver = true` is refused.

**Several networks:** a node in several networks (see "Several Networks") has one resolver, which
answers for the zones of all of them. That takes a single Peerlark: the resolver's addresses are the
same everywhere, so when several run on a machine, each with a network of its own, only the one that
starts first gets its zones. The others log an error that says so, and work without theirs. To
choose, turn the zones of the others off, with `peerlark reject` or by removing their
`[[dns.forward]]`, and then reload the one that should have them (`peerlark reload --network <name>`).

An enrolled node has its resolver ready from the start, so that zones accepted later work at once.
In a configuration without an enrollment, setting `resolver = true` needs a restart.

#### Split DNS

Zones can have servers of their own, e.g. a company's internal names:

```toml
[[dns.forward]]
zones = ["corp.example", "internal"]
servers = ["198.51.100.53", "2001:db8::53"]
fallback = true
```

Queries for a zone's names (the zone's own name and every name below it) go to its servers on
port 53 instead of upstream; a name in several zones goes to the longest one, and DS queries for
a zone's own name go where its parent goes (the parent's servers have them). Zones are lowercase
names without a trailing dot, internationalized ones as A-labels (`xn--...`); a single label
like `internal` is fine, the root isn't. At most 16 `[[dns.forward]]` entries, 64 zones in all
and 4 servers per entry; each zone may appear only once. The settings need `resolver = true`. An enrolled device also gets zones from its server's bundles (see "Split DNS"
in [enrollment.md](enrollment.md)): those its user accepted add to its own and turn the resolver on.

The servers are asked in turn, over the transport the application used, starting with the first
one; once a server stays silent, later queries start with the next one, so that a server that's
gone doesn't delay each of them. Queries over UDP go over UDP, each server getting 1 second at most (a truncated answer goes to the application as
it is, for it to ask again over TCP); queries over TCP over TCP, with a connection per query,
each server getting 2 seconds at most, and at most 16 such queries at once. A reply that refuses
(REFUSED), fails (SERVFAIL) or refers elsewhere (a delegation instead of an answer) moves on to
the next server; any other reply, including "no such name" and truncated ones, is the answer,
and goes to the application with its own query ID and spelling of the name. Once every server
was asked: with `fallback` (the default), the query goes upstream like any other, so names the
servers don't know still resolve (for at most 10 seconds per answer, "no such name" included,
since the zone's servers may know the name soon); without it, the application gets the last server's reply, or
SERVFAIL if none replied. Servers outside the overlay get queries over UDP with the name in random
upper and lower case, as in Peerlark's own lookups (see `dns_servers`): a reply that spells it otherwise
may be forged, so the server is asked again over TCP. Each of these queries also
leaves from a UDP socket of its own, connected to the server and closed once the answer came or
the server's time is over: the system gives it a new port, and only passes on what comes from the
server's address and port. Only a reply on that socket, with the query's random 16-bit ID and
its question, counts. So whoever forges a reply off the path has to guess the port (one of the
system's ephemeral ports: about 28,000 on Linux and 16,000 on macOS and Windows by default, 14 to
15 bits), the ID (16 bits) and the spelling (a bit per letter of the name), within the time the
server has. At most 64 such queries wait at once; more move on as if their server were silent.
The sandboxed node may open these sockets, as it may open TCP connections, but not bind one to a
port. Where a socket can't be opened (the system refuses it, or the process is out of
descriptors), the query leaves from one socket per address family that all such queries share,
made at startup, whose random port stays the same while Peerlark runs, so that only the ID and the
spelling are left to guess; Peerlark logs a warning the first time. Anyone on the path can read
and forge plain DNS to servers outside the overlay, as with any resolver; servers in the overlay
are reached through the tunnels. Answers aren't checked beyond that, and DNSSEC records pass through.

**What `fallback` means for a zone's names:** with it, a zone's names aren't only what its servers
say. Whenever they don't answer (they're out of reach, refuse, fail, or stay silent for their
second each), the name goes, unencrypted, to the DNS servers of whatever network the device is
on, and their answer is the name's. So that network learns the names that are asked for, and it
can answer them: with an address of its own, where an application then connects, outside the
overlay. A network that wants to has only to keep Peerlark's packets from getting through, and the
zone's servers are silent. That's of no concern for a zone whose names also exist on the Internet
(`corp.example`, with some names only inside): they resolve there anyway. For a zone that only
exists in the network (`internal`, or the names a lighthouse serves, see "Names for Nodes"), and
whenever applications rely on a name leading into the overlay, set `fallback = false`: then a
name the servers don't answer doesn't resolve.

The servers should be recursive resolvers (such as a company's internal DNS servers), not
authoritative-only servers: Peerlark passes their answers on as they are, and applications don't
look anything up beyond them. An authoritative server answers a name that is a CNAME pointing
outside its zone with only the CNAME, so applications can't resolve that name (e.g.
`www.example.com`, a CNAME to a CDN, from `example.com`'s own servers).

Servers can be in the overlay, or anywhere else. A server goes through the overlay like an
application's packets would: if it's in one of the overlay's networks or the profile's routes
(a default route included), Peerlark asks it from its own overlay address of the server's family
(the first one in the certificate; with several networks, the one of the server's or its gateway's network), through the tunnels, with the firewall rules applying as
for any other packet; a server there without an address of ours of its family is an error. For
this, Peerlark reserves ports on its addresses (one for UDP, 64 for TCP, which limits queries over TCP to as many at once, each port free again 10 seconds after its connection), so that no
application gets them, and takes the replies to them out of the tunnels. Replies split into
IPv4 fragments aren't taken: their servers seem silent. Other servers are asked from Peerlark's
own sockets, which use the underlying network, also with a full tunnel (see "Full Tunnel"; on
Android and iOS, the app is excluded from its own VPN).

A reload applies changes to the zones and their servers to the running resolver: the queries
waiting for a zone's server start over under the new zones, and late replies to them from the
old servers are dropped. Turning the resolver on or off needs a restart (on computers, see above).

### Names for Nodes

Networks with an enrollment server have this set up already, see "Names" in
[enrollment-server.md](enrollment-server.md).

A lighthouse can answer DNS queries for the hostnames in the nodes' certificates (`peerlark sign
--hostnames web1,web`):

```toml
am_lighthouse = true

[dns.serve]
zone = "internal"
```

It answers on its own overlay addresses, on port 53 over UDP and TCP: `web.internal` gives the
addresses of all nodes with the hostname `web` that currently report to it, and of the lighthouse
itself if it has that name. Clients may keep an answer for 10 seconds. If several nodes share a
name, they come in random order (at most 16 of their addresses, and no more than fit into the
reply), which spreads the load a bit, and a node that is gone is left out once the lighthouse
forgets it (after three of its report intervals; at once if it shut down). That says that Peerlark runs
on the node, not that the service does. A node with `report_interval = 0` never has a name.

The lighthouse refuses queries for names it doesn't know (REFUSED), such as those of nodes that are
offline, rather than claim that they don't exist: with `fallback`, the resolver of the node that
asked then goes on to its usual DNS servers, so other names in the zone still resolve. Those servers
then see the name, and can answer it (see "Split DNS" on what `fallback` means for a zone's
names). For a name
that has no address of the type asked for, the answer is empty.

To use the names, a node forwards the zone to the lighthouse, or to several, which then fill in for
each other (see "DNS Resolver"):

```toml
[dns]
resolver = true

[[dns.forward]]
zones = ["internal"]
servers = ["fd00::1"]
```

`[dns.serve]` allows DNS from every peer, as `[[inbound]]` rules for port 53 after the configured
ones (like `allow_icmp`). Over TCP, it takes up to 64 connections at once, 8 from any one address
and 16 from any one peer, whatever addresses it sends from
(more get a reset), with the same limits per connection as the resolver's (see "DNS Resolver"). Of
the packets waiting for the server, at most 32 (16 KiB) are any one peer's, and its further ones are
dropped: a peer that sends queries faster than they are answered leaves room for the others'. Peerlark takes these packets out before they reach the TUN device: it opens
no socket for them, and a DNS server of the system on the lighthouse's overlay addresses gets no
queries from peers any more. Programs on the lighthouse itself can't ask it.

### Relays

| Key | Default | Meaning |
|-----|---------|---------|
| `relays` | none | Addresses of this node's relays, at most 8. Each needs an entry in `[hosts]`, or lighthouses to find it |
| `am_relay` | `false` | Whether this node relays for nodes that chose it. A relay must be reachable directly, so it can't have `relays` |

A node that may not be reachable directly, even with hole punching (e.g. a mobile device behind
a carrier NAT), chooses relays. Other nodes then connect to it directly and through its relays
at the same time, with a single handshake. A tunnel that starts out relayed keeps trying the
direct path and moves there once it works, and falls back to a relay if the direct path stops
working. A relay forwards only to and from
nodes that chose it, and can't read what it forwards. Servers that are reachable directly don't
need relays.

Relayed packets are 51 bytes larger. Peerlark tells the operating system to use a correspondingly
smaller MTU towards relayed peers (ICMPv6 Packet Too Big), as it does for any path that takes
less than the TUN MTU, so nothing needs to be configured for that.

### WebSocket

Some networks block UDP, or everything but web traffic, often through a proxy. A node in such a
network can still reach its lighthouses and relays through WebSocket over TLS on port 443, like
a web application, and other nodes reach it through its relays (see
[wire-format.md](wire-format.md), WebSocket Paths). It's slower than UDP, so it's only a fallback:
open Peerlark's UDP port wherever you can.

| Key | Default | Meaning |
|-----|---------|---------|
| `[hosts]` | | A lighthouse's or relay's WebSocket URL is one more entry, at most one per host: `"fd00::1" = ["203.0.113.10:4242", "wss://weft.example.org/weft"]`. Use a host name: firewalls and proxies often refuse TLS without one |
| `websocket` | `"auto"` | When URLs are used: `"auto"` once UDP gets no answer for 5 seconds, `"always"` right away, alongside UDP, or `"never"` |
| `proxy` | none | An HTTP proxy for WebSocket connections and an enrolled node's requests to its enrollment server, which go through it with `CONNECT`: `"http://proxy.example.org:3128"`. Without authentication. The node ignores `HTTPS_PROXY` and similar environment variables: only this setting counts (`peerlark enroll` does use them) |
| `websocket_listen` | none | Lighthouses and relays (Linux, macOS, FreeBSD): where to accept WebSocket connections, usually from a reverse proxy on the same host (`"127.0.0.1:8080"`) |
| `websocket_path` | `"/"` | The path of the URL nodes use, e.g. `"/weft"`; requests for anything else get `404 Not Found` |

The lighthouse or relay needs a publicly trusted TLS certificate for its host name, which is
easiest with a reverse proxy in front of it, e.g. Caddy, which also gets the certificate:

```
weft.example.org {
    reverse_proxy /weft 127.0.0.1:8080
}
```

Nodes don't check the certificate at all: Peerlark's handshake authenticates the lighthouse or relay
anyway, and so WebSocket also works through firewalls that intercept TLS with certificates of
their own. A node behind such a firewall can't reach other nodes itself: it asks them, through
the lighthouse, to connect to it through its relays. So it needs `relays`, and those relays need
WebSocket URLs, as do its lighthouses.

### External Routes

Nodes can route networks that don't run Peerlark through other nodes: a node behind which a network
lies (its gateway) serves it, and the nodes that want to reach it route it through the gateway.

```toml
# on the gateway (fd00::5), with the network 192.168.100.0/24 on another interface: staff may
# reach HTTPS servers there, which makes the gateway serve the network
[[inbound]]
proto = "tcp"
port = 443
groups = ["staff"]
local_cidrs = ["192.168.100.0/24"]

# on the nodes that reach it
[[routes]]
prefix = "192.168.100.0/24"
via = "fd00::5"      # any of the gateway's addresses
```

| Key | Default | Meaning |
|-----|---------|---------|
| `[[routes]]` | none | Networks behind other nodes: `prefix` (with no host bits set) and `via`, any address of the gateway, or a list of up to 8 gateways, the preferred ones first (see "Several Gateways" below). Peerlark adds a route for each to the TUN device (in several networks, that of the gateways'), and changes them on reload (on Android, changes need a restart) |

A gateway serves the networks its firewall rules name in `local_cidrs` (see Firewall): peers may
send to them through it, and it sends from them into tunnels, as far as the rules allow. Nothing
else is needed, and nothing more is reachable: what a node serves and who may reach it are one
setting. Peerlark logs the networks a node serves when it starts and when a reload changes them, so
that a broad `local_cidrs` (e.g. `["0.0.0.0/0"]`, which makes the node forward to everything it
can reach) doesn't go unnoticed. Only single hosts count, though: multicast addresses, and the
broadcast address of a served IPv4 network (e.g. `192.168.100.255` for the network above), are
never sent there, whatever the rules say; segments are for broadcasts (see Segments). Peerlark only
knows the networks as `local_cidrs` names them: if one covers several subnets, it can't tell
their broadcast addresses, so name the subnets themselves.

Trust in the gateway is configured only here, not in certificates: a node accepts packets from a
routed network only through the tunnels to the gateways it lists for that network, and a
gateway accepts packets to a network only if it serves it. As for sending, the longest prefix
decides whose an address is: with `10.0.0.0/8` through one gateway and `10.1.0.0/16` through
another, the first can't send from `10.1.0.0/16`, and neither can send from a network inside
its own that the node serves itself (that one is behind the node, not behind the gateway). A
route as long as a served network wins, so a node that serves `0.0.0.0/0` and has a default
route of its own still gets the answers through its gateway.

A packet goes to a peer whose own address it is for first, and only otherwise to a route's
gateway; of several routes, the one with the longest prefix wins. A route may cover the
networks of our own certificate's addresses (e.g. `10.0.0.0/8` around `10.42.0.0/16`), but
overlay addresses never go through its gateway: they belong to the certificates. A packet to one
waits for a tunnel to the peer whose certificate has it, and a gateway can't send from one that
isn't its own. Peerlark warns about such a route at startup and on reload.

This holds for routes inside an overlay network too: with the certificate's address
`10.0.0.5/8`, a route for `10.1.0.0/16` carries nothing, since all of `10.0.0.0/8` belongs to
the certificates. (A gateway routed for overlay addresses could send as any node that has them.)
Give the overlay a network that doesn't contain the routed ones, e.g. `10.42.0.0/16` beside
`10.1.0.0/16`.

Peerlark only carries the packets between the tunnel and the gateway's TUN device; the gateway's
operating system forwards them to the network, and that needs some setup, described next. On
Linux, Peerlark's own proxy can reach the network instead, without any of that (see Gateway Proxy
below).

#### Several Gateways

When a network has several gateways, a route can list them all, the preferred one first:

```toml
[[routes]]
prefix = "192.168.100.0/24"
via = ["fd00::5", "fd00::6"]
```

All of the network's traffic goes through the first one, as long as it works; the others are only
backups, not used to share the load:

- If the gateway stops responding while the route is in use, the node connects to the others, and
  goes on with the first of them that answers: after about 6 seconds if the gateway crashed or
  lost its network, at once if it was shut down.
- It keeps trying the preferred ones, every 30 seconds, and returns to one once it responded for a
  minute.
- If no other one responds either, the route stays where it is: then it's probably the node's own
  network that's down, and connections can go on once it's back.

Every node decides this for itself, and the gateways don't know of each other. Each of them needs
its own setup and firewall rules for the network, and it's up to you that they lead to the same
one. Peerlark notices when a gateway is gone, not when a gateway that's there can't reach the network
behind it.

Connections that are open break when the gateway changes, if it masquerades or uses the gateway
proxy: the network's hosts see another address then. Programs have to connect again. In
networks whose hosts answer to the overlay addresses, the answers have to find the way through the
new gateway, too.

`peerlark status` shows the gateways of these routes and which one is used:

```text
gateways:    192.168.100.0/24 via fd00::5 (not responding), fd00::6 (used)
```

#### Setting Up a Gateway

The examples assume that the gateway's network interface to the served network is `enp2s0`,
that the TUN device has a fixed name (`tun_name = "weft0"`, so that firewall rules can name it; in
several networks, that of the peers' network),
and that the peers' IPv4 overlay addresses are in `10.42.0.0/24`.

1. **Give the gateway an overlay address of each IP version it serves.** Answers from the served
   network go to the peer's overlay address, and the gateway routes them into the TUN device only
   if it has an address in the same network (the TUN device gets a route to the network of each of
   the node's addresses). For an IPv4 network, the gateway needs an IPv4 address in the peers'
   overlay network, e.g. `--addresses fd00::5/64,10.42.0.5/24`; without one, the answers leave
   through another interface, or the kernel's reverse path filter drops the requests already.
   The address also lets the gateway itself reach routed networks: its own packets otherwise
   leave from an address the peer drops.

2. **Turn on forwarding**, in `/etc/sysctl.d/weft.conf`:

   ```
   net.ipv4.ip_forward = 1
   net.ipv6.conf.all.forwarding = 1    # only if it serves IPv6 networks
   ```

   and `sysctl --system` to apply it right away.

3. **Make the answers come back.** Hosts in the served network must send their answers through
   the gateway. Either the gateway is their router anyway, or their router gets a route to the
   peers' overlay addresses through the gateway, or the gateway masquerades what comes out of the
   tunnel, so that the hosts answer the gateway. Masquerading with nftables, e.g. in
   `/etc/nftables.conf`:

   ```
   table ip weft
   delete table ip weft
   table ip weft {
       chain postrouting {
           type nat hook postrouting priority srcnat;
           iifname "weft0" oifname "enp2s0" masquerade
       }
   }
   ```

   The first two lines replace the table on each load. Don't use the `flush ruleset` that
   distributions often put at the top of `/etc/nftables.conf` on hosts that also run Docker,
   ufw or firewalld: it removes their rules as well. Hosts in the served network then see all
   connections as coming from the gateway. Two sites that each serve their network and route the
   other's through each other need no masquerading at all.

4. **Allow forwarding in the host's firewall.** Docker, ufw and firewalld all drop forwarded
   packets by default, which is the most common reason that the gateway itself is reachable
   (including its address in the served network) but nothing behind it. Peerlark's own firewall still
   decides what may pass; the host's firewall only has to let it through:

   - **Docker** sets the policy of iptables' `FORWARD` chain to `DROP` (see
     `iptables -S FORWARD`). Allow the traffic in the `DOCKER-USER` chain, which Docker leaves
     alone:

     ```sh
     iptables -I DOCKER-USER -i weft0 -o enp2s0 -j ACCEPT
     iptables -I DOCKER-USER -i enp2s0 -o weft0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
     ```

     These rules don't survive a reboot: save them with `iptables-save` and restore them before
     Docker starts (`iptables-persistent` on Debian and Ubuntu, `iptables.service` on Arch and
     Fedora), or add them in an `ExecStartPost=` of a drop-in for `docker.service`.
   - **ufw** drops forwarded packets (`DEFAULT_FORWARD_POLICY="DROP"` in `/etc/default/ufw`).
     Allow them with `ufw route allow in on weft0 out on enp2s0`; answers are allowed by ufw's
     connection tracking.
   - **firewalld** forwards between zones only where a policy allows it. Put the TUN device into
     a zone of its own, and allow forwarding from it to the zone of `enp2s0` (here `public`):

     ```sh
     firewall-cmd --permanent --new-zone=weft
     firewall-cmd --permanent --zone=weft --add-interface=weft0
     firewall-cmd --permanent --new-policy=weft-out
     firewall-cmd --permanent --policy=weft-out --add-ingress-zone=weft
     firewall-cmd --permanent --policy=weft-out --add-egress-zone=public
     firewall-cmd --permanent --policy=weft-out --set-target=ACCEPT
     firewall-cmd --reload
     ```

     firewalld can masquerade as well (`--policy=weft-out --add-masquerade`), instead of the
     nftables table above.

If it doesn't work, follow a ping from a peer to a host in the served network on the gateway:

```sh
ip route get 10.42.0.2                  # a peer's address: must go through weft0
tcpdump -ni weft0 icmp                  # requests from the tunnel
tcpdump -ni enp2s0 icmp                 # requests to the host, and its answers
```

- Requests don't show up on `weft0`: the peer has no route through the gateway, or Peerlark's
  firewall on the gateway doesn't allow them (then the peer's ping says "Destination Unreachable",
  unless `inbound_action = "drop"`).
- They show up on `weft0`, but not on `enp2s0`: forwarding is off (step 2), the host's firewall
  drops them (step 4), or the reverse path filter drops them (step 1).
- They leave `enp2s0` from the peer's overlay address although the gateway should masquerade:
  the masquerading rule is missing, or names the wrong interfaces (step 3).
- Answers come back on `enp2s0`, but don't go into `weft0`: the gateway has no route to the
  peer's address (step 1).
- Requests leave masqueraded but no answers come: the host doesn't answer, e.g. because its own
  firewall drops pings.

#### Gateway Proxy

With `gateway_proxy = true` (Linux only), the gateway reaches the networks it serves through a
proxy in Peerlark itself rather than through its TUN device and the system's forwarding: it ends the
peers' TCP connections and opens its own to the hosts, sends their UDP datagrams from sockets of
its own, and pings the hosts itself. To the hosts, everything comes from the gateway's own
address, as from any application on it: no forwarding, masquerading, firewall rules for
forwarding or overlay address of the family are needed (steps 1–4 above). The firewall rules
decide what peers may reach, as before.

```toml
# on the gateway, with 192.168.100.0/24 on another interface
gateway_proxy = true

[[inbound]]
proto = "any"
local_cidrs = ["192.168.100.0/24"]
```

| Key | Default | Meaning |
|-----|---------|---------|
| `gateway_proxy` | `false` (`true` on machines, see "Machines") | Reach the networks served by `local_cidrs` through Peerlark's own proxy (Linux only); changes need a restart |

What it carries:

- **TCP**: a peer's connection is answered once the gateway's own connection to the host is up,
  and refused with a reset if that fails, as the host would refuse it. Each side's end and reset
  is passed on. At most 256 connections at once, 64 per peer, whatever addresses it sends
  from; more are refused with a reset. Peerlark logs a warning when all 256 (or all 512 flows below)
  are in use.
- **UDP**: a socket per flow (a peer's address and port, and the host's), which ends after 60
  seconds without datagrams. Answers larger than the tunnel's MTU are dropped. At most 512
  flows at once (pings included), 128 per peer, whatever addresses it sends from. Beyond that, a
  new flow takes the place of the one that's been idle the longest (the peer's own, at its
  limit), if for at least 5 seconds; otherwise its datagrams are dropped.
- **Pings** (ICMP echo): from ICMP datagram sockets, which the system only allows for groups
  in `net.ipv4.ping_group_range` (for IPv6 too). Docker allows all groups in its containers;
  elsewhere the default (`1 0`) allows none: set `net.ipv4.ping_group_range = 0 2147483647` in
  `/etc/sysctl.d/`. Peerlark logs a warning if pings can't be sent.

Up to 1024 packets wait for the proxy; more are dropped, as on any congested link. From a full
queue, the proxy takes at most 256 packets of any one peer and drops that peer's further ones (with
a warning), so that a peer that sends more than the proxy can take doesn't cost the others most of
their packets.

Nothing else (other protocols, IP fragments, ICMP errors from the hosts) is carried. The proxy
connects only to the served networks (as they are after the last reload). Even if a served network covers them (e.g.
`0.0.0.0/0`), the proxy never connects to the machine itself (loopback addresses and its own
addresses, so not to services behind its reverse proxy either), nor to link-local addresses
(cloud metadata services, at `169.254.169.254`), nor to other cloud metadata services' addresses
(`fd00:ec2::254`, `fd20:ce::254`, `168.63.129.16`, `100.100.100.200`). Packets to overlay addresses other than the
gateway's own are dropped, rather than reaching those nodes from the gateway. Nor does the proxy
connect to what the gateway itself would send into the overlay (a network behind another node
that the gateway has a route to, or one in another of its networks): that node would see the
gateway's connection, not the peer's, and apply its rules for the gateway.

### Full Tunnel

A default route sends everything that no more specific route covers through a gateway, which then
is a computer's way to the Internet:

```toml
[[routes]]
prefix = "0.0.0.0/0"
via = "fd00::5"

[[routes]]
prefix = "::/0"
via = "fd00::5"
```

The gateway needs a rule for these networks (`local_cidrs = ["0.0.0.0/0", "::/0"]`), and a way
there like for any other (its proxy is the simplest one). From an enrollment server, the route
waits for `peerlark accept 0.0.0.0/0`, or "Accept" in the app. This works on Linux, macOS and Windows,
and on Android and iOS; on FreeBSD not yet: there, a default route from the network is left out, and
one in the configuration is an error.

- **Peerlark's own packets** (to its peers, WebSocket URLs, the enrollment server, and the DNS
  servers it asks itself, `dns_servers` or the system's) stay in the underlying network. If the
  computer moves to another one, they do as well, within a few seconds.
  On macOS, this needs `listen` with an IPv6 address (as it is by default; `[::]` takes IPv4 too):
  with an IPv4 address there, Peerlark takes no default route, and says so.
- **The local network** stays in reach directly, since its route is more specific; so do the
  networks of other VPNs. Any route that is more specific than the default one wins the same way,
  whoever set it: the local network hands out routes itself (with DHCP, or IPv6 router
  advertisements), so whoever runs it can take addresses out of the tunnel. A full tunnel isn't a
  kill switch: nothing blocks what goes past it. So in a network you don't trust (a café's, a
  hotel's), it doesn't protect against that network's DHCP server or router: with routes for
  single addresses, or for all of them in halves, a hostile one gets that traffic sent to itself,
  past the tunnel and without Peerlark's encryption, and nothing shows it (known as TunnelVision,
  CVE-2024-3661). Only a firewall that lets nothing but Peerlark's own packets out through the
  local network keeps that from happening; Peerlark doesn't set one up.
- **Only the routed family** goes through the network: with only `0.0.0.0/0`, IPv6 goes past it.
  Give both, even if the gateway has no IPv6: it then can't be used, instead of going past.
- **DNS:** the system's DNS servers stay the same, and queries go through the network like
  everything else, except to servers in the local network (often the router), and those Peerlark asks
  itself for names outside the DNS zones. So don't rely on a full tunnel to hide names from the
  local network.
- **While the gateway can't be reached,** nothing goes to the Internet: the traffic isn't sent
  past the network. That ends when Peerlark stops, however it does (a crash too): its routes go with
  it, and everything goes to the Internet directly again.
- **On Android,** the app sets the VPN up anew when its addresses or routes change, and for a moment
  there is none: only Android's "Always-on VPN" with "Block connections without VPN" keeps traffic
  from going past the network then (see android/README.md).
- **One network per machine** can have a default route. If another one has it already, Peerlark logs
  an error, and the network works without.
- **Machines** (enrolled with a code, see [enrollment.md](enrollment.md)) don't use a default route
  from the network unless someone runs `peerlark accept` on them, since their answers to the Internet
  would go into the tunnel.

How it works differs: on Linux, the route is in a routing table of its own (30565), which
two policy rules for each family lead to (priorities 30564 and 30565, see `ip rule`), except for
sockets with Peerlark's mark (`0x77650000`). With the sandbox, that needs
`CAP_NET_RAW` (which root and Docker containers have, and Peerlark's systemd unit gives it), without which there's no default route. This needs loose reverse path filtering, or none: with
the strict one (`net.ipv4.conf.*.rp_filter = 1`, the default on RHEL), the kernel drops the peers'
packets, and Peerlark leaves the route out and says so; `sysctl -w net.ipv4.conf.all.rp_filter=2`
changes that. On macOS and Windows, two routes to half the addresses each (`0.0.0.0/1` and
`128.0.0.0/1`) come before the system's own default route, and Peerlark's sockets are bound to the
interface with that one (on macOS, which gets a default route just for such sockets). So peers that are only reachable through another interface, e.g. in a
second local network, are only reached through a relay meanwhile, and `dns_servers` on this
computer itself (`127.0.0.1`) can't be asked.

### Segments

The overlay has no multicast or broadcast, but segments carry what applications need for
discovery. A segment is a group of at most 32 nodes whose certificates list it
(`peerlark sign --segments friends,printer`, at most 4 per certificate). Each node says which
multicast and broadcast destinations belong to which of its segments; packets to them go to
every other member of the segment, and are accepted from them:

```toml
# LocalSend among friends
[segments.friends]
forward = ["224.0.0.167:53317"]

# mDNS, only with the printer's segment
[segments.printer]
forward = ["224.0.0.251:5353"]
```

| Key | Default | Meaning |
|-----|---------|---------|
| `[segments.<name>]` | none | A segment of the node's certificate (others are ignored, with a warning) |
| `forward` | `[]` | UDP destinations of the segment: multicast addresses, `255.255.255.255`, or the broadcast address of one of the node's IPv4 networks, each with a port (`"224.0.0.167:53317"`, `"[ff02::fb]:5353"`) or for any port (`"224.0.0.251"`) |

Segments need lighthouses: the nodes report to them (`report_interval`), and learn the other
members from them with every Report, so a node that joins learns about the others right away,
and they learn about it with their next Report. Peerlark builds tunnels to the members when an
application first sends to the segment. A node accepts a segment's destinations only from the
members of segments that forward them in its own configuration: LocalSend announcements from
the printer's segment don't reach it above.

The firewall rules see segment packets as if they were for the node's own address: to receive
LocalSend, allow UDP 53317 (the announcements) and TCP 53317 (the transfers) inbound, e.g. for a
group. If more than 32 nodes of a segment are online at a time, the lighthouses keep the 32 with
the newest certificates, and log a warning.

An enrollment server can put a device into segments and say what they carry; the device then takes
part in what its user accepted (`peerlark accept`, see "Segments" in [enrollment.md](enrollment.md)).
What it accepted needs no inbound rule. A `[segments.<name>]` in the configuration replaces the
server's for that segment, and does need one.

Applications must send to the TUN device (in several networks, the segment's network's): on Linux, a multicast route to it helps where they
leave the choice to the system, e.g. `ip route add 224.0.0.167/32 dev weft0`.

### Firewall

All rules allow traffic; there are no deny rules.

- Inbound, everything that no `[[inbound]]` rule allows is denied. ICMP to the node's own
  addresses is allowed by default (`allow_icmp`).
- Outbound, everything from this node's own addresses is allowed as long as there is no
  `[[outbound]]` rule without `local_cidrs`. With at least one, everything else from them is
  denied.
- Networks behind the node (those named in `local_cidrs`) are closed in both directions but for
  what rules allow: a gateway whose hosts only open connections to peers needs an outbound rule
  for them, one whose hosts are only reached needs an inbound rule.
- Replies to allowed connections are always allowed, in both directions (connection tracking).
- ICMP errors (e.g. Packet Too Big, Fragmentation Needed) and fragments after the first one
  always pass, but only errors about packets that went through the same tunnel: between this
  node (or a network it serves) and the peer (or a network routed through it). The operating
  system acts on the packet an error quotes, so an error from one peer about traffic with
  another peer could otherwise lower the MTU toward that peer, or break its UDP connections.
  Fragments after the first have no ports to match, and are useless without the first one, which
  the rules check like any packet: the operating system only reassembles fragments from the same
  source with the same ID, and Peerlark drops fragments that could change the TCP header the rules
  saw: a first TCP fragment without the whole header, and later fragments that start within the
  first 20 bytes, of whatever protocol they say they are, since the system may go by the first
  fragment's (RFC 1858; no honest sender fragments that way). What a peer can do is send fragments that never complete:
  they take some of the operating system's reassembly memory until they time out (Linux:
  4 MiB at most, 30 s), which delays fragmented packets from other peers, as any sender of
  fragments can. Peerlark doesn't track fragments itself, since its workers may see the fragments of
  one packet out of order.
- Replies are tracked per connection, up to 65,536 connections. Connections a peer opens count
  against a limit of 4096 per peer, so that a single peer can't use up the table for everyone
  else; connections this node opens don't. When the table is full, packets of new connections
  that need tracking are dropped (or rejected, see `inbound_action` and `outbound_action`), and
  Peerlark logs a warning naming the peer.
- Connections are forgotten when the side that opened them sends nothing for a while. TCP: 10
  minutes while open, 2 minutes once one side closed it, 1 minute while unanswered, and 10
  seconds after both sides closed it or either reset it. UDP: 3 minutes, but 30 seconds for a
  single question and its answer (DNS). ICMP: 30 seconds. Other protocols: 3 minutes.

Each rule has these keys:

| Key | Meaning |
|-----|---------|
| `proto` | `"tcp"`, `"udp"`, `"icmp"` or `"any"` |
| `port` | Destination port (TCP and UDP only): ours for inbound rules, the peer's for outbound rules. A port (`22`) or an inclusive range (`"8000-8999"`). Absent: all ports |
| `groups` | The rule applies to peers with any of these certificate groups |
| `cidrs` | The rule applies to peers with any of their addresses in any of these prefixes (IPv4 or IPv6), e.g. `["fd00::/120"]` |
| `local_cidrs` | Our side's address must be in one of these prefixes: the destination for inbound rules, the source for outbound rules, e.g. `["192.168.1.0/24"]`. Absent: one of this node's own addresses. Prefixes that aren't the node's own are networks behind it, which it then serves (see External Routes) |

A rule has either `groups` or `cidrs`, or neither (then it applies to every peer). To allow both
some groups and some prefixes, write two rules.

| Key | Default | Meaning |
|-----|---------|---------|
| `allow_icmp` | `true` | ICMP (pings) from every peer to this node's own addresses, as an `[[inbound]]` rule with `proto = "icmp"` after the configured ones (`peerlark status firewall` lists it as such). Networks the node serves still need rules of their own |
| `inbound_action` | `"reject"` | What happens to inbound packets no rule allows: `"reject"` to answer with an ICMPv6 Destination Unreachable (administratively prohibited), or `"drop"` to drop them silently |
| `outbound_action` | `"reject"` | The same for outbound packets |

With `"reject"`, applications fail right away (`connect()` returns "Permission denied") instead
of running into a timeout. Answers are limited to 100 per second and tunnel. Dropping silently
hides little: only peers with a tunnel to the node, which completed a handshake with it, get
the answers, and they already know it exists.

### Performance

| Key | Default | Meaning |
|-----|---------|---------|
| `threads` | `1` | Worker threads that encrypt and decrypt |
| `udp_sockets` | `1` | UDP sockets (with `SO_REUSEPORT`), each with its own receiving thread |
| `tun_queues` | `1` | Queues of each TUN device, each with its own reading thread (shared by all devices) |

Even a single TCP connection is spread across the worker threads; on a current machine, about 4
threads carry 20 Gbit/s for one connection. More sockets and queues help with many peers and
connections.

## Reloading

On `SIGHUP` (Linux, macOS and FreeBSD), or with `peerlark reload` (also on Windows, see "Local API" below),
Peerlark reads the configuration and its files again. If anything is wrong, it logs the error and
keeps running with the old configuration; `peerlark reload` also prints the error, and fails.
Otherwise:

- New firewall rules apply to existing tunnels right away. Established connections keep working,
  like with Linux's connection tracking.
- Every peer's certificate is checked against the (new) CAs, pins (`trusted`) and blocklist;
  tunnels to peers that aren't trusted anymore are closed immediately, and so are handshakes
  with them that are in progress. Peers whose handshakes failed recently are tried again right
  away on the next packet to them, without waiting, since they may be trusted now.
- A new certificate or key of this node is used for new handshakes, and all tunnels are rekeyed
  right away, so that peers see it (e.g. new groups).
- Changed hosts, lighthouses, report intervals, relays, advertised addresses and `[local_discovery]` take effect for
  new connections; the node reports to the (new) lighthouses right away.
  New host names are looked up right away (if there were host names at startup, see "Host
  Names").
- A changed `mtu` is set on the TUN device, and all tunnels are rekeyed right away, so that they
  send packets of the new size.
- Changed `[[routes]]` are added to and removed from the TUN device of their gateways' network, and apply right away, also to
  what peers may send through existing tunnels.
- A new certificate with other addresses is like another network: the TUN device gets the new
  addresses and loses the old ones, tunnels in that network are closed, and new ones are set up from
  the new addresses. Networks in `[[networks]]` can come and go, with their devices, see "Several Networks".
- On Android and iOS, `mtu`, `[[routes]]` and the node's addresses (and with them, its networks) need
  a restart: the app's VPN interface has them.
- A changed tunnel lifetime applies to new tunnels.
- Changed pre-shared keys apply to new handshakes; existing tunnels keep their keys until they
  are replaced (within the tunnel lifetime).
- Tunnels that the new `require_psk`, `accepted_suites`, `suite` or `aeads` wouldn't allow
  anymore are closed immediately, like those to peers that aren't trusted anymore: a tunnel set
  up without a pre-shared key when one is required now, one with a KEM suite the node neither
  accepts nor uses itself anymore, and one with a cipher that isn't in `aeads` anymore. The next
  packet sets up a new tunnel, if the peer can meet the new settings.

These need a restart, and keep their old values until then (Peerlark logs a warning): `listen`,
`tun_name`, `threads`, `udp_sockets`, `tun_queues`, `lock_memory`, `sandbox`,
`windows_firewall_bypass`, `windows_network_category`, `local_api` and `dns_servers`.

### Local API

`peerlark reload` asks the running node to reload through its local API: a Unix socket,
`/run/weft/weft.sock` by default (`/var/run/weft/weft.sock` on macOS and FreeBSD), or on Windows the named
pipe `\\.\pipe\weft`; the `local_api` setting changes it. `peerlark reload --network <name>` and
`peerlark reload --config <file>` find it in the node's configuration file, `peerlark reload --local-api
<name>` takes it directly, and plain `peerlark reload` talks to the one node running (on Linux, macOS
and FreeBSD: the one socket that takes connections in `/run/peerlark`, where new networks have theirs,
or `/run/weft`), else uses the default. In the Docker image: `docker exec <container> /peerlark reload`.

Only root can use it. Peerlark creates the socket's directory with mode 700 if it doesn't exist (an
existing one must belong to root and be writable only by it; Peerlark warns if a directory above
it isn't root's or is writable by others, unless sticky like `/tmp`: someone else could replace
the directory), gives the
socket mode 600, and turns away clients that don't run as root (or as the user Peerlark runs as). On
Windows, only SYSTEM and Administrators can open the pipe, so `peerlark reload` needs an elevated
prompt there, no other program can take the pipe's name while Peerlark runs, and `peerlark reload` (and
the other commands) refuse a pipe of that name that isn't owned by SYSTEM or Administrators: one
another program created while Peerlark wasn't running.

Each node on a machine needs its own `local_api`, e.g. `local_api = "/run/peerlark/home.sock"` for
`peerlark@home` and `/run/peerlark/work.sock` for `peerlark@work` (`peerlark enroll` sets them so): a node
doesn't start if another one listens on its `local_api` already. The socket stays behind when Peerlark stops, and the next start
replaces it.

Each connection carries one request, and each way it's a line of JSON: the client sends
`{"command":"reload"}`, and the node answers `{"ok":true}`, or `{"ok":false,"error":"..."}`.
Fields a side doesn't know are ignored, so other tools can use it, too, e.g.
`echo '{"command":"reload"}' | socat - UNIX-CONNECT:/run/weft/weft.sock`.

### Status

`peerlark status` shows the running node (its certificate, uptime and roles) and a line per peer:
every peer with a tunnel or a handshake running, and our lighthouses and relays even without
one. It takes `--network`, `--config` and `--local-api` like `peerlark reload`.

```
$ peerlark status
peerlark 0.1.6, up 2h 3m
node:        a (fd00::1/64)
groups:      test
certificate: e14a92f8435105e56829a0b6933f9a4523138469a923f5ac8bec600e2357db86
expires:     2027-03-01 00:00:00 UTC (in 80d 13h)
traffic:     received 1.42 GB, sent 25.8 GB

PEER     NAME       STATE  PATH           UP     RECEIVED  SENT
fd00::2  b          up     10.9.0.2:4242  2h 1m  1.42 GB   25.8 GB
fd00::9  - (relay)  down   -              -      -         -
```

The node's lines include the address its UDP sockets listen on, the addresses it advertises (`advertise`, and those in local
networks), and,
if it sends Reports to lighthouses, how many lighthouses acknowledged one within the last two
intervals, and the address they saw it come from (its NAT's public address). If they saw the
same address with different ports, the line says so: such a NAT changes the port for each
destination, and hole punching can't get through it, so peers behind it need a relay or an open
port. Older lighthouses don't acknowledge Reports; for them there's nothing to show.

After a reload, a `reloaded` line shows when the last one that worked was; a `reload` line
shows the last one tried if it failed, and why (the node keeps running with what it had).

With a PSK, a `psk` line shows its ID, whether it's required, and with how many of the peers
that have a tunnel it's used (e.g. `psk:         3f2a9c0d81b4e675 (used with 4 of 6 peers)`).
Tunnels without it, e.g. with enrolled devices, aren't logged.

A peer is `up` with at least one tunnel, `connecting` while a handshake runs, `unreachable`
after the last attempt failed, and `down` otherwise. `PATH` is where we send its packets: its
address, or `relay <address>`. `RECEIVED` and `SENT` count since the peer's tunnels came up
(rekeys don't reset them); the `traffic` line counts since the node started. Both count the
tunnels' datagrams without UDP and IP headers, but with Peerlark's own header, padding and
authentication tag, and keepalives and control messages: a bit more than the packets inside.
A relay's line includes what it relays for us. `peerlark status peer <name or address>` shows
everything about one peer: its certificate, the addresses it was last known at, path MTU, KEM
suite, AEAD, whether the tunnel uses the PSK, who started the last handshake, packets and
bytes each way, with how long ago the last one came and went, and the packets the firewall
dropped each way (if any).

An enrolled node's overview also shows its enrollment server, and the notices in its bundle
(messages from the server, e.g. that a new device joined the user's account), with their times.

`peerlark status --watch` shows the overview every 2 seconds (`--watch 5`: every 5), with what the
node and each peer received and sent per second since the one before (`RX/S`, `TX/S`, in bits
per second). The rates come from the counts above: `peerlark` asks the node every time and
compares.

`peerlark status counters` lists the node's counters that aren't 0: on the way in (`receive`, from
UDP to TUN) and out (`send`, from TUN to UDP), mostly packets dropped and why (`firewall`,
`auth_failed`, `replayed`, `no_space`, ...), the UDP and TUN devices' failed writes,
conntrack's entries and the packets dropped because it was full, and handshakes: started,
established, ours that failed (e.g. `no answer`, `rejected: ...`, `TimestampInFuture`) and
others' that we refused, by reason. The overview shows a `dropped` line when anything was
dropped, and a `handshakes` line when any of ours failed; packets the kernel sends on its own
from link-local addresses or to multicast addresses (`bad_source`, `not_unicast`) don't count
there, since no peer would take them anyway. The counters count since the node started; the
workers publish theirs after every batch of packets.

`peerlark status firewall` shows each rule with the packets and bytes (of the IP packets) it let
through, and the replies to the connections it allowed, which conntrack lets through the other
way. Each packet counts for the first rule that allows it. What needs no rule has a line of its
own: everything outbound while there are no outbound rules (and the replies), ICMP errors about
our own packets, and fragments after the first. The counts start over on every reload, since
the rules may have changed; replies to connections opened before it count as such, until the
connection's next packet in its own direction finds its rule again. Below each direction, the
packets no rule allowed since the node started (and how many of them were answered, with
`inbound_action` or `outbound_action = "reject"`).

`peerlark status conntrack <name or address>` lists the connections with one peer that conntrack
tracks: protocol, both ends (ICMP echo with its identifier), who opened it, what it has seen
(`unanswered`, `answered`, `stream`, `established`, `closing`, `closed`, `reset`), how long
since its last packet in the opening direction, when it's forgotten without another, and the
rule that allowed it (`implicit` if it needed none, `earlier` if it was before the last
reload). Only connections whose replies the rules wouldn't let through anyway are tracked: with
no outbound rules, say, the peer's connections to us aren't. There's no listing of the whole
table, which can be large.

On a lighthouse, `peerlark status hostmap` shows every node's latest report: the addresses the
lighthouse answers queries with (where the node's tunnel is, what it reported, and `[hosts]`),
its relays, and when the report expires. On a relay, `peerlark status relay` shows the nodes
registered with it, when they last did, the connections through it (who sent to whom, and how
long ago), and the datagrams it forwarded and dropped. Both have requests of their own
(`{"command":"hostmap"}`, `{"command":"relay"}`), since a large network makes them long.

With `[dns] resolver`, `peerlark status dns` shows the resolver's zones (the bundle's accepted ones included), with
their servers (`(overlay)` for those asked through the overlay) and `fallback`,
and its counters: `queries`, answered by a zone's server
(`zone_answers`) or the underlying network's resolvers (`upstream_answers`, fallbacks included),
or with SERVFAIL (`servfail`); zones' servers' replies that passed a query on to the next
(`passed_on`: REFUSED, SERVFAIL, a referral), servers that stayed silent or failed (`silent`),
and queries that fell back to the underlying network's resolvers (`fallbacks`). In the apps, the
connected profile's details show the same. `peerlark status` lists all of the bundle's zones, used,
rejected, not decided on yet, or left out (with the reason).

`--json` prints the node's answer (the local API's `{"command":"status"}`) instead. Its fields
aren't stable yet: they may still change between releases.

## Logs

Peerlark logs to stderr, one line per event: a timestamp (UTC), the level, the message, and fields as
`key=value` (quoted if needed), in the style of logfmt:

```
2026-12-04T20:32:42.029Z INFO tunnel established peer=fd00::1 name=l addr=10.9.1.1:4242 role=initiator
2026-12-04T20:32:47.822Z INFO tunnel removed peer=fd00::1 reason="closed by the peer"
```

Under systemd (when `JOURNAL_STREAM` is set), lines have no timestamp, since the journal adds its
own, and start with a syslog priority (`<6>` for info) instead of the level, so that `journalctl
-p warning` shows warnings and errors only.

The default level, `info`, is meant to stay quiet: it shows startup, reloads, a peer's first
tunnel coming up and its last one going away, peers becoming unreachable (once, until they're
reached again), and host names resolving to new addresses. Rekeys, further tunnels, individual
failed attempts and the like are `debug`. Messages that others can cause, such as failed
handshakes, are rate limited: each kind at most 5 per minute, then a count of the suppressed
ones. `log_level` takes effect on reload, too.

## Stopping

On `SIGTERM` or `SIGINT`, Peerlark tells every peer it has a tunnel to that the tunnel is closed, then
exits (after at most a second, even if that doesn't finish). So peers start a new handshake with
the next packet instead of sending into the old tunnel for 15 s, which matters most for restarts;
lighthouses and relays forget the node right away.

## NATs and Containers

- Behind a NAT that preserves ports (like Linux's), nothing needs to be configured: the
  lighthouse sees the NAT's address, and hole punching gets peers through.
- With a port forwarding, set `advertise` to the forwarded address.
- In a container, prefer the host's network (`--network host`). When publishing a port instead,
  publish the same port Peerlark listens on inside the container, e.g. `-p 4242:4242/udp`: the
  container's outgoing packets keep their source port, and with a different published port, peers
  would see the node at a different port than the one that is published.
- Behind NATs that choose a new port for every destination ("symmetric" NATs, common in mobile
  networks), hole punching can't work; such nodes need relays.
