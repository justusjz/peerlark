# Security Policy

Peerlark is young: it hasn't had an independent security review yet. Its handshake is proven secure in
a symbolic Tamarin model
([verification/weft.spthy](https://github.com/justusjz/peerlark/blob/main/verification/weft.spthy)),
the code that handles what peers send is fuzzed, and it has been through several security reviews
of our own. Reports are very welcome, and so are fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/justusjz/peerlark/security/advisories/new),
not in public issues or pull requests.

Helpful things to include:

- what is affected (handshake, data plane, lighthouse, relay, firewall, configuration, ...)
- how to reproduce it, ideally with a configuration or a proof of concept
- what an attacker can achieve, and from which position (on-path, a peer with a valid
  certificate, a lighthouse, a relay, ...)
- a suggested fix, if you have one

You'll get a reply once the report has been read. We'll then agree on a fix and a disclosure
date together.

## Known and accepted

What reviews keep finding, and why it is as it is. A report about one of these is welcome if it
shows more than what's written here.

- **ICMP errors and IP fragments after the first pass the firewall without a rule or a tracked
  connection**, between the two ends of a tunnel only. Without them, path MTU discovery and large
  UDP datagrams break. What a peer gains is bounded: errors only count for traffic through its own
  tunnel, fragments that could change the header the rules saw are dropped, and fragments that
  never complete cost what they cost from any sender. Tracking them was considered and left out:
  see the list under [Firewall](configuration.md#firewall).
- **The systemd unit lets Peerlark write to `/etc`** (`ReadWritePaths=/etc`, with
  `ProtectSystem=strict` otherwise). Without `systemd-resolved`, Peerlark replaces
  `/etc/resolv.conf` and keeps the original next to it, and a file can only be replaced by who may
  write its directory. This only concerns the privileged process, which reads no packets: the
  node itself runs in Peerlark's own sandbox, without access to any file. With
  `systemd-resolved`, the line can go (see the unit).
- **A removed device's name and host name can be given to a later device**, of another user if
  the identity provider gives both the same name. The names of an enrollment server's users are
  the identity provider's, which is trusted for who they are anyway.
- **Memory isn't locked on Windows**, where nothing locks all of a process's memory: see
  `lock_memory` in the [settings](configuration.md#identity-and-network).
- **An attacker who controls the local network's DHCP can route traffic around a full tunnel**
  (TunnelVision). There is no kill switch yet: see [Full Tunnel](configuration.md#full-tunnel).
- **The apt and dnf repositories aren't protected by post-quantum signatures.** Their indexes are
  signed with RSA-4096, since apt and dnf don't take post-quantum signatures for them yet. The
  `.rpm` packages have a hybrid signature as well, but dnf accepts a package with any one of the
  keys, so it could be removed. `SHA512SUMS` of a release has a hybrid signature that can be
  checked by hand (see "Installing" in the
  [README](https://github.com/justusjz/peerlark#installing)).

## Supported versions

Until Peerlark reaches 1.0, only the latest commit on `main` receives security fixes.

## Sending fixes upstream

If you run Peerlark, perhaps with your own changes, and fix a security problem in it, please send
the fix back, even if you can't share the rest of your changes. Every Peerlark network benefits
from it. Use a private report for the fix, then it can be released together with an advisory.
