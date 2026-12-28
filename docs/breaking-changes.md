# Planned Breaking Changes

Changes that would break existing setups wait for a breaking release, and are collected here until
then. Between breaking releases, fixes stay compatible: a setup that works keeps working, and where
a stricter rule would refuse it, Peerlark warns instead (or, where only a malicious server is the
problem, doesn't). Wire-visible defaults only change in a breaking release too, after versions
that support the new value have been out long enough for a rolling upgrade (see "Algorithms" in
[the wire format](wire-format.md)).

An entry leaves this list when a release makes the change; the release notes say so.

## Stricter Checks

- **Exposed key files stop the start.** Today Peerlark warns when a key or PSK file (or a
  configuration file holding one inline) can be read or written by others, or belongs to another
  user. It would refuse to start instead, as SSH does with private keys.
- **A replaceable local API socket stops the start.** Today Peerlark warns when a directory above
  `local_api`'s socket isn't root's or can be written by others (and isn't sticky like `/tmp`).
  Someone who can replace that directory can take the commands meant for the node, such as
  `peerlark reload`, which run as root. Peerlark would refuse to start instead. The socket's own directory
  is already checked strictly.
- **Enrollment bundles carry only `wss://` URLs.** A device takes the WebSocket URLs of its
  network's hosts from the enrollment server. With a `ws://` URL, a compromised server can make
  every device send a plain HTTP request (the WebSocket upgrade, a GET) to any host and path the
  device can reach, such as web interfaces on its local network. The answer never reaches the
  server, but the request is made. With `wss://`, a request only goes out once the host has shown a
  valid TLS certificate for its name. Devices would treat a bundle with a `ws://` URL as
  malformed, and the reference server would refuse to start with one. `ws://` in a node's own
  configuration stays allowed.
- **Enrolled networks are private (planned for 0.4.0).** `peerlark enroll --allow-public-networks`
  goes away: a certificate's networks are the overlay's own subnets, and a network that numbers
  them from public addresses can use unique local IPv6 and private IPv4 like everyone else.
  Devices would refuse certificates with public networks, and the reference server would refuse
  to set a network up with them. Routes a network gives its devices (planned) may still be
  public, with a notice to the user.

## Enrollment Server

- **`--url` (`PEERLARK_SERVER_URL`) becomes required (planned for 0.4.0).** Today the URL a network
  was set up with is in the database, and `--url` takes its place where given. Then the URL would
  only come from the option: the setup never asks for it, and the database stops keeping it, so
  that changing it is a matter of the server's options.

- **`weft-enroll` stops looking up enrollment codes as they are.** A storage has enrollment codes
  under their hashes (`server::code_key`), and the reference server's database was converted.
  For other storages, which may still have codes from before under the codes themselves, the
  server looks a code up both ways. The second lookup would go: by then such codes have long
  expired.

## Defaults

- **The v3 suites become the default (planned for 0.4.0, not 0.3.0).** Suites 10 to 13 (named
  with `-v3`, e.g. `mlkem1024-p384-v3`) are suites 2 to 5 with the XOR key schedule, where both
  sides sign the messages themselves instead of a hash of them, and the keys come from HMACs over
  the messages, so the handshake relies on no property of a hash function but HMAC's (with the
  other suites, both signatures rest on the collision resistance of the suite's hash; see "Key
  Schedule" in [the wire format](wire-format.md)). Once versions that support them have been out
  long enough for a rolling upgrade, a breaking release makes a v3 suite the default, probably
  suite 11 (`mlkem1024-p384-v3`, suite 3's components). Until then, the default stays suite 3.
  A later breaking release removes suites 1 to 9, and makes the names of suites 2 to 9 aliases of
  the v3 suite with the same components (e.g. `mlkem1024-p384` and `mlkem1024-p384-v2` of suite
  11), so that configurations keep working. These replace the earlier plan of a handshake
  version 2 that only accepts suites 6 to 9: the suite in message 1 already decides the key
  schedule, so it decides what the signatures cover as well, and no new version is needed.

- **Handshakes are hidden (two steps).** Nodes accept hidden handshakes since the release that
  added them, and start them with peers whose contact key they have (see "Hidden Handshake" in
  [the wire format](wire-format.md)), which shows that the peer supports them; with others, they
  still start plain ones. Once versions that support them have been out long enough for a rolling
  upgrade, a breaking release makes nodes start hidden handshakes with every peer, under the open
  key where they have no contact key, so that nodes of earlier versions can't be reached anymore
  (they drop hidden handshakes without an answer). Hidden handshakes only use suites 10 to 13, so
  this goes with, or after, the v3 suites becoming the default. A later breaking release stops
  accepting plain handshakes, and with them rejections and suites 1 to 9: the handshake packet's
  form byte must then be `HIDDEN`.

## Rename to Peerlark

- **The commands `weft` and `weft-server` go.** Weft is being renamed to Peerlark: the binaries
  are `peerlark` and `peerlark-server`, and packages, archives and images have the old names as
  symlinks (on Windows, a second copy), so that scripts and units keep working. Only the new
  names would remain.
- **The unit `weft@.service` goes.** It's a symlink to `peerlark@.service` now, which makes
  `weft@home` another name of `peerlark@home`. What `systemctl edit weft@home` made (in
  `/etc/systemd/system/weft@home.service.d`) applies through it too, and would have to be renamed
  first.
- **`/var/lib/weft` and `/etc/weft` aren't looked in anymore.** Networks there are still found, and
  new ones go to `/var/lib/weft` where it exists. They would have to be moved to
  `/var/lib/peerlark` and `/etc/peerlark` first (see "Networks" in
  [configuration.md](configuration.md)), by hand or by the packages.
- **The sockets move to `/run/peerlark`.** `peerlark enroll` writes `local_api =
  "/run/peerlark/<name>.sock"` into a network's configuration, but the default without
  `local_api` is still `/run/weft/weft.sock`, for scripts that use it and for systemd units made
  by hand that only allow `/run/weft`; so are the server's (`/run/weft/server.sock` and
  `/run/weft/server-lighthouse.sock`). The defaults would be `/run/peerlark/peerlark.sock`,
  `server.sock` and `server-lighthouse.sock` there. Configurations that name a socket in
  `/run/weft` can stay as they are, but `peerlark status` and the others would find such a node
  only with `--network`, `--config` or `--local-api`.
- **The server's variables `WEFT_SERVER_...` and its directory `/var/lib/weft-server` go.** The
  variables are `PEERLARK_SERVER_...`, with the old ones for those that aren't set, and the
  directory is `/var/lib/peerlark-server`, unless the old one exists. Compose files would have to
  be changed (the volume mounted at the new path), or the server would start without its database.
  It should refuse to start then, rather than offer to set a new network up.

- **The desktop app's old names go.** `weft-desktop` and the unit `weft-service.service` are symlinks
  to `peerlark-desktop` and `peerlark-service.service`. Three things still have the old name
  itself, and would change: polkit's actions (`dev.nefario.weft.use`, `.manage` and
  `.administer`, which administrators' rules in `/etc/polkit-1/rules.d` would have to follow), the
  service's socket (`/run/weft-service/service.sock`, on Windows `\\.\pipe\weft-service`), and the
  sockets by which a second start finds the running app (`weft-window` and `weft-tray`). An app that
  still runs from before that update would have to be started again.
- **On Windows, `C:\ProgramData\weft` and `C:\ProgramData\weft-server` aren't used anymore**, as
  `/var/lib/weft` on Linux, and the default pipes `\\.\pipe\weft`, `weft-server` and
  `weft-server-lighthouse` get their new names (new networks have `\\.\pipe\peerlark-<name>`
  already).

- **Images are only published as `ghcr.io/justusjz/peerlark` and `peerlark-server`**, not as `weft`
  and `weft-server` anymore, and the client's doesn't look for `/etc/weft/config.toml`.
- **Invites start with `peerlark://`.** Clients take both since the rename, but servers and join pages
  still make `weft://` ones, because clients up to 0.3.3 know no others. Servers would switch, and
  clients keep taking `weft://` for the invites that are around.

## Files

- **Networks' configurations only in `/var/lib/peerlark/<name>`.** Today `peerlark run --network home`
  (and `peerlark@home`) also finds a configuration made by hand in `/etc/peerlark/home/config.toml`, as
  before networks had directories of their own. That lookup would go: a network's configuration
  is in its directory, next to its enrollment, and only there (`--config` still runs any file).
  Configurations in `/etc/peerlark` would need moving first (see "Networks" in
  [configuration.md](configuration.md)), and the packages would stop making `/etc/peerlark`.
