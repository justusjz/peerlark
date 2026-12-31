# The Desktop App

`peerlark-desktop` is a window and an icon in the panel for the networks of a computer with Linux, macOS,
Windows or FreeBSD: join a network with an invite, connect and disconnect it, see its devices, and
decide which of its routes, names and segments to use and what gets through the firewall. It does the
same as the Android app.

![The window: the networks on the left, one of them with its offers, addresses and devices on the right](assets/desktop.png)

The app has no rights of its own. It asks a small service, `peerlark service run`, which runs as root (on
Windows as SYSTEM) and decides what the user may do.

The networks are the ones of the command line: `peerlark enroll` and the app see each other's, in
`/var/lib/peerlark` (Windows: `C:\ProgramData\Peerlark`) and `/etc/peerlark`, or those from before the rename (see
"Networks" in [configuration.md](configuration.md)).

## Installing It

**Linux (beta):** the package `peerlark-desktop`, for x86-64, is in Peerlark's repositories for apt and
dnf. It runs on Ubuntu 22.04, Debian 12, and newer ones, and on Fedora. Add the repository (see
"Installing" in the [README](https://github.com/justusjz/peerlark#installing)), then:

```sh
sudo apt install peerlark-desktop
sudo dnf install peerlark-desktop
```

That installs `peerlark` too, which it needs in the same version or a newer one. Or download both from a
[release](https://github.com/justusjz/peerlark/releases):

```sh
sudo apt install ./peerlark_1.2.3-1_amd64.deb ./peerlark-desktop_1.2.3-1_amd64.deb
sudo dnf install ./peerlark-1.2.3-1.x86_64.rpm ./peerlark-desktop-1.2.3-1.x86_64.rpm
```

From the source, on any distribution with systemd:

```sh
cargo build --release
cargo build --release --manifest-path desktop/Cargo.toml
sudo desktop/linux/install.sh
```

The window opens with X11 and Wayland and needs OpenGL. The icon in the panel is a StatusNotifierItem:
KDE, Xfce, Cinnamon and others show it, GNOME with the extension "AppIndicator and KStatusNotifierItem
Support" (Ubuntu has it already). Without one, there are still the window and the notifications. The
icon starts with the session, from `/etc/xdg/autostart/dev.peerlark.Peerlark.tray.desktop`; turn it off in
the desktop's settings, or for one user with a file of that name in `~/.config/autostart` that contains
`Hidden=true`.

**Windows (beta):** each release has an installer for x86-64,
`peerlark-desktop-1.2.3-windows-x86_64.msi`. It puts the app and `peerlark.exe` into
`C:\Program Files\Peerlark`, installs the service, and opens the app. It isn't signed, so Windows warns
about it: "More info", then "Run anyway". The icon starts with every user's session; turn it off in the
Task Manager, under "Startup apps". A newer installer upgrades it (and closes the app), and uninstalling
it in the settings keeps the networks, in `C:\ProgramData\Peerlark`. For many computers:
`msiexec /i peerlark-desktop-1.2.3-windows-x86_64.msi /qn`, as an administrator.

**macOS (beta):** each release has an installer for macOS 12 and newer, `peerlark-desktop-1.2.3-macos.pkg`.
It puts the app into `/Applications` and `peerlark` into `/Library/Application Support/Peerlark`, and
starts the service. It isn't signed or notarized, so macOS doesn't open it when it was downloaded with a
browser, until this is run:

```sh
xattr -d com.apple.quarantine peerlark-desktop-1.2.3-macos.pkg
```

It's for Intel and Apple silicon, but is only tested on Intel so far: tell us if it doesn't work.

To check that an installer is the one the release workflow built, see "Installing" in the
[README](https://github.com/justusjz/peerlark#installing). They are built by `desktop/windows/package.sh`
(on Linux) and `desktop/macos/package.sh`. The service must be in a place only administrators can write
to, and refuses to be installed elsewhere.

**FreeBSD:** build it as on Linux (without `install.sh`), and run `peerlark service run` as root.

Links with invites (`weft://…` or `peerlark://…`) open the app on Linux and Windows. On macOS, paste the invite.
If the window is open already, the link goes to it, over a socket (Windows: a named pipe) that only
the same user can open. If a dialog is open there, the invite waits until it's closed (only the last
one, if several come). An invite that comes this way can be accepted a second after it shows up, so
that a click meant for something else doesn't accept it.

Other users of the computer can read a program's arguments. So on Linux, macOS and FreeBSD, when
`peerlark-desktop <invite>` is the first to run, it starts the window as another process, hands it
the invite through a pipe, and ends. `peerlark-desktop --invite-stdin` reads the invite from
standard input. Nothing may follow an invite on the command line.

### Updating from Weft

Weft was renamed to Peerlark, and an update from it keeps the networks and who may manage them.
`weft-desktop` and the unit `weft-service` are other names of `peerlark-desktop` and
`peerlark-service` on Linux. To the desktop, it's a new app, though: pin it again if it was pinned,
turn its icon's autostart off again if it was off, and choose it again for links with invites if the
desktop asks. On Windows and macOS, the installers remove the old app.

## Who May Do What

| | Use | Manage | Administer |
|---|---|---|---|
| | see the networks and their devices, connect and disconnect, sign in again, read the log | join and leave, rename, routes, names and segments, firewall rules | import a configuration |
| root, programs run as administrator | yes | yes | yes |
| users allowed with `peerlark service allow` | yes | yes | Linux: with an administrator's password |
| who is logged in at the computer | yes | Linux: with an administrator's password | Linux: with an administrator's password |
| everyone else (e.g. over SSH) | Linux: with an administrator's password | Linux: with an administrator's password | Linux: with an administrator's password |

So whoever sits at the computer can turn a network on and off, as with Wi-Fi, but which networks there
are, and what they may do, is an administrator's decision. For a computer that only you use:

```sh
sudo peerlark service allow          # you: whoever ran sudo
sudo peerlark service allow alice    # or someone else
sudo peerlark service users          # who may
sudo peerlark service deny alice
```

Such a user can join a network whose routes take over the computer's traffic, or open its ports: only
allow those you'd trust with that. They still can't read a network's key, or import a configuration
(which can name any file on the computer).

On Linux, polkit decides about everyone else, with the actions `dev.nefario.weft.use`,
`dev.nefario.weft.manage` and `dev.nefario.weft.administer` (still with the names from before Weft
was renamed to Peerlark, so that existing rules keep working); an administrator's password counts for a
few minutes, except for importing. Rules in `/etc/polkit-1/rules.d` change that, e.g. to let the group `vpn` manage networks:

```js
polkit.addRule(function(action, subject) {
  if (action.id == "dev.nefario.weft.manage" && subject.isInGroup("vpn")) return polkit.Result.YES;
});
```

On macOS and Windows, "Unlock" in the app asks for an administrator once, and allows the user from then
on (`peerlark service allow`). On FreeBSD, and on Linux without polkit, only root and allowed users may use
the app.

## What the Service Does

The connected networks run in one node, with a TUN device for each network and one DNS resolver, so that the names of all of
them resolve (see "Several Networks" in [configuration.md](configuration.md)). Connecting or disconnecting
one leaves the others alone, except that rarely, the node has to start again for a new one (e.g. the
first whose lighthouse has a host name), which interrupts them for a moment. If two networks have the
same DNS zone, the one connected first has it; turning it on for the other one moves it there.

A network gets a node of its own instead if it can't be in one with those already connected:

- Its CA, or theirs, isn't restricted to addresses of its own (`peerlark ca --networks`), or they have
  addresses in common.
- Its configuration has settings for a whole node, such as `listen` or `mtu` (all but `[[routes]]`,
  `resolver`, `lock_memory` and `sandbox` if they're the same for all, and what an entry in `[[networks]]` can have).

It works as well, but only one node on a computer can have the DNS resolver.

With systemd, the node for all networks is the unit `peerlark@networks.together`, and one for a single
network `peerlark@<name>`, as on the command line. Connecting enables and starts it, so the networks
are connected again when the computer starts, before anyone logs in; disconnecting (the last one) stops and
disables it. They don't depend on the service, and stay connected while it restarts or after the app is
removed. A network that runs as `peerlark@<name>` already, started on the command line or with an older
version of the app, stays that way until it's disconnected and connected again. Which networks are
together is in `/var/lib/peerlark/networks.together/config.toml`, which the service writes; on the command line,
`--network <name>` finds them there, too.

Elsewhere, the nodes are processes of the service's, started again five seconds after they
fail, and when the service starts.

It listens on `/run/weft-service/service.sock` (macOS and FreeBSD: `/var/run/…`), or the named pipe
`\\.\pipe\weft-service`, where every user of the computer can connect; who they are comes from the
operating system. Requests and answers are lines of JSON (see `src/service/api.rs`). It keeps its own
settings (the allowed users, names of networks) in `/var/lib/peerlark/*.json`.

## Trying It

`peerlark-desktop --demo` shows the app with a few networks that only exist in it. The tests in
`desktop/src/app_tests.rs` use the same, and draw screenshots with `WEFT_SCREENSHOTS=<directory>`.
`scripts/e2e/service.sh` and `scripts/e2e/service_system.py` test the service with real networks.
