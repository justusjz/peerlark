#!/bin/sh
# Install the desktop app from a build, without a package (as root; or into
# a directory for a package):
#
#   cargo build --release
#   cargo build --release --manifest-path desktop/Cargo.toml
#   sudo desktop/linux/install.sh [--no-peerlark] [<directory>]
#
# --no-peerlark: peerlark itself comes from its own package. Networks that are
# connected keep running the peerlark they started with.
set -eu
cd "$(dirname "$0")/../.."
peerlark=1
[ "${1:-}" != --no-peerlark ] || { peerlark=; shift; }
dir=${1:-}
[ -n "$dir" ] || [ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
if [ -n "$peerlark" ]; then
  install -Dm755 target/release/peerlark "$dir/usr/bin/peerlark"
  ln -sf peerlark "$dir/usr/bin/weft"
  install -Dm644 dist/systemd/peerlark@.service -t "$dir/usr/lib/systemd/system/"
  ln -sf peerlark@.service "$dir/usr/lib/systemd/system/weft@.service"
  install -dm700 "$dir/etc/peerlark" "$dir/var/lib/peerlark"
fi
install -Dm755 desktop/target/release/peerlark-desktop "$dir/usr/bin/peerlark-desktop"
install -Dm644 dist/systemd/peerlark-service.service -t "$dir/usr/lib/systemd/system/"
# the names from before the rename
ln -sf peerlark-desktop "$dir/usr/bin/weft-desktop"
ln -sf peerlark-service.service "$dir/usr/lib/systemd/system/weft-service.service"
install -Dm644 dist/linux/dev.nefario.weft.policy -t "$dir/usr/share/polkit-1/actions/"
install -Dm644 desktop/linux/dev.peerlark.Peerlark.desktop -t "$dir/usr/share/applications/"
install -Dm644 desktop/linux/dev.peerlark.Peerlark.tray.desktop -t "$dir/etc/xdg/autostart/"
install -Dm644 desktop/linux/dev.peerlark.Peerlark.svg -t "$dir/usr/share/icons/hicolor/scalable/apps/"
if [ -z "$dir" ]; then
  # an installation from before the rename
  rm -f /usr/share/applications/dev.nefario.weft.desktop \
    /usr/share/icons/hicolor/scalable/apps/dev.nefario.weft.svg
  [ -z "$peerlark" ] || dist/linux/installed.sh
  desktop/linux/installed.sh
  # so that links and the icon work without logging in again
  ! command -v update-desktop-database >/dev/null || update-desktop-database -q || true
  ! command -v gtk-update-icon-cache >/dev/null ||
    gtk-update-icon-cache -qtf /usr/share/icons/hicolor || true
  echo "Installed. Start it with peerlark-desktop, or from the menu."
fi
