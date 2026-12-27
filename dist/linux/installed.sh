#!/bin/sh
# After the .deb or .rpm installs or upgrades (see nfpm.yaml): let systemd
# see the units. Nodes that are running keep running the old binary until
# they are restarted (systemctl restart peerlark@<network>): an upgrade
# doesn't interrupt them.
#
# peerlark@.service was called weft@.service, which is another name of it now
# (a symlink): a running weft@home goes on as peerlark@home, with what
# `systemctl edit weft@home` made. Only the links of `systemctl enable` have
# to follow: systemd would still start the network with the computer, but say
# that it's disabled, and not disable it.
etc=/etc/systemd/system
# with a weft@.service of the administrator's own, that's still a unit of its
# own
if [ ! -e "$etc/weft@.service" ] && [ ! -L "$etc/weft@.service" ]; then
    for old in "$etc"/*.wants/weft@*.service "$etc"/*.requires/weft@*.service; do
        [ -L "$old" ] || continue
        new=${old%/*}/peerlark@${old##*/weft@}
        [ -L "$new" ] || ln -s /usr/lib/systemd/system/peerlark@.service "$new" || continue
        rm -f "$old"
    done
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
