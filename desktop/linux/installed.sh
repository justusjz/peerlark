#!/bin/sh
# After the desktop app's package installs or upgrades: the service has to
# run for the app to work. The networks' nodes are units of their own (peerlark@...):
# a restart of the service doesn't interrupt them.
#
# The service was called weft-service, which is another name of it now (a
# symlink). As for the networks (see dist/linux/installed.sh), only the link
# of `systemctl enable` has to follow.
etc=/etc/systemd/system
unit=peerlark-service.service
if [ -e "$etc/weft-service.service" ]; then
    # the administrator's own, which is still a unit of its own
    unit=weft-service.service
else
    rm -f "$etc/multi-user.target.wants/weft-service.service"
fi
# The icon's autostart from before the rename: dpkg leaves configuration
# files behind. One that was changed stays.
old=/etc/xdg/autostart/dev.nefario.weft.tray.desktop
unchanged=86ad2bd01be7aed39bbf3d7b626687da634e46e110d04641ecee8526192c40bd
if [ -f "$old" ] && [ "$(sha256sum <"$old")" = "$unchanged  -" ]; then
    rm -f "$old"
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable "$unit" || true
    systemctl restart "$unit" || true
fi
