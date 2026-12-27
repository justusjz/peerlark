#!/bin/sh
# After the .deb or .rpm is removed (see nfpm.yaml): let systemd see that
# its units are gone.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
