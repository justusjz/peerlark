#!/bin/bash
# Run a command in the container that has the tools for signing and for
# checking signatures (.github/signing/Dockerfile), which is built first if
# it isn't there. Without a network, and with this directory and the one for
# temporary files as they are here; the home directory, where the keys go, is
# in memory. From the repository's root:
#
#   signing-tools.sh <command> [argument...]
#
# The keys and the URLs in the environment are passed on. Needs docker.
set -euo pipefail
image=peerlark-signing
if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build --quiet --network host -t "$image" .github/signing >&2
fi
tmp="${TMPDIR:-/tmp}"
exec docker run --rm --network none --user "$(id -u):$(id -g)" \
    --tmpfs /home/signing:mode=1777 -e HOME=/home/signing -e TMPDIR="$tmp" \
    -e PACKAGES_RSA_KEY -e PACKAGES_PQC_KEY -e KEYS_DIR -e PAGES_URL -e RELEASES_URL \
    -v "$PWD:$PWD" -v "$tmp:$tmp" -w "$PWD" "$image" "$@"
