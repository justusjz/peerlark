#!/bin/bash
# Sign .rpm files, each with both keys (see signing-keys.sh): RSA for every
# rpm there is, and the post-quantum hybrid, which RHEL 10's and Fedora's
# check too, and older ones ignore. .debs have no signatures: apt checks the
# index's.
#
#   signing-tools.sh .github/scripts/sign-packages.sh <file.rpm>...
set -euo pipefail
. "$(dirname "$0")/signing-keys.sh"
rpmkeys --dbpath "$HOME/rpmdb" --import "$keys/peerlark-rsa.asc" "$keys/peerlark-pqc.asc"
# check <algorithm> <file.rpm>...
check() {
    local algorithm="$1" rpm signatures
    shift
    for rpm in "$@"; do
        signatures=$(rpmkeys --dbpath "$HOME/rpmdb" --checksig --verbose "$rpm")
        printf '%s\n' "$signatures"
        if ! printf '%s\n' "$signatures" | grep -F " $algorithm " | grep -q ': OK$'; then
            echo "$rpm: no valid signature with $algorithm" >&2
            exit 1
        fi
    done
}
# --resign: without the signatures of an earlier run
rpmsign --define '_openpgp_sign gpg' --define '_gpg_digest_algo sha512' --key-id="$rsa_key" --resign "$@"
check RSA/SHA512 "$@"
rpmsign --define '_openpgp_sign sq' --key-id="$pqc_key" --rpmv6 --addsign "$@"
check ML-DSA-87+Ed448/SHA512 "$@"
# with both, an rpm that knows the hybrid's only checks that; RSA's is still
# where older ones look
for rpm in "$@"; do
    case "$(rpm --dbpath "$HOME/rpmdb" --query --package --queryformat '%{RSAHEADER:pgpsig}' "$rpm")" in
        RSA/SHA512,*) ;;
        *) echo "$rpm: RSA's signature is gone" >&2; exit 1 ;;
    esac
done
