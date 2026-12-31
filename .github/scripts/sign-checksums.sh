#!/bin/bash
# Sign a release's SHA512SUMS with both keys (see signing-keys.sh), into a
# file each: SHA512SUMS.asc, which gpg can check, and SHA512SUMS.pqc.asc, the
# post-quantum hybrid, which sq can.
#
#   signing-tools.sh .github/scripts/sign-checksums.sh <SHA512SUMS>
set -euo pipefail
. "$(dirname "$0")/signing-keys.sh"
sign_rsa "$1" "$1.asc"
sign_pqc "$1" "$1.pqc.asc"
