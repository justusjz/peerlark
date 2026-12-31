#!/bin/bash
# Download a file of a published release (0.3.5 or newer), and check it as the
# README says: SHA512SUMS by its post-quantum signature and its provenance
# (the release workflow made it, for this tag), and the file by SHA512SUMS.
#
#   fetch-release-file.sh <tag> <file> <directory>
#
# From the repository's root. Needs docker (see signing-tools.sh), and gh with
# GH_TOKEN and GH_REPO.
set -euo pipefail
tag="$1"
file="$2"
dir="$3"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$tag" --dir "$work" --pattern SHA512SUMS --pattern SHA512SUMS.pqc.asc --pattern "$file"
"$(dirname "$0")/signing-tools.sh" sq --batch verify --signer-file docs/keys/peerlark-pqc.asc \
    --signature-file "$work/SHA512SUMS.pqc.asc" "$work/SHA512SUMS"
gh attestation verify "$work/SHA512SUMS" --repo "$GH_REPO" \
    --signer-workflow "$GH_REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag"
# exactly this file's line: sha512sum -c takes a list without it for good
awk -v file="$file" '$2 == file' "$work/SHA512SUMS" > "$work/sum"
if [ "$(wc -l < "$work/sum")" != 1 ]; then
    echo "$file isn't in the SHA512SUMS of $tag" >&2
    exit 1
fi
(cd "$work" && sha512sum -c --strict sum)
mkdir -p "$dir"
mv "$work/$file" "$dir/"
