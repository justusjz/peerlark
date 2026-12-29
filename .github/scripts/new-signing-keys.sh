#!/bin/bash
# Make the two keys that sign releases (see signing-keys.sh), into a new
# directory:
#
#   signing-tools.sh .github/scripts/new-signing-keys.sh <directory>
#
#   public/peerlark-{rsa,pqc}.asc   to be committed as docs/keys/
#   PACKAGES_RSA_KEY                the secrets of the same names, in the
#   PACKAGES_PQC_KEY                environment "packages": only the subkeys
#   offline/{rsa,pqc}.asc           the whole keys, to make new subkeys with:
#                                   to be kept offline, and nowhere else
#
# None has a passphrase: whoever has the files has the keys.
set -euo pipefail
umask 077
mkdir "$1"
cd "$1"
mkdir public offline
export GNUPGHOME="$HOME/gnupg" SEQUOIA_HOME="$HOME/sequoia"
mkdir "$GNUPGHOME" "$SEQUOIA_HOME"
name="Peerlark releases"

gpg --batch --quiet --passphrase '' --quick-generate-key "$name" rsa4096 cert never
key=$(gpg --batch --with-colons --list-keys | awk -F: '$1 == "fpr" && !n++ { print $10 }')
gpg --batch --quiet --passphrase '' --quick-add-key "$key" rsa4096 sign never
gpg --batch --armor --export "$key" > public/peerlark-rsa.asc
gpg --batch --armor --export-secret-keys "$key" > offline/rsa.asc
gpg --batch --armor --export-secret-subkeys "$key" > PACKAGES_RSA_KEY

sq --batch key generate --own-key --name "$name" --without-password \
    --profile rfc9580 --cipher-suite mldsa87-ed448 --expiration never \
    --can-sign --cannot-authenticate --cannot-encrypt --rev-cert offline/pqc-revocation.asc 2>"$HOME/log" \
    || { cat "$HOME/log" >&2; exit 1; }
key=$(sq --batch key list 2>/dev/null | grep -oE '[0-9A-F]{64}' | head -1 || true)
sq --batch cert export --cert "$key" > public/peerlark-pqc.asc
subkey=$(sq --batch inspect public/peerlark-pqc.asc 2>/dev/null | awk '$1 == "Subkey:" { print $2 }')
sq --batch key export --cert "$key" > offline/pqc.asc
sq --batch key subkey export --cert "$key" --key "$subkey" > PACKAGES_PQC_KEY
chmod 755 public
chmod 644 public/*
