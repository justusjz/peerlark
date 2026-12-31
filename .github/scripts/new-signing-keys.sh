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
# None has a passphrase: whoever has the files has the keys. Once the
# secrets are set and offline/ is backed up, delete the directory.
#
# If a secret is lost, offline/ still has it: the signing subkeys are in the
# whole keys, too.
#
# To replace a key (it leaked, or its algorithm is too weak), those who
# installed Peerlark need the new public key first: apt and dnf only trust
# the ones they have. So:
#
#   1. publish a release that's still signed with the old key, and whose
#      packages install the new public key where the README's instructions
#      put the old one (they don't touch these files so far)
#   2. replace the secrets and docs/keys, and release again
#
# Who skips the first of them has to get the key again by hand, as in the
# README. If the old key leaked, revoke it as well (offline/ has the hybrid's
# revocation), and say so in the release notes: whoever has it can sign an
# index for everyone who still trusts it. fetch-release-file.sh checks older
# releases' files with docs/keys: after a change of the hybrid key, it needs
# the old public key for those.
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
    --can-sign --cannot-authenticate --cannot-encrypt 2>"$HOME/log" \
    || { cat "$HOME/log" >&2; exit 1; }
key=$(sq --batch key list 2>/dev/null | grep -oE '[0-9A-F]{64}' | head -1 || true)
sq --batch cert export --cert "$key" > public/peerlark-pqc.asc
subkey=$(sq --batch inspect public/peerlark-pqc.asc 2>/dev/null | awk '$1 == "Subkey:" { print $2 }')
sq --batch key export --cert "$key" > offline/pqc.asc
# (--rev-cert only counts with --output, not for a key in the key store)
cp "$SEQUOIA_HOME/data/revocation-certificates/$key-revocation.pgp" offline/pqc-revocation.asc
sq --batch key subkey export --cert "$key" --key "$subkey" > PACKAGES_PQC_KEY
chmod 755 public
chmod 644 public/*
