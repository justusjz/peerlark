# The two keys that sign releases, for the scripts that source this (in the
# container of signing-tools.sh). From the environment, without passphrases,
# as gpg's --export-secret-subkeys and `sq key subkey export` write them (the
# primary keys stay offline):
#
#   PACKAGES_RSA_KEY   RSA-4096
#   PACKAGES_PQC_KEY   ML-DSA-87 + Ed448, valid only if both are
#
# The public keys are docs/keys/peerlark-{rsa,pqc}.asc, which peerlark.dev
# has too. Whatever is signed is checked with those: a key that isn't the one
# users have fails here. (KEYS_DIR is only set by the test.)
# shellcheck shell=bash
keys="${KEYS_DIR:-docs/keys}"
for name in PACKAGES_RSA_KEY PACKAGES_PQC_KEY; do
    if [ -z "${!name:-}" ]; then
        echo "the secret $name is missing (see release.yml)" >&2
        exit 1
    fi
done
for name in rsa pqc; do
    if [ ! -f "$keys/peerlark-$name.asc" ]; then
        echo "$keys/peerlark-$name.asc is missing (see release.yml)" >&2
        exit 1
    fi
done
export GNUPGHOME="$HOME/gnupg" SEQUOIA_HOME="$HOME/sequoia"
mkdir -m 700 "$GNUPGHOME" "$SEQUOIA_HOME"
printf '%s\n' "$PACKAGES_RSA_KEY" | gpg --batch --quiet --import
printf '%s\n' "$PACKAGES_PQC_KEY" > "$HOME/pqc"
sq --batch key import "$HOME/pqc" >/dev/null 2>&1 || { echo "sq can't import PACKAGES_PQC_KEY" >&2; exit 1; }
rm "$HOME/pqc"
unset PACKAGES_RSA_KEY PACKAGES_PQC_KEY
gpg --batch --dearmor < "$keys/peerlark-rsa.asc" > "$HOME/rsa.gpg"
# the primary keys' fingerprints
rsa_key=$(gpg --batch --with-colons --show-keys "$keys/peerlark-rsa.asc" | awk -F: '$1 == "fpr" && !n++ { print $10 }')
pqc_key=$(sq --batch inspect "$keys/peerlark-pqc.asc" 2>/dev/null | awk '$1 == "Fingerprint:" && !n++ { print $2 }')

# sign_rsa <file> <signature>
sign_rsa() {
    gpg --batch --yes --local-user "$rsa_key" --digest-algo SHA512 --armor --detach-sign --output "$2" "$1"
    gpgv --quiet --keyring "$HOME/rsa.gpg" "$2" "$1"
}
# clearsign_rsa <file> <signed file>
clearsign_rsa() {
    gpg --batch --yes --local-user "$rsa_key" --digest-algo SHA512 --clearsign --output "$2" "$1"
    gpgv --quiet --keyring "$HOME/rsa.gpg" "$2"
}
# sign_pqc <file> <signature>
sign_pqc() {
    rm -f "$2"
    sq --batch sign --signer "$pqc_key" --signature-file "$2" "$1"
    sq --batch verify --signer-file "$keys/peerlark-pqc.asc" --signature-file "$2" "$1"
}
