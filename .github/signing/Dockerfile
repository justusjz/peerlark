# What signs releases (see signing-tools.sh): Fedora, since its GnuPG, rpm and
# Sequoia (sq) can do both signatures, RSA's and the post-quantum hybrid's.
FROM docker.io/library/fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
RUN dnf -y -q install createrepo_c dpkg-dev gnupg2 rpm-sign sequoia-sq && dnf clean all
