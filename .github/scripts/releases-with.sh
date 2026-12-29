#!/bin/bash
# The tags of the published releases that have a file, the last published
# first; not of pre-releases, which bad releases are made too (see
# release.yml). "@" in the file's name stands for the version:
#
#   releases-with.sh peerlark-@-repository.tar.gz
#
# Needs gh, with GH_TOKEN and GH_REPO.
set -euo pipefail
FILE="$1" gh api --paginate "repos/$GH_REPO/releases?per_page=100" --jq '
    .[] | select((.draft or .prerelease) | not)
    | (.tag_name | ltrimstr("v")) as $version
    | select(any(.assets[]; .name == (env.FILE | sub("@"; $version))))
    | "\(.published_at) \(.tag_name)"' | sort -r | cut -d' ' -f2
