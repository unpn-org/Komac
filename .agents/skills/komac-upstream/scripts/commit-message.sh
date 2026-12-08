#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf 'Usage: %s <upstream-base> <upstream-tip>\n' "$0" >&2
    exit 2
fi

base=$(git rev-parse --verify --end-of-options "$1^{commit}")
tip=$(git rev-parse --verify --end-of-options "$2^{commit}")

if ! git merge-base --is-ancestor "$base" "$tip"; then
    printf '%s is outside the upstream history of %s.\n' "$1" "$2" >&2
    exit 1
fi

if [[ $base == "$tip" ]]; then
    exit 0
fi

printf '%s\n\n%s\n' 'Updated Upstream (komac)' 'komac Changes:'
git --no-pager log --topo-order --format='- %h: %s' "$base..$tip"
