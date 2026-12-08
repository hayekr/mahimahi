#!/usr/bin/env bash

# Build mahimahi-qldl and publish it as a GitHub release of the current commit

set -euo pipefail
cd "$(dirname "$0")/.."

docker/build.sh

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
docker save mahimahi-qldl | gzip > "$tmp/mahimahi-qldl.tar.gz"

git fetch -q --tags origin
day="$(date +%Y%m%d)"
tag="$day.$(( $(git tag -l "$day.*" | wc -l) + 1 ))"
prev="$(git describe --tags --abbrev=0 HEAD^ 2>/dev/null || echo f1346c3)"

gh release create "$tag" "$tmp/mahimahi-qldl.tar.gz" --repo "$(git remote get-url origin)" \
    --target "$(git rev-parse HEAD)" --title mahimahi \
    --notes "$(printf '## Changes for QLDL:\n\n%s\n\nThis list of changes was auto generated.' \
        "$(git log --format='* %H %s' "$prev..HEAD")")"
