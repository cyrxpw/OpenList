#!/usr/bin/env bash
set -euo pipefail

frontend_repo="${FRONTEND_REPO:-OpenListTeam/OpenList-Frontend}"
release_json="$(curl -fsSL -H "Accept: application/vnd.github.v3+json" "https://api.github.com/repos/${frontend_repo}/releases/tags/edge")"
mapfile -t dist_urls < <(printf '%s\n' "$release_json" | grep -oE 'https://[^"]+/openlist-frontend-dist-v[0-9][^"/]*\.tar\.gz')
if [ "${#dist_urls[@]}" -ne 1 ]; then
  echo "expected exactly 1 frontend dist tarball, got ${#dist_urls[@]}" >&2
  exit 1
fi

curl -fsSL "${dist_urls[0]}" -o dist.tar.gz
rm -rf public/dist
mkdir -p public/dist
tar -zxf dist.tar.gz -C public/dist
rm -f dist.tar.gz
test -f public/dist/index.html
printf '%s\n' '## Put dist of frontend here.' > public/dist/README.md

mkdir -p bin
CGO_ENABLED=0 go build -tags=jsoniter -o bin/openlist .
if [ -n "${VERCEL_OUTPUT_FILE:-}" ]; then
  cp bin/openlist "$VERCEL_OUTPUT_FILE"
fi
