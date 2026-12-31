#!/usr/bin/env bash
# Download the Go vulnerability database for offline use: sync-govulndb.sh <dir>
set -euo pipefail
dest=${1:?usage: sync-govulndb.sh <dir>}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 -o "$tmp/vulndb.zip" https://vuln.go.dev/vulndb.zip
mkdir -p "$dest"
unzip -oq "$tmp/vulndb.zip" -d "$dest"

# govulncheck reports "no vulnerabilities" against an empty database, so check it.
jq -e 'length > 0' "$dest/index/modules.json" >/dev/null
jq -e '.modified' "$dest/index/db.json" >/dev/null
chmod -R a+rX "$dest"
