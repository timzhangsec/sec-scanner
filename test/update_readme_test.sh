#!/usr/bin/env bash
# Tests scripts/update-readme.sh (section 5.6, FR-VER-02).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/versions.env" <<'EOF'
TRIVY_VERSION=1.0.0
GRYPE_VERSION=2.0.0
SYFT_VERSION=3.0.0
OSV_VERSION=4.0.0
GITLEAKS_VERSION=5.0.0
GOVULNCHECK_VERSION=6.0.0
GO_VERSION=7.0.0
ALPINE_VERSION=8.0.0
TRIVY_IMAGE=aquasec/trivy:1.0.0@sha256:aaa
GRYPE_IMAGE=anchore/grype:v2.0.0@sha256:bbb
SYFT_IMAGE=anchore/syft:v3.0.0@sha256:ccc
GITLEAKS_IMAGE=zricethezav/gitleaks:v5.0.0@sha256:ddd
GO_IMAGE=golang:7.0.0-alpine@sha256:eee
ALPINE_IMAGE=alpine:8.0.0@sha256:fff
EOF
echo '{"trivy":"2026-12-31T00:00:00Z"}' >"$tmp/metadata.json"
printf 'before\n<!-- VERSION_TABLE_START -->\nold\n<!-- VERSION_TABLE_END -->\nafter\n' >"$tmp/README.md"

fail=0
check() { if grep -qxF -- "$1" "$tmp/README.md"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
run() { "$here/../scripts/update-readme.sh" "$tmp/versions.env" "$tmp/metadata.json" "$tmp/README.md"; }

run || { echo "FAIL update-readme exited non-zero"; exit 1; }
cp "$tmp/README.md" "$tmp/first"
run
cmp -s "$tmp/first" "$tmp/README.md" && echo "ok   idempotent" || { echo "FAIL not idempotent"; fail=1; }

check '| Trivy | 1.0.0 | `sha256:aaa` |'
check '| OSV-Scanner | 4.0.0 | - |'
check '| Alpine | 8.0.0 | `sha256:fff` |'
check '| trivy | 2026-12-31T00:00:00Z |'
check 'before'
check 'after'
grep -qx old "$tmp/README.md" && { echo "FAIL old table kept"; fail=1; }

printf 'no markers\n' >"$tmp/README.md"
if run 2>/dev/null; then echo "FAIL accepted README without markers"; fail=1; else echo "ok   requires markers"; fi
exit $fail
