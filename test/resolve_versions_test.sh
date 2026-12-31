#!/usr/bin/env bash
# Tests scripts/resolve-versions.sh against canned upstream responses (FR-VER-01, FR-VER-03).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

cat >"$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
url=${!#}
rel() { printf '{"tag_name":"%s","published_at":"%s","prerelease":%s,"draft":false}' "$1" "$2" "${3:-false}"; }
case $url in
  *aquasecurity/trivy/releases*)
    # 9.9.9 is too new, 0.70.0-rc is a prerelease, 0.69.6 is denylisted.
    echo "[$(rel v9.9.9 2026-12-30T00:00:00Z),$(rel v0.70.0 2026-12-01T00:00:00Z true),$(rel v0.69.6 2026-11-01T00:00:00Z),$(rel v0.69.3 2026-10-01T00:00:00Z)]" ;;
  *anchore/grype/releases*)
    # A newer publish date on an old branch must not win over a higher version.
    echo "[$(rel v0.8.9 2026-12-20T00:00:00Z),$(rel v0.10.0 2026-12-01T00:00:00Z),$(rel v0.9.0 2026-11-01T00:00:00Z)]" ;;
  *anchore/syft/releases*)    echo "[$(rel v1.0.0 2026-12-28T00:00:00Z)]" ;;
  *osv-scanner/releases*)     echo "[$(rel v2.0.0 2026-12-01T00:00:00Z)]" ;;
  *gitleaks/releases*)        echo "[$(rel v8.0.0 2026-12-01T00:00:00Z)]" ;;
  */golang.org/x/vuln/@v/list) printf 'v1.2.0\nv1.10.0\nv1.11.0\nv1.12.0-rc.1\n' ;;
  */@v/v1.11.0.info)          echo '{"Version":"v1.11.0","Time":"2026-12-30T00:00:00Z"}' ;;
  */@v/v1.10.0.info)          echo '{"Version":"v1.10.0","Time":"2026-12-01T00:00:00Z"}' ;;
  *go.dev/dl/*)               echo '[{"version":"go1.30rc1","stable":false},{"version":"go1.27.1","stable":true},{"version":"go1.27.0","stable":true}]' ;;
  */golang/go/commits/go1.27.1) echo '{"commit":{"committer":{"date":"2026-12-30T00:00:00Z"}}}' ;;
  */golang/go/commits/go1.27.0) echo '{"commit":{"committer":{"date":"2026-12-01T00:00:00Z"}}}' ;;
  *alpinelinux.org/releases.json)
    echo '{"release_branches":[{"rel_branch":"edge","releases":[]},{"rel_branch":"v3.25","releases":[{"version":"3.25.1","date":"2026-12-30"},{"version":"3.25.0","date":"2026-12-03"}]},{"rel_branch":"v3.24","releases":[{"version":"3.24.9","date":"2026-12-10"}]}]}' ;;
  *) echo "unexpected url: $url" >&2; exit 22 ;;
esac
STUB

cat >"$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "sha256:$(printf '%s' "$4" | sha256sum | cut -c1-64)"
STUB
chmod +x "$tmp/bin/curl" "$tmp/bin/docker"

fail=0
check() { if grep -qxE -- "$1" "$tmp/out"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

PATH="$tmp/bin:$PATH" NOW=2026-12-31T00:00:00Z "$here/../scripts/resolve-versions.sh" >"$tmp/out" || { echo "FAIL resolver exited non-zero"; exit 1; }

check 'TRIVY_VERSION=0\.69\.3'
check 'GRYPE_VERSION=0\.10\.0'
check 'SYFT_VERSION=1\.0\.0'
check 'OSV_VERSION=2\.0\.0'
check 'GITLEAKS_VERSION=8\.0\.0'
check 'GOVULNCHECK_VERSION=1\.10\.0'
check 'GO_VERSION=1\.27\.0'
check 'ALPINE_VERSION=3\.25\.0'
check 'TRIVY_IMAGE=aquasec/trivy:0\.69\.3@sha256:[0-9a-f]{64}'
check 'GRYPE_IMAGE=anchore/grype:v0\.10\.0@sha256:[0-9a-f]{64}'
check 'SYFT_IMAGE=anchore/syft:v1\.0\.0@sha256:[0-9a-f]{64}'
check 'GITLEAKS_IMAGE=zricethezav/gitleaks:v8\.0\.0@sha256:[0-9a-f]{64}'
check 'GO_IMAGE=golang:1\.27\.0-alpine@sha256:[0-9a-f]{64}'
check 'ALPINE_IMAGE=alpine:3\.25\.0@sha256:[0-9a-f]{64}'

# Fallback must not reuse a version that was denylisted after it was published (FR-VER-03).
printf 'TRIVY_VERSION=0.69.3\nGRYPE_VERSION=0.10.0\n' >"$tmp/clean.env"
printf 'TRIVY_VERSION=0.69.5\n' >"$tmp/bad.env"
if "$here/../scripts/resolve-versions.sh" --check "$tmp/clean.env" >/dev/null 2>&1; then
  echo "ok   --check accepts clean versions"
else
  echo "FAIL --check rejected clean versions"; fail=1
fi
"$here/../scripts/resolve-versions.sh" --check "$tmp/bad.env" >/dev/null 2>&1
if [[ $? == 1 ]]; then echo "ok   --check rejects denylisted version"; else echo "FAIL --check on denylisted version"; fail=1; fi

# A source with no eligible version must fail the run, not emit an empty value.
if PATH="$tmp/bin:$PATH" NOW=2025-01-01T00:00:00Z "$here/../scripts/resolve-versions.sh" >/dev/null 2>&1; then
  echo "FAIL resolver succeeded with no eligible version"; fail=1
else
  echo "ok   fails when nothing is eligible"
fi
exit $fail
