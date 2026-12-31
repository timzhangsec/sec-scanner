#!/usr/bin/env bash
# Rewrite the version table in the README (section 5.6): update-readme.sh versions.env metadata.json README.md
set -euo pipefail
versions=${1:?} metadata=${2:?} readme=${3:?}
grep -q '<!-- VERSION_TABLE_START -->' "$readme" && grep -q '<!-- VERSION_TABLE_END -->' "$readme" ||
  { echo "update-readme: markers missing in $readme" >&2; exit 1; }

table=$(mktemp)
trap 'rm -f "$table"' EXIT
# shellcheck disable=SC1090
. "$versions"
row() { # name version [image-ref]
  local digest=-
  [[ -n ${3:-} ]] && digest="\`${3##*@}\`"
  echo "| $1 | $2 | $digest |"
}
{
  echo "| Component | Version | Source image digest |"
  echo "|---|---|---|"
  row Trivy "$TRIVY_VERSION" "$TRIVY_IMAGE"
  row Grype "$GRYPE_VERSION" "$GRYPE_IMAGE"
  row Syft "$SYFT_VERSION" "$SYFT_IMAGE"
  row OSV-Scanner "$OSV_VERSION"
  row Gitleaks "$GITLEAKS_VERSION" "$GITLEAKS_IMAGE"
  row govulncheck "$GOVULNCHECK_VERSION"
  row Go "$GO_VERSION" "$GO_IMAGE"
  row Alpine "$ALPINE_VERSION" "$ALPINE_IMAGE"
  echo
  echo "| Database | Built or downloaded (UTC) |"
  echo "|---|---|"
  jq -r 'to_entries[] | "| \(.key) | \(.value) |"' "$metadata"
} >"$table"

awk -v table="$table" '
  /<!-- VERSION_TABLE_START -->/ { print; while ((getline line < table) > 0) print line; skip = 1 }
  /<!-- VERSION_TABLE_END -->/ { skip = 0 }
  !skip' "$readme" >"$readme.tmp"
mv "$readme.tmp" "$readme"
