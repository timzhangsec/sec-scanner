#!/usr/bin/env bash
# Print versions.env: the newest stable version of every tool and base image
# that was published at least COOLDOWN_DAYS ago (FR-VER-01, FR-VER-03).
set -euo pipefail

COOLDOWN_DAYS=${COOLDOWN_DAYS:-3}
# Known-compromised releases. Trivy: GHSA-69fq-xp46-6x23.
DENYLIST="trivy:0.69.4 trivy:0.69.5 trivy:0.69.6"

now=$(date -u -d "${NOW:-now}" +%s)
cutoff=$(date -u -d "@$((now - COOLDOWN_DAYS * 86400))" +%Y-%m-%dT%H:%M:%SZ)

die() { echo "resolve-versions: $*" >&2; exit 1; }

fetch() { curl -fsSL --retry 3 --max-time 60 "$1"; }

gh_fetch() {
  local auth=()
  [[ -n ${GITHUB_TOKEN:-} ]] && auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
  curl -fsSL --retry 3 --max-time 60 "${auth[@]}" "https://api.github.com/repos/$1"
}

allowed() { [[ " $DENYLIST " != *" $1:$2 "* ]]; }

# --check FILE: fail if an existing versions.env now contains a denylisted version (FR-VER-03).
if [[ ${1:-} == --check ]]; then
  while IFS='=' read -r key value; do
    [[ $key == *_VERSION ]] || continue
    tool=${key%_VERSION}
    tool=${tool,,}
    [[ $tool == osv ]] && tool="osv-scanner"
    allowed "$tool" "$value" || die "denylisted: $tool $value"
  done <"${2:?usage: resolve-versions.sh --check versions.env}"
  exit 0
fi

# Highest allowed version among the candidates on stdin.
highest() {
  local tool=$1 v
  while read -r v; do
    allowed "$tool" "$v" && { echo "$v"; return 0; }
  done < <(sort -Vr)
  die "no eligible version for $tool (cutoff $cutoff)"
}

github_version() { # tool repo
  local json
  json=$(gh_fetch "$2/releases?per_page=100") || die "cannot list releases of $2"
  jq -r --arg cutoff "$cutoff" '
    .[] | select((.draft or .prerelease) | not)
        | select(.published_at <= $cutoff)
        | .tag_name | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$")) | ltrimstr("v")' <<<"$json" |
    highest "$1"
}

# govulncheck comes from the Go module proxy: its GitHub Releases lag its tags.
govulncheck_version() {
  local base=https://proxy.golang.org/golang.org/x/vuln/@v list v published
  list=$(fetch "$base/list") || die "cannot list govulncheck versions"
  while read -r v; do
    published=$(fetch "$base/$v.info" | jq -r .Time) || die "no info for govulncheck $v"
    if [[ ! $published > $cutoff ]] && allowed govulncheck "${v#v}"; then echo "${v#v}"; return 0; fi
  done < <(grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"$list" | sort -Vr)
  die "no eligible govulncheck version"
}

go_version() {
  local list v published
  list=$(fetch 'https://go.dev/dl/?mode=json&include=all') || die "cannot list Go versions"
  while read -r v; do
    published=$(gh_fetch "golang/go/commits/go$v" | jq -r .commit.committer.date) || die "no date for go$v"
    if [[ ! $published > $cutoff ]] && allowed go "$v"; then echo "$v"; return 0; fi
  done < <(jq -r '.[] | select(.stable) | .version | ltrimstr("go")' <<<"$list" | sort -Vr)
  die "no eligible Go version"
}

alpine_version() {
  local json
  json=$(fetch https://alpinelinux.org/releases.json) || die "cannot list Alpine releases"
  jq -r --arg cutoff "${cutoff%%T*}" '
    .release_branches[] | select(.rel_branch != "edge") | .releases[]?
    | select(.date <= $cutoff) | .version | select(test("^[0-9.]+$"))' <<<"$json" |
    highest alpine
}

image_ref() { # repo:tag -> repo:tag@sha256:...
  local digest
  digest=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}') ||
    die "cannot resolve digest of $1"
  [[ $digest == sha256:* ]] || die "bad digest for $1: $digest"
  echo "$1@$digest"
}

trivy=$(github_version trivy aquasecurity/trivy)
grype=$(github_version grype anchore/grype)
syft=$(github_version syft anchore/syft)
osv=$(github_version osv-scanner google/osv-scanner)
gitleaks=$(github_version gitleaks gitleaks/gitleaks)
govulncheck=$(govulncheck_version)
go=$(go_version)
alpine=$(alpine_version)

trivy_image=$(image_ref "aquasec/trivy:$trivy")
grype_image=$(image_ref "anchore/grype:v$grype")
syft_image=$(image_ref "anchore/syft:v$syft")
gitleaks_image=$(image_ref "zricethezav/gitleaks:v$gitleaks")
go_image=$(image_ref "golang:$go-alpine")
alpine_image=$(image_ref "alpine:$alpine")

cat <<EOF
TRIVY_VERSION=$trivy
GRYPE_VERSION=$grype
SYFT_VERSION=$syft
OSV_VERSION=$osv
GITLEAKS_VERSION=$gitleaks
GOVULNCHECK_VERSION=$govulncheck
GO_VERSION=$go
ALPINE_VERSION=$alpine
TRIVY_IMAGE=$trivy_image
GRYPE_IMAGE=$grype_image
SYFT_IMAGE=$syft_image
GITLEAKS_IMAGE=$gitleaks_image
GO_IMAGE=$go_image
ALPINE_IMAGE=$alpine_image
EOF
