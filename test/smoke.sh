#!/usr/bin/env bash
# Offline smoke test of the built images (FR-CI-02, FR-CI-03, section 7).
#   test/smoke.sh [image-ref-prefix]      default: sec-scanner:
#   PLATFORM=linux/arm64 test/smoke.sh ghcr.io/owner/sec-scanner:staging-123-
#   DIGESTS='{"all":"sha256:..",..}' test/smoke.sh ghcr.io/owner/sec-scanner   (test exact digests)
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=fixtures/expected.env
. "$here/fixtures/expected.env"
prefix=${1:-sec-scanner:}
platform=()
[[ -n ${PLATFORM:-} ]] && platform=(--platform "$PLATFORM")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; docker image rm -f sec-scanner-fixture sec-scanner-os-fixture >/dev/null 2>&1' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; [[ -s $tmp/log ]] && tail -30 "$tmp/log" | sed 's/^/     /'; }
ref() { if [[ -n ${DIGESTS:-} ]]; then echo "$prefix@$(jq -r --arg v "$1" '.[$v]' <<<"$DIGESTS")"; else echo "$prefix$1"; fi; }

# run <variant> <dir-to-mount> [docker args --] command...
run() {
  local variant=$1 dir=$2 extra=()
  shift 2
  if [[ " $* " == *" -- "* ]]; then
    while [[ $1 != -- ]]; do extra+=("$1"); shift; done
    shift
  fi
  docker run --rm --network none "${platform[@]}" --user "$(id -u):$(id -g)" \
    -v "$dir:/src" "${extra[@]}" "$(ref "$variant")" "$@"
}
expect_exit() { # code description variant dir command...
  local want=$1 desc=$2 got
  shift 2
  run "$@" >"$tmp/log" 2>&1
  got=$?
  [[ $got == "$want" ]] && ok "$desc" || bad "$desc (exit $got, want $want)"
}
expect_output() { # pattern description variant dir command...
  local pattern=$1 desc=$2
  shift 2
  run "$@" >"$tmp/log" 2>"$tmp/err"
  grep -qF -- "$pattern" "$tmp/log" && ok "$desc" || { cat "$tmp/err" >>"$tmp/log"; bad "$desc: no $pattern"; }
}
summary() { # dir jq_expression description
  jq -e "$2" "$1/secscan-report/summary.json" >/dev/null 2>&1 && ok "$3" ||
    { jq -c '{exit_code,scanners,secrets,counts}' "$1/secscan-report/summary.json" >"$tmp/log" 2>&1; bad "$3"; }
}
fresh_copy() { rm -rf "${tmp:?}/$1"; cp -r "$here/fixtures/$2" "$tmp/$1"; }
# Generated here so no real-looking credential is ever committed.
token() { printf 'GITHUB_TOKEN=ghp_%s\n' "$(head -c 300 /dev/urandom | tr -dc A-Za-z0-9 | head -c 36)"; }

mkdir "$tmp/src"
cp -r "$here/fixtures/app" "$here/fixtures/gomod" "$tmp/src/"
token >"$tmp/src/leak.env"

echo "== bare tools, no network (AC-01)"
expect_output "$EXPECT_TRIVY" "trivy finds the lodash CVE" trivy "$tmp/src" trivy fs --scanners vuln --format json app
expect_output "$EXPECT_GRYPE" "grype finds the lodash advisory" grype "$tmp/src" grype dir:app -o json
expect_output "$EXPECT_SYFT" "syft catalogs lodash" grype "$tmp/src" syft dir:app -o cyclonedx-json
expect_output "$EXPECT_OSV" "osv-scanner finds the lodash advisory" osv "$tmp/src" osv-scanner scan source -r app --format json
expect_output "$EXPECT_GOVULNCHECK" "govulncheck finds the reachable call" govulncheck "$tmp/src" -w /src/gomod -- govulncheck ./...

echo "== database age at publish time (NFR-FRESH-01)"
for v in trivy grype osv govulncheck all; do
  run "$v" "$tmp/src" jq -e 'length > 0 and all(.[]; (now - fromdateiso8601) < 48 * 3600)' /opt/vuln-db/metadata.json \
    >"$tmp/log" 2>&1 && ok "$v databases are under 48h old" || { run "$v" "$tmp/src" cat /opt/vuln-db/metadata.json >"$tmp/log" 2>&1; bad "$v database age"; }
done

echo "== secscan on a directory"
expect_output "$EXPECT_GITLEAKS" "gitleaks finds the planted secret" all "$tmp/src" gitleaks dir . --exit-code 0 --redact --report-format json --report-path -
expect_exit 1 "scan breaches --fail-on HIGH" all "$tmp/src" secscan scan . --fail-on HIGH
summary "$tmp/src" '.scanners | all(. == "OK")' "all five scanners completed"
summary "$tmp/src" '.secrets == 1' "one secret"
summary "$tmp/src" '(.tools | length) == 6 and all(.tools[]; test("^v?[0-9]+[.][0-9]+")) and (.databases | length) >= 5' "report records tool versions and database times"
for t in trivy grype osv govulncheck; do
  summary "$tmp/src" "any(.findings[]; .tools | index(\"$t\"))" "$t contributes findings"
done
expect_output "gitleaks:    v" "secscan version lists gitleaks" all "$tmp/src" secscan version

echo "== thresholds (AC-04)"
fresh_copy app app
expect_exit 1 "HIGH fails at --fail-on HIGH" all "$tmp/app" secscan scan . --fail-on HIGH
expect_exit 0 "HIGH passes at --fail-on CRITICAL" all "$tmp/app" secscan scan . --fail-on CRITICAL

echo "== ignore files (AC-10)"
ids=$(jq -r '.findings[].ids[]' "$tmp/app/secscan-report/summary.json" | sort -u)
echo "$ids" >"$tmp/app/.trivyignore"
echo "$ids" >"$tmp/app/.govulncheckignore"
{ echo "ignore:"; sed 's/^/  - vulnerability: /' <<<"$ids"; } >"$tmp/app/.grype.yaml"
sed 's/.*/[[IgnoredVulns]]\nid = "&"/' <<<"$ids" >"$tmp/app/osv-scanner.toml"
expect_exit 0 "every finding ignored in every tool passes" all "$tmp/app" secscan scan . --fail-on LOW

echo "== broken or missing databases (AC-02)"
expect_exit 2 "empty database directory never passes" all "$tmp/app" --tmpfs /opt/vuln-db -- secscan scan .

echo "== stale databases (AC-03)"
mkdir "$tmp/clean" && echo hello >"$tmp/clean/readme.txt"
expect_exit 0 "stale database warns" all "$tmp/clean" -e SECSCAN_DB_MAX_AGE_DAYS=0 -- secscan scan .
grep -q WARNING "$tmp/log" && ok "warning is printed" || bad "warning is printed"
expect_exit 2 "stale database fails in fail mode" all "$tmp/clean" -e SECSCAN_DB_MAX_AGE_DAYS=0 -e SECSCAN_STALE_DB=fail -- secscan scan .

echo "== Go module without dependencies (AC-05, AC-09)"
fresh_copy nodeps gomod && rm -rf "$tmp/nodeps/vendor"
expect_exit 2 "missing dependencies exit 2" all "$tmp/nodeps" secscan scan .
summary "$tmp/nodeps" '.scanners.govulncheck == "NOT_SCANNED"' "govulncheck is NOT_SCANNED"
expect_exit 0 "--skip govulncheck avoids exit 2" all "$tmp/nodeps" secscan scan . --skip govulncheck
summary "$tmp/nodeps" '.scanners.govulncheck == "SKIPPED"' "govulncheck is SKIPPED"

echo "== Git history, default non-root user, foreign owner (NFR-RUN-01, NFR-RUN-02)"
mkdir "$tmp/repo"
git -C "$tmp/repo" init -q
token >"$tmp/repo/old.env"
git -C "$tmp/repo" add old.env
git -C "$tmp/repo" -c user.name=t -c user.email=t@example.com commit -qm add
git -C "$tmp/repo" rm -q old.env
git -C "$tmp/repo" -c user.name=t -c user.email=t@example.com commit -qm remove
chmod -R a+rX "$tmp/repo" && chmod a+rx "$tmp"
docker run --rm --network none "${platform[@]}" -v "$tmp/repo:/src:ro" "$(ref all)" \
  secscan scan . --fail-on LOW --output-dir /tmp/report >"$tmp/log" 2>&1
rc=$?
[[ $rc == 1 ]] && grep -q 'secrets: 1' "$tmp/log" && ok "secret in history found by uid 10001" || bad "secret in history (exit $rc)"

echo "== image archives (AC-06)"
mkdir "$tmp/ctx"
cp "$here/fixtures/app/package-lock.json" "$tmp/ctx/"
token >"$tmp/ctx/leak.env"
run govulncheck "$tmp/src" -w /src/gomod -e CGO_ENABLED=0 -- go build -o /src/vulnapp . >"$tmp/log" 2>&1 || bad "build fixture binary"
mv "$tmp/src/vulnapp" "$tmp/ctx/"
cat >"$tmp/ctx/Dockerfile" <<'EOF'
FROM alpine:3.20
COPY vulnapp /usr/local/bin/vulnapp
COPY leak.env /srv/leak.env
RUN rm /srv/leak.env
EOF
mkdir "$tmp/archive"
if docker build -q ${PLATFORM:+--platform "$PLATFORM"} -t sec-scanner-fixture "$tmp/ctx" >"$tmp/log" 2>&1 &&
  docker save -o "$tmp/archive/image.tar" sec-scanner-fixture >>"$tmp/log" 2>&1 &&
  skopeo copy -q docker-archive:"$tmp/archive/image.tar" oci-archive:"$tmp/archive/oci.tar" >>"$tmp/log" 2>&1; then
  for a in image.tar oci.tar; do
    rm -rf "$tmp/archive/secscan-report"
    expect_exit 1 "$a: scan breaches --fail-on HIGH" all "$tmp/archive" secscan scan "$a" --fail-on HIGH
    summary "$tmp/archive" '.scanners | all(. == "OK")' "$a: all scanners completed"
    summary "$tmp/archive" '.secrets >= 1' "$a: secret from a deleted layer"
    summary "$tmp/archive" 'any(.findings[]; (.tools | index("govulncheck")) and (.ids | index("GO-2020-0017")))' "$a: govulncheck reads the Go binary"
    summary "$tmp/archive" '.not_covered_by_osv | index("apk")' "$a: OS packages listed as not covered by OSV"
  done
else
  bad "build image fixture"
fi

# Nothing here has an OSV finding, which would otherwise hide an osv-scanner database error.
echo "== OS-only image (FR-IMG-03)"
mkdir "$tmp/os"
if echo 'FROM alpine:3.20' | docker build -q ${PLATFORM:+--platform "$PLATFORM"} -t sec-scanner-os-fixture - >"$tmp/log" 2>&1 &&
  docker save -o "$tmp/os/os.tar" sec-scanner-os-fixture >>"$tmp/log" 2>&1; then
  expect_exit 0 "OS packages without an OSV database are not an error" all "$tmp/os" secscan scan os.tar
  summary "$tmp/os" '.scanners.osv == "N/A"' "osv is N/A for an OS-only image"
else
  bad "build OS fixture"
fi

[[ $fail == 0 ]] && echo "SMOKE PASSED" || echo "SMOKE FAILED"
exit $fail
