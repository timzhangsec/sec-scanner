#!/usr/bin/env bash
# Tests scripts/secscan.sh against stub scanners. Real tools are covered by test/smoke.sh.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
secscan=$here/../scripts/secscan.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
export STUB=$tmp/stub SECSCAN_DB_DIR=$tmp/db

# ---- stubs: each prints $STUB/<name>.json, exits $STUB/<name>.rc, logs its args ----
cat >"$tmp/bin/stub" <<'EOF'
#!/usr/bin/env bash
name=$(basename "$0")
echo "$name|$PWD|$*" >>"$STUB/calls"
if [[ $name != go && ($1 == version || $1 == --version || $* == *' -version') ]]; then
  echo "version 9.9.9-$name"; exit 0
fi
rc=$(cat "$STUB/$name.rc" 2>/dev/null || echo 0)
body() { cat "$STUB/$1.json" 2>/dev/null || echo "$2"; }
value_after() { local f=$1; shift; while (($#)); do [[ $1 == "$f" ]] && { echo "$2"; return; }; shift; done; }
case $name in
  syft)
    out=$(printf '%s\n' "$@" | sed -n 's/^cyclonedx-json=//p')
    body syft '{"components":[{"purl":"pkg:npm/lodash@4.17.15"}]}' >"$out" ;;
  trivy) body trivy '{"Results":[]}' >"$(value_after --output "$@")" ;;
  grype) body grype '{"matches":[]}' >"$(value_after --file "$@")" ;;
  osv-scanner)
    input=$(value_after -L "$@")
    cp "$input" "$STUB/osv.input"
    grep -q 'pkg:apk/' "$input" && exit 127 # like the real tool: no offline database is fatal
    body osv-scanner '{"results":[]}' >"$(value_after --output-file "$@")" ;;
  govulncheck) body govulncheck '{"config":{}}' ;;
  gitleaks)
    body "gitleaks" '[]' >"$(value_after --report-path "$@")"
    find . -type f | sort >>"$STUB/gitleaks.files" ;;
  go) body go '' ;;
esac
exit "$rc"
EOF
chmod +x "$tmp/bin/stub"
for t in syft trivy grype osv-scanner govulncheck gitleaks go; do ln -s stub "$tmp/bin/$t"; done
export PATH=$tmp/bin:$PATH

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

reset() { # fresh stubs, fresh database, fresh target
  rm -rf "$tmp/stub" "$tmp/db" "$tmp/target" "$tmp/out" "$tmp/cwd"
  mkdir -p "$tmp/stub" "$tmp/target" "$tmp/cwd" "$tmp/db/trivy/db" "$tmp/db/trivy/java-db" \
    "$tmp/db/grype/6" "$tmp/db/osv/osv-scalibr/npm" "$tmp/db/govuln/index"
  for f in trivy/db/trivy.db trivy/java-db/trivy-java.db grype/6/vulnerability.db \
    osv/osv-scalibr/npm/all.zip govuln/index/modules.json; do echo x >"$tmp/db/$f"; done
  local now; now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '{"trivy":"%s","trivy-java":"%s","grype":"%s","osv":"%s","govulncheck":"%s"}' \
    "$now" "$now" "$now" "$now" "$now" >"$tmp/db/metadata.json"
}

run() { # expected_exit description args...
  local want=$1 desc=$2 got
  shift 2
  (cd "$tmp/cwd" && "$secscan" "$@") >"$tmp/log" 2>&1
  got=$?
  if [[ $got == "$want" ]]; then ok "$desc"; else bad "$desc (exit $got, want $want)"; sed 's/^/     /' "$tmp/log"; fi
}
scan() { local want=$1 desc=$2; shift 2; run "$want" "$desc" scan "$tmp/target" --output-dir "$tmp/out" "$@"; }
summary() { # jq_expression description
  if jq -e "$1" "$tmp/out/summary.json" >/dev/null 2>&1; then ok "$2"; else bad "$2"; jq -c . "$tmp/out/summary.json" 2>/dev/null | sed 's/^/     /'; fi
}
called() { if grep -qE -- "$1" "$STUB/calls" 2>/dev/null; then ok "$2"; else bad "$2"; fi; }
logged() { if grep -qE -- "$1" "$tmp/log"; then ok "$2"; else bad "$2"; fi; }

trivy_one() { # id severity
  printf '{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"%s","PkgName":"lodash","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.15"},"InstalledVersion":"4.17.15","Severity":"%s"}]}]}' "$1" "$2" >"$STUB/trivy.json"
}
govuln_one() { # reachable(true|false)
  local frame='{"module":"github.com/dgrijalva/jwt-go","version":"v3.2.0+incompatible"}'
  [[ $1 == true ]] && frame='{"module":"github.com/dgrijalva/jwt-go","version":"v3.2.0+incompatible","function":"VerifyAudience"}'
  printf '{"config":{}}\n{"osv":{"id":"GO-2020-0017","aliases":["CVE-2020-26160"]}}\n{"finding":{"osv":"GO-2020-0017","trace":[%s]}}\n' "$frame" >"$STUB/govulncheck.json"
}
gomod() { mkdir -p "$tmp/target/svc" && echo 'module x' >"$tmp/target/svc/go.mod"; }
secret() { echo '[{"RuleID":"github-pat","File":"a.env","StartLine":1}]' >"$STUB/gitleaks.json"; }

# ---- clean target ----
reset
scan 0 "clean directory exits 0"
summary '.scanners == {"gitleaks":"OK","trivy":"OK","grype":"OK","osv":"OK","govulncheck":"N/A"}' "statuses, govulncheck not applicable"
called 'gitleaks\|.*\|dir .*--redact' "gitleaks dir redacts secrets"
called 'osv-scanner\|.*\|scan source --offline .*-L .*sbom\.cdx\.json' "osv scans the SBOM offline"
called 'gitleaks\|.*\|dir ' "gitleaks scans the working tree"
if grep -q '^gitleaks|.*|git ' "$STUB/calls"; then bad "no git scan without .git"; else ok "no git scan without .git"; fi

reset; mkdir "$tmp/target/.git"
scan 0 "git directory exits 0"
called 'gitleaks\|.*\|git .*--redact' "gitleaks git runs when .git exists"

# ---- versions and progress ----
reset # the stub database metadata is not in alphabetical order
scan 0 "scan with version report"
logged '^trivy: +9\.9\.9-trivy$' "tool versions are printed"
logged '^  grype: +[0-9]{4}-' "database times are printed"
order=$(sed '/^secscan: /,$d' "$tmp/log" | sed -n 's/^ *\([a-z-]*\):.*/\1/p' | paste -sd' ' -)
if [[ $order == 'gitleaks govulncheck grype osv-scanner syft trivy databases govulncheck grype osv trivy trivy-java' ]]; then
  ok "versions and databases are listed alphabetically"
else bad "versions and databases are listed alphabetically: $order"; fi
if awk '/9\.9\.9-trivy/{v=NR} /running gitleaks/{g=NR} END{exit !(v && g && v<g)}' "$tmp/log"; then ok "versions come before scanning"; else bad "versions come before scanning"; fi
logged 'secscan: running trivy' "progress names each scanner"
summary '.tools.trivy == "9.9.9-trivy" and (.tools | length) == 6 and .databases.grype != null' "summary.json records versions and database times"
if grep -q '9\.9\.9-trivy' "$tmp/out/summary.txt" && grep -q '^  grype: ' "$tmp/out/summary.txt"; then ok "summary.txt records them"; else bad "summary.txt records them"; fi

reset
scan 0 "skipped scanner run" --skip osv
if grep -q 'running osv' "$tmp/log"; then bad "no progress line for a skipped scanner"; else ok "no progress line for a skipped scanner"; fi

reset; : >"$tmp/db/metadata.json"
scan 2 "empty metadata exits 2"
summary '.databases == {}' "report is still written without database times"

# ---- thresholds ----
reset; secret
scan 0 "secret without --fail-on exits 0"
scan 1 "secret breaches any --fail-on" --fail-on CRITICAL
summary '.secrets == 1' "secret counted once"

reset; trivy_one CVE-2021-23337 HIGH
scan 1 "HIGH breaches --fail-on HIGH" --fail-on HIGH
scan 0 "HIGH does not breach --fail-on CRITICAL" --fail-on CRITICAL
scan 0 "findings without --fail-on exit 0"

reset; trivy_one CVE-2021-23337 UNKNOWN
scan 0 "unknown severity does not breach" --fail-on LOW
summary '.counts.UNKNOWN == 1' "unknown severity is reported"

# More than Linux accepts as a single command line argument (128 KiB).
reset; jq -nc '{Results:[{Vulnerabilities:[range(3000) | {VulnerabilityID:"CVE-2000-\(.)", PkgName:"p\(.)", InstalledVersion:"1", Severity:"HIGH"}]}]}' >"$STUB/trivy.json"
scan 1 "thousands of findings are reported" --fail-on HIGH
summary '.findings | length == 3000' "none of them is lost"

# ---- merging ----
reset; trivy_one CVE-2021-23337 MEDIUM
echo '{"matches":[{"vulnerability":{"id":"GHSA-35jh-r3h4-6jhm","severity":"High"},"relatedVulnerabilities":[{"id":"CVE-2021-23337"}],"artifact":{"name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}}]}' >"$STUB/grype.json"
echo '{"results":[{"packages":[{"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"]}],"groups":[{"ids":["GHSA-35jh-r3h4-6jhm"],"max_severity":"7.2"}]}]}]}' >"$STUB/osv-scanner.json"
echo 1 >"$STUB/osv-scanner.rc"
scan 0 "osv exit 1 means findings, not failure"
summary '.findings | length == 1' "three tools merge into one finding"
summary '.findings[0] | .severity == "HIGH" and .ids[0] == "CVE-2021-23337" and (.tools | sort) == ["grype","osv","trivy"]' "highest severity and CVE id win"

# ---- govulncheck ----
reset; gomod; govuln_one true
scan 1 "reachable finding counts as HIGH" --fail-on HIGH
called "govulncheck\|$tmp/target/svc\|.*-format json \./\.\.\." "govulncheck runs inside the module"

reset; gomod; govuln_one false
scan 0 "unreachable finding does not breach" --fail-on LOW

reset; gomod; govuln_one true
echo '{"matches":[{"vulnerability":{"id":"CVE-2020-26160","severity":"Medium"},"artifact":{"name":"github.com/dgrijalva/jwt-go","version":"v3.2.0+incompatible","purl":"pkg:golang/github.com/dgrijalva/jwt-go@v3.2.0%2Bincompatible"}}]}' >"$STUB/grype.json"
scan 0 "another tool's rating replaces the HIGH default" --fail-on HIGH
summary '.findings | length == 1 and .[0].severity == "MEDIUM"' "govulncheck merges with grype"

reset; gomod; echo 1 >"$STUB/govulncheck.rc"; trivy_one CVE-2021-23337 HIGH
scan 2 "govulncheck failure exits 2 even above threshold" --fail-on HIGH
summary '.scanners.govulncheck == "NOT_SCANNED" and (.findings | length) == 1' "findings kept when a scanner fails"
scan 1 "--skip avoids exit 2" --fail-on HIGH --skip govulncheck
summary '.scanners.govulncheck == "SKIPPED"' "skipped scanner is marked"

# ---- failures and usage ----
reset; echo 1 >"$STUB/syft.rc"
scan 2 "SBOM failure exits 2"
summary '[.scanners.trivy, .scanners.grype, .scanners.osv] == ["NOT_SCANNED","NOT_SCANNED","NOT_SCANNED"]' "SBOM consumers not scanned"

reset; echo 128 >"$STUB/osv-scanner.rc"
scan 0 "osv exit 128 (no packages) is not an error"

reset; echo 127 >"$STUB/osv-scanner.rc"
scan 2 "osv error exits 2"

reset; gomod; : >"$tmp/db/govuln/index/modules.json"
scan 2 "empty govulncheck database exits 2"
reset; rm -r "$tmp/db/trivy" "$tmp/db/grype" "$tmp/db/osv"
scan 2 "missing databases exit 2"
reset; rm "$tmp/db/metadata.json"
scan 2 "missing metadata exits 2"

reset
scan 2 "skipping every scanner is a usage error" --skip gitleaks --skip trivy --skip grype --skip osv --skip govulncheck
scan 2 "unknown scanner is a usage error" --skip nope
scan 2 "bad --fail-on is a usage error" --fail-on SEVERE
scan 2 "unknown option is a usage error" --bogus
run 2 "missing target is a usage error" scan
run 2 "nonexistent target is a usage error" scan "$tmp/nope"

# ---- freshness ----
reset; jq '.grype = "2020-01-01T00:00:00Z"' "$tmp/db/metadata.json" >"$tmp/m" && cp "$tmp/m" "$tmp/db/metadata.json"
scan 0 "stale database warns by default"
logged 'WARNING.*grype' "warning names the stale database"
SECSCAN_STALE_DB=fail scan 2 "stale database fails in fail mode"
SECSCAN_DB_MAX_AGE_DAYS=100000 SECSCAN_STALE_DB=fail scan 0 "age limit is configurable"

# ---- ignore files ----
reset; gomod; govuln_one true
echo 'CVE-2020-26160  # accepted' >"$tmp/target/.govulncheckignore"
touch "$tmp/target/.trivyignore" "$tmp/target/.grype.yaml" "$tmp/target/osv-scanner.toml" "$tmp/target/.gitleaksignore"
scan 0 ".govulncheckignore matches aliases" --fail-on LOW
called "trivy\|.*--ignorefile $tmp/target/.trivyignore" "trivy gets the ignore file"
called "grype\|.*-c $tmp/target/.grype.yaml" "grype gets the ignore file"
called "osv-scanner\|.*--config=$tmp/target/osv-scanner.toml" "osv gets the ignore file"
called "gitleaks\|.*--gitleaks-ignore-path $tmp/target" "gitleaks gets the ignore path"
summary '.ignore_files | length == 5' "applied ignore files are listed"

# ---- image archive ----
reset
mkdir -p "$tmp/img/l1" "$tmp/img/l2"
echo secret >"$tmp/img/l1/token.env"; echo 'CVE-2021-23337' >"$tmp/img/l1/.trivyignore"
echo gone >"$tmp/img/l2/.wh.token.env"
(cd "$tmp/img" && tar -cf 1.tar -C l1 . && tar -cf 2.tar -C l2 . &&
  echo '[{"Layers":["1.tar","2.tar"]}]' >manifest.json && tar -cf ../target.tar manifest.json 1.tar 2.tar)
run 0 "docker-save archive scans" scan "$tmp/target.tar" --output-dir "$tmp/out"
if grep -q 'token.env' "$STUB/gitleaks.files"; then ok "secret deleted by a later layer is still scanned"; else bad "secret deleted by a later layer is still scanned"; fi
called 'syft\|.*docker-archive:' "syft reads the docker archive"
if grep -q -- '--ignorefile' "$STUB/calls"; then bad "ignore files inside an image are not used"; else ok "ignore files inside an image are not used"; fi

reset
echo 'not an archive' >"$tmp/target.bin"
run 2 "unrecognized file is a usage error" scan "$tmp/target.bin" --output-dir "$tmp/out"

# ---- OSV coverage, sbom command ----
reset; echo '{"components":[{"purl":"pkg:apk/alpine/musl@1"},{"purl":"pkg:npm/lodash@4"}]}' >"$STUB/syft.json"
scan 0 "uncovered ecosystem is not an error"
summary '.not_covered_by_osv == ["apk"]' "ecosystems without an OSV database are listed"
if grep -q 'pkg:npm/lodash' "$STUB/osv.input"; then ok "covered packages still reach osv"; else bad "covered packages still reach osv"; fi
if grep -q 'pkg:apk/' "$tmp/out/sbom.cdx.json"; then ok "saved SBOM keeps every package"; else bad "saved SBOM keeps every package"; fi

reset; echo '{"components":[{"purl":"pkg:apk/alpine/musl@1"}]}' >"$STUB/syft.json"; echo 128 >"$STUB/osv-scanner.rc"
scan 0 "OS packages only is not an error"
summary '.scanners.osv == "N/A" and .scanners.trivy == "OK"' "osv is N/A when it has nothing to look up"

run 0 "sbom writes the default file" sbom "$tmp/target"
[[ -f $tmp/cwd/sbom.cdx.json ]] && ok "default name is sbom.cdx.json" || bad "default name is sbom.cdx.json"
run 2 "sbom rejects names OSV-Scanner cannot read" sbom "$tmp/target" out.json

exit $fail
