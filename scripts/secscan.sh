#!/usr/bin/env bash
# secscan: one offline command over gitleaks, syft, trivy, grype, osv-scanner and govulncheck.
# Exit codes: 0 pass, 1 threshold breached, 2 usage error or incomplete scan.
set -Eeuo pipefail
# An unexpected failure must never look like "passed" (0) or "findings" (1).
trap 'echo "secscan: internal error at line $LINENO" >&2; exit 2' ERR

DB=${SECSCAN_DB_DIR:-/opt/vuln-db}
SCANNERS=(gitleaks trivy grype osv govulncheck)
OSV_PURL_TYPES='["golang","pypi","npm","maven","cargo","gem","composer","nuget"]'

die() { echo "secscan: $*" >&2; exit 2; }
progress() { echo "secscan: $*" >&2; }

usage() {
  cat <<'EOF'
Usage:
  secscan version
  secscan sbom <dir|image.tar> [output.cdx.json]
  secscan scan <dir|image.tar> [--fail-on CRITICAL|HIGH|MEDIUM|LOW]
                               [--output-dir DIR] [--skip SCANNER]...
SCANNER: gitleaks trivy grype osv govulncheck
Env: SECSCAN_DB_MAX_AGE_DAYS (default 5), SECSCAN_STALE_DB=warn|fail (default warn)
EOF
}

# ------------------------------------------------------------------- targets ----

# Sets ROOT (absolute) and KIND: dir, docker-archive or oci-archive.
classify_target() {
  local target=$1 members
  if [[ -d $target ]]; then
    ROOT=$(cd "$target" && pwd) KIND=dir
    return
  fi
  [[ -f $target ]] || die "no such file or directory: $target"
  ROOT=$(cd "$(dirname "$target")" && pwd)/$(basename "$target")
  members=$(tar -tf "$ROOT" 2>/dev/null) || die "not a directory or image archive: $target"
  members=$'\n'$members$'\n'
  members=${members//$'\n./'/$'\n'}
  if [[ $members == *$'\nmanifest.json\n'* ]]; then
    KIND=docker-archive
  elif [[ $members == *$'\nindex.json\n'* ]]; then
    KIND=oci-archive
  else
    die "not a docker-save or OCI archive: $target"
  fi
}

syft_source() { if [[ $KIND == dir ]]; then echo "dir:$ROOT"; else echo "$KIND:$ROOT"; fi; }

# Layer blob paths, relative to the unpacked archive.
layer_list() {
  local outer=$1
  if [[ $KIND == docker-archive ]]; then
    jq -r '.[].Layers[]' "$outer/manifest.json"
  else
    local queue=() digest file
    mapfile -t queue < <(jq -r '.manifests[].digest' "$outer/index.json")
    while ((${#queue[@]})); do
      digest=${queue[0]}
      queue=("${queue[@]:1}")
      [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || die "bad digest in archive"
      file=$outer/blobs/sha256/${digest#sha256:}
      [[ -f $file ]] || continue # platforms that were not exported
      mapfile -t -O "${#queue[@]}" queue < <(jq -r '.manifests[]?.digest' "$file")
      jq -r '.layers[]? | select(.mediaType | test("tar")) | "blobs/sha256/" + (.digest | ltrimstr("sha256:"))' "$file"
    done
  fi
}

# Every layer goes into its own directory, so a later whiteout cannot hide a secret.
extract_layers() {
  local outer=$WORK/outer layer n=0 layers
  mkdir -p "$outer" "$WORK/layers"
  tar -xf "$ROOT" -C "$outer" --no-same-owner --no-same-permissions
  layers=$(layer_list "$outer" | awk '!seen[$0]++')
  [[ -n $layers ]] || die "no layers found in $ROOT"
  while read -r layer; do
    [[ $layer != /* && $layer != *..* && -f $outer/$layer && ! -L $outer/$layer ]] || die "bad layer path: $layer"
    n=$((n + 1))
    mkdir "$WORK/layers/$n"
    # Untrusted input: GNU tar refuses '..' members and defers links that point outside.
    tar -xf "$outer/$layer" -C "$WORK/layers/$n" --no-same-owner --no-same-permissions \
      --exclude='dev/*' --exclude='./dev/*' || die "cannot extract layer $layer"
    find "$WORK/layers/$n" -type d -exec chmod u+rwx {} +
    find "$WORK/layers/$n" -type f -exec chmod u+r {} +
  done <<<"$layers"
  rm -rf "$outer"
}

# ----------------------------------------------------------------- databases ----

db_present() {
  local f
  case $1 in
    trivy) [[ -s $DB/trivy/db/trivy.db && -s $DB/trivy/java-db/trivy-java.db ]] ;;
    grype) f=$(find "$DB/grype" -name '*.db' -size +0 2>/dev/null) && [[ -n $f ]] ;;
    osv) f=$(find "$DB/osv" -name all.zip -size +0 2>/dev/null) && [[ -n $f ]] ;;
    govulncheck) [[ -s $DB/govuln/index/modules.json ]] ;;
    *) return 0 ;;
  esac
}

# Prints the names of databases older than the limit. Fails if metadata is unusable.
stale_databases() {
  [[ -s $DB/metadata.json ]] || return 1 # jq succeeds on an empty file
  jq -r --argjson days "${SECSCAN_DB_MAX_AGE_DAYS:-5}" '
    if length == 0 then error("empty") else . end
    | to_entries[] | select((now - (.value | fromdateiso8601)) > $days * 86400) | .key
  ' "$DB/metadata.json" 2>/dev/null
}

# ------------------------------------------------------------------ scanners ----
# Each returns non-zero when it could not complete; findings land in $OUT.

skipped() { [[ " ${SKIP[*]-} " == *" $1 "* ]]; }

ignore_file() { # name -> path, when the file exists
  [[ -f $IGNORE_ROOT/$1 ]] && echo "$IGNORE_ROOT/$1"
}

run_gitleaks() {
  local common=(--redact --no-banner --exit-code 0 --report-format json
    --gitleaks-ignore-path "$IGNORE_ROOT")
  if [[ $KIND == dir ]]; then
    if [[ -e $ROOT/.git ]]; then
      (cd "$ROOT" && gitleaks git "${common[@]}" --report-path "$OUT/gitleaks-git.json" .) || return 1
    fi
    (cd "$ROOT" && gitleaks dir "${common[@]}" --report-path "$OUT/gitleaks-dir.json" .) || return 1
  else
    (cd "$WORK/layers" && gitleaks dir "${common[@]}" --ignore-gitleaks-allow \
      --report-path "$OUT/gitleaks-dir.json" .) || return 1
  fi
}

run_trivy() {
  local args=(sbom --format json --output "$OUT/trivy.json" --quiet) f
  f=$(ignore_file .trivyignore) && args+=(--ignorefile "$f")
  (cd "$WORK" && trivy "${args[@]}" "$SBOM")
}

run_grype() {
  local args=(-o json --file "$OUT/grype.json" --quiet) f
  f=$(ignore_file .grype.yaml) && args+=(-c "$f")
  (cd "$WORK" && grype "${args[@]}" "sbom:$SBOM")
}

run_osv() {
  # osv-scanner fails the whole run on a package it has no offline database for (FR-IMG-03).
  local covered=$WORK/sbom.cdx.json f rc=0
  jq --argjson have "$OSV_PURL_TYPES" '.components |= [.[]?
    | select((.purl // "") as $p | any($have[]; . as $t | $p | startswith("pkg:\($t)/")))]' \
    "$SBOM" >"$covered" || return 1
  local args=(scan source --offline --verbosity error -L "$covered" --format json --output-file "$OUT/osv.json")
  f=$(ignore_file osv-scanner.toml) && args+=("--config=$f")
  (cd "$WORK" && osv-scanner "${args[@]}") || rc=$?
  # 1: vulnerabilities found. 128: the SBOM has no packages.
  [[ $rc == 0 || $rc == 1 || $rc == 128 ]]
}

# Module directories (source mode) or Go binaries (image archives), one per line.
go_targets() {
  if [[ $KIND == dir ]]; then
    find "$ROOT" -name vendor -prune -o -path "$OUT" -prune -o -name go.mod -type f -print | sed 's|/go\.mod$||'
  else
    go version "$WORK/layers" 2>/dev/null | sed -n 's/: go[0-9].*$//p'
  fi
}

run_govulncheck() {
  local t rc=0 n=0
  while read -r t; do
    n=$((n + 1))
    if [[ $KIND == dir ]]; then
      (cd "$t" && govulncheck -db "file://$DB/govuln" -format json ./...) >"$OUT/govulncheck-$n.json" || rc=1
    else
      govulncheck -db "file://$DB/govuln" -format json -mode binary "$t" >"$OUT/govulncheck-$n.json" || rc=1
    fi
  done <<<"$GO_TARGETS"
  return $rc
}

# ------------------------------------------------------------------- results ----

# Turns one report file into a flat list of {tool, ids, name, version, severity}.
JQ_LIB='
def sev: (. // "" | ascii_upcase) as $s
  | if $s == "NEGLIGIBLE" then "LOW" elif $s == "MODERATE" then "MEDIUM"
    elif ["CRITICAL","HIGH","MEDIUM","LOW"] | index($s) then $s else "UNKNOWN" end;
def cvss: (. // "" | tonumber? // 0) as $n
  | if $n >= 9 then "CRITICAL" elif $n >= 7 then "HIGH" elif $n >= 4 then "MEDIUM"
    elif $n > 0 then "LOW" else "UNKNOWN" end;
def pkg($purl; $name):
  (if ($purl // "") != "" then
     $purl | sub("[?#].*$"; "") | sub("@[^@/]*$"; "") | sub("^pkg:[^/]+/"; "")
   else $name | gsub(":"; "/") end)
  | gsub("%40"; "@") | ascii_downcase;
def ver: . // "" | ltrimstr("v") | ltrimstr("go") | gsub("%2B"; "+");
def finding($tool; $ids; $name; $version; $severity):
  {tool: $tool, ids: ($ids | map(select(. != null and . != "")) | unique),
   name: $name, version: ($version | ver), severity: $severity};
'

normalize_trivy='[.Results[]?.Vulnerabilities[]?
  | finding("trivy"; [.VulnerabilityID] + (.VendorIDs // []);
      pkg(.PkgIdentifier.PURL; .PkgName); .InstalledVersion; .Severity | sev)]'

normalize_grype='[.matches[]?
  | finding("grype"; [.vulnerability.id] + [.relatedVulnerabilities[]?.id];
      pkg(.artifact.purl; .artifact.name); .artifact.version; .vulnerability.severity | sev)]'

normalize_osv='[.results[]?.packages[]? as $p | $p.vulnerabilities[]? as $v
  | ([$p.groups[]? | select(.ids | index($v.id)) | .max_severity | cvss] | first // "UNKNOWN") as $score
  | finding("osv"; [$v.id] + ($v.aliases // []); pkg(null; $p.package.name); $p.package.version;
      if $score == "UNKNOWN" then $v.database_specific.severity | sev else $score end)]'

# govulncheck has no severity: a reachable symbol defaults to HIGH (merge decides).
normalize_govulncheck='(map(select(.osv) | {(.osv.id): (.osv.aliases // [])}) | add // {}) as $aliases
  | [.[] | .finding | select(.)] | group_by([.osv, .trace[0].module, .trace[0].version])
  | map(. as $g | $g[0] as $f
      | finding("govulncheck"; [$f.osv] + ($aliases[$f.osv] // []);
          $f.trace[0].module | ascii_downcase; $f.trace[0].version;
          if any($g[]; .trace[0].function) then "HIGH" else "UNKNOWN" end))'

collect_findings() {
  local f ignore
  {
    for f in trivy grype; do
      [[ -s $OUT/$f.json ]] || continue
      local filter=normalize_$f
      jq "$JQ_LIB ${!filter}" "$OUT/$f.json"
    done
    [[ -s $OUT/osv.json ]] && jq "$JQ_LIB $normalize_osv" "$OUT/osv.json"
    ignore='[]'
    f=$(ignore_file .govulncheckignore) &&
      ignore=$(sed 's/#.*//' "$f" | awk '{print $1}' | jq -R . | jq -s 'map(select(. != ""))')
    for f in "$OUT"/govulncheck-*.json; do
      [[ -s $f ]] || continue
      jq -s --argjson ignore "$ignore" \
        "$JQ_LIB $normalize_govulncheck"' | map(select(any(.ids[]; . as $i | $ignore | index($i)) | not))' "$f"
    done
  } | jq -s 'add // []'
}

# Merge findings for the same package version whose IDs or aliases overlap (FR-RES-02).
MERGE='
def rank: {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}[.] // 0;
group_by([.name, .version]) | map(
  reduce .[] as $f ([];
    . as $clusters
    | [$clusters[] | select(.ids as $i | any($f.ids[]; . as $x | $i | index($x)))] as $hit
    | ($clusters - $hit)
      + [{ids: ([$hit[].ids[]] + $f.ids | unique), members: ([$hit[].members[]] + [$f])}])
  | .[]
  | ([.members[] | select(.tool != "govulncheck" and .severity != "UNKNOWN")]) as $rated
  | {ids: (.ids | sort_by(startswith("CVE-") | not)),
     package: .members[0].name, version: .members[0].version,
     severity: ((if ($rated | length) > 0 then $rated else .members end) | max_by(.severity | rank).severity),
     tools: ([.members[].tool] | unique)})
| sort_by(-(.severity | rank), .package, .ids[0])'

# -------------------------------------------------------------------- scan ----

cmd_scan() {
  local target="" fail_on="" outdir=./secscan-report s
  SKIP=()
  while (($#)); do
    case $1 in
      --fail-on) [[ ${2:-} =~ ^(CRITICAL|HIGH|MEDIUM|LOW)$ ]] || die "--fail-on needs CRITICAL, HIGH, MEDIUM or LOW"
        fail_on=$2; shift 2 ;;
      --output-dir) [[ -n ${2:-} ]] || die "--output-dir needs a directory"; outdir=$2; shift 2 ;;
      --skip) [[ " ${SCANNERS[*]} " == *" ${2:-?} "* ]] || die "--skip needs one of: ${SCANNERS[*]}"
        SKIP+=("$2"); shift 2 ;;
      -*) die "unknown option: $1" ;;
      *) [[ -z $target ]] || die "only one target is allowed"; target=$1; shift ;;
    esac
  done
  [[ -n $target ]] || die "missing target"
  local all_skipped=1
  for s in "${SCANNERS[@]}"; do skipped "$s" || all_skipped=0; done
  ((all_skipped == 0)) || die "every scanner is skipped"
  [[ ${SECSCAN_STALE_DB:-warn} =~ ^(warn|fail)$ ]] || die "SECSCAN_STALE_DB must be warn or fail"

  classify_target "$target"
  # Ignore files come from the scanned directory, never from inside an image (FR-IGN-03).
  if [[ $KIND == dir ]]; then IGNORE_ROOT=$ROOT; else IGNORE_ROOT=$PWD; fi

  mkdir -p "$outdir" 2>/dev/null && [[ -w $outdir ]] ||
    die "output directory is not writable: $outdir (try: docker run --user \"\$(id -u):\$(id -g)\")"
  OUT=$(cd "$outdir" && pwd)
  rm -f "$OUT"/{sbom.cdx,summary,trivy,grype,osv,gitleaks-git,gitleaks-dir}.json \
    "$OUT"/govulncheck-*.json "$OUT/summary.txt"
  WORK=$(mktemp -d)
  trap 'rm -rf "$WORK"' EXIT
  SBOM=$OUT/sbom.cdx.json
  # From $WORK, so no tool reads a config file from the target.
  local versions
  versions=$(cd "$WORK" && cmd_version)
  echo "$versions" >&2
  if [[ $KIND != dir ]]; then
    progress "extracting image layers"
    extract_layers
  fi

  # Freshness (NFR-FRESH-02).
  local stale="" metadata_ok=1
  stale=$(stale_databases) || metadata_ok=0
  if ((!metadata_ok)); then
    echo "WARNING: database metadata is missing or unreadable: $DB/metadata.json" >&2
  elif [[ -n $stale ]]; then
    echo "WARNING: stale vulnerability database(s), older than ${SECSCAN_DB_MAX_AGE_DAYS:-5} days: ${stale//$'\n'/ }" >&2
  fi

  declare -A status
  for s in "${SCANNERS[@]}"; do
    if skipped "$s"; then status[$s]=SKIPPED; else status[$s]=PENDING; fi
  done

  if [[ ${status[gitleaks]} == PENDING ]]; then
    progress "running gitleaks"
    if run_gitleaks; then status[gitleaks]=OK; else status[gitleaks]=NOT_SCANNED; fi
  fi

  local sbom_ok=1
  progress "generating SBOM"
  syft scan "$(syft_source)" -o "cyclonedx-json=$SBOM" -q && [[ -s $SBOM ]] || sbom_ok=0
  for s in trivy grype osv; do
    [[ ${status[$s]} == PENDING ]] || continue
    status[$s]=NOT_SCANNED
    progress "running $s"
    if ((sbom_ok && metadata_ok)) && db_present "$s" && "run_$s"; then status[$s]=OK; fi
  done
  # With nothing to look up, "OK" would read as "checked and clean".
  [[ ${status[osv]} == OK ]] && jq -e '.components == []' "$WORK/sbom.cdx.json" >/dev/null && status[osv]=N/A

  if [[ ${status[govulncheck]} == PENDING ]]; then
    if ! GO_TARGETS=$(go_targets); then
      status[govulncheck]=NOT_SCANNED
    elif [[ -z $GO_TARGETS ]]; then
      status[govulncheck]=N/A
    elif ((metadata_ok)) && db_present govulncheck && { progress "running govulncheck"; run_govulncheck; }; then
      status[govulncheck]=OK
    else
      status[govulncheck]=NOT_SCANNED
    fi
  fi

  report "$fail_on" "$stale" "$((!metadata_ok))"
}

# Reads cmd_scan's status array (bash dynamic scoping).
report() {
  local fail_on=$1 stale=$2 metadata_bad=$3 s code=0

  local findings secrets=0 uncovered='[]' statuses ignores='[]' f
  findings=$(collect_findings | jq "$MERGE")
  if compgen -G "$OUT/gitleaks-*.json" >/dev/null; then
    secrets=$(cat "$OUT"/gitleaks-*.json | jq -s '(add // []) | unique_by([.RuleID, .File, .StartLine]) | length')
  fi
  [[ -s $SBOM ]] && uncovered=$(jq --argjson have "$OSV_PURL_TYPES" '
    [.components[]?.purl // empty | capture("^pkg:(?<t>[^/]+)/").t] | unique - $have' "$SBOM")
  statuses=$(for s in "${SCANNERS[@]}"; do printf '%s %s\n' "$s" "${status[$s]}"; done |
    jq -R 'split(" ") | {(.[0]): .[1]}' | jq -s add)
  for f in .trivyignore .grype.yaml osv-scanner.toml .gitleaksignore .govulncheckignore; do
    [[ -f $IGNORE_ROOT/$f ]] && ignores=$(jq --arg f "$f" '. + [$f]' <<<"$ignores")
  done

  if [[ -n $fail_on ]]; then
    # Printed, not `jq -e`: a jq error must reach the ERR trap instead of reading as "no breach".
    code=$(jq --arg t "$fail_on" --argjson secrets "$secrets" '
      def rank: {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}[.] // 0;
      if $secrets > 0 or any(.[]; (.severity | rank) >= ($t | rank)) then 1 else 0 end' <<<"$findings")
  fi
  [[ -n $stale && ${SECSCAN_STALE_DB:-warn} == fail ]] && code=2
  ((metadata_bad)) && code=2
  [[ " ${status[*]} " == *" NOT_SCANNED "* ]] && code=2

  local tools databases
  tools=$(sed '/^databases:/,$d' <<<"$versions" |
    jq -Rn '[inputs | capture("^(?<key>[^:]+): +(?<value>.*)$")] | from_entries')
  databases=$(jq -ce objects "$DB/metadata.json" 2>/dev/null) || databases='{}'

  # Findings go through stdin: a large repository exceeds the argument length limit.
  jq --arg target "$ROOT" --argjson scanners "$statuses" --argjson secrets "$secrets" \
    --argjson tools "$tools" --argjson databases "$databases" \
    --argjson uncovered "$uncovered" --argjson ignores "$ignores" \
    --arg stale "$stale" --argjson code "$code" '. as $findings | {
      target: $target, exit_code: $code, tools: $tools, databases: $databases,
      scanners: $scanners, secrets: $secrets,
      counts: (reduce $findings[] as $f ({CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0,UNKNOWN:0}; .[$f.severity] += 1)),
      stale_databases: ($stale | split("\n") | map(select(. != ""))),
      ignore_files: $ignores, not_covered_by_osv: $uncovered, findings: $findings}' \
    <<<"$findings" >"$OUT/summary.json"

  # The terminal already showed the versions; the saved report needs its own copy.
  echo "$versions" >"$OUT/summary.txt"
  jq -r '
    "secscan summary: \(.target)",
    (.scanners | to_entries[] | "  \(.key): \(.value)"),
    "  secrets: \(.secrets)",
    "  vulnerabilities: " + (.counts | to_entries | map("\(.key)=\(.value)") | join(" ")),
    (.findings[:50][] | "    \(.severity)  \(.ids[0])  \(.package)@\(.version)  [\(.tools | join(","))]"),
    (if (.findings | length) > 50 then "    ... see summary.json" else empty end),
    (if .ignore_files != [] then "  ignore files applied: \(.ignore_files | join(" "))" else empty end),
    (if .not_covered_by_osv != [] then "  not covered by OSV: \(.not_covered_by_osv | join(" "))" else empty end),
    "  exit code: \(.exit_code)"
  ' "$OUT/summary.json" | tee -a "$OUT/summary.txt"
  exit "$code"
}

# ---------------------------------------------------------------- commands ----

cmd_sbom() {
  (($# >= 1 && $# <= 2)) || die "usage: secscan sbom <target> [output]"
  local output=${2:-sbom.cdx.json}
  [[ $output == *.cdx.json || $(basename "$output") == bom.json ]] ||
    die "output must be named bom.json or end in .cdx.json"
  classify_target "$1"
  syft scan "$(syft_source)" -o "cyclonedx-json=$output" -q || die "syft failed"
}

cmd_version() {
  # Captured first: piping into `grep -m1` can SIGPIPE the tool under pipefail.
  line() {
    local out
    out=$("$@" 2>/dev/null) && out=$(grep -m1 -iE 'version|^v?[0-9]|scanner:' <<<"$out") &&
      grep -oE 'v?[0-9]+\.[0-9]+[^[:space:]]*' <<<"$out" || echo unavailable
  }
  echo "gitleaks:    $(line gitleaks version)"
  echo "govulncheck: $(line govulncheck -db "file://$DB/govuln" -version)"
  echo "grype:       $(line grype version)"
  echo "osv-scanner: $(line osv-scanner --version)"
  echo "syft:        $(line syft version)"
  echo "trivy:       $(line trivy --version)"
  echo "databases:"
  jq -r 'to_entries | sort_by(.key)[] | "  \((.key + ":           ")[0:12]) \(.value)"' \
    "$DB/metadata.json" 2>/dev/null || echo "  unavailable"
}

case ${1:-} in
  scan) shift; cmd_scan "$@" ;;
  sbom) shift; cmd_sbom "$@" ;;
  version) cmd_version ;;
  -h | --help | help) usage ;;
  *) usage >&2; exit 2 ;;
esac
