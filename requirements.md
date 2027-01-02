# Project Specification: `sec-scanner`

## 1. Project Overview

Build an open-source, daily-updated, air-gapped DevSecOps security scanner Docker image repository (`ghcr.io/timzhangsec/sec-scanner` and Docker Hub) that bundles leading open-source security tools along with pre-baked offline vulnerability databases, plus ready-to-use CI/CD templates for GitLab CI and GitHub Actions.

### 1.1 Users and Scenarios

| ID | User | Scenario |
|----|------|----------|
| UC-01 | CI pipeline owner (connected) | Scan a source directory in GitHub Actions or GitLab CI with one command and fail the job on a severity threshold. |
| UC-02 | Operator of an air-gapped network | Mirror the image into an internal registry and scan without any network access. |
| UC-03 | Release engineer | Scan a container image exported as a `docker save` or OCI archive. |

### 1.2 Non-Goals

- Pulling images from a registry, or using a Docker socket, during a scan.
- A server, web UI, or results database.
- Automatic remediation.
- IaC / misconfiguration and license scanning.
- Offline OSV-Scanner coverage of OS packages (see FR-IMG-03).

### 1.3 Decisions

| ID | Decision |
|----|----------|
| D-01 | A stale vulnerability database produces a prominent warning by default; users can configure it to fail the scan. |
| D-02 | Every daily build uses the newest stable version of each tool and base image that is at least 3 days old, and refreshes the vulnerability databases. |
| D-03 | `secscan scan` accepts directories, `docker save` archives, and OCI archives. |
| D-04 | Gitleaks is the secret scanner. It is feature complete upstream (security patches only), so replacement (for example by Betterleaks) is a tracked risk. |

---

## 2. Target Repository Structure

```text
sec-scanner/
├── Dockerfile                    # Multi-stage Dockerfile supporting 5 build targets
├── docker-bake.hcl               # Buildx bake config; receives resolved versions and digests
├── Makefile                      # Local build and test shortcuts
├── versions.env                  # Last versions that built and passed the tests
├── scripts/
│   ├── secscan.sh                # Unified CLI wrapper installed as /usr/local/bin/secscan
│   ├── resolve-versions.sh       # Version selection (FR-VER-01, FR-VER-03)
│   ├── sync-govulndb.sh          # Downloads the Go vulnerability database for offline use
│   ├── update-readme.sh          # Rewrites the README version table
│   └── wrappers/                 # Offline defaults for osv-scanner and govulncheck
├── templates/
│   ├── gitlab-ci.yml             # Drop-in GitLab CI template
│   └── github-workflow.yml       # GitHub Actions workflow example
├── test/
│   ├── secscan_test.sh           # CLI tests with stub scanners
│   ├── resolve_versions_test.sh  # Version selection tests
│   ├── smoke.sh                  # Offline test of the built images
│   └── fixtures/                 # Known-vulnerable samples and expected findings
├── .github/
│   └── workflows/
│       ├── daily-build.yml       # Daily build, publish, README update
│       └── build-test.yml        # Build and offline test, used for new and fallback versions
├── .gitignore
├── LICENSE
├── NOTICE                        # Attribution for bundled tools and vulnerability data
├── requirements.md               # This specification
└── README.md                     # Documentation with auto-updated version table
```

---

## 3. Images and Multi-Stage `Dockerfile`

### 3.1 Base Image, Architecture, Versions

- **FR-BLD-01**: Use the Alpine version selected by FR-VER-01 for the `base` stage, run `apk update && apk upgrade --no-cache`, and install `ca-certificates`, `bash`, `curl`, `wget`, `git`, `jq`, `unzip`.
- **FR-BLD-02**: Support `linux/amd64` and `linux/arm64` using the Buildx `TARGETARCH` / `TARGETOS` arguments.
- **FR-BLD-03**: Accept `TRIVY_VERSION`, `GRYPE_VERSION`, `SYFT_VERSION`, `OSV_VERSION`, `GITLEAKS_VERSION`, `GOVULNCHECK_VERSION` as build arguments, filled by version resolution (FR-VER-01).
- **FR-BLD-04**: Databases are architecture independent. Each is downloaded once per build run (on `$BUILDPLATFORM`) and reused by every platform and variant.

### 3.2 Five Build Targets (`--target`)

All databases are stored under `/opt/vuln-db/<tool>`. Each variant also records every database's build or download timestamp in `/opt/vuln-db/metadata.json`.

**FR-OFF-01**: In every variant, the bare tool command runs offline by default with no extra flags. Use environment variables where the tool supports them. Where it does not (`osv-scanner` offline mode, `govulncheck` database URL), provide a wrapper on `PATH` that adds the flag.

1. **`trivy`** (`:trivy`)
   - Binary: from `aquasec/trivy:${TRIVY_VERSION}` at the resolved digest, or the release binary for `TARGETARCH`.
   - Databases: download the main DB (`trivy image --download-db-only`) and Java DB (`trivy image --download-java-db-only`).
   - Env: `TRIVY_CACHE_DIR=/opt/vuln-db/trivy`, `TRIVY_SKIP_DB_UPDATE=true`, `TRIVY_SKIP_JAVA_DB_UPDATE=true`, `TRIVY_OFFLINE_SCAN=true`, `TRIVY_SKIP_CHECK_UPDATE=true`, `TRIVY_SKIP_VERSION_CHECK=true`, `TRIVY_DISABLE_TELEMETRY=true`. Set the update-skipping variables only after the build-time download.
2. **`grype`** (`:grype`)
   - Binaries: `grype` from `anchore/grype:v${GRYPE_VERSION}` and `syft` from `anchore/syft:v${SYFT_VERSION}`, at the resolved digests.
   - Database: `grype db update` during build.
   - Env: `GRYPE_DB_CACHE_DIR=/opt/vuln-db/grype`, `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_VALIDATE_AGE=false` (staleness is handled by NFR-FRESH-02; Grype's default rejects databases older than 5 days), `GRYPE_CHECK_FOR_APP_UPDATE=false`, `SYFT_CHECK_FOR_APP_UPDATE=false`.
3. **`osv`** (`:osv`)
   - Binary: `osv-scanner` release binary for `OSV_VERSION` and `TARGETARCH`.
   - Database: `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip` for `Go`, `PyPI`, `npm`, `Maven`, `crates.io`, `RubyGems`, `Packagist`, `NuGet`.
   - Env: `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/vuln-db/osv`. Arrange files in the layout the resolved version expects (current docs: `<dir>/osv-scalibr/<ECOSYSTEM>/all.zip`).
   - Offline scans need `--offline`, which disables transitive dependency resolution and call analysis.
4. **`govulncheck`** (`:govulncheck`)
   - Toolchain and binary: Go from `golang:<version>-alpine` (version per FR-VER-01) at the resolved digest, and `golang.org/x/vuln/cmd/govulncheck@v${GOVULNCHECK_VERSION}`.
   - Database: download and unpack `https://vuln.go.dev/vulndb.zip` into `/opt/vuln-db/govuln`.
   - `govulncheck` must be given `-db file:///opt/vuln-db/govuln`; it has no environment variable for the database URL.
   - Env: `GOPROXY=off`, `GOTOOLCHAIN=local`. Disable Go telemetry at build time.
   - Source mode precondition: dependencies are in `vendor/` or a mounted module cache. Binary mode (`-mode binary`) needs neither.
5. **`all`** (`:latest`, `:all`)
   - `COPY --from=` binaries, the Go toolchain, and `/opt/vuln-db/*` from the four stages above (no second download).
   - Add `gitleaks` from `zricethezav/gitleaks:v${GITLEAKS_VERSION}` at the resolved digest, with built-in rules.
   - Install `scripts/secscan.sh` as `/usr/local/bin/secscan` (`chmod +x`).
   - Carry over all environment variables and wrappers above.

### 3.3 Runtime

- **NFR-RUN-01**: Images work as a non-root user. Any cache directory a tool writes to is writable by that user.
- **NFR-RUN-02**: Scanning a mounted Git repository owned by another UID works (Git `safe.directory`).
- **NFR-RUN-03**: A scan makes no network connection, including version checks and telemetry.

---

## 4. Unified CLI (`scripts/secscan.sh`)

Bash wrapper `/usr/local/bin/secscan` in the `all` image.

### 4.1 Commands

- **FR-CLI-01** `secscan version`: print the versions of all 6 tools and each database timestamp.
- **FR-CLI-02** `secscan sbom <target> [output]`: write a CycloneDX JSON SBOM with `syft`. Default output is `sbom.cdx.json`. The output name must be `bom.json` or end in `.cdx.json` so that OSV-Scanner recognizes it.
- **FR-CLI-03** `secscan scan <target> [--fail-on CRITICAL|HIGH|MEDIUM|LOW] [--output-dir DIR] [--skip SCANNER]...`: `<target>` is a directory, a `docker save` archive, or an OCI archive. Default output directory is `./secscan-report/`.
- **FR-CLI-04** `--skip` accepts `gitleaks`, `trivy`, `grype`, `osv`, or `govulncheck` and may be repeated. A skipped scanner is marked `SKIPPED` in the summary and does not cause exit `2`. Skipping every scanner is a usage error.
- **FR-CLI-05** `secscan scan` prints the tool versions and database timestamps before scanning, then one progress line per step, on stderr. `summary.json` and `summary.txt` record the same versions and timestamps.

### 4.2 Scan Steps

1. Check database age (NFR-FRESH-02).
2. Secrets: `gitleaks git` if the directory has `.git`, and `gitleaks dir` for the working tree. Always redact secret values (`--redact`).
3. Generate one `sbom.cdx.json`.
4. `trivy sbom sbom.cdx.json`
5. `grype sbom:sbom.cdx.json`
6. `osv-scanner scan source --offline -L sbom.cdx.json`
7. `govulncheck` for every `go.mod` found outside `vendor/`.
8. Write per-tool JSON reports and a concise summary, then exit per 4.3.

For image archives:

- **FR-IMG-01**: Secret scanning covers the extracted content of every layer, so a secret deleted in a later layer is still found.
- **FR-IMG-02**: `govulncheck -mode binary` runs on each Go binary found in the image.
- **FR-IMG-03**: OS packages are covered by Trivy and Grype only. Ecosystems without a bundled OSV database are listed in the summary as not covered by OSV; this alone is not an error. When no package is left for OSV-Scanner to look up, `osv` is marked `N/A`.

### 4.3 Results and Exit Codes

| Exit | Meaning |
|------|---------|
| `0` | All applicable scanners that were not skipped completed, and the threshold was not breached. |
| `1` | All applicable scanners that were not skipped completed, and the threshold was breached. |
| `2` | Usage error, a scanner failed or could not scan an applicable target, or a database is stale in fail mode. Takes precedence over `1`. |

- **FR-RES-01**: Exit `2` caused by a scanner still writes the findings collected so far and marks each incomplete scanner as `NOT_SCANNED`. A missing or empty database, or `go.mod` dependencies unavailable offline, are such cases.
- **FR-RES-02**: Findings for the same package version and vulnerability (matching IDs or aliases) are merged in the summary, keeping the highest severity.
- **FR-RES-03**: With `--fail-on`, any secret finding breaches the threshold. A `govulncheck` finding whose vulnerable symbol is reachable counts as `HIGH` unless another tool rates the same vulnerability. Unknown severity is reported and does not breach.
- **FR-RES-04**: Determine `govulncheck` findings from its JSON output, not its exit code, which is `0` in JSON mode even when vulnerabilities exist.
- **FR-RES-05**: Without `--fail-on`, findings do not change the exit code.

### 4.4 Ignore Lists

- **FR-IGN-01**: `secscan` applies each tool's native ignore file: `.trivyignore`, `.grype.yaml`, `osv-scanner.toml`, `.gitleaksignore`.
- **FR-IGN-02**: `govulncheck` has no suppression support, so `secscan` filters out the vulnerability IDs listed in `.govulncheckignore` (one ID per line).
- **FR-IGN-03**: Ignore files are read from the root of the scanned directory, or from the working directory when scanning an image archive. Files inside a scanned image are never used.
- **FR-IGN-04**: The summary lists the ignore files that were applied. Ignore entries are per tool: a vulnerability ignored in one tool still counts if another tool reports it.

### 4.5 Database Freshness

- **NFR-FRESH-01**: At publish time, every bundled database is no more than 72 hours old.
- **NFR-FRESH-02**: If any database is older than `SECSCAN_DB_MAX_AGE_DAYS` (default `5`), `secscan` prints a warning naming it. With `SECSCAN_STALE_DB=fail` (default `warn`), the scan exits `2`.

---

## 5. GitHub Actions (`.github/workflows/daily-build.yml`)

### 5.1 Triggers

- Daily at `00:00 UTC` (`cron: '0 0 * * *'`).
- `workflow_dispatch`.
- Push to `main` modifying `Dockerfile`, `docker-bake.hcl`, or `scripts/**`.

### 5.2 Version Resolution (D-02)

- **FR-VER-01**: At the start of each run, select once the newest stable version published at least 3 days earlier, and use that result for every target and platform. Sources: GitHub Releases (with `GITHUB_TOKEN`) for Trivy, Grype, Syft, OSV-Scanner, and Gitleaks; the Go module proxy (`https://proxy.golang.org/golang.org/x/vuln/@v/list` and each version's `.info`) for `govulncheck`, whose GitHub Releases lag behind its tags; the Go and Alpine release dates for the base images. The cooldown does not apply to vulnerability databases or to `apk upgrade`.
- **FR-VER-02**: Record the selected versions and image digests in the build provenance and the README version table.
- **FR-VER-03**: Maintain a denylist of known-compromised versions, including Trivy `0.69.4` to `0.69.6` (GHSA-69fq-xp46-6x23). Selection and fallback never use a denylisted version.
- **FR-VER-04**: If the build or tests fail with the selected versions, rebuild and test with the versions of the last successful publish and the current databases, and raise an alert.

### 5.3 Supply Chain

- **NFR-SEC-01**: Resolve base and tool images to digests at the start of each run and build from those digests. Pin GitHub Actions by commit SHA.
- **NFR-SEC-02**: Verify downloaded binaries against published signatures, or checksums where no signature exists.
- **NFR-SEC-03**: Grant each job the minimum permissions. Build and test jobs have no registry credentials beyond what staging the tested image requires.
- **NFR-SEC-04**: Sign published images (cosign) and attach an SBOM and provenance.

### 5.4 Build, Test, Publish

- **FR-CI-01**: Build all 5 targets for both architectures in a way that gives every variant and platform the same database snapshot.
- **FR-CI-02**: Before publishing, run every variant on both architectures with `docker run --network none` against `test/fixtures/`.
- **FR-CI-03**: Each tool must report the expected findings for its fixtures (specific vulnerability IDs, and a synthetic secret generated at test time). A zero exit code alone does not pass.
- **FR-CI-04**: The published digest is the tested digest; nothing is rebuilt after testing.
- **FR-CI-05**: If a database download fails, or the fallback build (FR-VER-04) also fails, publish nothing and leave the existing tags unchanged.

### 5.5 Registries and Tags

- GHCR: `ghcr.io/${{ github.repository_owner }}/sec-scanner`, using `GITHUB_TOKEN`.
- Docker Hub: `${{ secrets.DOCKERHUB_USERNAME }}/sec-scanner`, only if `DOCKERHUB_USERNAME` is configured.
- Tags:
  - `all` -> `:latest`, `:all`, `:YYYY-MM-DD`
  - `trivy` -> `:trivy`, `:trivy-YYYY-MM-DD`
  - `grype` -> `:grype`, `:grype-YYYY-MM-DD`
  - `osv` -> `:osv`, `:osv-YYYY-MM-DD`
  - `govulncheck` -> `:govulncheck`, `:govulncheck-YYYY-MM-DD`

### 5.6 README Update

Update the version and database build date table between `<!-- VERSION_TABLE_START -->` and `<!-- VERSION_TABLE_END -->` and commit it to `main`.

---

## 6. CI/CD Templates and Documentation

- **`templates/gitlab-ci.yml`**
  - Generate `gl-sbom.cdx.json` once, then run vulnerability and secret scans in parallel offline jobs.
  - Upload the SBOM as `artifacts:reports:cyclonedx`.
  - Take the image from an overridable `SECSCAN_IMAGE` variable so it can point to an internal registry.
- **`templates/github-workflow.yml`**: show single-command `secscan` usage and individual tool usage.
- **`README.md`** (English, optional Chinese quickstart):
  - Architecture and SBOM-first workflow diagram.
  - Image variant comparison table.
  - Auto-updated tool versions and database timestamps.
  - Offline usage (`docker run --network none`), including image archive scanning and the Go dependency precondition.
  - `--skip` and ignore file usage, including the per-tool limitation (FR-IGN-04).
  - Moving the image into an air-gapped registry (`skopeo copy` or `docker save` / `docker load`).
  - GitLab integration: `include: remote` for connected instances, `include: local` or `include: project` for air-gapped ones. GitHub Actions integration.
  - Data sources, licenses, and attribution (also in `NOTICE`).

---

## 7. Acceptance Criteria

| ID | Given / When / Then | Covers |
|----|---------------------|--------|
| AC-01 | Given no network, when each variant scans its fixtures with the bare tool command, then all expected findings are reported. | FR-OFF-01, NFR-RUN-03 |
| AC-02 | Given an empty or missing database, when `secscan scan` runs, then it exits `2`, never `0`. | FR-RES-01 |
| AC-03 | Given a database older than the limit, when a clean target is scanned, then `warn` mode exits `0` with a warning and `fail` mode exits `2`. | NFR-FRESH-02 |
| AC-04 | Given a fixture whose highest finding is one `HIGH` vulnerability and which has no secrets, when scanned, then `--fail-on HIGH` exits `1` and `--fail-on CRITICAL` exits `0`. | FR-RES-03 |
| AC-05 | Given a Go module with unavailable dependencies, when scanned, then `govulncheck` shows `NOT_SCANNED` and exit is `2`. | FR-RES-01 |
| AC-06 | Given an image archive with a secret added in one layer and deleted in the next, when scanned, then the secret is reported. | FR-IMG-01 |
| AC-07 | Given a failed database download, when the daily build runs, then no tag changes. | FR-CI-05 |
| AC-08 | Given a newly selected tool version that fails the tests, when the daily build runs, then images with the last good versions and current databases are published and an alert is raised. | FR-VER-04 |
| AC-09 | Given a Go module with unavailable dependencies, when scanned with `--skip govulncheck`, then `govulncheck` shows `SKIPPED` and does not cause exit `2`. | FR-CLI-04 |
| AC-10 | Given a vulnerability listed in the ignore file of every tool that reports it, when scanned with `--fail-on` and no other findings, then exit is `0`. | FR-IGN-01, FR-IGN-02 |

---

## 8. Open Questions

Values and behaviors below are proposals or gaps that need confirmation.

| ID | Question | Current proposal |
|----|----------|------------------|
| Q-01 | Database age limits (NFR-FRESH-01, NFR-FRESH-02) | 72 hours at publish, 5 days at scan time |
| Q-03 | Secret, reachable-finding, and unknown-severity rules (FR-RES-03) | As written |
| Q-05 | Should the GitLab template also produce `gl-dependency-scanning-report.json` for the security dashboard? | Not in the first release; SBOM report only |
| Q-06 | Maximum image size per variant and maximum build duration | Not set; measure the first build and check registry and runner limits |
| Q-07 | How long are dated tags kept? | Not set |
| Q-09 | How are image archives handled (FR-IMG-01, FR-IMG-02)? | Every layer for secrets; binary mode for Go |
