# sec-scanner

Offline security scanner images with pre-baked vulnerability databases, rebuilt daily:
Trivy, Grype, Syft, OSV-Scanner, govulncheck and Gitleaks.

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" \
  ghcr.io/timzhangsec/sec-scanner:latest secscan scan . --fail-on HIGH
```

## How it works

```mermaid
flowchart LR
  T[directory or image archive] --> G[gitleaks: secrets]
  T --> S[syft: CycloneDX SBOM]
  S --> A[trivy]
  S --> B[grype]
  S --> C[osv-scanner]
  T --> V[govulncheck: Go only]
  G & A & B & C & V --> R[merged summary and exit code]
```

## Images

| Tag | Contents | Disk usage (amd64, approx.) |
|---|---|---|
| `:latest`, `:all` | every tool and `secscan` | 11.4 GB |
| `:trivy` | Trivy, vulnerability and Java DBs | 5.1 GB |
| `:grype` | Grype, Syft, Grype DB | 5.3 GB |
| `:osv` | OSV-Scanner; Go, PyPI, npm, Maven, crates.io, RubyGems, Packagist, NuGet DBs | 0.7 GB |
| `:govulncheck` | Go toolchain, govulncheck, Go vulnerability DB | 0.5 GB |

Disk usage is what `docker images` shows with the containerd image store: compressed layers plus
unpacked files. `:latest` is about 2.2 GB to download and about 9 GB unpacked.

Dated tags (`:YYYY-MM-DD`, `:trivy-YYYY-MM-DD`, ...) keep a specific day.

## Versions

<!-- VERSION_TABLE_START -->
_Filled in by the daily build._
<!-- VERSION_TABLE_END -->

## `secscan`

```text
secscan version
secscan sbom <dir|image.tar> [output.cdx.json]
secscan scan <dir|image.tar> [--fail-on CRITICAL|HIGH|MEDIUM|LOW] [--output-dir DIR] [--skip SCANNER]...
```

`SCANNER` is `gitleaks`, `trivy`, `grype`, `osv` or `govulncheck`. Reports go to `./secscan-report/`.

| Exit | Meaning |
|---|---|
| 0 | every scanner that was not skipped completed; threshold not breached |
| 1 | every scanner that was not skipped completed; threshold breached |
| 2 | usage error, a scanner could not complete, or stale database in fail mode |

Threshold rules: any secret breaches; a reachable govulncheck finding counts as `HIGH`
unless another tool rates it; unknown severity is reported but does not breach.

| Variable | Default | Meaning |
|---|---|---|
| `SECSCAN_DB_MAX_AGE_DAYS` | `5` | warn when a database is older |
| `SECSCAN_STALE_DB` | `warn` | `fail` turns that warning into exit 2 |

The images run as UID 10001. Pass `--user "$(id -u):$(id -g)"` to write reports into a mounted directory.

### Image archives

No registry access or Docker socket is needed:

```bash
docker save -o app.tar my-app:1.0
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" \
  ghcr.io/timzhangsec/sec-scanner:latest secscan scan app.tar
```

OCI archives work the same way. Every layer is checked for secrets, including files a later layer
deleted. OS packages are covered by Trivy and Grype only, not OSV-Scanner.

### Go projects

govulncheck needs the module's dependencies without network access. Either run `go mod vendor`
first, or mount your module cache:

```bash
-v "$(go env GOMODCACHE):/go/pkg/mod:ro"
```

Without them govulncheck is reported as `NOT_SCANNED` and the scan exits 2. Use
`--skip govulncheck` to accept that explicitly.

### Ignoring findings

| File | Used by |
|---|---|
| `.trivyignore` | Trivy |
| `.grype.yaml` | Grype |
| `osv-scanner.toml` | OSV-Scanner |
| `.gitleaksignore` | Gitleaks |
| `.govulncheckignore` | govulncheck, one vulnerability ID per line (applied by `secscan`) |

Entries are per tool: a vulnerability ignored in one still counts if another reports it. Files are
read from the root of the scanned directory, or from the working directory for image archives.
Files inside a scanned image are never used. Scanning a directory you do not trust also means
trusting its ignore files, so review them.

## Single tools

Each tool works offline with its bare command:

```bash
trivy fs --scanners vuln .
grype dir:.
syft dir:. -o cyclonedx-json
osv-scanner scan source -r .
govulncheck ./...
gitleaks dir .
```

## Air-gapped use

Copy the image on a connected machine, then load it inside:

```bash
skopeo copy docker://ghcr.io/timzhangsec/sec-scanner:latest docker://registry.internal/sec-scanner:latest
# or through removable media
docker save -o sec-scanner.tar ghcr.io/timzhangsec/sec-scanner:latest
docker load -i sec-scanner.tar
```

Databases age from the day the image was built, so copy a fresh image regularly.

## CI integration

**GitLab**, connected instance:

```yaml
include:
  - remote: https://raw.githubusercontent.com/timzhangsec/sec-scanner/main/templates/gitlab-ci.yml
```

Air-gapped instance: copy [`templates/gitlab-ci.yml`](templates/gitlab-ci.yml) into your GitLab and use
`include: local` or `include: project`, with `SECSCAN_IMAGE` set to your registry. The template uploads
the CycloneDX SBOM; it does not produce a security dashboard report.

**GitHub Actions:** see [`templates/github-workflow.yml`](templates/github-workflow.yml).

## Build locally

The databases make this disk-hungry: repeated full builds used about 100 GB. Check free space where
images are stored first. With Docker's containerd image store that is `/var/lib/containerd`, not
Docker's data directory.

```bash
make build              # all five images for this machine
make build TARGET=osv   # or just one
make test               # unit tests, no images needed
make smoke              # offline test of the built images (needs all five)
```

`make build` uses the tested versions in `versions.env`; to try newer ones first, run
`scripts/resolve-versions.sh > versions.env`. Databases are downloaded once per day and then
cached; pass `DB_SNAPSHOT=<any new value>` to download them again.

The daily build selects the newest tool and base image releases that are at least 3 days old,
tests them on both architectures with no network, and falls back to the last good versions if
they fail. It needs `packages: write`; Docker Hub publishing also needs the `DOCKERHUB_USERNAME`
and `DOCKERHUB_TOKEN` secrets.

## 中文快速上手

```bash
# 扫描当前目录，发现 HIGH 及以上漏洞或任何密钥时退出码为 1
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" \
  ghcr.io/timzhangsec/sec-scanner:latest secscan scan . --fail-on HIGH
```

退出码：`0` 通过，`1` 超过阈值，`2` 有扫描器未能完成。Go 项目请先执行 `go mod vendor`。

## Licenses and data sources

This repository is Apache-2.0. Bundled tools and vulnerability data keep their own licenses; see [NOTICE](NOTICE).
