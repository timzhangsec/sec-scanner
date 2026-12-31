# Uses BuildKit's built-in frontend on purpose: a "# syntax=" line would pull an unpinned image.
# Targets: trivy, grype, osv, govulncheck, all.
# All *_IMAGE and *_VERSION arguments come from versions.env (scripts/resolve-versions.sh).

ARG ALPINE_IMAGE
ARG GO_IMAGE
ARG TRIVY_IMAGE
ARG GRYPE_IMAGE
ARG SYFT_IMAGE
ARG GITLEAKS_IMAGE

FROM ${TRIVY_IMAGE} AS trivy-bin
FROM ${GRYPE_IMAGE} AS grype-bin
FROM ${SYFT_IMAGE} AS syft-bin
FROM ${GITLEAKS_IMAGE} AS gitleaks-bin
FROM ${GO_IMAGE} AS go-dist
FROM --platform=$BUILDPLATFORM ${TRIVY_IMAGE} AS trivy-host
FROM --platform=$BUILDPLATFORM ${GRYPE_IMAGE} AS grype-host

# ---------------------------------------------------------------- databases ----
# Architecture independent: built once on the build platform, copied everywhere
# (FR-BLD-04). DB_SNAPSHOT busts the cache so each run downloads fresh data.

FROM --platform=$BUILDPLATFORM ${ALPINE_IMAGE} AS db-base
RUN apk add --no-cache bash ca-certificates curl jq unzip && mkdir -p /opt/vuln-db/.meta

FROM db-base AS trivy-db
COPY --from=trivy-host /usr/local/bin/trivy /usr/local/bin/trivy
ARG DB_SNAPSHOT
RUN <<EOF
set -eu
d=/opt/vuln-db/trivy
# The Java DB is about 1 GB; a dropped connection must not fail the daily build.
retry() { "$@" || { sleep 30; "$@"; } || { sleep 90; "$@"; }; }
retry trivy image --cache-dir "$d" --download-db-only --disable-telemetry --skip-version-check
retry trivy image --cache-dir "$d" --download-java-db-only --disable-telemetry --skip-version-check
for pair in trivy:db trivy-java:java-db; do
  jq --arg k "${pair%:*}" '{($k): (.UpdatedAt | sub("\\.[0-9]+"; ""))}' "$d/${pair#*:}/metadata.json" \
    > "/opt/vuln-db/.meta/${pair%:*}.json"
done
# Trivy writes its scan cache next to the database and the runtime UID is unknown.
chmod -R a+rwX "$d"
EOF

FROM db-base AS grype-db
COPY --from=grype-host /grype /usr/local/bin/grype
ARG DB_SNAPSHOT
RUN <<EOF
set -eu
export GRYPE_DB_CACHE_DIR=/opt/vuln-db/grype GRYPE_CHECK_FOR_APP_UPDATE=false
grype db update || { sleep 30; grype db update; }
grype db status -o json | jq -e '{grype: (.built | sub("\\.[0-9]+"; ""))}' > /opt/vuln-db/.meta/grype.json
chmod -R a+rX /opt/vuln-db/grype
EOF

FROM db-base AS osv-db
ARG DB_SNAPSHOT
RUN <<EOF
set -eu
for eco in Go PyPI npm Maven crates.io RubyGems Packagist NuGet; do
  d=/opt/vuln-db/osv/osv-scalibr/$eco
  mkdir -p "$d"
  curl -fsSL --retry 3 -o "$d/all.zip" "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip"
  unzip -tq "$d/all.zip"
done
jq -n '{osv: (now | todateiso8601)}' > /opt/vuln-db/.meta/osv.json
chmod -R a+rX /opt/vuln-db/osv
EOF

FROM db-base AS govuln-db
COPY --chmod=755 scripts/sync-govulndb.sh /usr/local/bin/sync-govulndb
ARG DB_SNAPSHOT
RUN <<EOF
set -eu
sync-govulndb /opt/vuln-db/govuln
jq -n '{govulncheck: (now | todateiso8601)}' > /opt/vuln-db/.meta/govulncheck.json
EOF

# ------------------------------------------------------------------ binaries ----

FROM db-base AS osv-bin
ARG OSV_VERSION
ARG TARGETOS
ARG TARGETARCH
RUN <<EOF
set -eu
base=https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}
name=osv-scanner_${TARGETOS}_${TARGETARCH}
cd /tmp
curl -fsSL --retry 3 -O "$base/$name"
curl -fsSL --retry 3 -O "$base/osv-scanner_SHA256SUMS"
# shortcut: checksum only; verify the SLSA provenance once slsa-verifier is worth a build dependency.
grep " $name\$" osv-scanner_SHA256SUMS | sha256sum -c -
install -m 755 "$name" /osv-scanner
EOF

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS govulncheck-bin
ARG GOVULNCHECK_VERSION
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go install golang.org/x/vuln/cmd/govulncheck@v${GOVULNCHECK_VERSION} \
    && cp "$(find /go/bin -type f -name govulncheck)" /govulncheck

# ------------------------------------------------------------------- runtime ----

FROM ${ALPINE_IMAGE} AS runtime
RUN apk update && apk upgrade --no-cache \
    && apk add --no-cache bash ca-certificates curl git jq tar unzip wget zstd \
    && adduser -D -u 10001 scanner \
    && git config --system --add safe.directory '*' \
    && mkdir -p /src /opt/vuln-db
# Offline defaults for every tool. Variables for absent tools are inert.
ENV HOME=/tmp \
    TRIVY_CACHE_DIR=/opt/vuln-db/trivy \
    TRIVY_CACHE_BACKEND=memory \
    TRIVY_SKIP_DB_UPDATE=true \
    TRIVY_SKIP_JAVA_DB_UPDATE=true \
    TRIVY_OFFLINE_SCAN=true \
    TRIVY_SKIP_CHECK_UPDATE=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    TRIVY_DISABLE_TELEMETRY=true \
    GRYPE_DB_CACHE_DIR=/opt/vuln-db/grype \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_DB_VALIDATE_AGE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/vuln-db/osv
WORKDIR /src
CMD ["bash"]

FROM runtime AS go-runtime
COPY --from=go-dist /usr/local/go /usr/local/go
COPY --from=govulncheck-bin /govulncheck /usr/local/libexec/govulncheck
COPY --chmod=755 scripts/wrappers/govulncheck.sh /usr/local/bin/govulncheck
ENV PATH=/usr/local/go/bin:$PATH \
    GOPATH=/go \
    GOCACHE=/tmp/go-build \
    GOPROXY=off \
    GOTOOLCHAIN=local \
    CGO_ENABLED=0 \
    XDG_CONFIG_HOME=/etc/secscan-xdg
RUN go telemetry off && mkdir -p /go/pkg/mod && chmod -R a+rwX /go && chmod -R a+rX /etc/secscan-xdg

FROM runtime AS trivy
COPY --from=trivy-bin /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=trivy-db /opt/vuln-db /opt/vuln-db
RUN jq -s add /opt/vuln-db/.meta/*.json > /opt/vuln-db/metadata.json
USER scanner

FROM runtime AS grype
COPY --from=grype-bin /grype /usr/local/bin/grype
COPY --from=syft-bin /syft /usr/local/bin/syft
COPY --from=grype-db /opt/vuln-db /opt/vuln-db
RUN jq -s add /opt/vuln-db/.meta/*.json > /opt/vuln-db/metadata.json
USER scanner

FROM runtime AS osv
COPY --from=osv-bin /osv-scanner /usr/local/libexec/osv-scanner
COPY --chmod=755 scripts/wrappers/osv-scanner.sh /usr/local/bin/osv-scanner
COPY --from=osv-db /opt/vuln-db /opt/vuln-db
RUN jq -s add /opt/vuln-db/.meta/*.json > /opt/vuln-db/metadata.json
USER scanner

FROM go-runtime AS govulncheck
COPY --from=govuln-db /opt/vuln-db /opt/vuln-db
RUN jq -s add /opt/vuln-db/.meta/*.json > /opt/vuln-db/metadata.json
USER scanner

FROM go-runtime AS all
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=grype /usr/local/bin/grype /usr/local/bin/syft /usr/local/bin/
COPY --from=osv /usr/local/libexec/osv-scanner /usr/local/libexec/osv-scanner
COPY --from=osv /usr/local/bin/osv-scanner /usr/local/bin/osv-scanner
COPY --from=gitleaks-bin /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy /opt/vuln-db /opt/vuln-db
COPY --from=grype /opt/vuln-db /opt/vuln-db
COPY --from=osv /opt/vuln-db /opt/vuln-db
COPY --from=govulncheck /opt/vuln-db /opt/vuln-db
COPY --chmod=755 scripts/secscan.sh /usr/local/bin/secscan
RUN jq -s add /opt/vuln-db/.meta/*.json > /opt/vuln-db/metadata.json
USER scanner
