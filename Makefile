# Local builds and tests. Publishing happens only in CI, after tests and signing.
TARGET      ?= default# default (all five), trivy, grype, osv, govulncheck or all
IMAGE       ?= sec-scanner
PLATFORM    ?= linux/$(shell docker version --format '{{.Server.Arch}}')
# A new value re-downloads the databases; the same value reuses the cached ones.
DB_SNAPSHOT ?= $(shell date -u +%F)

.PHONY: help build test smoke

help:
	@echo 'make build [TARGET=osv]   build images for this machine (all five need about 100 GB free)'
	@echo 'make test                 unit tests, no images needed'
	@echo 'make smoke                offline test of the built images (needs all five)'
	@echo 'Options: IMAGE=$(IMAGE) PLATFORM=linux/arm64 DB_SNAPSHOT=<any new value>'

build:
	set -a; . ./versions.env; set +a; \
	IMAGE=$(IMAGE) PLATFORMS=$(PLATFORM) DB_SNAPSHOT=$(DB_SNAPSHOT) docker buildx bake --load $(TARGET)

test:
	test/resolve_versions_test.sh
	test/update_readme_test.sh
	test/secscan_test.sh

smoke:
	PLATFORM=$(PLATFORM) test/smoke.sh $(IMAGE):
