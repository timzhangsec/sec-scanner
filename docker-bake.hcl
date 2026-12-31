# Versions and digests come from the environment:
#   set -a; . ./versions.env; set +a; docker buildx bake
variable "ALPINE_IMAGE" {}
variable "GO_IMAGE" {}
variable "TRIVY_IMAGE" {}
variable "GRYPE_IMAGE" {}
variable "SYFT_IMAGE" {}
variable "GITLEAKS_IMAGE" {}
variable "TRIVY_VERSION" {}
variable "GRYPE_VERSION" {}
variable "SYFT_VERSION" {}
variable "OSV_VERSION" {}
variable "GITLEAKS_VERSION" {}
variable "GOVULNCHECK_VERSION" {}

variable "IMAGE" { default = "sec-scanner" }
variable "TAG_PREFIX" { default = "" }
variable "PLATFORMS" { default = "linux/amd64,linux/arm64" }
# Any new value forces the databases to be downloaded again.
variable "DB_SNAPSHOT" { default = "" }

group "default" {
  targets = ["scanner"]
}

target "scanner" {
  name       = variant
  matrix     = { variant = ["trivy", "grype", "osv", "govulncheck", "all"] }
  target     = variant
  platforms  = split(",", PLATFORMS)
  tags       = ["${IMAGE}:${TAG_PREFIX}${variant}"]
  args = {
    ALPINE_IMAGE        = ALPINE_IMAGE
    GO_IMAGE            = GO_IMAGE
    TRIVY_IMAGE         = TRIVY_IMAGE
    GRYPE_IMAGE         = GRYPE_IMAGE
    SYFT_IMAGE          = SYFT_IMAGE
    GITLEAKS_IMAGE      = GITLEAKS_IMAGE
    TRIVY_VERSION       = TRIVY_VERSION
    GRYPE_VERSION       = GRYPE_VERSION
    SYFT_VERSION        = SYFT_VERSION
    OSV_VERSION         = OSV_VERSION
    GITLEAKS_VERSION    = GITLEAKS_VERSION
    GOVULNCHECK_VERSION = GOVULNCHECK_VERSION
    DB_SNAPSHOT         = DB_SNAPSHOT
  }
  labels = {
    "org.opencontainers.image.source"   = "https://github.com/timzhangsec/sec-scanner"
    "org.opencontainers.image.licenses" = "Apache-2.0"
  }
}
