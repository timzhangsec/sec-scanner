#!/usr/bin/env bash
# Use the bundled database; a later -db on the command line still wins (FR-OFF-01).
exec /usr/local/libexec/govulncheck -db=file:///opt/vuln-db/govuln "$@"
