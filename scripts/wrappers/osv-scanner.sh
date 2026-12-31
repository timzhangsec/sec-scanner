#!/usr/bin/env bash
# Make scans offline by default; osv-scanner has no environment variable for it (FR-OFF-01).
real=/usr/local/libexec/osv-scanner
case ${1:-} in
  "" | help | --help | -h | --version | -v | fix) exec "$real" "$@" ;;
  scan)
    case ${2:-} in
      image | source) exec "$real" scan "$2" --offline "${@:3}" ;;
      *) exec "$real" scan source --offline "${@:2}" ;;
    esac
    ;;
  *) exec "$real" scan source --offline "$@" ;;
esac
