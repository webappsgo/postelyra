#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612051642-git
# @@License           :  WTFPL
# @@File              :  run_tests.sh
# @@Description       :  Run the Docker-only basic binary validation tier.
# @@Changelog         :  Add standard script metadata for the test entry point.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612051642-git"
set -eo pipefail
umask 077
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if ! command -v docker >/dev/null 2>&1; then
  printf 'SKIP: Docker is required for the basic test tier.\n' >&2
  exit 69
fi

exec bash "$SCRIPT_DIR/docker.sh" "$@"
