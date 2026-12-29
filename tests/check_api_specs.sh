#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612292016-git
# @@License           :  WTFPL
# @@File              :  check_api_specs.sh
# @@Description       :  Verify generated OpenAPI and GraphQL snapshots.
# @@Changelog         :  Run directly in toolchain containers and in Docker from the host.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612292016-git"
set -eo pipefail
umask 077
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'ERROR: project identifiers are required in IDEA.md.\n' >&2
  exit 78
fi
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
DOCKER_MEM=${DOCKER_MEM:-4g}
DOCKER_CPUS=${DOCKER_CPUS:-2}
DOCKER_CPU_SHARES=${DOCKER_CPU_SHARES:-256}
DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-3600}
mkdir -p "$PROJECT_TMP_DIR/runs" "$GO_CACHE" "$GO_BUILD"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-apispec-XXXXXX")
chmod 0700 "$RUN_DIR"
trap 'rm -r -- "$RUN_DIR"' EXIT INT TERM

OUTPUT_DIR="$RUN_DIR/generated-api"
mkdir -p "$OUTPUT_DIR"
cd -- "$PROJECT_DIR"
if [[ -f /.dockerenv || -f /run/.containerenv ]]; then
  export CGO_ENABLED=0 GOFLAGS=-buildvcs=false GOMODCACHE="$GO_CACHE" GOCACHE="$GO_BUILD"
  timeout -k 30 "$DOCKER_TIMEOUT" go run ./src/cmd/api-spec --output-dir "$OUTPUT_DIR"
else
  command -v docker >/dev/null 2>&1 || {
    printf 'ERROR: Docker is required to generate API snapshots outside a toolchain container.\n' >&2
    exit 69
  }
  CONTAINER_NAME="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck \
    --name "$CONTAINER_NAME" --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" \
    --cpu-shares="$DOCKER_CPU_SHARES" \
    -v "$PROJECT_DIR:/app:ro" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
    -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    casjaysdev/go:latest go run ./src/cmd/api-spec --output-dir "$OUTPUT_DIR"
fi
cmp -- src/swagger/openapi.json "$OUTPUT_DIR/openapi.json"
cmp -- src/graphql/schema.graphql "$OUTPUT_DIR/schema.graphql"
printf 'OpenAPI and GraphQL snapshots match the registered API routes.\n'
