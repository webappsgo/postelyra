#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612292041-git
# @@License           :  WTFPL
# @@File              :  image.sh
# @@Description       :  Check the shipped image tools and Tor health contract.
# @@Changelog         :  Remove bind-mounted runtime files through a root-owned image container.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612292041-git"
set -eo pipefail
umask 077
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
IMAGE=${1:-}
TOR_BOOTSTRAP_TIMEOUT=${TOR_BOOTSTRAP_TIMEOUT:-180}

if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" || -z "$IMAGE" ]]; then
  printf 'ERROR: project identity and image name are required.\n' >&2
  exit 78
fi
if [[ ! "$TOR_BOOTSTRAP_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  printf 'ERROR: TOR_BOOTSTRAP_TIMEOUT must be a positive integer.\n' >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'SKIP: Docker is required for image validation.\n' >&2
  exit 69
fi

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
DOCKER_MEM="${DOCKER_MEM:-4g}"
DOCKER_CPUS="${DOCKER_CPUS:-2}"
DOCKER_CPU_SHARES="${DOCKER_CPU_SHARES:-256}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-3600}"
mkdir -p "$PROJECT_TMP_DIR/runs" "$GO_CACHE" "$GO_BUILD"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")
RUNTIME="$RUN_DIR/runtime"
mkdir -p "$RUNTIME"
chmod 0711 "$RUNTIME"
CONTAINER_NAME="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
TOOLS_CONTAINER_NAME="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
CONTAINER_CREATED=false

__docker_run_named() {
  local name=$1
  shift
  timeout -k 30 "$DOCKER_TIMEOUT" docker run --no-healthcheck \
    --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
    --name "$name" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" "$@"
}

__print_failure_diagnostics() {
  local server_log
  server_log=$(docker logs "$CONTAINER_NAME" 2>&1 | sed -E 's/(Setup Token: )[[:xdigit:]]+/\1[REDACTED]/I; s/adm_[A-Za-z0-9]{32}/[REDACTED]/g' || true)
  printf 'Server container log (credentials redacted):\n%s\n' "$server_log" >&2
}

# shellcheck disable=SC2329
cleanup() {
  if [[ "$CONTAINER_CREATED" == true ]]; then
    docker stop --time 10 "$CONTAINER_NAME" >/dev/null 2>&1 || true
    docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
    # shellcheck disable=SC2016
    __docker_run_named "$TOOLS_CONTAINER_NAME" --rm --user 0:0 --entrypoint sh "$IMAGE" \
      -c 'rm -r -- "$1"' sh "$RUN_DIR"
  fi
}
trap cleanup EXIT INT TERM

# shellcheck disable=SC2016
__docker_run_named "$TOOLS_CONTAINER_NAME" --rm \
  --entrypoint sh "$IMAGE" -c 'for c in bash curl tor i2pd tini; do command -v "$c" || exit 1; done'
printf 'PASS: required image tools are installed.\n'

__docker_run_named "$CONTAINER_NAME" --detach --rm \
  -v "$RUNTIME:/runtime" \
  -e CONFIG_DIR=/runtime/config -e DATA_DIR=/runtime/data \
  -e PORT=80 -e LISTEN='[::]' "$IMAGE" >/dev/null
CONTAINER_CREATED=true

deadline=$((SECONDS + TOR_BOOTSTRAP_TIMEOUT))
tor_status=starting
http_status=
health_body=
while ((SECONDS < deadline)); do
  response=$(docker exec "$CONTAINER_NAME" curl -q -LSs --max-time 5 -w '\n%{http_code}' \
    -H 'Accept: application/json' \
    http://127.0.0.1:80/api/v1/server/healthz 2>/dev/null || true)
  http_status=${response##*$'\n'}
  health_body=${response%$'\n'*}
  if [[ "$http_status" == 200 ]]; then
    tor_status=$(tr '\n' ' ' <<<"$health_body" | sed -nE 's/.*"tor"[[:space:]]*:[[:space:]]*\{[^}]*"status"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p')
    if [[ "$tor_status" == healthy ]]; then
      printf 'PASS: shipped image starts and Tor reports healthy.\n'
      exit 0
    fi
    if [[ "$tor_status" == error || -z "$tor_status" ]]; then
      printf 'FAIL: image Tor health is %s.\n' "${tor_status:-missing}"
      __print_failure_diagnostics
      exit 1
    fi
  fi
  sleep 5
done

if [[ "${REQUIRE_OVERLAY:-0}" != 1 && ("$tor_status" == starting || "$tor_status" == unavailable) ]] &&
  ! docker exec "$CONTAINER_NAME" curl -q -LSsf --connect-timeout 5 --max-time 8 \
    https://check.torproject.org/ >/dev/null 2>&1; then
  printf 'SKIP: no outbound network; Tor remains %s.\n' "$tor_status" >&2
  exit 0
fi

printf 'FAIL: Tor did not become healthy within %s seconds (HTTP %s, status %s).\n' \
  "$TOR_BOOTSTRAP_TIMEOUT" "${http_status:-unavailable}" "$tor_status" >&2
__print_failure_diagnostics
exit 1
