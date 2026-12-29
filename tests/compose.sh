#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612292218-git
# @@License           :  WTFPL
# @@File              :  compose.sh
# @@Description       :  Smoke-test the automated Docker Compose stack.
# @@Changelog         :  Remove root-owned Compose data through the test image.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612292218-git"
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
command -v docker >/dev/null 2>&1 || {
  printf 'ERROR: Docker is required for the Compose smoke tier.\n' >&2
  exit 69
}
command -v ss >/dev/null 2>&1 || {
  printf 'ERROR: ss is required to select an unused test port.\n' >&2
  exit 69
}
docker compose version >/dev/null 2>&1 || {
  printf 'ERROR: Docker Compose is required for the Compose smoke tier.\n' >&2
  exit 69
}

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-3600}"
mkdir -p "$PROJECT_TMP_DIR/runs"
LOCK_DIR="$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-compose.lock"
RUN_DIR=
COMPOSE_ATTEMPTED=false
LOCK_CREATED=false
IMAGE_CREATED=false
TEST_IMAGE="${PROJECT_NAME}:test-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"

__cleanup() {
  if [[ "$COMPOSE_ATTEMPTED" == true && -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
    (cd -- "$RUN_DIR" && docker compose down --remove-orphans) \
      >"$RUN_DIR/compose-down.log" 2>&1 || true
  fi
  if [[ "$IMAGE_CREATED" == true ]]; then
    if [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
      local cleanup_container_name
      cleanup_container_name="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
      # shellcheck disable=SC2016
      timeout -k 30 "$DOCKER_TIMEOUT" docker run --no-healthcheck --rm \
        --name "$cleanup_container_name" --user 0:0 \
        -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" --entrypoint sh "$TEST_IMAGE" \
        -c 'rm -r -- "$1"' sh "$RUN_DIR"
      RUN_DIR=
    fi
    docker image rm "$TEST_IMAGE" >/dev/null 2>&1 || true
  elif [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
    rm -r -- "$RUN_DIR"
  fi
  if [[ "$LOCK_CREATED" == true ]]; then
    rmdir -- "$LOCK_DIR" 2>/dev/null || true
  fi
}
trap __cleanup EXIT INT TERM

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  printf 'ERROR: another Compose smoke run holds %s.\n' "$LOCK_DIR" >&2
  exit 75
fi
LOCK_CREATED=true
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-compose-XXXXXX")
chmod 0700 "$RUN_DIR"

__free_test_port() {
  local port
  for _ in {1..1000}; do
    port=$((64000 + RANDOM % 1000))
    if ! ss -H -ltn "sport = :$port" 2>/dev/null | grep -q -- .; then
      printf '%s\n' "$port"
      return 0
    fi
  done
  printf 'ERROR: no unused TCP port is available in 64000–64999.\n' >&2
  return 1
}

TEST_HOST_PORT=$(__free_test_port)
export TEST_HOST_PORT
export POSTELYRA_TEST_IMAGE="$TEST_IMAGE"
cp -- "$PROJECT_DIR/docker/docker-compose.test.yml" "$RUN_DIR/docker-compose.yml"
mkdir -p "$RUN_DIR/volumes/config" "$RUN_DIR/volumes/data"

# The compose template has fixed resource names; do not adopt or remove another stack.
for container in "$PROJECT_NAME-app" "$PROJECT_NAME-cache"; do
  if docker container inspect "$container" >/dev/null 2>&1; then
    printf 'ERROR: container %s already exists; refusing to alter it.\n' "$container" >&2
    exit 73
  fi
done
if docker network inspect "$PROJECT_NAME" >/dev/null 2>&1; then
  printf 'ERROR: network %s already exists; refusing to alter it.\n' "$PROJECT_NAME" >&2
  exit 73
fi

cd -- "$RUN_DIR"
if ! timeout -k 30 "$DOCKER_TIMEOUT" docker buildx build --builder default --load \
  -f "$PROJECT_DIR/docker/Dockerfile" --tag "$TEST_IMAGE" "$PROJECT_DIR" \
  >"$RUN_DIR/image-build.log" 2>&1; then
  cat "$RUN_DIR/image-build.log" >&2
  printf 'ERROR: local test image build failed.\n' >&2
  exit 1
fi
IMAGE_CREATED=true
if ! docker compose config --quiet >"$RUN_DIR/compose-config.log" 2>&1; then
  cat "$RUN_DIR/compose-config.log" >&2
  exit 1
fi
COMPOSE_ATTEMPTED=true
if ! timeout -k 30 "$DOCKER_TIMEOUT" docker compose up -d \
  >"$RUN_DIR/compose-up.log" 2>&1; then
  cat "$RUN_DIR/compose-up.log" >&2
  printf 'ERROR: automated Compose stack did not start.\n' >&2
  exit 1
fi

ready=false
for _ in {1..180}; do
  status=$(docker exec "$PROJECT_NAME-app" curl -q -sS --connect-timeout 2 --max-time 5 \
    -o /dev/null -w '%{http_code}' \
    "http://172.17.0.1:$TEST_HOST_PORT/api/v1/server/healthz" 2>/dev/null || true)
  if [[ "$status" == 200 ]]; then
    ready=true
    break
  fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  docker compose ps >&2
  printf 'ERROR: Compose health endpoint did not return HTTP 200 on port %s.\n' "$TEST_HOST_PORT" >&2
  exit 1
fi
printf 'PASS: test Compose stack is healthy on 172.17.0.1:%s.\n' "$TEST_HOST_PORT"
