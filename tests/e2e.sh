#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612051642-git
# @@License           :  WTFPL
# @@File              :  e2e.sh
# @@Description       :  Run browser end-to-end checks against the application.
# @@Changelog         :  Require the first-run flow and clean only resources created by this run.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612051642-git"
set -eo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$SCRIPT_DIR/__setup_token_capture.sh"
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
[[ -n "$PROJECT_NAME" && -n "$PROJECT_ORG" && -n "$INTERNAL_NAME" ]] || {
  printf 'ERROR: project identifiers are missing from IDEA.md.\n' >&2
  exit 78
}
command -v docker >/dev/null 2>&1 || {
  printf 'ERROR: Docker is required for browser E2E.\n' >&2
  exit 69
}
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
BIN_DIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
DOCKER_MEM="${DOCKER_MEM:-4g}"
DOCKER_CPUS="${DOCKER_CPUS:-2}"
DOCKER_CPU_SHARES="${DOCKER_CPU_SHARES:-256}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-3600}"
mkdir -p "$PROJECT_TMP_DIR/runs" "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-e2e-XXXXXX")
chmod 0700 "$RUN_DIR"
WORKTREE="$RUN_DIR/project"
RUNTIME="$RUN_DIR/runtime"
ENV_FILE="$RUN_DIR/e2e.env"
mkdir -p "$WORKTREE" "$RUNTIME"
chmod 0711 "$RUNTIME"
mkdir -p "$RUNTIME/bin"
cat >"$RUNTIME/bin/postqueue" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 "$RUNTIME/bin/postqueue"
__container_name() {
  printf '%s-%s\n' "$PROJECT_NAME" "$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
}

__docker_run() {
  local -a command=(docker run --no-healthcheck
    --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES"
    --name "$(__container_name)" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR"
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" "$@")
  if [[ -n "${E2E_TEST_LINT_RUNNER:-}" ]]; then
    timeout -k 30 "$DOCKER_TIMEOUT" "$E2E_TEST_LINT_RUNNER" test -- "${command[@]}"
  else
    timeout -k 30 "$DOCKER_TIMEOUT" "${command[@]}"
  fi
}

__docker_run_named() {
  local name=$1
  shift
  timeout -k 30 "$DOCKER_TIMEOUT" docker run --no-healthcheck \
    --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
    --name "$name" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" "$@"
}

NETWORK=$(__container_name)
APP=$(__container_name)
CHROME=$(__container_name)
NETWORK_CREATED=false
APP_CREATED=false
CHROME_CREATED=false
KEEP=false
__cleanup() {
  local status=${1:-0}
  if [[ "$APP_CREATED" == true ]]; then
    docker stop --time 10 "$APP" >/dev/null 2>&1 || true
    docker rm "$APP" >/dev/null 2>&1 || true
  fi
  if [[ "$CHROME_CREATED" == true ]]; then
    docker stop --time 10 "$CHROME" >/dev/null 2>&1 || true
    docker rm "$CHROME" >/dev/null 2>&1 || true
  fi
  if [[ "$NETWORK_CREATED" == true ]]; then docker network rm "$NETWORK" >/dev/null 2>&1 || true; fi
  if [[ -f "$ENV_FILE" ]]; then rm -- "$ENV_FILE"; fi
  if [[ "$status" -ne 0 ]]; then
    KEEP=true
    printf 'E2E failed; artifacts: %s\n' "$RUN_DIR" >&2
  fi
  if [[ "$KEEP" != true && -d "$RUN_DIR" ]]; then rm -r -- "$RUN_DIR"; fi
}
trap '__cleanup $?' EXIT
trap '__cleanup 130' INT
trap '__cleanup 143' TERM
if [[ "${1:-}" == "--keep-artifacts" ]]; then
  KEEP=true
  shift
fi
[[ $# -eq 0 ]] || {
  printf 'Usage: %s [--keep-artifacts]\n' "${0##*/}" >&2
  exit 2
}

tar -C "$PROJECT_DIR" --exclude='./.git' --exclude='./binaries' --exclude='./releases' -cf - . | tar -C "$WORKTREE" -xf -
timeout -k 30 "$DOCKER_TIMEOUT" docker network create "$NETWORK" >/dev/null
NETWORK_CREATED=true
__docker_run_named "$CHROME" --detach --rm --network "$NETWORK" --network-alias chrome \
  --shm-size=1g chromedp/headless-shell:stable >/dev/null
CHROME_CREATED=true
__docker_run_named "$APP" --detach --rm --network "$NETWORK" --network-alias postelyra-test \
  -v "$WORKTREE:/app:ro" -v "$RUNTIME:/runtime" -w /app alpine:latest \
  sh -c 'apk add --no-cache bash curl jq tzdata ca-certificates >/runtime/apk.log 2>&1 && exec sleep infinity' >/dev/null
APP_CREATED=true

APP_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$APP")
[[ -n "$APP_IP" ]] || {
  printf 'ERROR: Docker did not assign the application container address.\n' >&2
  exit 1
}

printf 'Building server and E2E suite in Docker...\n'
make -C "$WORKTREE" build PROJECT_TMP_DIR="$PROJECT_TMP_DIR" BINDIR="$BIN_DIR" \
  GO_CACHE="$GO_CACHE" GO_BUILD="$GO_BUILD"
docker cp "$BIN_DIR/$INTERNAL_NAME" "$APP:/usr/local/bin/$INTERNAL_NAME"
docker exec "$APP" chmod 0755 "/usr/local/bin/$INTERNAL_NAME"
docker cp "$RUNTIME/bin/postqueue" "$APP:/usr/local/bin/postqueue"
docker exec "$APP" chmod 0755 /usr/local/bin/postqueue
docker exec "$APP" mkdir -p /runtime/config/server.d
mkdir -p "$RUNTIME/server.d"
cat >"$RUNTIME/server.d/zz-test-cve.yml" <<'EOF'
server:
  public_origin: "http://APP_IP:64580"
  rate_limit:
    read:
      requests: 10000
      window: 60
    write:
      requests: 10000
      window: 60
    health:
      requests: 10000
      window: 60
    strict:
      requests: 10000
      window: 900
    auth_failures:
      requests: 10000
      window: 900
    auth:
      login:
        requests: 10000
        window: 900
      password_reset:
        requests: 10000
        window: 3600
      registration:
        requests: 10000
        window: 3600
    global_burst: 10000
  scheduler:
    tasks:
      cve_update:
        enabled: false
      geoip_update:
        enabled: false
      i2p_health:
        enabled: false
      public_ip_refresh:
        enabled: false
      update_check:
        enabled: false
EOF
sed -i "s/APP_IP/$APP_IP/" "$RUNTIME/server.d/zz-test-cve.yml"
docker cp "$RUNTIME/server.d/zz-test-cve.yml" "$APP:/runtime/config/server.d/zz-test-cve.yml"
docker exec -d -e PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$APP" sh -c "exec /usr/local/bin/$INTERNAL_NAME \
  --config /runtime/config --data /runtime/data --cache /runtime/cache \
  --log /runtime/log --backup /runtime/backup --address 0.0.0.0 \
  --port 64580 --mode debug >/runtime/server.log 2>&1"

ready=false
for _ in {1..45}; do
  status=$(docker exec "$APP" curl -q -sS -o /runtime/health.json \
    -w '%{http_code}' -H 'Accept: application/json' -H 'User-Agent: Mozilla/5.0' \
    http://127.0.0.1:64580/api/v1/server/healthz 2>/dev/null || true)
  if [[ "$status" == 200 || "$status" == 503 ]]; then
    ready=true
    break
  fi
  sleep 1
done
[[ "$ready" == true ]] || {
  printf 'ERROR: application did not become ready; see artifacts at %s\n' "$RUN_DIR" >&2
  docker logs "$APP" >"$RUNTIME/server.log" 2>&1 || true
  exit 1
}
setup_output=
SETUP_TOKEN=
if setup_output=$(script -qefc \
  "docker exec -it --user 0 $APP /usr/local/bin/$INTERNAL_NAME --config /runtime/config --data /runtime/data --maintenance setup-token" \
  /dev/null 2>&1); then
  SETUP_TOKEN=$(__setup_token_from_tty "$setup_output")
fi
if [[ ! "$SETUP_TOKEN" =~ ^[[:xdigit:]]{32}$ ]]; then
  setup_failure=$(__setup_token_failure_from_tty "$setup_output")
  printf 'ERROR: first-run browser tests require a pending setup token. %s\n' "${setup_failure:-setup-token command did not disclose a parseable token.}" >&2
  exit 1
fi
OPERATOR_TOKEN=$(docker exec "$APP" awk '
  /^server:[[:space:]]*$/ { in_server=1; next }
  in_server && /^[^[:space:]#]/ { exit }
  in_server && /^[[:space:]]+token:[[:space:]]*/ {
    sub(/^[[:space:]]+token:[[:space:]]*/, "")
    print
    exit
  }
' /runtime/config/secrets.yml 2>/dev/null || true)
if [[ ! "$OPERATOR_TOKEN" =~ ^adm_[A-Za-z0-9]{32}$ ]]; then
  printf 'ERROR: generated operator token is unavailable to the browser test.\n' >&2
  exit 1
fi
printf 'SETUP_TOKEN=%s\nOPERATOR_TOKEN=%s\n' "$SETUP_TOKEN" "$OPERATOR_TOKEN" >"$ENV_FILE"
chmod 0600 "$ENV_FILE"
CHROME_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$CHROME")
[[ -n "$CHROME_IP" ]] || {
  printf 'ERROR: Docker did not assign E2E container addresses.\n' >&2
  exit 1
}

printf 'Running SSR, no-JavaScript and browser tests...\n'
# The environment variable is expanded inside the container shell.
# shellcheck disable=SC2016
if ! __docker_run --rm --network "$NETWORK" -v "$WORKTREE:/app" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e BASE_URL="http://$APP_IP:64580" \
  -e CHROME_ENDPOINT="ws://$CHROME_IP:9222" -e "E2E_ENV_FILE=$ENV_FILE" \
  casjaysdev/go:latest sh -c \
  'set -a; . "$E2E_ENV_FILE"; exec go test -timeout=50m -tags e2e -v ./tests/e2e/...' \
  >"$RUN_DIR/e2e.log" 2>&1; then
  if [[ "$KEEP" == true ]]; then printf 'Artifacts: %s\n' "$RUN_DIR"; fi
  printf 'Browser E2E failed; owner-only logs retained at %s/e2e.log.\n' "$RUN_DIR" >&2
  exit 1
fi
printf 'Browser E2E passed.\n'
if [[ "$KEEP" == true ]]; then printf 'Artifacts: %s\n' "$RUN_DIR"; fi
# ex: ts=2 sw=2 et filetype=sh
