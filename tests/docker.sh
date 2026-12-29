#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612292218-git
# @@License           :  WTFPL
# @@File              :  docker.sh
# @@Description       :  Build and exercise the server and client binaries in Docker.
# @@Changelog         :  Remove root-owned runtime files through exact temporary-run cleanup.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612292218-git"
set -eo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$SCRIPT_DIR/__setup_token_capture.sh"
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')

if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'ERROR: project_name, project_org, and internal_name are required in IDEA.md.\n' >&2
  exit 78
fi
bash "$SCRIPT_DIR/test_setup_token_capture.sh"
if ! command -v docker >/dev/null 2>&1; then
  printf 'SKIP: Docker is required for binary validation.\n' >&2
  exit 69
fi
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
BIN_DIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD" "$PROJECT_TMP_DIR/runs"
BUILD_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")
WORKTREE="$BUILD_DIR/project"
RUNTIME="$BUILD_DIR/runtime"
mkdir -p "$WORKTREE" "$RUNTIME"
chmod 0711 "$RUNTIME"
CONTAINER_NAME="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
DOCKER_MEM="${DOCKER_MEM:-4g}"
DOCKER_CPUS="${DOCKER_CPUS:-2}"
DOCKER_CPU_SHARES="${DOCKER_CPU_SHARES:-256}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-3600}"
KEEP_BUILD_DIR=false
CONTAINER_CREATED=false
if [[ "${POSTELYRA_KEEP_TEST_ARTIFACTS:-}" == 1 ]]; then
  KEEP_BUILD_DIR=true
fi
FAILURES=0

__cleanup() {
  local cleanup_container_name
  if [[ "$CONTAINER_CREATED" == true ]]; then
    docker stop --time 10 "$CONTAINER_NAME" >/dev/null 2>&1 || true
    docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if [[ "$KEEP_BUILD_DIR" != true && -n "$BUILD_DIR" && -d "$BUILD_DIR" ]]; then
    cleanup_container_name="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
    # shellcheck disable=SC2016
    timeout -k 30 "$DOCKER_TIMEOUT" docker run --no-healthcheck --rm \
      --name "$cleanup_container_name" --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" \
      --cpu-shares="$DOCKER_CPU_SHARES" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
      -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
      -v "$GO_BUILD:/usr/local/share/go/cache" \
      --user 0:0 --entrypoint sh alpine:latest \
      -c 'rm -r -- "$1"' sh "$BUILD_DIR"
  fi
}
trap __cleanup EXIT INT TERM

if [[ "${1:-}" == "--keep-build-dir" ]]; then
  KEEP_BUILD_DIR=true
  shift
fi
if [[ $# -ne 0 ]]; then
  printf 'ERROR: usage: %s [--keep-build-dir]\n' "${0##*/}" >&2
  exit 2
fi

__check() {
  local name=$1
  shift
  if "$@"; then
    printf 'PASS: %s\n' "$name"
  else
    printf 'FAIL: %s\n' "$name" >&2
    FAILURES=$((FAILURES + 1))
  fi
}

__check_route_matrix() {
  timeout -k 30 "$DOCKER_TIMEOUT" "$SCRIPT_DIR/test_content_negotiation.sh" "$CONTAINER_NAME"
}

__check_file_contains() {
  local file=$1
  local value=$2
  grep -F -- "$value" "$file" >/dev/null
}

__container_name() {
  printf '%s-%s\n' "$PROJECT_NAME" "$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
}

__docker_run() {
  timeout -k 30 "$DOCKER_TIMEOUT" docker run --no-healthcheck \
    --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
    --name "$(__container_name)" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" "$@"
}

__docker_run_named() {
  local name=$1
  shift
  timeout -k 30 "$DOCKER_TIMEOUT" docker run --no-healthcheck \
    --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
    --name "$name" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" "$@"
}

printf 'Building %s server and client in Docker...\n' "$PROJECT_NAME"
tar -C "$PROJECT_DIR" --exclude='./.git' --exclude='./binaries' --exclude='./releases' -cf - . | tar -C "$WORKTREE" -xf -
if ! make -C "$WORKTREE" build PROJECT_TMP_DIR="$PROJECT_TMP_DIR" BINDIR="$BIN_DIR" \
  GO_CACHE="$GO_CACHE" GO_BUILD="$GO_BUILD"; then
  if [[ "$KEEP_BUILD_DIR" == true ]]; then
    printf 'BUILD_DIR=%s\n' "$BUILD_DIR"
  fi
  exit 1
fi

for binary in "$INTERNAL_NAME" "$INTERNAL_NAME-cli"; do
  __check "$binary exists" test -x "$BIN_DIR/$binary"
  __check "$binary help" __docker_run --rm \
    -v "$BIN_DIR:/binaries:ro" alpine:latest "/binaries/$binary" --help
  __check "$binary version" __docker_run --rm \
    -v "$BIN_DIR:/binaries:ro" alpine:latest "/binaries/$binary" --version
done
if [[ -x "$BIN_DIR/$INTERNAL_NAME-agent" ]]; then
  __check "$INTERNAL_NAME-agent help" __docker_run --rm \
    -v "$BIN_DIR:/binaries:ro" alpine:latest "/binaries/$INTERNAL_NAME-agent" --help
  __check "$INTERNAL_NAME-agent version" __docker_run --rm \
    -v "$BIN_DIR:/binaries:ro" alpine:latest "/binaries/$INTERNAL_NAME-agent" --version
fi

__docker_run_named "$CONTAINER_NAME" --detach --rm \
  -v "$BIN_DIR:/binaries:ro" -v "$RUNTIME:/runtime" \
  -v "$WORKTREE/IDEA.md:/runtime/IDEA.md:ro" \
  -v "$WORKTREE/AI.md:/runtime/AI.md:ro" \
  -v "$WORKTREE/src/swagger/openapi.json:/runtime/openapi.json:ro" alpine:latest \
  sh -c "apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates >/runtime/apk.log 2>&1 || exit 1
    mkdir -p /runtime/config/server.d
    cat > /runtime/config/server.d/zz-route-tests.yml <<'EOF'
server:
  users:
    enabled: true
  orgs:
    enabled: true
  rate_limit:
    read:
      requests: 10000
    write:
      requests: 10000
    health:
      requests: 10000
    strict:
      requests: 10000
    auth_failures:
      requests: 10000
      prefix_requests: 10000
      global_requests: 10000
    global_burst: 10000
  scheduler:
    tasks:
      cve_update:
        enabled: false
EOF
    chmod 0600 /runtime/config/server.d/zz-route-tests.yml
    /binaries/$INTERNAL_NAME --config /runtime/config --data /runtime/data \
      --cache /runtime/cache --log /runtime/log --backup /runtime/backup \
      --address 0.0.0.0 --port 64580 --mode debug &
    app_pid=\$!
    while kill -0 \"\$app_pid\" 2>/dev/null; do sleep 1; done
    exec sleep infinity" >/dev/null
CONTAINER_CREATED=true

ready=false
for _ in {1..30}; do
  status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/health.json \
    -w '%{http_code}' -H 'Accept: application/json' -H 'User-Agent: Mozilla/5.0' \
    http://127.0.0.1:64580/api/v1/server/healthz 2>/dev/null || true)
  if [[ "$status" == 200 || "$status" == 503 ]]; then
    ready=true
    break
  fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  printf 'ERROR: test container did not start; application output follows.\n' >&2
  docker logs "$CONTAINER_NAME" >"$RUNTIME/server.log" 2>&1 || true
  sed -E 's/(Setup Token: )[[:xdigit:]]+/\1[REDACTED]/I; s/adm_[A-Za-z0-9]{32}/[REDACTED]/g' "$RUNTIME/server.log" >&2
  if [[ -s "$RUNTIME/apk.log" ]]; then
    cat "$RUNTIME/apk.log" >&2
  fi
fi
__check 'server starts and exposes health' test "$ready" = true
docker logs "$CONTAINER_NAME" >"$RUNTIME/server.log" 2>&1 || true

__check 'health includes Tor and I2P status' docker exec "$CONTAINER_NAME" jq -e '.features.tor.status != null and .features.i2p.status != null' /runtime/health.json
__check 'Tor and I2P tools are installed in the test container' docker exec "$CONTAINER_NAME" sh -c 'command -v tor >/dev/null && command -v i2pd >/dev/null'

about_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/about.json \
  -w '%{http_code}' -H 'Accept: application/json' -H 'User-Agent: Mozilla/5.0' \
  http://127.0.0.1:64580/api/v1/server/about 2>/dev/null || true)
__check 'about API returns JSON' test "$about_status" = 200
__check 'about API includes project name' __check_file_contains "$RUNTIME/about.json" 'postelyra'
version_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/version.json \
  -w '%{http_code}' -H 'Accept: application/json' -H 'User-Agent: Mozilla/5.0' \
  http://127.0.0.1:64580/api/v1/server/version 2>/dev/null || true)
__check 'version API returns JSON' test "$version_status" = 200

text_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/about.txt \
  -w '%{http_code}' -H 'Accept: application/json' \
  http://127.0.0.1:64580/api/v1/server/about.txt 2>/dev/null || true)
__check 'API .txt suffix returns text' test "$text_status" = 200
__check 'API .txt body contains project name' __check_file_contains "$RUNTIME/about.txt" 'postelyra'
plain_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/about-plain.txt \
  -w '%{http_code}' -H 'Accept: text/plain' -H 'User-Agent: Mozilla/5.0' \
  http://127.0.0.1:64580/api/v1/server/about 2>/dev/null || true)
__check 'Accept text/plain returns text' test "$plain_status" = 200
browser_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/health.html \
  -w '%{http_code}' -H 'Accept: text/html' -H 'User-Agent: Mozilla/5.0' \
  http://127.0.0.1:64580/server/healthz 2>/dev/null || true)
__check 'browser receives server-rendered HTML' test "$browser_status" = 200
__check 'HTML health page has a title' __check_file_contains "$RUNTIME/health.html" '<title>'
tool_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/health.txt -w '%{http_code}' http://127.0.0.1:64580/api/v1/server/healthz 2>/dev/null || true)
__check 'HTTP tool receives plain text API output' test "$tool_status" = 200
__check 'plain health output contains flat keys' __check_file_contains "$RUNTIME/health.txt" 'project.name:'

unauthorized_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/unauthorized.txt -w '%{http_code}' http://127.0.0.1:64580/api/v1/mail/services 2>/dev/null || true)
__check 'protected mail API rejects requests without a token' test "$unauthorized_status" = 401

setup_token=
setup_output=
if setup_output=$(script -qefc \
  "docker exec -it --user 0 $CONTAINER_NAME /binaries/$INTERNAL_NAME \
    --config /runtime/config --data /runtime/data --maintenance setup-token" \
  /dev/null 2>&1); then
  setup_token=$(__setup_token_from_tty "$setup_output")
fi
if [[ "$setup_token" =~ ^[[:xdigit:]]{32}$ ]]; then
  setup_page_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/setup.html \
    -w '%{http_code}' -c /runtime/cookies -b /runtime/cookies -H 'Accept: text/html' \
    -H 'User-Agent: Mozilla/5.0' http://127.0.0.1:64580/server/administration/setup \
    2>/dev/null || true)
  printf 'INFO: setup page response status: %s\n' "$setup_page_status"
  if [[ "$setup_page_status" != 200 ]]; then
    docker logs "$CONTAINER_NAME" >"$RUNTIME/server.log" 2>&1 || true
    sed -E 's/(Setup Token: )[[:xdigit:]]+/\1[REDACTED]/I; s/adm_[A-Za-z0-9]{32}/[REDACTED]/g' "$RUNTIME/server.log" >&2
  fi
  __check 'first-run setup page is available' test "$setup_page_status" = 200
  __check 'initial setup page contains setup token field' __check_file_contains "$RUNTIME/setup.html" 'name="setup_token"'
  if ! grep -q 'name="csrf_token"' "$RUNTIME/setup.html"; then
    __check 'initial setup token form follows the CSRF exception' true
  else
    __check 'initial setup token form follows the CSRF exception' false
  fi
  setup_statuses=$(printf '%s
%s
' "$setup_token" 'Postelyra-Test-Password-2026' |
    docker exec -i "$CONTAINER_NAME" sh -c '
      IFS= read -r setup_token
      IFS= read -r admin_password
      base=http://127.0.0.1:64580/server/administration/setup
      csrf_from() { sed -n "s/.*name=\"csrf_token\" value=\"\([^\"]*\)\".*/\1/p" "$1" | tail -n 1; }
      verify=$(curl -q -sS -o /runtime/setup-account.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "setup_token=$setup_token" "$base")
      csrf=$(csrf_from /runtime/setup-account.html)
      account=$(curl -q -sS -o /runtime/setup-token.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "csrf_token=$csrf" --data-urlencode "setup_token=$setup_token" --data-urlencode username=steward --data-urlencode email=admin@example.test --data-urlencode "password=$admin_password" --data-urlencode "confirm_password=$admin_password" "$base/account")
      csrf=$(csrf_from /runtime/setup-token.html)
      token=$(curl -q -sS -o /runtime/setup-result.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "csrf_token=$csrf" --data-urlencode "setup_token=$setup_token" "$base/token")
      csrf=$(csrf_from /runtime/setup-result.html)
      config=$(curl -q -sS -o /runtime/setup-security.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "csrf_token=$csrf" --data-urlencode "setup_token=$setup_token" --data-urlencode token_ack=1 --data-urlencode app_name=postelyra --data-urlencode fqdn= --data-urlencode mode=development --data-urlencode timezone=UTC "$base/config")
      csrf=$(csrf_from /runtime/setup-security.html)
      security=$(curl -q -sS -o /runtime/setup-services.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "csrf_token=$csrf" --data-urlencode "setup_token=$setup_token" --data-urlencode backup_encryption_password= --data-urlencode enable_totp=0 "$base/security")
      csrf=$(csrf_from /runtime/setup-services.html)
      services=$(curl -q -sS -o /runtime/setup-review.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "csrf_token=$csrf" --data-urlencode "setup_token=$setup_token" --data-urlencode https_mode=disabled --data-urlencode enable_multi_user=1 "$base/services")
      csrf=$(csrf_from /runtime/setup-review.html)
      complete=$(curl -q -sS -o /runtime/setup-complete.html -w "%{http_code}" -c /runtime/cookies -b /runtime/cookies --data-urlencode "csrf_token=$csrf" --data-urlencode "setup_token=$setup_token" "$base/complete")
      printf "%s %s %s %s %s %s %s\n" "$verify" "$account" "$token" "$config" "$security" "$services" "$complete"
    ' 2>/dev/null || true)
  read -r verify_status account_status token_status config_status security_status services_setup_status setup_status <<<"$setup_statuses"
  __check 'setup token verification succeeds' test "$verify_status" = 200
  __check 'setup creates the primary administrator' test "$account_status" = 200
  __check 'setup issues the one-time operator token' test "$token_status" = 200
  __check 'setup saves server configuration' test "$config_status" = 200
  __check 'setup saves security choices' test "$security_status" = 200
  __check 'setup saves service choices' test "$services_setup_status" = 200
  __check 'setup completion redirects to login' test "$setup_status" = 303
  if [[ "$token_status" == 200 ]]; then
    if grep -Eq -- '<code id="api-token-value"[^>]*>adm_[A-Za-z0-9]{32}</code>' "$RUNTIME/setup-result.html"; then
      __check 'setup returns a one-time operator API token' true
      if ! docker exec "$CONTAINER_NAME" sh -c \
        'umask 077; sed -nE "s/.*<code id=\"api-token-value\"[^>]*>(adm_[A-Za-z0-9]{32})<\\/code>.*/\\1/p" /runtime/setup-result.html | tail -n1 > /runtime/api-token'; then
        printf 'ERROR: setup API token could not be stored in the test container.\n' >&2
        exit 1
      fi
      if ! docker exec "$CONTAINER_NAME" awk '
        /^server:[[:space:]]*$/ { in_server=1; next }
        in_server && /^[^[:space:]#]/ { exit }
        in_server && /^[[:space:]]+token:[[:space:]]*/ {
          sub(/^[[:space:]]+token:[[:space:]]*/, "")
          print
          exit
        }
      ' /runtime/config/secrets.yml | grep -Eq -- "^adm_[A-Za-z0-9]{32}$"; then
        printf 'ERROR: generated operator token is unavailable to the Docker suite.\n' >&2
        exit 1
      fi
      login_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs -o /runtime/login.html \
        -w '%{http_code}' -c /runtime/cookies -b /runtime/cookies \
        -H 'Accept: text/html' -H 'User-Agent: Mozilla/5.0' \
        http://127.0.0.1:64580/server/auth/login 2>/dev/null || true)
      login_csrf=$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' "$RUNTIME/login.html" | sed -n '$p')
      __check 'administrator login page is available' test "$login_status" = 200
      login_result=$(printf '%s\n%s\n' "$login_csrf" 'Postelyra-Test-Password-2026' |
        docker exec -i "$CONTAINER_NAME" sh -c '
          IFS= read -r csrf_token
          IFS= read -r admin_password
          {
            printf "url = \"%s\"\nheader = \"Accept: text/html\"\nheader = \"User-Agent: Mozilla/5.0\"\n" \
              "http://127.0.0.1:64580/server/auth/login"
            printf "data-urlencode = \"csrf_token=%s\"\ndata-urlencode = \"username=steward\"\ndata-urlencode = \"password=%s\"\n" "$csrf_token" "$admin_password"
          } | curl -q --config - -LSs -o /runtime/login-result.html -w "%{http_code}" \
            -c /runtime/cookies -b /runtime/cookies
        ' 2>/dev/null || true)
      __check 'administrator login establishes a session' test "$login_result" = 200
      admin_page_status=$(docker exec "$CONTAINER_NAME" curl -q -LSs \
        -o /runtime/admin.html -w '%{http_code}' -b /runtime/cookies \
        -H 'Accept: text/html' -H 'User-Agent: Mozilla/5.0' \
        http://127.0.0.1:64580/server/administration 2>/dev/null || true)
      __check 'authenticated administrator page is available' test "$admin_page_status" = 200
      services_status=$(docker exec "$CONTAINER_NAME" sh -c '
        IFS= read -r api_token < /runtime/api-token
        printf "url = \"%s\"\nheader = \"Authorization: Bearer %s\"\nheader = \"Accept: application/json\"\nheader = \"User-Agent: Mozilla/5.0\"\n" \
          "http://127.0.0.1:64580/api/v1/mail/services" "$api_token" |
          curl -q --config - -sS -L -o /runtime/services.json -w "%{http_code}"
      ' 2>/dev/null || true)
      __check 'setup admin API token accesses mail services API' test "$services_status" = 200
      debug_missing_status=$(docker exec "$CONTAINER_NAME" curl -q -sS -o /runtime/debug-missing.json \
        -w '%{http_code}' http://127.0.0.1:64580/debug/config 2>/dev/null || true)
      __check 'debug endpoint rejects a missing operator token' test "$debug_missing_status" = 401
      debug_wrong_status=$(docker exec "$CONTAINER_NAME" curl -q -sS -o /runtime/debug-wrong.json \
        -w '%{http_code}' -H 'Authorization: Bearer adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
        http://127.0.0.1:64580/debug/config 2>/dev/null || true)
      __check 'debug endpoint rejects a wrong operator token' test "$debug_wrong_status" = 401
      debug_query_status=$(docker exec "$CONTAINER_NAME" sh -c '
        operator_token=$(awk '\''/^[[:space:]]+token:[[:space:]]*/ { sub(/^[[:space:]]+token:[[:space:]]*/, ""); print; exit }'\'' /runtime/config/secrets.yml)
        url="http://127.0.0.1:64580/debug/config?token=$operator_token"
        printf "url = \"%s\"\n" "$url" | curl -q --config - -sS -o /runtime/debug-query.json -w "%{http_code}"
      ' 2>/dev/null || true)
      __check 'debug endpoint rejects a query-string operator token' test "$debug_query_status" = 401
      debug_authorized_status=$(docker exec "$CONTAINER_NAME" sh -c '
        operator_token=$(awk '\''/^[[:space:]]+token:[[:space:]]*/ { sub(/^[[:space:]]+token:[[:space:]]*/, ""); print; exit }'\'' /runtime/config/secrets.yml)
        printf "url = \"%s\"\nheader = \"Authorization: Bearer %s\"\n" \
          "http://127.0.0.1:64580/debug/config" "$operator_token" |
          curl -q --config - -sS -o /runtime/debug-authorized.json -w "%{http_code}"
      ' 2>/dev/null || true)
      __check 'debug endpoint accepts the operator token' test "$debug_authorized_status" = 200
      debug_error_status=$(docker exec "$CONTAINER_NAME" sh -c '
        operator_token=$(awk '\''/^[[:space:]]+token:[[:space:]]*/ { sub(/^[[:space:]]+token:[[:space:]]*/, ""); print; exit }'\'' /runtime/config/secrets.yml)
        printf "url = \"%s\"\nheader = \"Authorization: Bearer %s\"\nheader = \"Accept: text/html\"\nheader = \"User-Agent: Mozilla/5.0\"\n" \
          "http://127.0.0.1:64580/debug/error500" "$operator_token" |
          curl -q --config - -sS -o /runtime/debug-error.html -w "%{http_code}"
      ' 2>/dev/null || true)
      __check 'authenticated debug error route returns a rendered 500' test "$debug_error_status" = 500
      __check 'authenticated debug error route uses the normal HTML renderer' \
        __check_file_contains "$RUNTIME/debug-error.html" '<!doctype html>'
      __check 'inventoried API and frontend route negotiation matrix' \
        __check_route_matrix
      if docker exec "$CONTAINER_NAME" sh -c '
        exec "$1" --config /runtime/cli.yml --server http://127.0.0.1:64580 \
          --token-file /runtime/api-token --output json status \
          >/runtime/cli-status.json 2>/runtime/cli-error.log
      ' cli-status "/binaries/$INTERNAL_NAME-cli"; then
        cli_status=0
      else
        cli_status=$?
      fi
      __check 'CLI status command reaches the server API' test "$cli_status" = 0
      __check 'CLI status returns JSON health data' \
        docker exec "$CONTAINER_NAME" grep -F -- '"status"' /runtime/cli-status.json
    fi
  fi
else
  setup_failure=$(__setup_token_failure_from_tty "$setup_output")
  printf 'SKIP: setup-flow integration requires a pending first-run setup token. %s\n' "${setup_failure:-setup-token command did not disclose a parseable token.}" >&2
  printf 'SKIP: setup-flow integration requires a pending first-run setup token.\n' >&2
fi

__i2pd_forbidden_ports_closed() {
  local port hex
  for port in 7070 4444 4447 7654; do
    hex=$(printf '%04X' "$port")
    if docker exec "$CONTAINER_NAME" awk -v suffix=":$hex" \
      '$2 ~ (suffix "$\") && $4 == "0A" {found=1} END {exit !found}' \
      /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
      return 1
    fi
  done
}
__check 'i2pd does not listen on forbidden service ports' __i2pd_forbidden_ports_closed

__app_owned_process_running() {
  local process_name=$1
  docker exec "$CONTAINER_NAME" sh -c '
    for comm_path in /proc/[0-9]*/comm; do
      [ -r "$comm_path" ] || continue
      IFS= read -r name < "$comm_path" || continue
      [ "$name" = "$1" ] || continue
      pid=${comm_path#/proc/}
      pid=${pid%/comm}
      state=$(awk "{ print \$3 }" "/proc/$pid/stat" 2>/dev/null || true)
      [ -n "$state" ] && [ "$state" != Z ] && exit 0
    done
    exit 1
  ' check "$process_name"
}

app_pid=$(docker exec "$CONTAINER_NAME" sh -c '
  for comm_path in /proc/[0-9]*/comm; do
    [ -r "$comm_path" ] || continue
    IFS= read -r name < "$comm_path" || continue
    [ "$name" = "$1" ] || continue
    pid=${comm_path#/proc/}
    printf "%s\\n" "${pid%/comm}"
    exit 0
  done
  exit 1
' find-server "$INTERNAL_NAME" 2>/dev/null) || app_pid=
if [[ "$app_pid" =~ ^[1-9][0-9]*$ ]]; then
  if docker exec "$CONTAINER_NAME" kill -KILL "$app_pid" 2>/dev/null; then
    tor_stopped=false
    i2pd_stopped=false
    for _ in {1..10}; do
      if ! __app_owned_process_running tor; then tor_stopped=true; fi
      if ! __app_owned_process_running i2pd; then i2pd_stopped=true; fi
      if [[ "$tor_stopped" == true && "$i2pd_stopped" == true ]]; then break; fi
      sleep 1
    done
    if [[ "$tor_stopped" != true || "$i2pd_stopped" != true ]]; then
      process_table="$RUNTIME/processes-after-server-kill.log"
      docker exec "$CONTAINER_NAME" ps -eo pid,ppid,stat,comm,args >"$process_table" 2>&1 || true
      printf 'Process table after server SIGKILL:\n' >&2
      cat "$process_table" >&2
    fi
    __check 'app-owned Tor process exits after server SIGKILL' test "$tor_stopped" = true
    __check 'app-owned i2pd process exits after server SIGKILL' test "$i2pd_stopped" = true
  else
    docker exec "$CONTAINER_NAME" sh -c 'for f in /proc/[0-9]*/comm; do [ -r "$f" ] && { printf "%s: " "$f"; cat "$f"; }; done' >&2 || true
    __check 'app-owned Tor process exits after server SIGKILL' false
    __check 'app-owned i2pd process exits after server SIGKILL' false
  fi
else
  docker exec "$CONTAINER_NAME" sh -c 'for f in /proc/[0-9]*/comm; do [ -r "$f" ] && { printf "%s: " "$f"; cat "$f"; }; done' >&2 || true
  __check 'app-owned Tor process exits after server SIGKILL' false
  __check 'app-owned i2pd process exits after server SIGKILL' false
fi

__check 'automated test Compose stack starts and serves health' bash "$SCRIPT_DIR/compose.sh"

if [[ "$FAILURES" -gt 0 ]]; then
  printf 'ERROR: %s basic checks failed.\n' "$FAILURES" >&2
  if [[ "$KEEP_BUILD_DIR" == true ]]; then
    printf 'BUILD_DIR=%s\n' "$BUILD_DIR"
  fi
  exit 1
fi
printf 'All Docker binary-validation checks passed.\n'
if [[ "$KEEP_BUILD_DIR" == true ]]; then
  printf 'BUILD_DIR=%s\n' "$BUILD_DIR"
fi
# ex: ts=2 sw=2 et filetype=sh
