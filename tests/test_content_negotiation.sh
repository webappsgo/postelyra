#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612051351-git
# @@License           :  WTFPL
# @@File              :  test_content_negotiation.sh
# @@Description       :  Exercise registered frontend and API routes against the test server.
# @@Changelog         :  Exercise auth and negotiation for every documented API operation.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612051351-git"
set -eo pipefail
umask 077
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

if [[ $# -ne 1 || -z ${1:-} ]]; then
  printf 'ERROR: usage: %s CONTAINER_NAME\n' "${0##*/}" >&2
  exit 64
fi
CONTAINER_NAME=$1
POSTELYRA_BASE_URL=${POSTELYRA_BASE_URL:-http://127.0.0.1:64580}
failures=0
checks=0
admin_path=administration
project_name=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | head -n1 | tr -d '[:space:]')

__check_api() {
  local method=$1 route=$2 accept=$3 auth_mode=${4:-valid} expected_status=${5:-}
  local body response status content_type label operation_path
  body='{}'
  operation_path=${route%%\?*}
  case "$method $operation_path" in
    'GET /api/graphql' | 'GET /api/v1/server/graphql') body='query { __typename }' ;;
    'POST /api/graphql' | 'POST /api/v1/server/graphql') body='{"query":"query { __typename }"}' ;;
  esac
  response=$(docker exec -e AUTH_MODE="$auth_mode" "$CONTAINER_NAME" sh -c '
    method=$1
    accept=$2
    target=$3
    body=$4
    API_TOKEN=$(sed -nE '\''s/.*<code id="api-token-value"[^>]*>(adm_[A-Za-z0-9]{32})<\/code>.*/\1/p'\'' /runtime/setup-result.html | tail -n1)
    auth_header="Bearer $API_TOKEN"
    case "$AUTH_MODE" in
      missing) auth_header= ;;
      wrong) auth_header="Bearer adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ;;
      query)
        case "$target" in *\?*) target="$target&token=$API_TOKEN" ;; *) target="$target?token=$API_TOKEN" ;; esac
        auth_header= ;;
    esac
    {
      printf "url = \"%s\"\nheader = \"Accept: %s\"\nheader = \"User-Agent: postelyra-route-test/1.0\"\n" "$target" "$accept"
      if [ -n "$auth_header" ]; then
        printf "header = \"Authorization: %s\"\n" "$auth_header"
      fi
    } | if [ "$method" = GET ] || [ "$method" = DELETE ]; then
      curl -q --config - -sS --max-time 15 -D /runtime/route-headers \
        -o /runtime/route-response -w "%{http_code}|%{content_type}" -X "$method"
    else
      curl -q --config - -sS --max-time 15 -D /runtime/route-headers \
        -o /runtime/route-response -w "%{http_code}|%{content_type}" -H "Content-Type: application/json" \
        -X "$method" -d "$body"
    fi
  ' route-check "$method" "$accept" "$POSTELYRA_BASE_URL$route" "$body" 2>/dev/null || true)
  IFS='|' read -r status content_type <<<"$response"
  label="$method $route Accept=$accept"
  checks=$((checks + 1))
  if [[ ! $status =~ ^[1-4][0-9][0-9]$ ]]; then
    printf 'FAIL: %s returned HTTP %s.\n' "$label" "${status:-no response}" >&2
    failures=$((failures + 1))
    return 0
  fi
  if [[ -n $expected_status && $status != "$expected_status" ]]; then
    printf 'FAIL: %s auth=%s returned HTTP %s, want %s.\n' \
      "$label" "$auth_mode" "$status" "$expected_status" >&2
    failures=$((failures + 1))
  fi
  case "$accept" in
    application/json)
      if [[ $content_type != application/json* && $content_type != application/problem+json* ]]; then
        printf 'FAIL: %s returned Content-Type %s.\n' "$label" "${content_type:-missing}" >&2
        failures=$((failures + 1))
      fi
      ;;
    text/plain)
      if [[ $content_type != text/plain* ]]; then
        printf 'FAIL: %s returned Content-Type %s.\n' "$label" "${content_type:-missing}" >&2
        failures=$((failures + 1))
      fi
      ;;
  esac
}

__replace_route_params() {
  local route=$1
  route=${route//\{api_version\}/v1}
  route=${route//\{project_name\}/$project_name}
  route=${route//\{os\}/linux}
  route=${route//\{arch\}/amd64}
  route=${route//\{admin_path\}/$admin_path}
  route=${route//\{admin_username\}/steward}
  route=${route//\{kind\}/oidc}
  route=${route//\{page\}/about}
  route=${route//\{type\}/access}
  route=${route//\{tracking_id\}/missing-test-report}
  route=${route//\{node\}/missing-test-node}
  route=${route//\{node_id\}/missing-test-node}
  route=${route//\{ip\}/192.0.2.1}
  route=${route//\{breach_id\}/0}
  route=${route//\{report_id\}/missing-test-report}
  route=${route//\{id\}/0}
  route=${route//\{user_id\}/0}
  route=${route//\{domain\}/example.test}
  route=${route//\{slug\}/missing-test-org}
  route=${route//\{provider\}/missing-test-provider}
  route=${route//\{name\}/missing-test-service}
  route=${route//\{username\}/missing-test-user}
  route=${route//\{token\}/missing-test-token}
  route=${route//\{task_id\}/missing-test-task}
  while [[ $route =~ \{([^}]+)\} ]]; do
    route=${route//\{${BASH_REMATCH[1]}\}/missing-test-value}
  done
  printf '%s' "$route"
}

__check_txt_endpoint() {
  local route=$1 result status content_type
  result=$(docker exec "$CONTAINER_NAME" curl -q -sS --max-time 15 -D /runtime/txt-headers \
    -o /runtime/txt-response -w '%{http_code}\t%{content_type}' \
    "$POSTELYRA_BASE_URL$route" 2>/dev/null || true)
  IFS=$'\t' read -r status content_type <<<"$result"
  checks=$((checks + 1))
  if [[ $status != 200 || $content_type != text/plain* ]]; then
    printf 'FAIL: GET %s returned HTTP %s Content-Type %s.\n' \
      "$route" "${status:-no response}" "${content_type:-missing}" >&2
    failures=$((failures + 1))
  fi
}

mapfile -t operations < <(docker exec "$CONTAINER_NAME" jq -r '
  . as $root | .paths | to_entries[] as $path | $path.value | to_entries[] |
  select(.key == "get" or .key == "post" or .key == "put" or .key == "patch" or .key == "delete") |
  [.key, $path.key, ((.value.security // $root.security // []) | length > 0)] | @tsv' /runtime/openapi.json)
if [[ ${#operations[@]} -eq 0 ]]; then
  printf 'ERROR: API snapshot contains no operations.\n' >&2
  exit 1
fi

for operation in "${operations[@]}"; do
  IFS=$'\t' read -r method route protected <<<"$operation"
  method=${method^^}
  route=$(__replace_route_params "$route")
  request_auth=missing
  if [[ "$protected" == true ]]; then
    request_auth=valid
  fi
  if [[ $route == /api/graphql || $route == /api/v1/server/graphql ]]; then
    route+="?query=%7B__typename%7D"
  fi
  __check_api "$method" "$route" application/json "$request_auth"
  if [[ "$protected" == true ]]; then
    __check_api "$method" "$route" application/json missing 401
    __check_api "$method" "$route" application/json wrong 401
    __check_api "$method" "$route" application/json query 401
  fi
  if [[ $route != */graphql* && $route != /mcp && $route != /api/mcp && $route != */server/mcp ]]; then
    __check_api "$method" "$route" text/plain "$request_auth"
  fi
  if [[ $method == GET && ($route == /api/v1 || $route == /api/v1/*) &&
    $route != */graphql* && $route != */export* ]]; then
    txt_route="${route}.txt"
    __check_api GET "$txt_route" text/plain "$request_auth"
    if [[ "$protected" == true ]]; then
      __check_api GET "$txt_route" text/plain missing 401
      __check_api GET "$txt_route" text/plain wrong 401
      __check_api GET "$txt_route" text/plain query 401
    fi
  fi
done

for route in /robots.txt /.well-known/security.txt /.well-known/llms.txt /llms.txt; do
  __check_txt_endpoint "$route"
done

mapfile -t frontend_routes < <(awk '
  /^### Page routes$/ { in_routes=1; next }
  /^### / && in_routes { exit }
  in_routes && /^\|/ {
    split($0, cells, /[|]/)
    method=cells[3]
    if (method !~ /GET/) next
    line=cells[2]
    if (match(line, /`[^`]+`/)) print substr(line, RSTART+1, RLENGTH-2)
  }
' "$PROJECT_DIR/IDEA.md")
mapfile -t admin_routes < <(awk '
  /^### Required Admin Pages$/ { in_routes=1; next }
  /^#### Admin downloads$/ && in_routes { exit }
  in_routes && /^\|/ {
    split($0, cells, /[|]/)
    line=cells[2]
    if (match(line, /`[^`]+`/)) print substr(line, RSTART+1, RLENGTH-2)
  }
' "$PROJECT_DIR/AI.md")
mapfile -t admin_downloads < <(awk '
  /^#### Admin downloads$/ { in_downloads=1; next }
  /^#### / && in_downloads { exit }
  in_downloads && /^\|/ {
    split($0, cells, /[|]/)
    line=cells[2]
    if (match(line, /`[^`]+`/)) print substr(line, RSTART+1, RLENGTH-2)
  }
' "$PROJECT_DIR/AI.md")
for route in "${admin_routes[@]}"; do
  if [[ $route == *'{kind}'* ]]; then
    for kind in oidc ldap saml; do
      frontend_routes+=("${route//\{kind\}/$kind}")
    done
  elif [[ $route == *'{page}'* ]]; then
    for page in about privacy contact help terms; do
      frontend_routes+=("${route//\{page\}/$page}")
    done
  else
    frontend_routes+=("$route")
  fi
done
frontend_routes+=(/ /server/healthz /healthz /server/auth/login)
for route in "${admin_downloads[@]}"; do
  route=${route//\{admin_path\}/$admin_path}
  route=${route//\{type\}/access}
  route=${route//\{tracking_id\}/missing-test-report}
  route=${route//\{breach_id\}/0}
  route=${route//\{report_id\}/missing-test-report}
  route=${route//\{node\}/missing-test-node}
  route=${route//\{ip\}/192.0.2.1}
  result=$(docker exec "$CONTAINER_NAME" curl -q -sS --max-time 15 -D /runtime/download-headers \
    -o /runtime/download-response -w '%{http_code}' -b /runtime/cookies \
    -H 'Accept: application/json' -H 'User-Agent: Mozilla/5.0' \
    "$POSTELYRA_BASE_URL$route" 2>/dev/null || true)
  checks=$((checks + 1))
  if [[ ! $result =~ ^[1-4][0-9][0-9]$ ]]; then
    printf 'FAIL: GET %s returned HTTP %s.\n' "$route" "${result:-no response}" >&2
    failures=$((failures + 1))
  elif [[ $result == 200 ]]; then
    if ! docker exec "$CONTAINER_NAME" awk '
      tolower($0) ~ /^content-disposition: attachment;/ { disposition=1 }
      tolower($0) ~ /^cache-control:.*no-store/ { cache=1 }
      END { exit !(disposition && cache) }' /runtime/download-headers; then
      printf 'FAIL: GET %s did not return an uncached attachment.\n' "$route" >&2
      failures=$((failures + 1))
    fi
  elif [[ $result == 202 ]]; then
    if ! docker exec "$CONTAINER_NAME" grep -qi -- '^Retry-After:' /runtime/download-headers; then
      printf 'FAIL: GET %s returned 202 without Retry-After.\n' "$route" >&2
      failures=$((failures + 1))
    fi
  fi
done
for route in "${frontend_routes[@]}"; do
  route=${route//\{admin_path\}/$admin_path}
  route=${route//\{domain\}/missing.example.test}
  route=${route//\{slug\}/missing-test-org}
  route=${route//\{token\}/missing-test-token}
  route=${route//\{admin_username\}/steward}
  route=${route//\{tracking_id\}/missing-test-report}
  route=${route//\{node\}/missing-test-node}
  route=${route//\{ip\}/192.0.2.1}
  route=${route//\{breach_id\}/0}
  route=${route//\{report_id\}/missing-test-report}
  route=${route//\{type\}/access}
  route=${route//\{name\}/welcome}
  route=${route//\{id\}/0}
  for accept in text/html text/plain; do
    expected_type=$accept
    if [[ $route == "/server/$admin_path" || $route == "/server/$admin_path/"* ]]; then
      expected_type=text/html
    fi
    response=$(docker exec "$CONTAINER_NAME" curl -q -sS --max-time 15 -o /runtime/page-response \
      -w '%{http_code}\t%{content_type}' -b /runtime/cookies -H "Accept: $accept" \
      -H 'User-Agent: Mozilla/5.0' "$POSTELYRA_BASE_URL$route" 2>/dev/null || true)
    IFS=$'\t' read -r status content_type <<<"$response"
    checks=$((checks + 1))
    if [[ ! $status =~ ^[1-5][0-9][0-9]$ ]]; then
      printf 'FAIL: GET %s Accept=%s returned HTTP %s.\n' "$route" "$accept" "${status:-no response}" >&2
      failures=$((failures + 1))
    elif [[ $status != 3?? && $content_type != "$expected_type"* ]]; then
      printf 'FAIL: GET %s Accept=%s returned Content-Type %s.\n' \
        "$route" "$accept" "${content_type:-missing}" >&2
      failures=$((failures + 1))
    fi
  done
done

printf 'Checked %d inventoried route responses; %d failures.\n' "$checks" "$failures"
if ((failures > 0)); then
  exit 1
fi
# ex: ts=2 sw=2 et filetype=sh
