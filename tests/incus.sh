#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612131929-git
# @@License           :  WTFPL
# @@File              :  incus.sh
# @@Description       :  Exercise the full application in Incus system containers.
# @@Changelog         :  Cover API, frontend, service, Tor, I2P and reboot lifecycles safely.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612131929-git"
set -eo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
[[ -n "$PROJECT_NAME" && -n "$PROJECT_ORG" && -n "$INTERNAL_NAME" ]] || {
  printf 'ERROR: project identifiers are missing from IDEA.md.\n' >&2
  exit 78
}
command -v incus >/dev/null 2>&1 || {
  printf 'ERROR: Incus is required for full OS tests.\n' >&2
  exit 69
}
command -v docker >/dev/null 2>&1 || {
  printf 'ERROR: Docker is required to build test binaries.\n' >&2
  exit 69
}

MODE=${1:-all}
case "$MODE" in systemd | openrc) MODES=("$MODE") ;; all) MODES=(systemd openrc) ;; *)
  printf 'Usage: %s [systemd|openrc|all]\n' "${0##*/}" >&2
  exit 2
  ;;
esac
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
BIN_DIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"
mkdir -p "$PROJECT_TMP_DIR/runs" "$BIN_DIR"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-incus-XXXXXX")
chmod 0700 "$RUN_DIR"
INSTANCES=()
BUILD_DIR=
__cleanup() {
  local instance
  for instance in "${INSTANCES[@]}"; do incus delete "$instance" --force >/dev/null 2>&1 || true; done
  if [[ -n "$BUILD_DIR" && -d "$BUILD_DIR" ]]; then rm -r -- "$BUILD_DIR"; fi
  [[ ! -d "$RUN_DIR" ]] || rm -r -- "$RUN_DIR"
}
trap __cleanup EXIT INT TERM

printf 'Building and running the basic binary suite before full OS coverage...\n'
if ! bash "$SCRIPT_DIR/docker.sh" --keep-build-dir >"$RUN_DIR/docker.log" 2>&1; then
  BUILD_DIR=$(sed -n 's/^BUILD_DIR=//p' "$RUN_DIR/docker.log" | tail -n 1)
  sed -E 's/(Setup Token: )[[:xdigit:]]+/\1[REDACTED]/I; s/adm_[A-Za-z0-9]{32}/[REDACTED]/g' "$RUN_DIR/docker.log" >&2
  exit 1
fi
BUILD_DIR=$(sed -n 's/^BUILD_DIR=//p' "$RUN_DIR/docker.log" | tail -n 1)
[[ -n "$BUILD_DIR" && -x "$BIN_DIR/$INTERNAL_NAME" ]] || {
  printf 'ERROR: Docker suite did not preserve its build output.\n' >&2
  exit 1
}

__timeout_run() { timeout "${INCUS_OP_TIMEOUT:-60}" incus "$@"; }
__timeout_service() { timeout "${INCUS_SERVICE_TIMEOUT:-120}" incus "$@"; }
__install_openrc_packages() {
  local attempt output
  for attempt in {1..3}; do
    if output=$(timeout "${INCUS_INSTALL_TIMEOUT:-900}" incus exec "$instance" -- sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates' 2>&1); then
      printf '%s\n' "$output"
      return 0
    fi
    if [[ "$attempt" -lt 3 ]]; then
      sleep $((attempt * 3))
    else
      printf '%s\n' "$output" >&2
      return 1
    fi
  done
}
__wait_for() {
  local instance=$1 command=$2
  shift 2
  for _ in {1..60}; do
    if __timeout_run exec "$instance" -- "$command" "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}
__service_active() {
  local instance=$1 init=$2 name=$3 state
  if [[ "$init" == systemd ]]; then
    state=$(__timeout_run exec "$instance" -- systemctl show -p ActiveState --value "$name") || return 1
    [[ "$state" == active || "$state" == activating ]]
  else
    __timeout_run exec "$instance" -- rc-service "$name" status 2>&1 | grep -q -- 'status: started'
  fi
}
__wait_service_stopped() {
  local instance=$1 init=$2 name=$3 state output
  for _ in {1..90}; do
    if [[ "$init" == systemd ]]; then
      state=$(__timeout_run exec "$instance" -- systemctl show -p ActiveState --value "$name") || return 1
      case "$state" in
        inactive | failed) return 0 ;;
        active | activating | deactivating) ;;
        *)
          printf 'ERROR: unexpected systemd state while waiting for stop: %s.\n' "$state" >&2
          return 1
          ;;
      esac
    else
      if ! output=$(__timeout_run exec "$instance" -- rc-service "$name" status 2>&1); then
        [[ "$output" == *'status: stopped'* ]] && return 0
        printf 'ERROR: unable to read OpenRC service state: %s.\n' "$output" >&2
        return 1
      fi
      [[ "$output" == *'status: started'* ]] || {
        printf 'ERROR: unexpected OpenRC service state while waiting for stop: %s.\n' "$output" >&2
        return 1
      }
    fi
    sleep 1
  done
  return 1
}
__wait_boot() {
  local instance=$1 state
  for _ in {1..90}; do
    state=$(__timeout_run exec "$instance" -- systemctl is-system-running 2>/dev/null || true)
    if [[ "$state" == running || "$state" == degraded ]]; then return 0; fi
    sleep 1
  done
  printf 'ERROR: systemd in %s did not finish booting.\n' "$instance" >&2
  return 1
}
__wait_openrc() {
  local instance=$1 softlevel
  for _ in {1..90}; do
    softlevel=$(__timeout_run exec "$instance" -- cat /run/openrc/softlevel 2>/dev/null || true)
    if [[ "$softlevel" == default ]]; then return 0; fi
    sleep 1
  done
  printf 'ERROR: OpenRC in %s did not finish booting the default runlevel.\n' "$instance" >&2
  return 1
}
__wait_health() {
  local instance=$1 config port body
  for _ in {1..60}; do
    config=$(__timeout_run exec "$instance" -- cat "/etc/$PROJECT_ORG/$INTERNAL_NAME/server.yml" 2>/dev/null || true)
    port=$(awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^    port:/ {v=$2; gsub(/[^0-9,]/, "", v); sub(/,.*/, "", v); print v; exit}' <<<"$config")
    if [[ -n "$port" ]] && body=$(__timeout_run exec "$instance" -- curl -q -LSsf \
      --max-time 5 -H 'Accept: application/json' \
      "http://127.0.0.1:$port/api/v1/server/healthz" 2>/dev/null) &&
      jq -e .status <<<"$body" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  printf 'ERROR: health endpoint did not answer in %s.\n' "$instance" >&2
  return 1
}

__wait_tor_disabled() {
  local instance=$1 url=$2 body last_status='unavailable'
  for _ in {1..60}; do
    body=$(__timeout_run exec "$instance" -- curl -q -LSsf --max-time 5 \
      -H 'Accept: application/json' -- "$url" 2>/dev/null || true)
    if [[ -n "$body" ]]; then
      last_status=$(jq -c '.features.tor // {}' <<<"$body" 2>/dev/null || printf '{}')
    fi
    if [[ -n "$body" ]] && jq -e '.features.tor.enabled == false and .features.tor.running == false and .features.tor.status == "disabled"' <<<"$body" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  printf 'ERROR: Tor did not settle to the disabled no-provider state. Last status: %s\n' \
    "$last_status" >&2
  return 1
}

__response_metadata() {
  local instance=$1 url=$2 accept=${3:-application/json}
  __timeout_run exec "$instance" -- curl -q -sS --max-time 15 -o /dev/null \
    -w '%{http_code}|%{content_type}' -H "Accept: $accept" -- "$url"
}

__api_and_page_checks() {
  local instance=$1 port=$2 base response status content_type path
  base="http://127.0.0.1:$port"
  for path in /api/v1/server/healthz /api/v1/server/about /api/v1/server/version; do
    response=$(__response_metadata "$instance" "$base$path" application/json || true)
    status=${response%%|*}
    content_type=${response#*|}
    if [[ "$status" == 200 && "$content_type" == application/json* ]]; then
      printf 'PASS: %s returned JSON.\n' "$path"
    else
      printf 'ERROR: %s returned %s (%s), expected JSON 200.\n' "$path" "${status:-no response}" "$content_type" >&2
      return 1
    fi
  done
  response=$(__response_metadata "$instance" "$base/api/v1/server/healthz.txt" text/plain || true)
  status=${response%%|*}
  content_type=${response#*|}
  if [[ "$status" != 200 || "$content_type" != text/plain* ]]; then
    printf 'ERROR: healthz.txt returned %s (%s), expected text/plain 200.\n' "${status:-no response}" "$content_type" >&2
    return 1
  fi
  printf 'PASS: healthz.txt returned plain text.\n'
  for accept in application/json text/plain; do
    response=$(__response_metadata "$instance" "$base/server/healthz" "$accept")
    status=${response%%|*}
    content_type=${response#*|}
    if [[ "$status" != 200 || "$content_type" != "$accept"* ]]; then
      printf 'ERROR: server health with Accept %s returned %s (%s).\n' "$accept" "${status:-no response}" "$content_type" >&2
      return 1
    fi
    printf 'PASS: server health negotiated %s.\n' "$accept"
  done
  for path in /server/about /server/help /server/privacy /server/terms; do
    response=$(__response_metadata "$instance" "$base$path" text/html)
    status=${response%%|*}
    content_type=${response#*|}
    if [[ "$status" == 200 && "$content_type" == text/html* ]]; then
      printf 'PASS: %s rendered HTML.\n' "$path"
    else
      printf 'ERROR: %s returned %s (%s), expected HTML 200.\n' "$path" "${status:-no response}" "$content_type" >&2
      return 1
    fi
  done
  response=$(__response_metadata "$instance" "$base/api/v1/mail/services" application/json || true)
  status=${response%%|*}
  if [[ "$status" != 401 ]]; then
    printf 'ERROR: unauthenticated mail services API returned %s, expected 401.\n' "${status:-no response}" >&2
    return 1
  fi
  printf 'PASS: project mail API requires operator authorization.\n'
}

__health_value() {
  local instance=$1 url=$2 feature=$3 field=$4
  # The remote shell evaluates the jq filter; keep its positional parameters literal locally.
  # shellcheck disable=SC2016
  __timeout_run exec "$instance" -- sh -c \
    'curl -q -LSsf --max-time 10 -H "Accept: application/json" "$1" | jq -r "$2"' \
    incus-health "$url" ".features.$feature.$field"
}

__health_check_value() {
  local instance=$1 url=$2 check=$3
  # The remote shell evaluates the jq expression; keep its positional parameters literal locally.
  # shellcheck disable=SC2016
  __timeout_run exec "$instance" -- sh -c \
    'curl -q -LSsf --max-time 10 -H "Accept: application/json" "$1" | jq -r ".checks.$2"' \
    incus-health-check "$url" "$check"
}

__health_check_has() {
  local instance=$1 url=$2 check=$3
  # The remote shell evaluates the jq expression; keep its positional parameters literal locally.
  # shellcheck disable=SC2016
  __timeout_run exec "$instance" -- sh -c \
    'curl -q -LSsf --max-time 10 -H "Accept: application/json" "$1" | jq -e --arg check "$2" ".checks | has(\$check)" >/dev/null' \
    incus-health-check "$url" "$check"
}

__health_has_no_path() {
  local instance=$1 url=$2 body
  body=$(__timeout_run exec "$instance" -- curl -q -LSsf --max-time 10 \
    -H 'Accept: application/json' -- "$url") || return 1
  if grep -Eq -- '/(etc|var|home|config|data)/' <<<"$body"; then
    printf 'ERROR: health response leaked a filesystem path.\n' >&2
    return 1
  fi
  printf 'PASS: health response contains no filesystem path.\n'
}

__wait_overlay_healthy() {
  local instance=$1 url=$2 feature=$3 maximum_wait=$4 attempt
  for ((attempt = 0; attempt < maximum_wait; attempt++)); do
    [[ $(__health_value "$instance" "$url" "$feature" status 2>/dev/null || true) == healthy ]] && return 0
    sleep 1
  done
  return 1
}

__wait_i2p_provider() {
  local instance=$1 url=$2 body provider=none state=unknown
  for _ in {1..90}; do
    body=$(__timeout_run exec "$instance" -- curl -q -LSsf --max-time 5 \
      -H 'Accept: application/json' -- "$url" 2>/dev/null || true)
    if [[ -n "$body" ]]; then
      provider=$(jq -r '.features.i2p.provider // "none"' <<<"$body" 2>/dev/null || printf 'none')
      state=$(jq -r '.features.i2p.state // "unknown"' <<<"$body" 2>/dev/null || printf 'unknown')
      [[ "$provider" == i2pd ]] && return 0
    fi
    sleep 1
  done
  printf 'ERROR: I2P did not select i2pd within 90s (provider=%s state=%s).\n' \
    "$provider" "$state" >&2
  # The remote shell expands the positional parameters; keep them literal locally.
  # shellcheck disable=SC2016
  __timeout_run exec "$instance" -- sh -c \
    'journalctl -u "$1" -n 100 --no-pager 2>/dev/null | grep -Ei "I2P|i2pd" | tail -n 30; tail -n 60 "/var/log/$2/$1/i2pd.log" 2>/dev/null || true' \
    incus-i2p-diagnostics "$INTERNAL_NAME" "$PROJECT_ORG" >&2 || true
  return 1
}

__rename_checks() {
  local instance=$1 rename_dir="/tmp/$PROJECT_ORG/$INTERNAL_NAME/incus-rename" renamed binary
  __timeout_run exec "$instance" -- mkdir -p "$rename_dir"
  __timeout_run exec "$instance" -- chmod 0700 "/tmp/$PROJECT_ORG/$INTERNAL_NAME"
  __timeout_run exec "$instance" -- chmod 0700 "$rename_dir"
  for binary in "$INTERNAL_NAME" "$INTERNAL_NAME-cli"; do
    [[ -x "/usr/local/bin/$binary" ]] || continue
    renamed="$rename_dir/renamed-$binary"
    __timeout_run exec "$instance" -- cp "/usr/local/bin/$binary" "$renamed"
    __timeout_run exec "$instance" -- chmod 0700 "$renamed"
    # The remote shell expands positional parameters; keep them literal locally.
    # shellcheck disable=SC2016
    if ! __timeout_run exec "$instance" -- sh -c '"$1" --help 2>&1 | grep -F -- "$2" >/dev/null' \
      incus-rename-check "$renamed" "renamed-$binary"; then
      printf 'ERROR: renamed binary %s did not report its own name.\n' "$binary" >&2
      return 1
    fi
    printf 'PASS: renamed binary reports its actual name: %s.\n' "renamed-$binary"
  done
  __timeout_run exec "$instance" -- rm -r -- "$rename_dir"
}

__test_tor() {
  local instance=$1 port=$2 base data_root status hostname tor_binary path previous_pid current_pid
  base="http://127.0.0.1:$port/api/v1/server/healthz"
  data_root="/var/lib/$PROJECT_ORG/$INTERNAL_NAME"
  __timeout_run exec "$instance" -- sh -c 'command -v tor >/dev/null'
  # The remote shell expands the positional parameter; keep it literal locally.
  # shellcheck disable=SC2016
  __timeout_run exec "$instance" -- sh -c 'test "$(stat -c %a "$1")" = 600' \
    incus-config-permission "/etc/$PROJECT_ORG/$INTERNAL_NAME/server.yml"
  [[ $(__health_value "$instance" "$base" tor enabled) == true ]] || {
    printf 'ERROR: Tor is not enabled with the provider installed.\n' >&2
    return 1
  }
  status=$(__health_value "$instance" "$base" tor status)
  case "$status" in
    disabled | starting | healthy | unavailable) ;;
    *)
      printf 'ERROR: Tor returned an invalid initial status: %s.\n' "$status" >&2
      return 1
      ;;
  esac
  if __wait_overlay_healthy "$instance" "$base" tor "${TOR_WAIT:-300}"; then
    hostname=$(__health_value "$instance" "$base" tor hostname)
    [[ "$hostname" =~ ^[a-z2-7]{56}\.onion$ ]] || {
      printf 'ERROR: Tor did not expose a v3 onion hostname.\n' >&2
      return 1
    }
    [[ $(__health_value "$instance" "$base" tor running) == true ]] || {
      printf 'ERROR: Tor health reported false while the service was healthy.\n' >&2
      return 1
    }
    [[ $(__health_check_value "$instance" "$base" tor) == ok ]] || return 1
    __health_check_has "$instance" "$base" tor || {
      printf 'ERROR: Tor health check is missing.\n' >&2
      return 1
    }
    __timeout_run exec "$instance" -- test -s "$data_root/tor/site/hostname"
    for path in "/etc/$PROJECT_ORG/$INTERNAL_NAME/tor" "$data_root/tor" "$data_root/tor/site"; do
      # The remote shell expands the positional parameter; keep it literal locally.
      # shellcheck disable=SC2016
      __timeout_run exec "$instance" -- sh -c 'test "$(stat -c %a "$1")" = 700' incus-tor-permission "$path" || {
        printf 'ERROR: Tor directory permissions are not 0700: %s.\n' "$path" >&2
        return 1
      }
    done
    printf 'PASS: Tor is healthy with a persisted private v3 onion identity.\n'
  elif [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
    printf 'ERROR: Tor did not become healthy within %ss.\n' "${TOR_WAIT:-300}" >&2
    return 1
  else
    status=$(__health_value "$instance" "$base" tor status)
    case "$status" in
      starting)
        [[ $(__health_check_value "$instance" "$base" tor) == ok ]] || return 1
        ;;
      unavailable)
        [[ $(__health_check_value "$instance" "$base" tor) == degraded ]] || return 1
        ;;
      *)
        printf 'ERROR: Tor is neither healthy nor in a supported no-network state (%s).\n' "$status" >&2
        return 1
        ;;
    esac
    printf 'SKIP: Tor did not bootstrap within %ss; its status contract passed.\n' "${TOR_WAIT:-300}" >&2
  fi
  __health_has_no_path "$instance" "$base" || return 1
  # The remote shell performs provider discovery; keep its parameter expansion literal here.
  # shellcheck disable=SC2016
  if ! tor_binary=$(__timeout_run exec "$instance" -- sh -c 'for candidate in /usr/bin/tor /usr/sbin/tor /usr/local/bin/tor /opt/homebrew/bin/tor; do if test -f "$candidate" && test -x "$candidate"; then printf "%s\n" "$candidate"; exit 0; fi; done; candidate=$(command -v tor) || exit 1; test -f "$candidate" && test -x "$candidate" && printf "%s\n" "$candidate"'); then
    printf 'ERROR: could not locate the installed tor executable.\n' >&2
    return 1
  fi
  if ! __timeout_run exec "$instance" -- mv "$tor_binary" "$tor_binary.hidden"; then
    printf 'ERROR: could not hide the tor executable for the missing-provider check.\n' >&2
    return 1
  fi
  # The remote shell performs provider discovery; keep its parameter expansion literal here.
  # shellcheck disable=SC2016
  if path=$(__timeout_run exec "$instance" -- sh -c 'for candidate in /usr/bin/tor /usr/sbin/tor /usr/local/bin/tor /opt/homebrew/bin/tor; do if test -f "$candidate" && test -x "$candidate"; then printf "%s\n" "$candidate"; exit 0; fi; done; candidate=$(command -v tor) || exit 1; test -f "$candidate" && test -x "$candidate" && printf "%s\n" "$candidate"' 2>/dev/null); then
    printf 'ERROR: Tor remains discoverable at %s after hiding %s.\n' "$path" "$tor_binary" >&2
    return 1
  fi
  previous_pid=$(__timeout_run exec "$instance" -- systemctl show -p MainPID --value "$INTERNAL_NAME" 2>/dev/null || true)
  if ! __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service restart; then
    printf 'ERROR: service restart failed after removing the tor binary.\n' >&2
    return 1
  fi
  __wait_health "$instance"
  __wait_tor_disabled "$instance" "$base" || return 1
  current_pid=$(__timeout_run exec "$instance" -- systemctl show -p MainPID --value "$INTERNAL_NAME" 2>/dev/null || true)
  if [[ -n "$previous_pid" && -n "$current_pid" && "$previous_pid" == "$current_pid" ]]; then
    printf 'ERROR: service restart kept the same main process PID %s.\n' "$current_pid" >&2
    return 1
  fi
  if ! status=$(__health_value "$instance" "$base" tor enabled); then
    printf 'ERROR: could not read Tor enabled state with the provider absent.\n' >&2
    return 1
  fi
  [[ $status == false ]] || {
    printf 'ERROR: Tor remained enabled after its provider binary was removed (enabled=%s).\n' "$status" >&2
    return 1
  }
  if ! status=$(__health_value "$instance" "$base" tor running); then
    printf 'ERROR: could not read Tor running state with the provider absent.\n' >&2
    return 1
  fi
  [[ $status == false ]] || {
    printf 'ERROR: Tor remained running after its provider binary was removed (running=%s).\n' "$status" >&2
    return 1
  }
  if ! status=$(__health_value "$instance" "$base" tor status); then
    printf 'ERROR: could not read Tor status with the provider absent.\n' >&2
    return 1
  fi
  [[ $status == disabled ]] || {
    printf 'ERROR: Tor returned status %s with its provider binary absent.\n' "$status" >&2
    return 1
  }
  if ! hostname=$(__health_value "$instance" "$base" tor hostname); then
    printf 'ERROR: could not read Tor hostname with the provider absent.\n' >&2
    return 1
  fi
  [[ $hostname == null || -z $hostname ]] || {
    printf 'ERROR: Tor exposed hostname %s while its provider binary was absent.\n' "$hostname" >&2
    return 1
  }
  if __health_check_has "$instance" "$base" tor; then
    printf 'ERROR: Tor health check remained present without its provider.\n' >&2
    return 1
  fi
  if ! __timeout_run exec "$instance" -- mv "$tor_binary.hidden" "$tor_binary"; then
    printf 'ERROR: could not restore the tor executable after the missing-provider check.\n' >&2
    return 1
  fi
  if ! __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service restart; then
    printf 'ERROR: service restart failed after restoring the tor binary.\n' >&2
    return 1
  fi
  __wait_health "$instance"
  printf 'PASS: Tor is disabled cleanly when its binary is absent.\n'
}

__test_i2p() {
  local instance=$1 port=$2 base data_root config_root status hostname running body i2pd_binary enabled provider
  base="http://127.0.0.1:$port/api/v1/server/healthz"
  data_root="/var/lib/$PROJECT_ORG/$INTERNAL_NAME"
  config_root="/etc/$PROJECT_ORG/$INTERNAL_NAME"
  if ! __timeout_run exec "$instance" -- sh -c 'command -v i2pd >/dev/null'; then
    printf 'ERROR: i2pd executable is missing after package installation.\n' >&2
    return 1
  fi
  [[ $(__health_value "$instance" "$base" i2p enabled) == false ]] || {
    printf 'ERROR: I2P must default to disabled in an Incus system container.\n' >&2
    return 1
  }
  if ! status=$(__health_value "$instance" "$base" i2p status); then
    printf 'ERROR: could not read the initial I2P status from health.\n' >&2
    return 1
  fi
  [[ $status == disabled ]] || {
    printf 'ERROR: disabled I2P returned status %s.\n' "$status" >&2
    return 1
  }
  if __health_check_has "$instance" "$base" i2p; then
    printf 'ERROR: disabled I2P unexpectedly has a health check.\n' >&2
    return 1
  fi
  printf 'PASS: I2P defaults to disabled with no health check.\n'
  __timeout_run exec "$instance" -- mkdir -p "$config_root/server.d"
  # The remote shell expands the positional parameters; keep them literal locally.
  # shellcheck disable=SC2016
  if ! printf 'i2p:\n  enabled: true\n' | timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- \
    sh -c 'umask 077; cat > "$1/server.d/50-i2p.yml"; chown "$2:$2" "$1/server.d" "$1/server.d/50-i2p.yml"; chmod 0700 "$1/server.d"; chmod 0600 "$1/server.d/50-i2p.yml"' \
    incus-i2p-config "$config_root" "$INTERNAL_NAME"; then
    printf 'ERROR: could not write the top-level I2P config drop-in.\n' >&2
    return 1
  fi
  if ! __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service restart; then
    printf 'ERROR: service restart failed after enabling I2P.\n' >&2
    return 1
  fi
  __wait_health "$instance"
  if ! enabled=$(__health_value "$instance" "$base" i2p enabled); then
    printf 'ERROR: could not read I2P enabled state after restart.\n' >&2
    return 1
  fi
  [[ $enabled == true ]] || {
    printf 'ERROR: I2P remained disabled after enabling its canonical config key (enabled=%s).\n' "$enabled" >&2
    return 1
  }
  __wait_i2p_provider "$instance" "$base" || return 1
  if ! provider=$(__health_value "$instance" "$base" i2p provider); then
    printf 'ERROR: could not read I2P provider after restart.\n' >&2
    return 1
  fi
  [[ $provider == i2pd ]] || {
    printf 'ERROR: enabled I2P selected provider %s, want i2pd.\n' "$provider" >&2
    return 1
  }
  if ! status=$(__health_value "$instance" "$base" i2p status); then
    printf 'ERROR: could not read I2P status after restart.\n' >&2
    return 1
  fi
  case "$status" in
    starting | healthy | unavailable) ;;
    *)
      printf 'ERROR: enabled I2P returned invalid status: %s.\n' "$status" >&2
      return 1
      ;;
  esac
  printf 'INFO: I2P enabled=%s provider=%s status=%s before bootstrap wait.\n' "$enabled" "$provider" "$status"
  if __wait_overlay_healthy "$instance" "$base" i2p "${I2P_WAIT:-600}"; then
    body=$(__timeout_run exec "$instance" -- curl -q -LSsf --max-time 10 \
      -H 'Accept: application/json' -- "$base")
    hostname=$(jq -r '.features.i2p.hostname' <<<"$body")
    running=$(jq -r '.features.i2p.running' <<<"$body")
    [[ "$hostname" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]] || {
      printf 'ERROR: I2P did not expose a b32.i2p hostname.\n' >&2
      return 1
    }
    [[ $running == true ]] || {
      printf 'ERROR: I2P hostname was exposed while the provider was not running.\n' >&2
      return 1
    }
    [[ $(jq -r '.checks.i2p' <<<"$body") == ok ]] || {
      printf 'ERROR: I2P health check did not return ok.\n' >&2
      return 1
    }
    __health_check_has "$instance" "$base" i2p || {
      printf 'ERROR: enabled I2P health check is missing.\n' >&2
      return 1
    }
    # The remote shell expands the positional parameter; keep it literal locally.
    # shellcheck disable=SC2016
    if ! __timeout_run exec "$instance" -- sh -c 'find "$1/i2p/site" -type f -size +0 | grep -- . >/dev/null' \
      incus-i2p-data "$data_root"; then
      printf 'ERROR: I2P destination key or site data was not persisted.\n' >&2
      return 1
    fi
    printf 'PASS: I2P is healthy with a persisted destination key.\n'
  elif [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
    printf 'ERROR: I2P did not become healthy within %ss.\n' "${I2P_WAIT:-600}" >&2
    return 1
  else
    if ! status=$(__health_value "$instance" "$base" i2p status); then
      printf 'ERROR: could not read I2P status after the bootstrap wait.\n' >&2
      return 1
    fi
    case "$status" in
      starting)
        if [[ $(__health_check_value "$instance" "$base" i2p) != ok ]]; then
          printf 'ERROR: starting I2P did not retain an ok health check.\n' >&2
          return 1
        fi
        ;;
      unavailable)
        if [[ $(__health_check_value "$instance" "$base" i2p) != degraded ]]; then
          printf 'ERROR: unavailable I2P did not report a degraded health check.\n' >&2
          return 1
        fi
        ;;
      *)
        printf 'ERROR: I2P is neither healthy nor in a supported no-network state (%s).\n' "$status" >&2
        return 1
        ;;
    esac
    printf 'SKIP: I2P did not bootstrap within %ss (no outbound network).\n' "${I2P_WAIT:-600}" >&2
  fi
  __health_has_no_path "$instance" "$base" || return 1
  i2pd_binary=$(__timeout_run exec "$instance" -- sh -c 'command -v i2pd')
  __timeout_run exec "$instance" -- mv "$i2pd_binary" "$i2pd_binary.hidden"
  if ! __timeout_service exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service restart; then
    printf 'ERROR: service restart failed after removing the i2pd binary.\n' >&2
    # Keep shutdown diagnostics narrow; the server log can contain sensitive runtime details.
    # shellcheck disable=SC2016
    __timeout_run exec "$instance" -- sh -c \
      'grep -Ei "Shutting down HTTP server|Scheduler stopping|Scheduler stopped|I2P|i2pd|HTTP server stopped|shutdown error" "$1" | tail -n 40' \
      incus-shutdown-diagnostics "/var/log/$PROJECT_ORG/$INTERNAL_NAME/server.log" >&2 || true
    return 1
  fi
  __wait_health "$instance"
  enabled=$(__health_value "$instance" "$base" i2p enabled)
  [[ $enabled == false ]] || {
    printf 'ERROR: I2P stayed enabled after its provider binary was removed (enabled=%s).\n' "$enabled" >&2
    return 1
  }
  status=$(__health_value "$instance" "$base" i2p status)
  [[ $status == disabled ]] || {
    printf 'ERROR: missing-provider I2P returned status %s.\n' "$status" >&2
    return 1
  }
  provider=$(__health_value "$instance" "$base" i2p provider)
  [[ $provider == none ]] || {
    printf 'ERROR: missing-provider I2P selected provider %s.\n' "$provider" >&2
    return 1
  }
  if __health_check_has "$instance" "$base" i2p; then return 1; fi
  __timeout_run exec "$instance" -- mv "$i2pd_binary.hidden" "$i2pd_binary"
  __timeout_run exec "$instance" -- rm -- "$config_root/server.d/50-i2p.yml"
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service restart
  __wait_health "$instance"
  printf 'PASS: I2P is disabled cleanly when its provider is absent.\n'
}

__operator_auth_checks() {
  local instance=$1 config_dir=$2 port=$3 token debug_missing debug_wrong debug_authorized debug_query debug_error mail_services
  token=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- awk '
    /^server:[[:space:]]*$/ { in_server=1; next }
    in_server && /^[^[:space:]#]/ { exit }
    in_server && /^[[:space:]]+token:[[:space:]]*/ {
      sub(/^[[:space:]]+token:[[:space:]]*/, "")
      print
      exit
    }
  ' "/$config_dir/secrets.yml" 2>/dev/null || true)
  [[ "$token" =~ ^adm_[A-Za-z0-9]{32}$ ]] || {
    printf 'ERROR: generated operator token is unavailable in %s.\n' "$instance" >&2
    return 1
  }
  printf '%s' "$token" | timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c \
    'umask 077; cat > /run/postelyra-test-operator-token; chmod 0600 /run/postelyra-test-operator-token'
  debug_missing=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- curl -q -sS -o /dev/null \
    -w '%{http_code}' "http://127.0.0.1:$port/debug/config" 2>/dev/null || true)
  [[ "$debug_missing" == 401 ]] || {
    printf 'ERROR: %s missing-token status=%s, want 401.\n' "$instance" "$debug_missing" >&2
    return 1
  }
  debug_wrong=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- curl -q -sS -o /dev/null \
    -w '%{http_code}' -H 'Authorization: Bearer adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
    "http://127.0.0.1:$port/debug/config" 2>/dev/null || true)
  [[ "$debug_wrong" == 401 ]] || {
    printf 'ERROR: %s wrong-token status=%s, want 401.\n' "$instance" "$debug_wrong" >&2
    return 1
  }
  # The remote shell expands the token file locally; keep the payload literal to the host shell.
  # shellcheck disable=SC2016
  debug_authorized=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c \
    'token=$(cat /run/postelyra-test-operator-token)
    {
      printf "url = \"http://127.0.0.1:%s/debug/config\"\n" "$1"
      printf "header = \"Authorization: Bearer %s\"\n" "$token"
    } | curl -q --config - -sS -o /dev/null -w "%{http_code}"' \
    incus-operator-check "$port" 2>/dev/null || true)
  [[ "$debug_authorized" == 200 ]] || {
    printf 'ERROR: %s valid-token status=%s, want 200.\n' "$instance" "$debug_authorized" >&2
    return 1
  }
  # The remote shell expands the token file locally; keep the payload literal to the host shell.
  # shellcheck disable=SC2016
  mail_services=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c \
    'token=$(cat /run/postelyra-test-operator-token)
    {
      printf "url = \"http://127.0.0.1:%s/api/v1/mail/services\"\n" "$1"
      printf "header = \"Authorization: Bearer %s\"\n" "$token"
      printf "header = \"Accept: application/json\"\n"
    } | curl -q --config - -sS -o /run/postelyra-mail-services.json -w "%{http_code}"' \
    incus-api-check "$port" 2>/dev/null || true)
  if [[ "$mail_services" != 200 ]] || ! timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- jq -e . /run/postelyra-mail-services.json >/dev/null; then
    printf 'ERROR: %s authenticated mail services API status=%s, want valid JSON 200.\n' "$instance" "$mail_services" >&2
    return 1
  fi
  if [[ -x "/usr/local/bin/$INTERNAL_NAME-cli" ]]; then
    __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME-cli" \
      --server "http://127.0.0.1:$port" --token-file /run/postelyra-test-operator-token status || {
      printf 'ERROR: %s client status command failed.\n' "$instance" >&2
      return 1
    }
  fi
  if [[ -x "/usr/local/bin/$INTERNAL_NAME-agent" ]]; then
    __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME-agent" \
      --server "http://127.0.0.1:$port" --token-file /run/postelyra-test-operator-token status || {
      printf 'ERROR: %s agent status command failed.\n' "$instance" >&2
      return 1
    }
  fi
  # The remote shell expands the token file locally; keep the payload literal to the host shell.
  # shellcheck disable=SC2016
  debug_query=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c \
    'token=$(cat /run/postelyra-test-operator-token)
    printf "url = \"http://127.0.0.1:%s/debug/config?token=%s\"\n" "$1" "$token" |
      curl -q --config - -sS -o /dev/null -w "%{http_code}"' \
    incus-operator-check "$port" 2>/dev/null || true)
  [[ "$debug_query" == 401 ]] || {
    printf 'ERROR: %s query-token status=%s, want 401.\n' "$instance" "$debug_query" >&2
    return 1
  }
  # The remote shell expands the token file locally; keep the payload literal to the host shell.
  # shellcheck disable=SC2016
  debug_error=$(timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c \
    'token=$(cat /run/postelyra-test-operator-token)
    {
      printf "url = \"http://127.0.0.1:%s/debug/error500\"\n" "$1"
      printf "header = \"Authorization: Bearer %s\"\n" "$token"
      printf "header = \"Accept: text/html\"\n"
      printf "header = \"User-Agent: Mozilla/5.0\"\n"
    } | curl -q --config - -sS -o /run/postelyra-debug-error.html -w "%{http_code}"' \
    incus-operator-check "$port" 2>/dev/null || true)
  [[ "$debug_error" == 500 ]] || {
    printf 'ERROR: %s authenticated error route status=%s, want 500.\n' "$instance" "$debug_error" >&2
    return 1
  }
  timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- grep -qi -- '<!doctype html>' /run/postelyra-debug-error.html || {
    printf 'ERROR: %s authenticated error route did not render HTML.\n' "$instance" >&2
    return 1
  }
  timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- rm -- /run/postelyra-test-operator-token /run/postelyra-debug-error.html /run/postelyra-mail-services.json
  printf 'PASS: %s operator-token authorization matrix.\n' "$instance"
}

__run_mode() {
  local init=$1 image instance unit output status config_dir port_config port old_pid current_pid
  if [[ "$init" == systemd ]]; then
    image=images:debian/trixie
    unit="/etc/systemd/system/$INTERNAL_NAME.service"
  else
    image="images:alpine/${INCUS_ALPINE_STABLE:-3.25}"
    unit="/etc/init.d/$INTERNAL_NAME"
  fi
  instance="$PROJECT_NAME-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  printf '\n=== %s (%s) ===\n' "$init" "$image"
  incus launch "$image" "$instance" -c limits.cpu="${INCUS_CPUS:-2}" -c limits.memory="${INCUS_MEM:-6GiB}" -c limits.cpu.priority="${INCUS_CPU_PRIORITY:-2}"
  INSTANCES+=("$instance")
  if [[ "$init" == systemd ]]; then __wait_boot "$instance"; else __wait_openrc "$instance"; fi
  if [[ "$init" == systemd ]]; then
    # The remote shell reads PID 1 inside the container.
    # shellcheck disable=SC2016
    __timeout_run exec "$instance" -- sh -c 'test "$(cat /proc/1/comm)" = systemd'
  else
    __timeout_run exec "$instance" -- test -d /run/openrc
    __timeout_run exec "$instance" -- test ! -d /run/systemd/system
  fi
  if [[ "$init" == systemd ]]; then
    timeout "${INCUS_INSTALL_TIMEOUT:-900}" incus exec "$instance" -- bash -c \
      'apt-get update -qq && DEBIAN_FRONTEND=noninteractive \
        apt-get install -y -qq curl jq file tor i2pd' >/dev/null
    __timeout_run exec "$instance" -- systemctl disable --now tor.service tor@default.service i2pd.service >/dev/null 2>&1 || true
  else
    __install_openrc_packages >/dev/null
    __timeout_run exec "$instance" -- sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' >/dev/null 2>&1 || true
  fi
  incus file push "$BIN_DIR/$INTERNAL_NAME" "$instance/usr/local/bin/"
  __timeout_run exec "$instance" -- chmod 0755 "/usr/local/bin/$INTERNAL_NAME"
  if [[ -x "$BIN_DIR/$INTERNAL_NAME-cli" ]]; then
    incus file push "$BIN_DIR/$INTERNAL_NAME-cli" "$instance/usr/local/bin/"
    __timeout_run exec "$instance" -- chmod 0755 "/usr/local/bin/$INTERNAL_NAME-cli"
    __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME-cli" --version
    __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME-cli" --help >/dev/null
  fi
  if [[ -x "$BIN_DIR/$INTERNAL_NAME-agent" ]]; then
    incus file push "$BIN_DIR/$INTERNAL_NAME-agent" "$instance/usr/local/bin/"
    __timeout_run exec "$instance" -- chmod 0755 "/usr/local/bin/$INTERNAL_NAME-agent"
    __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME-agent" --version
    __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME-agent" --help >/dev/null
  fi
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --version
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --help >/dev/null
  config_dir="etc/$PROJECT_ORG/$INTERNAL_NAME"
  __timeout_run exec "$instance" -- mkdir -p "/$config_dir/yaml.d"
  printf 'server:\n  scheduler:\n    tasks:\n      cve_update:\n        enabled: false\n' |
    timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c \
      "umask 077; cat > \"\$1/yaml.d/zz-test-cve.yml\"; chmod 0600 \"\$1/yaml.d/zz-test-cve.yml\"" \
      incus-test-config "/$config_dir"
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service --install
  if [[ "$init" == systemd ]]; then
    __timeout_run exec "$instance" -- systemctl is-enabled "$INTERNAL_NAME"
    __timeout_run exec "$instance" -- systemctl is-active "$INTERNAL_NAME"
  else
    __timeout_run exec "$instance" -- test -x "$unit"
    __timeout_run exec "$instance" -- rc-update show default | grep -qw -- "$INTERNAL_NAME"
    __timeout_run exec "$instance" -- rc-service "$INTERNAL_NAME" status
  fi
  __wait_health "$instance"
  __timeout_run exec "$instance" -- getent passwd "$INTERNAL_NAME" >/dev/null
  if [[ "$init" == systemd ]]; then
    current_pid=$(__timeout_run exec "$instance" -- systemctl show -p MainPID --value "$INTERNAL_NAME")
  else
    current_pid=$(__timeout_run exec "$instance" -- cat "/var/run/$PROJECT_ORG-$INTERNAL_NAME.pid")
  fi
  output=$(__timeout_run exec "$instance" -- stat -c %U "/proc/$current_pid")
  [[ "$output" == "$INTERNAL_NAME" ]] || {
    printf 'ERROR: service process is owned by %s instead of %s.\n' "$output" "$INTERNAL_NAME" >&2
    return 1
  }
  printf 'PASS: service runs under its dedicated account.\n'
  timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- mkdir -p "/$config_dir/server.d"
  # The remote shell expands positional parameters; keep them literal to the host shell.
  # shellcheck disable=SC2016
  printf 'server:\n  mode: debug\n' | timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- \
    sh -c 'umask 077; cat > "$1/server.d/zz-test-debug.yml"; chmod 0600 "$1/server.d/zz-test-debug.yml"' \
    incus-debug-config "/$config_dir"
  # The remote shell expands the positional parameter; keep it literal locally.
  # shellcheck disable=SC2016
  printf 'tor:\n  expose: true\ni2p:\n  expose: true\n' | timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- \
    sh -c 'umask 077; cat > "$1/server.d/zz-test-overlay.yml"; chmod 0600 "$1/server.d/zz-test-overlay.yml"' \
    incus-overlay-config "/$config_dir"
  if [[ "$init" == systemd ]]; then
    old_pid=$(__timeout_run exec "$instance" -- systemctl show -p MainPID --value "$INTERNAL_NAME")
  else
    old_pid=$(__timeout_run exec "$instance" -- cat "/var/run/$PROJECT_ORG-$INTERNAL_NAME.pid")
  fi
  if [[ "$init" == systemd ]]; then
    __timeout_run exec "$instance" -- systemctl restart "$INTERNAL_NAME"
  else
    __timeout_run exec "$instance" -- rc-service "$INTERNAL_NAME" restart
  fi
  __wait_health "$instance"
  if [[ "$init" == systemd ]]; then
    current_pid=$(__timeout_run exec "$instance" -- systemctl show -p MainPID --value "$INTERNAL_NAME")
  else
    current_pid=$(__timeout_run exec "$instance" -- cat "/var/run/$PROJECT_ORG-$INTERNAL_NAME.pid")
  fi
  [[ "$current_pid" != "$old_pid" ]] || {
    printf 'ERROR: %s restart did not replace the service process.\n' "$init" >&2
    return 1
  }
  port_config=$(__timeout_run exec "$instance" -- cat "/$config_dir/server.yml")
  port=$(awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^    port:/ {v=$2; gsub(/[^0-9,]/, "", v); sub(/,.*/, "", v); print v; exit}' <<<"$port_config")
  [[ "$port" =~ ^[0-9]+$ ]] || {
    printf 'ERROR: could not resolve %s service port.\n' "$instance" >&2
    return 1
  }
  __operator_auth_checks "$instance" "$config_dir" "$port"
  printf '=== %s service stop/start checks ===\n' "$init"
  if ! output=$(__timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service stop 2>&1); then
    printf '%s\n' "$output" >&2
    printf 'ERROR: %s stop command failed.\n' "$init" >&2
    return 1
  fi
  __wait_service_stopped "$instance" "$init" "$INTERNAL_NAME" || {
    printf 'ERROR: %s service remained active after stop.\n' "$init" >&2
    return 1
  }
  response=$(__response_metadata "$instance" "http://127.0.0.1:$port/api/v1/server/healthz" application/json 2>/dev/null || true)
  [[ "$response" != 200* ]] || {
    printf 'ERROR: health endpoint remained reachable after service stop.\n' >&2
    return 1
  }
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service start
  __wait_health "$instance"
  __service_active "$instance" "$init" "$INTERNAL_NAME" || {
    printf 'ERROR: %s service did not become active after start.\n' "$init" >&2
    return 1
  }
  printf 'PASS: %s service stopped cleanly and started with health ready.\n' "$init"
  __api_and_page_checks "$instance" "$port"
  __rename_checks "$instance"
  __test_tor "$instance" "$port"
  __test_i2p "$instance" "$port"
  printf '=== %s container reboot persistence ===\n' "$init"
  incus restart "$instance"
  if [[ "$init" == systemd ]]; then __wait_boot "$instance"; else __wait_openrc "$instance"; fi
  if [[ "$init" == systemd ]]; then
    __timeout_run exec "$instance" -- systemctl is-enabled "$INTERNAL_NAME"
    __timeout_run exec "$instance" -- systemctl is-active "$INTERNAL_NAME"
  else
    __timeout_run exec "$instance" -- rc-update show default | grep -qw -- "$INTERNAL_NAME"
    if ! __wait_for "$instance" rc-service "$INTERNAL_NAME" status; then
      __timeout_run exec "$instance" -- rc-status -a || true
      __timeout_run exec "$instance" -- ls -l "/etc/runlevels/default/$INTERNAL_NAME" || true
      printf 'ERROR: OpenRC did not start %s after reboot.\n' "$INTERNAL_NAME" >&2
      return 1
    fi
    __timeout_run exec "$instance" -- rc-service "$INTERNAL_NAME" status
  fi
  __wait_health "$instance"
  printf 'PASS: %s service remained enabled and healthy after reboot.\n' "$init"
  printf '=== %s service disable ===\n' "$init"
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service --disable
  __timeout_run exec "$instance" -- test -f "$unit"
  __wait_service_stopped "$instance" "$init" "$INTERNAL_NAME" || {
    printf 'ERROR: %s service remained active after --disable.\n' "$init" >&2
    return 1
  }
  if [[ "$init" == systemd ]]; then
    if __timeout_run exec "$instance" -- systemctl is-enabled --quiet "$INTERNAL_NAME"; then
      printf 'ERROR: systemd service remained enabled after --disable.\n' >&2
      return 1
    fi
  elif __timeout_run exec "$instance" -- rc-update show default | grep -qw -- "$INTERNAL_NAME"; then
    printf 'ERROR: OpenRC service remained enabled after --disable.\n' >&2
    return 1
  fi
  printf 'PASS: --disable kept the service file and stopped the service.\n'
  printf 'Running %s service re-install...\n' "$init"
  __timeout_run exec "$instance" -- "/usr/local/bin/$INTERNAL_NAME" --service --install
  __wait_health "$instance"
  if [[ "$init" == systemd ]]; then
    __timeout_run exec "$instance" -- systemctl is-enabled "$INTERNAL_NAME"
    __timeout_run exec "$instance" -- systemctl is-active "$INTERNAL_NAME"
  else
    __timeout_run exec "$instance" -- rc-update show default | grep -qw -- "$INTERNAL_NAME"
    __timeout_run exec "$instance" -- rc-service "$INTERNAL_NAME" status
  fi
  printf 'Running %s service uninstall...\n' "$init"
  # The remote shell expands positional parameters; keep them literal locally.
  # shellcheck disable=SC2016
  timeout "${INCUS_OP_TIMEOUT:-60}" incus exec "$instance" -- sh -c 'printf "y\n" | "$1" --service --uninstall' incus-uninstall "/usr/local/bin/$INTERNAL_NAME"
  __timeout_run exec "$instance" -- test ! -e "$unit"
  if [[ "$init" == systemd ]]; then
    if __timeout_run exec "$instance" -- systemctl is-active --quiet "$INTERNAL_NAME"; then
      printf 'ERROR: systemd service remained active after uninstall.\n' >&2
      return 1
    fi
  elif __timeout_run exec "$instance" -- rc-service "$INTERNAL_NAME" status >/dev/null 2>&1; then
    printf 'ERROR: OpenRC service remained active after uninstall.\n' >&2
    return 1
  fi
  __timeout_run exec "$instance" -- test ! -d "/var/lib/$PROJECT_ORG/$INTERNAL_NAME"
  if [[ "$init" == systemd ]]; then
    if __timeout_run exec "$instance" -- systemctl is-enabled --quiet "$INTERNAL_NAME"; then
      printf 'ERROR: systemd service remained enabled after uninstall.\n' >&2
      return 1
    fi
  elif __timeout_run exec "$instance" -- rc-update show default | grep -qw -- "$INTERNAL_NAME"; then
    printf 'ERROR: OpenRC service remained enabled after uninstall.\n' >&2
    return 1
  fi
  test "$(incus list "$instance" --format csv -c n | tr -d '\n')" = "$instance"
  printf 'PASS: %s service lifecycle and reboot checks completed.\n' "$init"
}

for init in "${MODES[@]}"; do __run_mode "$init"; done
printf '\nIncus tests passed for: %s\n' "${MODES[*]}"
# ex: ts=2 sw=2 et filetype=sh
