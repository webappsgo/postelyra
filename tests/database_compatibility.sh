#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612290656-git
# @@License           :  WTFPL
# @@File              :  database_compatibility.sh
# @@Description       :  Verify disposable local SQL drivers against the year 2038 boundary.
# @@Changelog         :  Verify encrypted one-use delivery through remote database providers.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612290656-git"
set -Eeuo pipefail
umask 077
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')

if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'ERROR: project metadata is incomplete.\n' >&2
  exit 78
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'ERROR: Docker is required for the disposable database matrix.\n' >&2
  exit 69
fi

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
mkdir -p "$PROJECT_TMP_DIR/runs" "$PROJECT_TMP_DIR/go/mod" "$PROJECT_TMP_DIR/go/build"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-database-compat-XXXXXX")
CREATED_CONTAINERS=()

__cleanup() {
  local container
  for container in "${CREATED_CONTAINERS[@]}"; do
    docker rm -f "$container" >/dev/null 2>&1 || true
  done
  if [[ -d "$RUN_DIR" ]]; then
    rm -r -- "$RUN_DIR"
  fi
}
trap __cleanup EXIT INT TERM

__container_name() {
  printf '%s-%s\n' "$PROJECT_NAME" "$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
}

__start_database() {
  local name=$1
  shift
  timeout -k 30 600 docker run -d --rm --name "$name" "$@" >/dev/null
  CREATED_CONTAINERS+=("$name")
}

__wait_for_database() {
  local name=$1
  local check=$2
  printf 'Waiting for %s...\n' "$name"
  for _ in {1..90}; do
    if docker exec "$name" sh -c "$check" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  printf 'ERROR: disposable database did not become ready: %s\n' "$name" >&2
  return 1
}

__wait_for_sqlserver() {
  local name=$1
  printf 'Waiting for SQL Server...\n'
  for _ in {1..120}; do
    if docker logs "$name" 2>&1 | grep -F 'SQL Server is now ready for client connections' >/dev/null; then
      return 0
    fi
    sleep 2
  done
  printf 'ERROR: disposable SQL Server did not become ready.\n' >&2
  return 1
}

__wait_for_tcp() {
  local port=$1
  for _ in {1..90}; do
    # The command string expands the port inside a Bash subprocess.
    # shellcheck disable=SC2016
    if timeout -k 2 3 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$port" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  printf 'ERROR: disposable TCP service on port %s did not become ready.\n' "$port" >&2
  return 1
}

__published_port() {
  docker port "$1" "$2/tcp" | sed -n '1s/.*://p'
}

__run_go_test() {
  local name=$1
  local env_name=$2
  local dsn=$3
  # The command string is interpreted inside the Go container and needs its own expansions.
  # shellcheck disable=SC2016
  if timeout -k 30 900 docker run --rm --network host --name "$name" \
    -v "$PROJECT_DIR:/app:ro" \
    -v "$PROJECT_TMP_DIR:/project-tmp" \
    -v "$PROJECT_TMP_DIR/go/mod:/usr/local/share/go/pkg/mod" \
    -v "$PROJECT_TMP_DIR/go/build:/usr/local/share/go/cache" \
    -v "$RUN_DIR:/compat" -w /app \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
    -e TMPDIR=/compat -e POSTELYRA_REQUIRE_REMOTE_DB_MATRIX=0 \
    -e POSTELYRA_TEST_VERIFY_TABLE_PREFIX=1 \
    -e "$env_name=$dsn" \
    --entrypoint sh casjaysdev/go:latest \
    -c 'go test ./src/database ./src/server -run "^(TestYear2038RoundTripOnEveryConfiguredDriver|TestDeliveryViewRoundTripOnEveryConfiguredRemoteDriver|TestAvatarMetadataAndServingOnEveryConfiguredRemoteDriver)$" -count=1 -v > /compat/matrix.log 2>&1; status=$?; if [ "$status" -eq 0 ]; then grep -E "^(ok|PASS)[[:space:]]" /compat/matrix.log || true; else cat /compat/matrix.log; fi; exit "$status"'; then
    return 0
  else
    local status=$?
    printf 'ERROR: disposable Go test container exited with status %d.\n' "$status" >&2
    return "$status"
  fi
}

__run_remote_driver() {
  local label=$1
  local image=$2
  local port=$3
  local health_check=$4
  local env_name=$5
  local dsn_template=$6
  local db_name go_name host_port dsn
  shift 6
  db_name=$(__container_name)
  go_name=$(__container_name)
  printf 'Checking %s with a disposable local database.\n' "$label"
  if [[ "$label" == "libSQL" ]]; then
    __start_database "$db_name" -p "127.0.0.1::$port" "$image"
  else
    __start_database "$db_name" -p "127.0.0.1::$port" "$@" "$image"
  fi
  host_port=$(__published_port "$db_name" "$port")
  if [[ "$label" == "SQL Server" ]]; then
    __wait_for_sqlserver "$db_name"
  elif [[ "$label" == "libSQL" ]]; then
    __wait_for_tcp "$host_port"
  else
    __wait_for_database "$db_name" "$health_check"
    __wait_for_tcp "$host_port"
  fi
  dsn=${dsn_template//PORT/$host_port}
  __run_go_test "$go_name" "$env_name" "$dsn"
  docker rm -f "$db_name" >/dev/null
}

__run_remote_driver "libSQL" ghcr.io/tursodatabase/libsql-server:latest 8080 "" \
  POSTELYRA_TEST_LIBSQL_DSN 'http://127.0.0.1:PORT'
__run_remote_driver "PostgreSQL" postgres:17-alpine 5432 'pg_isready -U postgres' \
  POSTELYRA_TEST_PGX_DSN 'postgres://postgres@127.0.0.1:PORT/postgres?sslmode=disable' \
  -e POSTGRES_HOST_AUTH_METHOD=trust
__run_remote_driver "MariaDB" mariadb:11 3306 'mariadb-admin ping --protocol=tcp -h127.0.0.1 -P3306 -uroot --silent' \
  POSTELYRA_TEST_MYSQL_DSN 'root@tcp(127.0.0.1:PORT)/mysql' \
  -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=yes -e MARIADB_ROOT_HOST=%
__run_remote_driver "MySQL" mysql:8.4 3306 'mysqladmin ping --protocol=tcp -h127.0.0.1 -P3306 -uroot --silent' \
  POSTELYRA_TEST_MYSQL_DSN 'root@tcp(127.0.0.1:PORT)/mysql?tls=skip-verify' \
  -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -e MYSQL_ROOT_HOST=%

MSSQL_PASSWORD="Aa1!$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')Zz"
MSSQL_PASSWORD_URL=$(printf '%s' "$MSSQL_PASSWORD" | sed 's/!/%21/g')
__run_remote_driver "SQL Server" mcr.microsoft.com/mssql/server:2022-latest 1433 "" \
  POSTELYRA_TEST_SQLSERVER_DSN "sqlserver://sa:$MSSQL_PASSWORD_URL@127.0.0.1:PORT?database=master&encrypt=disable" \
  -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e "MSSQL_SA_PASSWORD=$MSSQL_PASSWORD"

printf 'PASS: SQLite, local libSQL, PostgreSQL, MariaDB, MySQL, and SQL Server compatibility matrix.\n'
