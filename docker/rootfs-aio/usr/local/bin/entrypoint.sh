#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612010001-git
# @@License           :  MIT
# @@File              :  entrypoint.sh
# @@Description       :  Initialize PostgreSQL and start AIO services.
# - - - - - - - - - - - - - - - - - - - - - - - - -
set -eo pipefail

export TZ="${TZ:-America/New_York}"
export DB_NAME="${DB_NAME:-postelyra}"
export DB_USER="${DB_USER:-postelyra}"

if [[ ! "$DB_NAME" =~ ^[a-zA-Z0-9_]+$ || ! "$DB_USER" =~ ^[a-zA-Z0-9_]+$ ]]; then
  printf 'AIO database name and user must contain only letters, digits, and underscores.\n' >&2
  exit 1
fi

ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
printf '%s\n' "$TZ" >/etc/timezone

mkdir -p /data/db/postgres /data/db/valkey /data/log/postgres /run/postgresql /run/valkey
chown -R postgres:postgres /data/db/postgres /data/log/postgres /run/postgresql
chown -R valkey:valkey /data/db/valkey /run/valkey
chmod 700 /data/db/postgres
chmod 755 /run/postgresql /run/valkey

pg_bin=/usr/local/lib/postgresql-bin
password_file=/data/db/postgres/app-password
db_password=
if [[ -f "$password_file" ]]; then
  db_password=$(<"$password_file")
elif [[ -f /data/db/postgres/PG_VERSION ]]; then
  printf 'PostgreSQL credential file is missing; refusing to start with an unknown password.\n' >&2
  exit 1
else
  db_password="${DB_PASSWORD:-$(openssl rand -hex 24)}"
  if [[ ! "$db_password" =~ ^[A-Za-z0-9._~-]{16,128}$ ]]; then
    printf 'DB_PASSWORD must contain 16 to 128 URL-safe characters.\n' >&2
    exit 1
  fi
fi

if [[ ! -f /data/db/postgres/PG_VERSION ]]; then
  su -s /bin/bash postgres -c "$pg_bin/initdb --auth-local=trust --auth-host=reject -D /data/db/postgres"
  install -o postgres -g postgres -m 600 \
    /usr/share/postelyra/postgres/postgresql.conf /data/db/postgres/postgresql.conf
  su -s /bin/bash postgres -c "$pg_bin/pg_ctl -D /data/db/postgres -l /data/log/postgres/init.log start"
  for _ in {1..30}; do
    if su -s /bin/bash postgres -c "$pg_bin/pg_isready -h /run/postgresql" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if ! su -s /bin/bash postgres -c "$pg_bin/pg_isready -h /run/postgresql" >/dev/null 2>&1; then
    printf 'PostgreSQL did not become ready during initialization.\n' >&2
    exit 1
  fi
  escaped_password=${db_password//\'/\'\'}
  printf 'CREATE ROLE "%s" LOGIN PASSWORD '\''%s'\'';\n' "$DB_USER" "$escaped_password" |
    su -s /bin/bash postgres -c "$pg_bin/psql -h /run/postgresql -v ON_ERROR_STOP=1 -d postgres"
  su -s /bin/bash postgres -c "$pg_bin/createdb -h /run/postgresql -O '$DB_USER' '$DB_NAME'"
  printf '%s' "$db_password" | install -o root -g root -m 600 /dev/stdin "$password_file"
  sed -i 's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   scram-sha-256/' /data/db/postgres/pg_hba.conf
  su -s /bin/bash postgres -c "$pg_bin/pg_ctl -D /data/db/postgres stop"
fi

export DATABASE_URL="postgresql://${DB_USER}:${db_password}@/${DB_NAME}?host=/run/postgresql"
exec /usr/bin/supervisord -c /etc/supervisor/conf.d/services.conf
