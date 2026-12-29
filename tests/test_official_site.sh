#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612280048-git
# @@Author            :  Jason Hempstead
# @@Contact           :  git-admin@casjaysdev.pro
# @@License           :  WTFPL
# @@ReadME            :  test_official_site.sh
# @@Copyright         :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created           :  Sunday, December 27, 2026 23:51 EST
# @@File              :  test_official_site.sh
# @@Description       :  Verify official site precedence and URL validation.
# @@Changelog         :  Cover provider-independent official site resolution.
# @@TODO              :
# @@Other             :
# @@Resource          :
# @@Terminal App      :  no
# @@sudo/root         :  no
# @@Template          :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2034,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612280048-git"
RUN_USER="${USER:-}"
SET_UID="${UID:-$(id -u)}"
SCRIPT_SRC_DIR="${BASH_SOURCE[0]%/*}"
set -e
umask 077
printf 'Starting %s version %s.\n' "$APPNAME" "$VERSION"

SCRIPT_DIR=$(cd -- "$SCRIPT_SRC_DIR" && pwd)
PROJECT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | sed -n '1p' | tr -d '[:space:]')
if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'ERROR: project identifiers are required in IDEA.md.\n' >&2
  exit 78
fi
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
mkdir -p "$TMP_ROOT/runs"
TEST_DIR=$(mktemp -d "$TMP_ROOT/runs/official-site-test-XXXXXX")
trap 'rm -r -- "$TEST_DIR"' EXIT INT TERM
SITE_FILE="$TEST_DIR/site.txt"
SCRIPT="$PROJECT_DIR/scripts/official_site.sh"

FAILURES=0

assert_output() {
  local expected="$1"
  shift
  local actual
  if ! actual=$("$@"); then
    printf 'ERROR: command failed unexpectedly: %s\n' "$*" >&2
    FAILURES=$((FAILURES + 1))
    return
  fi
  if [[ "$actual" != "$expected" ]]; then
    printf 'ERROR: expected <%s>, got <%s>.\n' "$expected" "$actual" >&2
    FAILURES=$((FAILURES + 1))
  fi
}

assert_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'ERROR: expected command to fail: %s\n' "$*" >&2
    FAILURES=$((FAILURES + 1))
  fi
}

assert_status() {
  local expected="$1"
  shift
  local actual=0
  if "$@" >/dev/null 2>&1; then
    actual=0
  else
    actual="$?"
  fi
  if [[ "$actual" != "$expected" ]]; then
    printf 'ERROR: expected exit %s, got %s: %s\n' "$expected" "$actual" "$*" >&2
    FAILURES=$((FAILURES + 1))
  fi
}

printf 'https://from-file.example/path\nignored second line\n' >"$SITE_FILE"
assert_output 'https://from-file.example/path' env OFFICIAL_SITE='https://from-env.example' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"

: >"$SITE_FILE"
assert_output '' env OFFICIAL_SITE='https://from-env.example' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"

rm -- "$SITE_FILE"
assert_output 'https://from-env.example/path' env OFFICIAL_SITE='https://from-env.example/path' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"
assert_output '' env -u OFFICIAL_SITE POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"
assert_failure env OFFICIAL_SITE='ftp://bad.example' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"
assert_status 65 env OFFICIAL_SITE='ftp://bad.example' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"
assert_status 2 bash "$SCRIPT" --unknown
assert_failure env OFFICIAL_SITE='https://bad.example/path with spaces' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"
assert_failure env OFFICIAL_SITE=$'https://bad.example/one\nhttps://bad.example/two' POSTELYRA_SITE_FILE="$SITE_FILE" bash "$SCRIPT"

if [[ "$FAILURES" -gt 0 ]]; then
  printf 'ERROR: %s checks failed.\n' "$FAILURES" >&2
  exit 1
fi
printf '%s passed.\n' "$APPNAME"
