#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612051942-git
# @@License           :  WTFPL
# @@File              :  test_setup_token_capture.sh
# @@Description       :  Verify setup-token parsing and credential redaction.
# @@Changelog         :  Report the standard script identity during test execution.
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612051942-git"
set -eo pipefail
printf 'Running %s version %s.\n' "$APPNAME" "$VERSION"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$SCRIPT_DIR/__setup_token_capture.sh"

expected=0123456789abcdef0123456789abcdef
output=$(printf '\033[32mSetup token (shown once): %s\033[0m\r\n' "$expected")
actual=$(__setup_token_from_tty "$output")
if [[ "$actual" != "$expected" ]]; then
  printf 'setup-token parser did not capture the terminal disclosure.\n' >&2
  exit 1
fi

output=$(printf 'Setup token (shown once): %s\r\n' "$expected")
actual=$(__setup_token_from_tty "$output")
if [[ "$actual" != "$expected" ]]; then
  printf 'setup-token parser did not capture a plain disclosure.\n' >&2
  exit 1
fi

if [[ -n "$(__setup_token_from_tty 'setup-token command failed')" ]]; then
  printf 'setup-token parser accepted output without a disclosure.\n' >&2
  exit 1
fi

failure=$(__setup_token_failure_from_tty "setup token rotation failed for $expected")
if [[ "$failure" != *'[REDACTED]'* || "$failure" == *"$expected"* ]]; then
  printf 'setup-token diagnostic did not redact a token-like value.\n' >&2
  exit 1
fi

expected=adm_0123456789abcdef0123456789abcdef
output="<code id=\"api-token-value\" class=\"copy-value\">$expected</code>"
actual=$(__setup_api_token_from_html "$output")
if [[ "$actual" != "$expected" ]]; then
  printf 'setup API-token parser did not tolerate sibling HTML attributes.\n' >&2
  exit 1
fi

if [[ -n "$(__setup_api_token_from_html '<code id="other-token">value</code>')" ]]; then
  printf 'setup API-token parser accepted an unrelated HTML element.\n' >&2
  exit 1
fi
