#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612272355-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME            :  official_site.sh --help
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Sunday, December 27, 2026 23:44 EST
# @@File             :  official_site.sh
# @@Description      :  Resolve and validate the official site URL for builds.
# @@Changelog        :  Add one-line URL validation for provider workflows.
# @@TODO             :
# @@Other            :
# @@Resource         :
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2034,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612272355-git"
RUN_USER="${USER:-}"
SET_UID="${UID:-$(id -u)}"
SCRIPT_SRC_DIR="${BASH_SOURCE[0]%/*}"
POSTELYRA_ROOT_DIR="$(cd -- "$SCRIPT_SRC_DIR/.." && pwd)"
POSTELYRA_SITE_FILE="${POSTELYRA_SITE_FILE:-$POSTELYRA_ROOT_DIR/site.txt}"
POSTELYRA_OFFICIAL_SITE="${OFFICIAL_SITE:-}"
POSTELYRA_URL_PATTERN='^https?://([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)([.][A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&()*+,;=:@%/-]*)?([?][A-Za-z0-9._~!$&()*+,;=:@%/?-]*)?(#[A-Za-z0-9._~!$&()*+,;=:@%/?-]*)?$'

set -eo pipefail

__help() {
  cat <<HELP
Usage: $APPNAME [--help|--version]

Print the selected official site URL after validating it. The first line of
site.txt takes precedence over OFFICIAL_SITE; empty input prints an empty line.
Set POSTELYRA_SITE_FILE to read a different file. Invalid non-empty values fail.
HELP
}

__version() {
  printf '%s %s\n' "$APPNAME" "$VERSION"
}

__fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

__resolve_site() {
  if [[ -f "$POSTELYRA_SITE_FILE" ]]; then
    [[ -r "$POSTELYRA_SITE_FILE" ]] || __fail "cannot read $POSTELYRA_SITE_FILE" 66
    POSTELYRA_OFFICIAL_SITE=''
    IFS= read -r POSTELYRA_OFFICIAL_SITE <"$POSTELYRA_SITE_FILE" || true
  fi

  if [[ -z "$POSTELYRA_OFFICIAL_SITE" ]]; then
    printf '\n'
    return 0
  fi

  case "$POSTELYRA_OFFICIAL_SITE" in
    *$'\n'* | *$'\r'*)
      __fail 'OFFICIAL_SITE must be a one-line HTTP or HTTPS URL.' 65
      ;;
  esac

  if [[ ! "$POSTELYRA_OFFICIAL_SITE" =~ $POSTELYRA_URL_PATTERN ]]; then
    __fail 'OFFICIAL_SITE must be a one-line HTTP or HTTPS URL made only of URL characters.' 65
  fi

  printf '%s\n' "$POSTELYRA_OFFICIAL_SITE"
}

if [[ $# -gt 0 ]]; then
  case "$1" in
    --help | -h)
      __help
      exit 0
      ;;
    --version | -v)
      __version
      exit 0
      ;;
    *)
      printf 'ERROR: unknown option: %s\nUsage: %s [--help|--version]\n' "$1" "$APPNAME" >&2
      exit 2
      ;;
  esac
fi

__resolve_site
# ex: ts=2 sw=2 et filetype=sh
