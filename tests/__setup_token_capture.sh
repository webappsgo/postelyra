#!/usr/bin/env bash
# shellcheck shell=bash

__setup_token_from_tty() {
  printf '%s\n' "$1" |
    sed -E 's/\x1B\[[0-9;]*[[:alpha:]]//g' |
    tr -d '\r' |
    sed -nE 's/.*Setup token \(shown once\): ([[:xdigit:]]{32}).*/\1/p' |
    tail -n1
}

__setup_token_failure_from_tty() {
  printf '%s\n' "$1" |
    sed -E 's/\x1B\[[0-9;]*[[:alpha:]]//g; s/\r//g; s/adm_[A-Za-z0-9]{32}/[REDACTED]/g; s/[[:xdigit:]]{32}/[REDACTED]/g' |
    grep -i 'setup token rotation failed' |
    tail -n1
}

__setup_api_token_from_html() {
  printf '%s\n' "$1" |
    sed -nE 's/.*<code id="api-token-value"[^>]*>(adm_[A-Za-z0-9]{32})<\/code>.*/\1/p' |
    tail -n1
}
