#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612010001-git
# @@License           :  MIT
# @@File              :  entrypoint.sh
# @@Description       :  Launch the postelyra server in the standard container.
# - - - - - - - - - - - - - - - - - - - - - - - - -
set -eo pipefail

APP_NAME=postelyra
APP_BIN="/usr/local/bin/${APP_NAME}"

export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/${APP_NAME}}"
export DATA_DIR="${DATA_DIR:-/data/${APP_NAME}}"

args=(--config "$CONFIG_DIR" --data "$DATA_DIR" --port "${PORT:-80}" --address "${LISTEN:-[::]}")
case "$(printf '%s' "${DEBUG:-false}" | tr '[:upper:]' '[:lower:]')" in
  true | yes | 1 | on | enable) args+=(--debug) ;;
esac

exec "$APP_BIN" "${args[@]}" "$@"
