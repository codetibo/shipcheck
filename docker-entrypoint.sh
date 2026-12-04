#!/bin/sh
# Prepare the data volume, then run shipcheck as the unprivileged `node` user.
# This keeps bind-mounted ./data folders working even when Docker created them
# as root, without asking the operator to chown anything.
set -eu

DATA_DIR="${SHIPCHECK_DATA_DIR:-/data}"

if [ "$(id -u)" = "0" ]; then
  mkdir -p "$DATA_DIR"
  chown -R node:node "$DATA_DIR" 2>/dev/null || true
  exec su-exec node "$@"
fi

exec "$@"
