#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${DATA_DIR:-/data}"

# On Fly.io (and freshly mounted Docker volumes), /data is initially owned by root.
# Ensure ownership (without dereferencing symlinks) and strict 0700 permissions,
# then drop privileges to appuser via exec gosu so the app runs as PID 1.
if [ "$(id -u)" -eq 0 ]; then
    mkdir -p "$DATA_DIR"
    if [ "$(stat -c '%u:%g' "$DATA_DIR")" != "1000:1000" ]; then
        chown -RP appuser:appuser "$DATA_DIR"
    fi
    chmod 700 "$DATA_DIR"
    exec gosu appuser "$@"
fi

exec "$@"
