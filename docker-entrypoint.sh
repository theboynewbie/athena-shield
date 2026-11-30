#!/bin/sh
set -e
DATA_DIR="${DATA_DIR:-/data}"
if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR"
    # With cap_drop: ALL (no CAP_DAC_OVERRIDE), descending into already-owned 0700 dirs like certs/autocert can return EACCES
    chown -R athena:athena "$DATA_DIR" 2>/dev/null || true
    exec su-exec athena:athena /app/athena-shield "$@"
fi
exec /app/athena-shield "$@"
