#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export QNX_SSH_TARGET="${QNX_SSH_TARGET:-qnxuser@127.0.0.1}"
export QNX_SSH_PORT="${QNX_SSH_PORT:-2222}"

echo "Starting QNX-SafetyGate Cockpit bridged to ${QNX_SSH_TARGET}:${QNX_SSH_PORT}..."
echo "Open http://127.0.0.1:8080 in your browser."
exec python3 -m uvicorn dashboard.server:app --host 127.0.0.1 --port 8080
