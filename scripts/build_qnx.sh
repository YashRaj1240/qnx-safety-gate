#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-x86_64}"
if [[ -z "${QNX_HOST:-}" ]]; then
  echo "ERROR: Run source ~/qnx800/qnxsdp-env.sh first."
  exit 1
fi

make TARGET="${TARGET}"
echo "[ok] Built QNX-SafetyGate binaries under build/${TARGET}/"
