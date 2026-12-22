#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DASHBOARD_DIR="${SCRIPT_DIR}/dashboard"
PORT="${1:-9800}"

if [[ ! -d "${DASHBOARD_DIR}" ]]; then
    echo "Dashboard directory not found: ${DASHBOARD_DIR}"
    exit 1
fi

echo "Starting SIEM Dashboard on http://127.0.0.1:${PORT}"
echo "Press Ctrl+C to stop"
echo ""

cd "${DASHBOARD_DIR}"
python3 app.py "${PORT}"
