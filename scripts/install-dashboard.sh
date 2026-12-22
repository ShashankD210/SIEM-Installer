#!/usr/bin/env bash
# Install the dashboard into a root-owned virtualenv and start it as siem-dashboard.
set -euo pipefail
[[ "$EUID" -eq 0 ]] || { echo "Run with sudo: bash scripts/install-dashboard.sh" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="/opt/siem-dashboard"
VENV="$APP_DIR/.venv"

apt-get update
apt-get install -y python3-venv acl

install -d -o root -g root -m 0755 "$APP_DIR/templates" "$APP_DIR/static"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check --requirement "$SCRIPT_DIR/requirements.txt"

install -o root -g root -m 0644 "$SCRIPT_DIR/dashboard/app.py" "$APP_DIR/app.py"
install -o root -g root -m 0644 "$SCRIPT_DIR/dashboard/templates/dashboard.html" "$APP_DIR/templates/dashboard.html"
install -o root -g root -m 0644 "$SCRIPT_DIR/dashboard/static/style.css" "$APP_DIR/static/style.css"
install -o root -g root -m 0644 "$SCRIPT_DIR/dashboard/siem-dashboard.service" /etc/systemd/system/siem-dashboard.service

bash "$SCRIPT_DIR/scripts/configure-dashboard-access.sh"
systemctl daemon-reload
systemctl enable --now siem-dashboard.service
systemctl restart siem-dashboard.service

echo "[ OK ] Dashboard installed at http://127.0.0.1:9800"
echo "[INFO] Service runs as siem-dashboard; application and virtualenv are root-owned."
