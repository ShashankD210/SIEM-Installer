#!/usr/bin/env bash
# Provision read-only telemetry access for the non-root dashboard service.
set -euo pipefail

[[ "$EUID" -eq 0 ]] || { echo "Run this helper as root." >&2; exit 1; }
command -v setfacl >/dev/null 2>&1 || { echo "Install the acl package first." >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "systemctl is required to install the Docker status timer." >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_USER="siem-dashboard"
SERVICE_GROUP="siem-dashboard"

if ! getent group "$SERVICE_GROUP" >/dev/null; then
  groupadd --system "$SERVICE_GROUP"
fi
if ! getent passwd "$SERVICE_USER" >/dev/null; then
  useradd --system --gid "$SERVICE_GROUP" --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
else
  usermod --gid "$SERVICE_GROUP" --home /nonexistent --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -o root -g root -m 0755 /usr/local/libexec
install -o root -g root -m 0755 "$SCRIPT_DIR/siem-dashboard-docker-status" /usr/local/libexec/siem-dashboard-docker-status-refresh
install -o root -g root -m 0644 "$SCRIPT_DIR/siem-dashboard-docker-status.service" /etc/systemd/system/siem-dashboard-docker-status.service
install -o root -g root -m 0644 "$SCRIPT_DIR/siem-dashboard-docker-status.timer" /etc/systemd/system/siem-dashboard-docker-status.timer

# Remove the previous sudo delegation, if this host was provisioned by an
# earlier revision. The dashboard itself never receives Docker socket access.
rm -f /etc/sudoers.d/siem-dashboard /usr/local/libexec/siem-dashboard-docker-status
systemctl daemon-reload
systemctl enable --now siem-dashboard-docker-status.service
systemctl enable --now siem-dashboard-docker-status.timer

# The state directory is mode 0700 because it also contains credentials.
# Give the service traversal only, and read access to the component marker.
if [[ -d /etc/siem-installer ]]; then
  setfacl -m "u:$SERVICE_USER:--x" /etc/siem-installer
  if [[ -f /etc/siem-installer/installed_components ]]; then
    setfacl -m "u:$SERVICE_USER:r--" /etc/siem-installer/installed_components
  fi
fi

# Never expose the full installer log to the dashboard: vendor installer output
# may contain generated credentials. Publish only the high-level INFO mirror.
if [[ -d /var/log ]]; then
  setfacl -m "u:$SERVICE_USER:--x" /var/log
fi
touch /var/log/siem-dashboard.log
chown root:"$SERVICE_GROUP" /var/log/siem-dashboard.log
chmod 0640 /var/log/siem-dashboard.log
if [[ -f /var/log/install-siem.log ]]; then
  setfacl -x "u:$SERVICE_USER" /var/log/install-siem.log 2>/dev/null || true
fi

# Suricata log tree: existing logs and future files receive read-only ACLs.
if [[ -d /var/log/suricata ]]; then
  find /var/log/suricata -type d -exec setfacl -m "u:$SERVICE_USER:r-x,d:u:$SERVICE_USER:r-x" {} +
  find /var/log/suricata -type f -exec setfacl -m "u:$SERVICE_USER:r--" {} +
fi

# Traverse only the Wazuh log path; do not grant access to configuration,
# credentials, archives, or the rest of /var/ossec.
for directory in /var/ossec /var/ossec/logs; do
  [[ ! -d "$directory" ]] || setfacl -m "u:$SERVICE_USER:--x" "$directory"
done
if [[ -d /var/ossec/logs/alerts ]]; then
  setfacl -m "u:$SERVICE_USER:r-x,d:u:$SERVICE_USER:r-x" /var/ossec/logs/alerts
fi
for file in /var/ossec/logs/alerts/alerts.json /var/ossec/logs/ossec.log; do
  [[ ! -f "$file" ]] || setfacl -m "u:$SERVICE_USER:r--" "$file"
done

# Agent count is explicitly approximate and needs directory listing only.
if [[ -d /var/ossec/queue ]]; then
  setfacl -m "u:$SERVICE_USER:--x" /var/ossec/queue
fi
if [[ -d /var/ossec/queue/agents ]]; then
  setfacl -m "u:$SERVICE_USER:r-x" /var/ossec/queue/agents
fi

echo "[ OK ] Dedicated service account and read-only telemetry access configured."
echo "[ OK ] Docker inventory is refreshed by an isolated root oneshot service."
echo "[INFO] Wazuh credential archives remain inaccessible to the dashboard account."
