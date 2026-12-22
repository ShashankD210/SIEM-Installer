#!/usr/bin/env bash
# Provision read-only telemetry access for the non-root dashboard service.
set -euo pipefail

[[ "$EUID" -eq 0 ]] || { echo "Run this helper as root." >&2; exit 1; }
command -v setfacl >/dev/null 2>&1 || { echo "Install the acl package first." >&2; exit 1; }
command -v sudo >/dev/null 2>&1 || { echo "Install sudo before configuring Docker inventory delegation." >&2; exit 1; }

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
install -o root -g root -m 0755 "$SCRIPT_DIR/siem-dashboard-docker-status" /usr/local/libexec/siem-dashboard-docker-status

sudoers_tmp="$(mktemp)"
trap 'rm -f "$sudoers_tmp"' EXIT
printf '%s\n' "$SERVICE_USER ALL=(root) NOPASSWD: /usr/local/libexec/siem-dashboard-docker-status \"\"" > "$sudoers_tmp"
chmod 0440 "$sudoers_tmp"
visudo -cf "$sudoers_tmp" >/dev/null
install -o root -g root -m 0440 "$sudoers_tmp" /etc/sudoers.d/siem-dashboard

# The state directory is mode 0700 because it also contains credentials.
# Give the service traversal only, and read access to the component marker.
if [[ -d /etc/siem-installer ]]; then
  setfacl -m "u:$SERVICE_USER:--x" /etc/siem-installer
  if [[ -f /etc/siem-installer/installed_components ]]; then
    setfacl -m "u:$SERVICE_USER:r--" /etc/siem-installer/installed_components
  fi
fi

# Installer log contains operational output, not the credential archive.
if [[ -d /var/log ]]; then
  setfacl -m "u:$SERVICE_USER:--x" /var/log
fi
if [[ -f /var/log/install-siem.log ]]; then
  setfacl -m "u:$SERVICE_USER:r--" /var/log/install-siem.log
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
echo "[ OK ] Docker access is limited to a root-owned, fixed inventory wrapper."
echo "[INFO] Wazuh credential archives remain inaccessible to the dashboard account."
