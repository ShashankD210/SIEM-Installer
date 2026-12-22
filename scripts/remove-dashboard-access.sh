#!/usr/bin/env bash
# Remove SIEM dashboard runtime, Docker snapshot units, and dashboard-only ACLs.
set -euo pipefail
[[ "$EUID" -eq 0 ]] || { echo "Run this helper as root." >&2; exit 1; }

SERVICE_USER="siem-dashboard"
SERVICE_GROUP="siem-dashboard"

systemctl disable --now siem-dashboard.service 2>/dev/null || true
systemctl disable --now siem-dashboard-docker-status.timer 2>/dev/null || true
systemctl stop siem-dashboard-docker-status.service 2>/dev/null || true

rm -f /etc/systemd/system/siem-dashboard.service
rm -f /etc/systemd/system/siem-dashboard-docker-status.service
rm -f /etc/systemd/system/siem-dashboard-docker-status.timer
rm -f /usr/local/libexec/siem-dashboard-docker-status-refresh
rm -f /etc/sudoers.d/siem-dashboard
systemctl daemon-reload

# Remove only the named dashboard ACL entries; leave unrelated ACLs intact.
for path in /var/log /var/log/install-siem.log /var/log/siem-dashboard.log \
  /etc/siem-installer /etc/siem-installer/installed_components \
  /var/ossec /var/ossec/logs /var/ossec/logs/alerts \
  /var/ossec/logs/alerts/alerts.json /var/ossec/logs/ossec.log \
  /var/ossec/queue /var/ossec/queue/agents; do
  [[ ! -e "$path" ]] || setfacl -x "u:$SERVICE_USER" "$path" 2>/dev/null || true
  if [[ -d "$path" ]]; then
    setfacl -x "d:u:$SERVICE_USER" "$path" 2>/dev/null || true
  fi
done
if [[ -d /var/log/suricata ]]; then
  find /var/log/suricata -type d -exec setfacl -x "d:u:$SERVICE_USER" {} + 2>/dev/null || true
  find /var/log/suricata -exec setfacl -x "u:$SERVICE_USER" {} + 2>/dev/null || true
fi

rm -rf /opt/siem-dashboard /run/siem-dashboard
rm -f /var/log/siem-dashboard.log

if id "$SERVICE_USER" >/dev/null 2>&1; then
  userdel "$SERVICE_USER" 2>/dev/null || true
fi
if getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
  groupdel "$SERVICE_GROUP" 2>/dev/null || true
fi

echo "[ OK ] Dashboard service, Docker snapshot units, virtualenv, and dashboard-only ACLs removed."
echo "[INFO] Full installer logs and SIEM data are not deleted by this helper."
