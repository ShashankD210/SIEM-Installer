#!/usr/bin/env bash
# Read-only, privacy-conscious host inventory for SIEM deployment review.
# Does not print credentials, environment variables, config file contents, or logs.
set -uo pipefail
export LC_ALL=C

section() { printf '\n===== %s =====\n' "$1"; }
run() {
  printf '\n$'
  printf ' %q' "$@"
  printf '\n'
  "$@" 2>&1 || printf '[INFO] command exited with status %s\n' "$?"
}
state() {
  local unit="$1"
  printf '%-38s active=%-12s enabled=%s\n' "$unit" \
    "$(systemctl is-active "$unit" 2>/dev/null || true)" \
    "$(systemctl is-enabled "$unit" 2>/dev/null || true)"
}
readable_as_dashboard() {
  local path="$1"
  if ! id siem-dashboard >/dev/null 2>&1; then
    printf 'dashboard-user-missing  %s\n' "$path"
  elif [[ ! -e "$path" ]]; then
    printf 'missing                %s\n' "$path"
  elif runuser -u siem-dashboard -- test -r "$path" 2>/dev/null; then
    printf 'readable               %s\n' "$path"
  else
    printf 'NOT-READABLE           %s\n' "$path"
  fi
}

section "Host identity (non-sensitive)"
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  printf 'OS=%s\nVERSION_ID=%s\nID=%s\n' "$PRETTY_NAME" "$VERSION_ID" "$ID"
fi
printf 'Kernel=%s\nArchitecture=%s\nVirtualization=%s\n' \
  "$(uname -r)" "$(dpkg --print-architecture 2>/dev/null || uname -m)" \
  "$(systemd-detect-virt 2>/dev/null || echo unknown)"
printf 'Hostname=%s\n' "$(hostname -s 2>/dev/null || echo unknown)"

section "Compute and storage"
run nproc
run free -h
run df -hT /
for path in /var /var/ossec /var/wazuh-manager /var/lib/docker; do
  [[ ! -e "$path" ]] || df -hT "$path" 2>/dev/null | tail -n 1
done
run uptime

section "Installed component versions"
for package in wazuh-manager wazuh-indexer wazuh-dashboard suricata docker-ce docker.io containerd.io python3-flask python3-psutil; do
  dpkg-query -W "$package" 2>/dev/null || true
done
python3 --version 2>&1
if [[ -x /opt/siem-dashboard/.venv/bin/python ]]; then
  /opt/siem-dashboard/.venv/bin/python -c 'import flask, psutil, waitress; print("Dashboard venv dependencies: OK")' 2>&1 || true
else
  python3 -c 'import flask, psutil, waitress; print("System Python dashboard dependencies: OK")' 2>&1 || true
fi

section "Relevant service state"
for unit in wazuh-manager wazuh-indexer wazuh-dashboard suricata docker containerd \
  siem-dashboard siem-dashboard-docker-status.service siem-dashboard-docker-status.timer; do
  state "$unit"
done

section "Wazuh paths and compatibility"
for path in /var/ossec /var/ossec/logs/alerts/alerts.json /var/ossec/logs/ossec.log \
  /var/ossec/queue/agents /var/wazuh-manager /etc/wazuh-manager; do
  [[ ! -e "$path" ]] || stat -c '%A %a %U:%G %n' "$path"
done
if [[ -d /var/wazuh-manager && ! -d /var/ossec ]]; then
  echo "[WARN] Wazuh 5.x path layout detected; current dashboard log paths target Wazuh 4.x."
fi

section "Dashboard and SIEM access checks"
for path in /etc/siem-installer/installed_components /var/log/siem-dashboard.log \
  /var/ossec/logs/alerts/alerts.json /var/ossec/logs/ossec.log \
  /var/log/suricata/eve.json /var/log/suricata/fast.log \
  /run/siem-dashboard/docker-status; do
  [[ ! -e "$path" ]] || stat -c '%A %a %U:%G %n' "$path"
  readable_as_dashboard "$path"
done
if id siem-dashboard >/dev/null 2>&1; then
  id siem-dashboard
  systemctl show siem-dashboard.service \
    -p User -p Group -p NoNewPrivileges -p ProtectSystem -p RestrictAddressFamilies \
    --no-pager 2>/dev/null || true
fi

section "Listening TCP sockets"
if command -v ss >/dev/null 2>&1; then
  ss -lnt 2>&1
else
  echo "[INFO] ss command not installed."
fi

section "Firewall and time synchronization"
if command -v ufw >/dev/null 2>&1; then
  ufw status 2>&1 | sed -n '1,4p'
else
  echo "UFW not installed (nftables/other firewall may still be active)."
fi
timedatectl show -p Timezone -p NTPSynchronized -p NTP --no-pager 2>/dev/null || true

section "Docker state (no container environment variables)"
if command -v docker >/dev/null 2>&1; then
  docker version --format 'Client={{.Client.Version}} Server={{.Server.Version}}' 2>&1 || true
  docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>&1 || true
else
  echo "Docker CLI not installed."
fi

section "Dashboard health endpoint"
curl --max-time 5 --silent --show-error http://127.0.0.1:9800/api/health 2>&1 || true

section "Systemd security summary"
if command -v systemd-analyze >/dev/null 2>&1 && systemctl cat siem-dashboard.service >/dev/null 2>&1; then
  systemd-analyze security siem-dashboard.service --no-pager 2>&1 | tail -n 12 || true
else
  echo "Dashboard systemd unit not installed."
fi

section "End of report"
echo "This report omits secrets and log contents. Review local IP/port details before sharing."
