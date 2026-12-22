#!/usr/bin/env bash
# Read-only post-deployment checks for the SIEM host.
set -euo pipefail

fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
pass() { printf '[ OK ] %s\n' "$*"; }

command -v systemctl >/dev/null 2>&1 || fail "systemctl is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"

if systemctl is-active --quiet siem-dashboard; then
  pass "siem-dashboard service is active"
else
  printf '[WARN] siem-dashboard service is not active (it may be run manually)\n'
fi

if systemctl is-active --quiet siem-dashboard; then
  dashboard_user="$(systemctl show -p User --value siem-dashboard.service 2>/dev/null || true)"
  if [[ "$dashboard_user" == "siem-dashboard" ]]; then
    pass "dashboard runs as the dedicated non-root account"
  else
    fail "dashboard service User is '$dashboard_user', expected siem-dashboard"
  fi
  if id -nG siem-dashboard 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    fail "dashboard account belongs to the root-equivalent docker group"
  else
    pass "dashboard account is not in the docker group"
  fi
fi

if systemctl is-active --quiet siem-dashboard-docker-status.timer; then
  pass "Docker status refresh timer is active"
else
  printf '[WARN] Docker status refresh timer is not active\n'
fi
if id siem-dashboard >/dev/null 2>&1; then
  if runuser -u siem-dashboard -- test -r /run/siem-dashboard/docker-status 2>/dev/null; then
    pass "dashboard account can read Docker status snapshot"
  else
    printf '[WARN] Docker status snapshot is missing or unreadable by dashboard account\n'
  fi
fi

if id siem-dashboard >/dev/null 2>&1; then
  if [[ -f /var/log/install-siem.log ]] && runuser -u siem-dashboard -- test -r /var/log/install-siem.log 2>/dev/null; then
    fail "dashboard account can read the full installer log; it may contain generated credentials"
  else
    pass "dashboard account cannot read the privileged installer log"
  fi
  if [[ -f /var/log/siem-dashboard.log ]] && runuser -u siem-dashboard -- test -r /var/log/siem-dashboard.log 2>/dev/null; then
    pass "dashboard account can read the redacted status log"
  else
    printf '[WARN] Redacted dashboard status log is missing or unreadable\\n'
  fi
  for path in /var/ossec/logs/alerts/alerts.json /var/ossec/logs/ossec.log /var/log/suricata/eve.json /var/log/suricata/fast.log; do
    if [[ -f "$path" ]] && ! runuser -u siem-dashboard -- test -r "$path" 2>/dev/null; then
      fail "dashboard account cannot read required telemetry file $path"
    fi
  done
fi

if curl --fail --silent --show-error --max-time 5 http://127.0.0.1:9800/api/health >/dev/null; then
  pass "dashboard health endpoint responds on loopback"
else
  printf '[WARN] dashboard health endpoint is not reachable at 127.0.0.1:9800\n'
fi

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    pass "Docker daemon responds"
    docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    if docker ps --format '{{.Ports}}' | grep -E '(^|, )(0\.0\.0\.0|:::):(9000|9001)->'; then
      fail "TheHive/Cortex port is bound to all interfaces; restrict it to loopback or a trusted proxy"
    fi
    pass "No TheHive/Cortex wildcard port binding detected"
  else
    printf '[WARN] Docker CLI exists but the daemon is not responding\n'
  fi
else
  printf '[INFO] Docker is not installed; skipping container checks\n'
fi

if command -v ss >/dev/null 2>&1; then
  if ss -ltn 2>/dev/null | grep -E 'LISTEN.+0\\.0\\.0\\.0:9800|LISTEN.+\\[::\\]:9800'; then
    fail "Dashboard is listening on a public interface; expected loopback-only binding"
  fi
  pass "Dashboard is not listening on a wildcard interface"
else
  printf '[WARN] ss is unavailable; dashboard bind address was not verified\\n'
fi

printf '\nChecks completed. Review warnings and verify firewall rules, TLS, backups, and SIEM event ingestion separately.\n'
