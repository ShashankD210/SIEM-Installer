#!/usr/bin/env bash
# Read-only post-deployment checks for the SIEM host.
set -euo pipefail

fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
pass() { printf '[ OK ] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }

command -v systemctl >/dev/null 2>&1 || fail "systemctl is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"

if systemctl is-active --quiet siem-dashboard; then
  pass "siem-dashboard service is active"
  dashboard_user="$(systemctl show -p User --value siem-dashboard.service 2>/dev/null || true)"
  [[ "$dashboard_user" == "siem-dashboard" ]] || fail "dashboard service User is '$dashboard_user', expected siem-dashboard"
  pass "dashboard runs as the dedicated non-root account"
else
  warn "siem-dashboard service is not active (it may be run manually)"
fi

if id siem-dashboard >/dev/null 2>&1; then
  if id -nG siem-dashboard 2>/dev/null | grep -qw docker; then
    fail "dashboard account belongs to the root-equivalent docker group"
  fi
  pass "dashboard account is not in the docker group"
  if runuser -u siem-dashboard -- test -r /run/siem-dashboard/docker-status 2>/dev/null; then
    pass "dashboard account can read Docker status snapshot"
  else
    warn "Docker status snapshot is missing or unreadable by dashboard account"
  fi
fi

if systemctl is-active --quiet siem-dashboard-docker-status.timer; then
  pass "Docker status refresh timer is active"
else
  warn "Docker status refresh timer is not active"
fi

if curl --fail --silent --show-error --max-time 5 http://127.0.0.1:9800/api/health >/dev/null; then
  pass "dashboard health endpoint responds on loopback"
else
  warn "dashboard health endpoint is not reachable at 127.0.0.1:9800"
fi

if [[ -f /etc/siem-installer/installed_components ]] && grep -qx "wazuh" /etc/siem-installer/installed_components; then
  for service in wazuh-manager wazuh-indexer wazuh-dashboard; do
    if systemctl is-active --quiet "$service"; then
      pass "$service is active"
    else
      warn "$service is not active"
    fi
  done
  if curl --insecure --fail --silent --show-error --max-time 5 https://127.0.0.1:443/ >/dev/null; then
    pass "Wazuh Dashboard HTTPS listener responds on port 443"
  else
    warn "Wazuh Dashboard HTTPS listener is not reachable on 127.0.0.1:443"
  fi
fi

if [[ -f /etc/siem-installer/installed_components ]] && grep -qx "suricata" /etc/siem-installer/installed_components; then
  if systemctl is-active --quiet suricata; then
    pass "Suricata service is active"
  else
    warn "Suricata service is not active"
  fi
fi
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    pass "Docker daemon responds"
    docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    if docker ps --format '{{.Ports}}' | grep -E '(^|, )(0\.0\.0\.0|:::):(9000|9001)->'; then
      fail "TheHive/Cortex port is bound to all interfaces; restrict it to loopback or a trusted proxy"
    fi
    pass "No TheHive/Cortex wildcard port binding detected"
    if [[ -f /opt/case-management/docker-compose.yml ]]; then
      (cd /opt/case-management && docker compose config --quiet) || fail "TheHive/Cortex Compose configuration is invalid"
      pass "TheHive/Cortex Compose configuration is valid"
      docker compose -f /opt/case-management/docker-compose.yml ps -a
      if curl --fail --silent --show-error --max-time 5 http://127.0.0.1:9000/api/v1/status/public >/dev/null; then
        pass "TheHive public readiness endpoint responds"
      else
        fail "TheHive public readiness endpoint did not respond"
      fi
      if curl --silent --show-error --output /dev/null --write-out '%{http_code}' --max-time 5 http://127.0.0.1:9001/ | grep -Eq '^(2[0-9]{2}|3[0-9]{2}|401|403)'; then
        pass "Cortex HTTP listener responds (liveness only; API requires authentication)"
      else
        fail "Cortex HTTP listener did not respond"
      fi
      if docker ps -a --format '{{.Names}}|{{.Status}}' | grep -E '^(thehive|cortex|cassandra|elasticsearch)\|.*\(unhealthy\)'; then
        fail "One or more case-management containers are unhealthy"
      fi
    fi
  else
    warn "Docker CLI exists but the daemon is not responding"
  fi
else
  printf '[INFO] Docker is not installed; skipping container checks\n'
fi

if command -v ss >/dev/null 2>&1; then
  if ss -ltn | grep -E 'LISTEN.+0\.0\.0\.0:9800|LISTEN.+\[::\]:9800'; then
    fail "Dashboard is listening on a public interface; expected loopback-only binding"
  fi
  pass "Dashboard is not listening on a wildcard interface"
else
  warn "ss is unavailable; unable to verify dashboard listening interfaces"
fi

printf '\nChecks completed. Review warnings and verify firewall rules, TLS, backups, and SIEM event ingestion separately.\n'
