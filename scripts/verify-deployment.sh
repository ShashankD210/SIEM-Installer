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

if ss -ltn 2>/dev/null | grep -E 'LISTEN.+0\.0\.0\.0:9800|LISTEN.+\[::\]:9800'; then
  fail "Dashboard is listening on a public interface; expected loopback-only binding"
fi
pass "Dashboard is not listening on a wildcard interface (or ss is unavailable)"

printf '\nChecks completed. Review warnings and verify firewall rules, TLS, backups, and SIEM event ingestion separately.\n'
