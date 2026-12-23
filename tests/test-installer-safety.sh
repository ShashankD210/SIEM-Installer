#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
installer="$ROOT/install-siem.sh"
grep -q -- '--purge-data' "$installer" || { echo 'Missing explicit purge flag' >&2; exit 1; }
grep -Fq '[[ "$PURGE_DATA" -eq 1 ]] || die' "$installer" || { echo 'Uninstall is not guarded by explicit purge consent' >&2; exit 1; }
grep -Fq 'Type DELETE to continue' "$installer" || { echo 'Interactive uninstall lacks typed confirmation' >&2; exit 1; }
grep -Fq 'An existing case-management Compose project was found' "$installer" || { echo 'Existing case-management data is not protected from implicit migration' >&2; exit 1; }
grep -Fq '23.0.15' "$installer" || { echo 'Docker Engine minimum version is not enforced' >&2; exit 1; }
grep -Fq '2.20.2' "$installer" || { echo 'Docker Compose minimum version is not enforced' >&2; exit 1; }
stop_section="$(sed -n '/### Stop Case Management/,/### Stop Dashboard/p' "$ROOT/README.md")"
grep -q 'docker compose stop' <<< "$stop_section" || { echo 'Stop instructions must preserve Docker volumes' >&2; exit 1; }
if grep -q 'docker compose down -v' <<< "$stop_section"; then
  echo 'README stop instructions must not delete Docker volumes' >&2
  exit 1
fi
echo 'Installer destructive-action safeguards validated.'
