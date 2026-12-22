#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf 'trusted installer fixture\n' > "$tmp/wazuh-install.sh"
digest="$(sha512sum "$tmp/wazuh-install.sh" | awk '{print $1}')"
WAZUH_INSTALLER_SHA512="$digest" bash "$ROOT/scripts/verify-wazuh-installer.sh" "$tmp/wazuh-install.sh"
if WAZUH_INSTALLER_SHA512="$(printf '0%.0s' {1..128})" bash "$ROOT/scripts/verify-wazuh-installer.sh" "$tmp/wazuh-install.sh"; then
  echo "Checksum mismatch unexpectedly passed." >&2
  exit 1
fi
if env -u WAZUH_INSTALLER_SHA512 bash "$ROOT/scripts/verify-wazuh-installer.sh" "$tmp/wazuh-install.sh"; then
  echo "Missing checksum unexpectedly passed." >&2
  exit 1
fi
echo "Installer integrity tests passed."
