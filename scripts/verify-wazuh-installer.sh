#!/usr/bin/env bash
# Fail closed before running the vendor bootstrap script as root.
set -euo pipefail

installer_path="${1:?Usage: verify-wazuh-installer.sh /path/to/wazuh-install.sh}"
expected="${WAZUH_INSTALLER_SHA512:-}"

[[ -f "$installer_path" && ! -L "$installer_path" ]] || {
  echo "[FAIL] Wazuh installer is missing or is a symlink." >&2
  exit 1
}
[[ "$expected" =~ ^[[:xdigit:]]{128}$ ]] || {
  echo "[FAIL] Set WAZUH_INSTALLER_SHA512 to the independently verified 128-character SHA-512 digest." >&2
  exit 1
}
actual="$(sha512sum "$installer_path" | awk '{print $1}')"
if [[ "${actual,,}" != "${expected,,}" ]]; then
  echo "[FAIL] Wazuh installer SHA-512 mismatch; refusing privileged execution." >&2
  exit 1
fi
echo "[ OK ] Wazuh installer SHA-512 verified."
