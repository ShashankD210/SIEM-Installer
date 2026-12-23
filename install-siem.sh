#!/usr/bin/env bash
#
# install-siem.sh — Open-source SIEM stack installer
#
# Deploys, in configurable combinations:
#   - Wazuh (all-in-one: Indexer + Server + Dashboard)   [core SIEM]
#   - Suricata + Emerging Threats Open rules              [network IDS]
#   - Suricata -> Wazuh log forwarding integration
#   - TheHive + Cortex (via Docker Compose)               [case management]
#
# Target: Debian/Ubuntu (tested on Ubuntu 22.04/24.04, Debian 12)
# Run as root: sudo ./install-siem.sh [options]
#
set -euo pipefail
IFS=$'\n\t'

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SCRIPT_VERSION="1.0.0"
WAZUH_VERSION="4.14"
WAZUH_INSTALL_URL="https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh"
LOG_FILE="/var/log/install-siem.log"
STATE_DIR="/etc/siem-installer"
CASE_MGMT_DIR="/opt/case-management"
MIN_RAM_MB_WAZUH=4096
MIN_RAM_MB_SURICATA=1024
MIN_RAM_MB_CASE_MGMT=12288
MIN_DISK_GB_WAZUH=20
MIN_DISK_GB_SURICATA=10
MIN_DISK_GB_CASE_MGMT=100

# Flags (defaults)
DO_WAZUH=1
DO_SURICATA=1
DO_CASE_MGMT=0
DO_UNINSTALL=0
PURGE_DATA=0
INTERFACE=""
ASSUME_YES=0

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
COLOR_RED=$'\033[0;31m'
COLOR_GREEN=$'\033[0;32m'
COLOR_YELLOW=$'\033[0;33m'
COLOR_BLUE=$'\033[0;34m'
COLOR_RESET=$'\033[0m'

log()   { echo "$(date '+%Y-%m-%d %H:%M:%S') [INFO]  $*" | tee -a "$LOG_FILE"; }
warn()  { echo "$(date '+%Y-%m-%d %H:%M:%S') [WARN]  $*" | tee -a "$LOG_FILE" >&2; }
err()   { echo "$(date '+%Y-%m-%d %H:%M:%S') [ERROR] $*" | tee -a "$LOG_FILE" >&2; }
ok()    { echo "${COLOR_GREEN}[OK]${COLOR_RESET} $*" | tee -a "$LOG_FILE"; }
step()  { echo ""; echo "${COLOR_BLUE}==>${COLOR_RESET} $*" | tee -a "$LOG_FILE"; }

die() { err "$*"; exit 1; }

# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------
usage() {
  cat <<EOF
install-siem.sh v${SCRIPT_VERSION} — Open-source SIEM stack installer

USAGE:
  sudo ./install-siem.sh [OPTIONS]

OPTIONS:
  --wazuh-only          Install only Wazuh (Indexer + Server + Dashboard)
  --suricata-only       Install only Suricata + ET Open rules
  --with-case-mgmt      Also deploy TheHive + Cortex (Docker) for case mgmt
  --interface IFACE     Network interface for Suricata to monitor
                         (default: auto-detected primary interface)
  --uninstall           Remove all components installed by this script
  --purge-data          Explicitly allow permanent deletion of SIEM data and Docker volumes
  --yes, -y             Assume "yes" to all prompts (non-interactive)
  --help, -h            Show this help message

EXAMPLES:
  sudo ./install-siem.sh                          # Wazuh + Suricata (default)
  sudo ./install-siem.sh --wazuh-only              # Wazuh only
  sudo ./install-siem.sh --suricata-only --interface eth0
  sudo ./install-siem.sh --with-case-mgmt          # Full stack incl. TheHive/Cortex
  sudo ./install-siem.sh --uninstall --purge-data  # Permanently remove all SIEM data

Log file: ${LOG_FILE}
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --wazuh-only)     DO_WAZUH=1; DO_SURICATA=0 ;;
      --suricata-only)  DO_WAZUH=0; DO_SURICATA=1 ;;
      --with-case-mgmt) DO_CASE_MGMT=1 ;;
      --interface)      INTERFACE="${2:-}"; shift ;;
      --uninstall)      DO_UNINSTALL=1 ;;
      --purge-data)     PURGE_DATA=1 ;;
      --yes|-y)         ASSUME_YES=1 ;;
      --help|-h)        usage; exit 0 ;;
      *)                die "Unknown option: $1 (use --help for usage)" ;;
    esac
    shift
  done
}

confirm() {
  local prompt="$1"
  [[ "$ASSUME_YES" -eq 1 ]] && return 0
  read -rp "${prompt} [y/N]: " reply
  [[ "$reply" =~ ^[Yy]$ ]]
}

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------
check_root() {
  [[ "$EUID" -eq 0 ]] || die "This script must be run as root (use sudo)."
}

check_os() {
  step "Checking operating system"
  [[ -f /etc/os-release ]] || die "Cannot detect OS: /etc/os-release not found."
  # shellcheck disable=SC1091
  source /etc/os-release
  local os_ok=0
  case "${ID}" in
    ubuntu|debian) os_ok=1 ;;
    *)
      if [[ "${ID_LIKE:-}" == *"ubuntu"* || "${ID_LIKE:-}" == *"debian"* ]]; then
        os_ok=1
      fi
      ;;
  esac
  if [[ "$os_ok" -eq 1 ]]; then
    ok "Detected supported OS: ${PRETTY_NAME}"
  else
    die "Unsupported OS: ${PRETTY_NAME:-$ID}. This script targets Debian/Ubuntu."
  fi
}

check_resources() {
  step "Checking system resources"
  local total_ram_mb total_disk_gb min_ram_mb=0 min_disk_gb=0

  total_ram_mb=$(free -m | awk '/^Mem:/{print $2}')
  total_disk_gb=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')

  [[ "$DO_WAZUH" -eq 1 ]]      && (( min_ram_mb += MIN_RAM_MB_WAZUH, min_disk_gb += MIN_DISK_GB_WAZUH ))
  [[ "$DO_SURICATA" -eq 1 ]]   && (( min_ram_mb += MIN_RAM_MB_SURICATA, min_disk_gb += MIN_DISK_GB_SURICATA ))
  [[ "$DO_CASE_MGMT" -eq 1 ]]  && (( min_ram_mb += MIN_RAM_MB_CASE_MGMT, min_disk_gb += MIN_DISK_GB_CASE_MGMT ))

  log "Total RAM: ${total_ram_mb}MB | Combined component baseline: ${min_ram_mb}MB (add headroom for workload and retention)"
  [[ "$DO_CASE_MGMT" -eq 0 ]] || warn "The case-management baseline includes TheHive, Cassandra, and Elasticsearch; Cortex and production concurrency require additional RAM. Plan 24GB+ for the complete Wazuh/Suricata/TheHive/Cortex stack."
  log "Free disk on /: ${total_disk_gb}GB | Combined component baseline: ${min_disk_gb}GB (retention may require substantially more)"

  if (( total_ram_mb < min_ram_mb )); then
    warn "RAM (${total_ram_mb}MB) is below the recommended ${min_ram_mb}MB for the selected components."
    confirm "Continue anyway?" || die "Aborted by user due to insufficient RAM."
  else
    ok "RAM check passed."
  fi

  if (( total_disk_gb < min_disk_gb )); then
    warn "Free disk space (${total_disk_gb}GB) is below the selected-component baseline of ${min_disk_gb}GB."
    confirm "Continue anyway?" || die "Aborted by user due to insufficient disk space."
  else
    ok "Disk space check passed."
  fi
}

check_network() {
  step "Checking required package repository connectivity"
  local distro_url="https://archive.ubuntu.com"
  [[ "${ID}" != "ubuntu" ]] && distro_url="https://deb.debian.org"
  local urls=("$distro_url")
  [[ "$DO_WAZUH" -eq 0 ]] || urls+=("https://packages.wazuh.com")
  [[ "$DO_CASE_MGMT" -eq 0 ]] || urls+=("https://download.docker.com")
  local failed=0
  for url in "${urls[@]}"; do
    if curl -fsSL --max-time 10 -o /dev/null "$url"; then
      log "Required package host reachable: $url"
    else
      err "Required package host is unreachable: $url"
      failed=1
    fi
  done
  [[ "$failed" -eq 0 ]] || die "Required package repositories are not reachable; fix DNS, proxy, or firewall before installing."
}
detect_interface() {
  if [[ -z "$INTERFACE" ]]; then
    INTERFACE=$(ip route show default | awk '/default/ {print $5; exit}')
    [[ -n "$INTERFACE" ]] || die "Could not auto-detect a network interface. Use --interface to specify one."
    log "Auto-detected network interface: ${INTERFACE}"
  fi
  ip link show "$INTERFACE" &>/dev/null || die "Interface '${INTERFACE}' does not exist."
}

record_state() {
  install -d -m 0700 "$STATE_DIR"
  touch "${STATE_DIR}/installed_components"
  chmod 0600 "${STATE_DIR}/installed_components"
  grep -qxF "$1" "${STATE_DIR}/installed_components" || echo "$1" >> "${STATE_DIR}/installed_components"
}

# ---------------------------------------------------------------------------
# Wazuh installation
# ---------------------------------------------------------------------------
prepare_wazuh_repo() {
  step "Preparing Wazuh repository for Debian-based systems"
  local keyring="/usr/share/keyrings/wazuh.gpg"
  local sources_list="/etc/apt/sources.list.d/wazuh.list"

  if [[ -f "$sources_list" ]]; then
    log "Wazuh repository already configured."
    return 0
  fi

  if ! apt-get update -y | tee -a "$LOG_FILE"; then
    warn "apt-get update failed, continuing..."
  fi
  if ! apt-get install -y apt-transport-https ca-certificates curl gnupg | tee -a "$LOG_FILE"; then
    warn "apt-get install failed, continuing..."
  fi

  mkdir -p "$(dirname "$keyring")"
  if ! curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o "$keyring" 2>>"$LOG_FILE"; then
    warn "Failed to import Wazuh GPG key, continuing..."
  else
    chmod 0644 "$keyring"
    echo "deb [signed-by=${keyring}] https://packages.wazuh.com/${WAZUH_VERSION}/apt/ stable main" > "$sources_list"
    if ! apt-get update -y | tee -a "$LOG_FILE"; then
      warn "Wazuh APT repository could not be reached (403 Forbidden or network block)."
      warn "The Wazuh installer may still download packages directly, but if it fails too, manual intervention is required."
    else
      ok "Wazuh repository configured."
    fi
  fi
}

purge_existing_wazuh() {
  if dpkg -l | grep -qE "^ii\s+(wazuh|filebeat)-"; then
    die "Existing Wazuh packages detected. Automatic removal is disabled to protect existing SIEM data. Back up your data and use the explicit uninstall procedure before reinstalling."
  fi
}

install_wazuh() {
  step "Installing Wazuh ${WAZUH_VERSION} (all-in-one: Indexer + Server + Dashboard)"

  prepare_wazuh_repo
  purge_existing_wazuh

  # Create the privileged bootstrap file inside root's private home rather
  # than a predictable path in world-writable /tmp.
  local tmp_script
  tmp_script="$(mktemp /root/wazuh-install.XXXXXX)" || die "Could not create a private Wazuh installer file."
  log "Downloading Wazuh installer from ${WAZUH_INSTALL_URL}..."
  if ! curl -fSL --retry 3 --retry-delay 5 -o "$tmp_script" "$WAZUH_INSTALL_URL"; then
    die "Failed to download Wazuh installer from ${WAZUH_INSTALL_URL} after retries."
  fi
  WAZUH_INSTALLER_SHA512="${WAZUH_INSTALLER_SHA512:-}" \
    bash "$(dirname "$0")/scripts/verify-wazuh-installer.sh" "$tmp_script"
  chmod 0700 "$tmp_script"

  log "Running Wazuh all-in-one installer (this can take 10-20 minutes)..."
  set +e
  bash "$tmp_script" -a 2>&1 | tee -a "$LOG_FILE"
  local wazuh_exit=${PIPESTATUS[0]}
  if [[ "$wazuh_exit" -ne 0 ]]; then
    if grep -qi "already installed" "$LOG_FILE" 2>/dev/null; then
      warn "Wazuh components already present. Retrying with --overwrite..."
      bash "$tmp_script" -a --overwrite 2>&1 | tee -a "$LOG_FILE"
      wazuh_exit=${PIPESTATUS[0]}
    fi
  fi
  set -e
  if [[ "$wazuh_exit" -eq 0 ]]; then
    ok "Wazuh installation completed."
    record_state "wazuh"
  else
    err "Wazuh installation failed (exit code: ${wazuh_exit})."
    local wazuh_install_log="/var/log/wazuh-install.log"
    if [[ -f "$wazuh_install_log" ]]; then
      chmod 0600 "$wazuh_install_log" 2>/dev/null || true
      err "Wazuh detailed log: ${wazuh_install_log}"
      err "Last 60 lines of Wazuh log:"
      tail -n 60 "$wazuh_install_log" >&2 || true
    fi
    err "Last 30 lines of installer log (${LOG_FILE}):"
    tail -n 30 "$LOG_FILE" >&2 || true
    err "If the error mentions missing packages or repository issues, you may need to run:"
    err "  sudo apt-get update && sudo apt-get install -y apt-transport-https ca-certificates curl gnupg"
    exit "$wazuh_exit"
  fi

  if [[ -f wazuh-install-files.tar ]]; then
    install -d -m 0700 "${STATE_DIR}/wazuh-credentials"
    mv wazuh-install-files.tar "${STATE_DIR}/wazuh-credentials/"
    chmod 0600 "${STATE_DIR}/wazuh-credentials/wazuh-install-files.tar"
    ok "Credentials archived to ${STATE_DIR}/wazuh-credentials/wazuh-install-files.tar"
    log "Extract admin password with:"
    log "  tar -O -xvf ${STATE_DIR}/wazuh-credentials/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
  fi

  local host_ip
  host_ip=$(hostname -I | awk '{print $1}')
  ok "Wazuh Dashboard should be reachable at: https://${host_ip}:443 (HTTPS UI)"
  log "Wazuh Indexer API is normally on port 9200; do not use it as the browser dashboard URL."
}

# ---------------------------------------------------------------------------
# Suricata installation
# ---------------------------------------------------------------------------
install_suricata() {
  step "Installing Suricata + Emerging Threats Open rules on interface: ${INTERFACE}"

  apt-get update -y | tee -a "$LOG_FILE"

  case "${ID}" in
    ubuntu)
      apt-get install -y software-properties-common | tee -a "$LOG_FILE"
      add-apt-repository -y ppa:oisf/suricata-stable | tee -a "$LOG_FILE"
      apt-get update -y | tee -a "$LOG_FILE"
      ;;
  esac

  apt-get install -y suricata | tee -a "$LOG_FILE" \
    || die "Failed to install Suricata."

  sed -i "s|^HOME_NET:.*|HOME_NET: \"[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]\"|" /etc/suricata/suricata.yaml || true
  sed -i "s/interface: eth0/interface: ${INTERFACE}/" /etc/suricata/suricata.yaml || true

  log "Updating Suricata ruleset (Emerging Threats Open)..."
  suricata-update || die "suricata-update failed."

  systemctl enable suricata
  systemctl restart suricata
  sleep 3
  systemctl is-active --quiet suricata \
    && ok "Suricata is running on ${INTERFACE}." \
    || die "Suricata failed to start. Check: journalctl -u suricata"

  record_state "suricata"
}

integrate_suricata_wazuh() {
  step "Integrating Suricata eve.json logs with Wazuh agent"

  local ossec_conf="/var/ossec/etc/ossec.conf"
  if [[ ! -f "$ossec_conf" ]]; then
    warn "Wazuh agent config not found at ${ossec_conf}; skipping integration (is Wazuh installed?)."
    return 0
  fi

  if grep -q "/var/log/suricata/eve.json" "$ossec_conf"; then
    log "Suricata log forwarding already configured in ossec.conf."
    return 0
  fi

  local localfile_block
  localfile_block=$(cat <<'EOF'
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
EOF
)
  # Insert before closing </ossec_config>
  awk -v block="$localfile_block" '
    /<\/ossec_config>/ && !done { print block; done=1 }
    { print }
  ' "$ossec_conf" > "${ossec_conf}.tmp" && mv "${ossec_conf}.tmp" "$ossec_conf"

  systemctl restart wazuh-agent 2>/dev/null || systemctl restart wazuh-manager 2>/dev/null || true
  ok "Suricata eve.json now forwards into Wazuh."
}

# ---------------------------------------------------------------------------
# TheHive + Cortex (case management) via Docker Compose
# ---------------------------------------------------------------------------
install_case_mgmt() {
  step "Installing TheHive + Cortex (Docker Compose) for case management"

  if [[ -f "${CASE_MGMT_DIR}/docker-compose.yml" ]]; then
    die "An existing case-management Compose project was found at ${CASE_MGMT_DIR}. Refusing to overwrite or implicitly migrate persistent TheHive data. Back up the database, index, and files, then follow the documented version-upgrade procedure."
  fi

  if ! command -v docker &>/dev/null; then
    log "Docker not found, installing..."
    apt-get update -y | tee -a "$LOG_FILE"
    apt-get install -y ca-certificates curl gnupg | tee -a "$LOG_FILE"
    install -m 0755 -d /etc/apt/keyrings
    # shellcheck disable=SC1091
    source /etc/os-release
    local docker_repo="ubuntu"
    [[ "${ID}" == "debian" || "${ID_LIKE:-}" == *"debian"* ]] && docker_repo="debian"
    curl -fsSL "https://download.docker.com/linux/${docker_repo}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo \
      "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${docker_repo} ${VERSION_CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update -y | tee -a "$LOG_FILE"
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin | tee -a "$LOG_FILE" \
      || die "Failed to install Docker."
  else
    ok "Docker already installed."
  fi

  systemctl enable --now docker || die "Docker daemon could not be enabled and started."
  docker info >/dev/null 2>&1 || die "Docker daemon is not responding."
  docker_version="$(docker version --format '{{.Server.Version}}' 2>/dev/null | sed 's/[-+].*//')"
  [[ -n "$docker_version" ]] || die "Could not determine Docker Engine version."
  dpkg --compare-versions "$docker_version" ge 23.0.15 || die "Docker Engine ${docker_version} is too old; version 23.0.15 or newer is required."
  compose_version="$(docker compose version --short 2>/dev/null | sed 's/^v//')"
  [[ -n "$compose_version" ]] || die "Docker Compose v2 plugin is required but was not found."
  dpkg --compare-versions "$compose_version" ge 2.20.2 || die "Docker Compose ${compose_version} is too old; version 2.20.2 or newer is required."

  mkdir -p "$CASE_MGMT_DIR"
  cat > "${CASE_MGMT_DIR}/docker-compose.yml" <<'EOF'
services:
  cassandra:
    image: cassandra:4.1
    restart: unless-stopped
    environment:
      - MAX_HEAP_SIZE=1G
      - HEAP_NEWSIZE=256M
      - CASSANDRA_CLUSTER_NAME=thp
    healthcheck:
      test: ["CMD-SHELL", "nodetool status | grep -q UN"]
      interval: 30s
      timeout: 10s
      retries: 10
      start_period: 90s
    volumes:
      - cassandra-data:/var/lib/cassandra

  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:7.17.23
    restart: unless-stopped
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms1g -Xmx1g"
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:9200/_cluster/health >/dev/null"]
      interval: 20s
      timeout: 10s
      retries: 10
      start_period: 90s
    volumes:
      - es-data:/usr/share/elasticsearch/data

  cortex:
    image: thehiveproject/cortex:3.1.8
    restart: unless-stopped
    depends_on:
      elasticsearch:
        condition: service_healthy
    healthcheck:
      test: ["CMD-SHELL", "curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:9001/ | grep -Eq '^(2[0-9]{2}|3[0-9]{2}|401|403)'"]
      interval: 30s
      timeout: 10s
      retries: 10
      start_period: 120s
    ports:
      - "127.0.0.1:9001:9001"
    environment:
      - es_uri=http://elasticsearch:9200
      - job_directory=/tmp/cortex-jobs
    volumes:
      - cortex-data:/data

  thehive:
    image: strangebee/thehive:5.8.4
    restart: unless-stopped
    depends_on:
      cassandra:
        condition: service_healthy
      elasticsearch:
        condition: service_healthy
      cortex:
        condition: service_healthy
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS --max-time 5 http://127.0.0.1:9000/api/v1/status/public >/dev/null"]
      interval: 30s
      timeout: 10s
      retries: 10
      start_period: 180s
    ports:
      - "127.0.0.1:9000:9000"
    command:
      - --cql-hostnames
      - cassandra
      - --index-backend
      - elasticsearch
      - --es-hostnames
      - elasticsearch
      - --cortex-hostnames
      - cortex
      - --cortex-port
      - "9001"
      - --no-config-cortex
    volumes:
      - thehive-data:/opt/thp/thehive/data
      - thehive-index:/opt/thp/thehive/index

volumes:
  cassandra-data:
  es-data:
  cortex-data:
  thehive-data:
  thehive-index:
EOF

  log "Starting TheHive + Cortex stack (this can take a few minutes on first run)..."
  (cd "$CASE_MGMT_DIR" && docker compose up -d) | tee -a "$LOG_FILE" \
    || die "Failed to start TheHive/Cortex stack."

  ok "TheHive available locally at: http://127.0.0.1:9000 (loopback-only; use an authenticated reverse proxy for remote access)"
  ok "Cortex available locally at:  http://127.0.0.1:9001 (loopback-only; use an authenticated reverse proxy for remote access)"
  log "First-run setup: create the initial org/admin user in TheHive, generate a Cortex API key, then link them via Admin > Organization > Cortex in TheHive."

  record_state "case-mgmt"
}

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------
uninstall_all() {
  step "Uninstalling SIEM stack components"
  [[ "$PURGE_DATA" -eq 1 ]] || die "Uninstall removes persistent SIEM data and Docker volumes. Re-run with --uninstall --purge-data after backing up the host."
  confirm "This will permanently remove Wazuh, Suricata, TheHive/Cortex, and their data. Continue?" \
    || die "Uninstall cancelled."
  if [[ "$ASSUME_YES" -eq 0 ]]; then
    local confirmation
    read -rp "Permanent data deletion requested. Type DELETE to continue: " confirmation
    [[ "$confirmation" == "DELETE" ]] || die "Uninstall cancelled; confirmation phrase did not match."
  fi

  if [[ -f "${STATE_DIR}/installed_components" ]] && grep -q "^case-mgmt$" "${STATE_DIR}/installed_components"; then
    log "Tearing down TheHive/Cortex containers and volumes..."
    (cd "$CASE_MGMT_DIR" && docker compose down -v) 2>/dev/null || true
    rm -rf "$CASE_MGMT_DIR"
    ok "Case management stack removed."
  fi

  if [[ -f "${STATE_DIR}/installed_components" ]] && grep -q "^suricata$" "${STATE_DIR}/installed_components"; then
    log "Removing Suricata..."
    systemctl stop suricata 2>/dev/null || true
    apt-get purge -y suricata 2>/dev/null || true
    ok "Suricata removed."
  fi

  if [[ -f "${STATE_DIR}/installed_components" ]] && grep -q "^wazuh$" "${STATE_DIR}/installed_components"; then
    log "Removing Wazuh (indexer, server, dashboard)..."
    systemctl stop wazuh-dashboard wazuh-indexer wazuh-manager 2>/dev/null || true
    apt-get purge -y wazuh-dashboard wazuh-indexer wazuh-manager filebeat 2>/dev/null || true
    rm -rf /var/ossec /etc/wazuh-indexer /etc/wazuh-dashboard
    rm -f /etc/apt/sources.list.d/wazuh.list
    rm -f /usr/share/keyrings/wazuh.gpg
    ok "Wazuh removed."
  fi

  rm -rf "$STATE_DIR"
  ok "Uninstall complete."
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print_summary() {
  step "Installation summary"
  local host_ip
  host_ip=$(hostname -I | awk '{print $1}')

  echo ""
  echo "  Components installed:"
  [[ "$DO_WAZUH" -eq 1 ]]      && echo "    - Wazuh Dashboard -> https://${host_ip}:443 (Indexer API: https://${host_ip}:9200)"
  [[ "$DO_SURICATA" -eq 1 ]]   && echo "    - Suricata (interface: ${INTERFACE}) + ET Open rules"
  [[ "$DO_CASE_MGMT" -eq 1 ]]  && echo "    - TheHive -> http://127.0.0.1:9000   |   Cortex -> http://127.0.0.1:9001 (loopback only)"
  echo ""
  echo "  Log file:       ${LOG_FILE}"
  echo "  Installed list: ${STATE_DIR}/installed_components"
  echo ""
  echo "  Note: real-world SIEM value comes from ongoing rule tuning, not the install."
  echo "  Budget time to trim noisy rules and validate alerts in the first few weeks."
  echo ""
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  mkdir -p "$(dirname "$LOG_FILE")"
  touch "$LOG_FILE" 2>/dev/null || die "Cannot write to ${LOG_FILE}. Run as root."
  chmod 0600 "$LOG_FILE"
  log "install-siem.sh v${SCRIPT_VERSION} starting. Args: $*"

  parse_args "$@"
  check_root

  if [[ "$DO_UNINSTALL" -eq 1 ]]; then
    uninstall_all
    exit 0
  fi

  check_os
  check_resources
  check_network

  [[ "$DO_SURICATA" -eq 1 ]] && detect_interface

  [[ "$DO_WAZUH" -eq 1 ]] && install_wazuh
  [[ "$DO_SURICATA" -eq 1 ]] && install_suricata
  [[ "$DO_WAZUH" -eq 1 && "$DO_SURICATA" -eq 1 ]] && integrate_suricata_wazuh
  [[ "$DO_CASE_MGMT" -eq 1 ]] && install_case_mgmt

  step "Configuring least-privilege dashboard access"
  apt-get install -y acl | tee -a "$LOG_FILE"
  bash "$(dirname "$0")/scripts/configure-dashboard-access.sh"

  print_summary
  ok "Done."
}

main "$@"
