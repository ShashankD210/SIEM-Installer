# SIEM Installer

Open-source SIEM stack installer for Debian/Ubuntu. Deploys configurable combinations of:

- **Wazuh** (Indexer + Server + Dashboard) — core SIEM
- **Suricata** + Emerging Threats Open rules — network IDS
- **Suricata → Wazuh** log forwarding integration
- **TheHive + Cortex** (via Docker Compose) — case management

## Requirements

- Debian 12 or Ubuntu 22.04/24.04 (also supports Debian-based distros like Parrot Security)
- Root/sudo access
- 4GB+ RAM for Wazuh-only baseline; 24GB+ recommended for the full Wazuh/Suricata/TheHive/Cortex stack
- 20GB+ free disk for Wazuh-only baseline; budget at least 130GB for the full stack before accounting for long-term event retention
- Docker Engine 23.0.15+ and Docker Compose plugin 2.20.2+ when using `--with-case-mgmt`
- Internet connectivity

## Python Dependencies (Dashboard)

```bash
pip install -r requirements.txt
```

Required packages: `flask`, `psutil`, `waitress`

## Quick Start

```bash
sudo env WAZUH_INSTALLER_SHA512='<128-character trusted SHA-512 digest>' ./install-siem.sh
```

This installs Wazuh + Suricata (default).

## Installer Commands

### All Options

| Flag | Description |
|------|-------------|
| `--wazuh-only` | Install only Wazuh (Indexer + Server + Dashboard) |
| `--suricata-only` | Install only Suricata + ET Open rules |
| `--with-case-mgmt` | Also deploy TheHive + Cortex (Docker) |
| `--interface IFACE` | Network interface for Suricata monitoring |
| `--uninstall` | Remove all installed components (requires explicit data purge consent) |
| `--purge-data` | Explicitly authorize permanent deletion of SIEM data and Docker volumes during uninstall |
| `--yes, -y` | Assume "yes" to all prompts (non-interactive) |

### Full Stack Install

```bash
sudo env WAZUH_INSTALLER_SHA512='<128-character trusted SHA-512 digest>' ./install-siem.sh --yes
```

### Wazuh Only

```bash
sudo env WAZUH_INSTALLER_SHA512='<128-character trusted SHA-512 digest>' ./install-siem.sh --wazuh-only --yes
```

### Suricata Only

```bash
sudo ./install-siem.sh --suricata-only --interface eth0 --yes
```

### With Case Management

```bash
sudo env WAZUH_INSTALLER_SHA512='<128-character trusted SHA-512 digest>' ./install-siem.sh --with-case-mgmt --yes
```

New case-management deployments use this version set:

| Component | Selected version |
|---|---:|
| TheHive | `5.8.4` |
| Cortex | `3.1.8` |
| Cassandra | `4.1` |
| Elasticsearch | `7.17.23` |

TheHive 5.2 is no longer maintained. The selected TheHive 5.8.4 and Cortex 3.1.8 releases are compatible with the selected Elasticsearch 7.x and Cassandra 4.1 versions according to the [upstream compatibility matrix](https://docs.strangebee.com/thehive/installation/software-requirements/). The stack shares one Elasticsearch instance to reduce resource use on a single host; this is not the recommended production topology.

The installer refuses to overwrite an existing `/opt/case-management/docker-compose.yml` because changing TheHive versions can trigger database schema migrations. Back up the database, index, and files, then follow the [official TheHive upgrade guide](https://docs.strangebee.com/thehive/installation/upgrade-from-5.x/) manually before changing an existing deployment.

### Uninstall Everything

```bash
sudo ./install-siem.sh --uninstall --purge-data
# Type DELETE when prompted to confirm permanent data deletion.
```

## Stop All Services

### Stop SIEM Services

```bash
sudo systemctl stop wazuh-manager wazuh-indexer wazuh-dashboard
sudo systemctl stop suricata
```

### Stop Case Management

```bash
cd /opt/case-management 2>/dev/null && sudo docker compose stop || true
sudo systemctl stop docker 2>/dev/null || true
```

### Stop Dashboard

```bash
pkill -f "python3 app.py" 2>/dev/null || true
sudo systemctl stop siem-dashboard 2>/dev/null || true
```

## Complete Uninstall

### Using Installer Script

```bash
sudo ./install-siem.sh --uninstall --purge-data --yes
```

This permanently removes data and volumes. Back up the host first. Interactive uninstall requires typing `DELETE`; non-interactive uninstall requires the explicit `--purge-data` flag.

This removes:
- Wazuh packages + data directories + installer state + APT repo
- Suricata package + rules
- TheHive + Cortex containers + volumes + data
- `/etc/siem-installer/` state and credentials

### Manual Uninstall

#### Wazuh

```bash
sudo systemctl stop wazuh-dashboard wazuh-indexer wazuh-manager
sudo systemctl disable wazuh-dashboard wazuh-indexer wazuh-manager
sudo apt-get purge -y wazuh-dashboard wazuh-indexer wazuh-manager filebeat
sudo rm -rf /var/ossec /etc/wazuh-indexer /etc/wazuh-dashboard /etc/siem-installer/
sudo rm -f /etc/apt/sources.list.d/wazuh.list /usr/share/keyrings/wazuh.gpg
```

#### Suricata

```bash
sudo systemctl stop suricata
sudo systemctl disable suricata
sudo apt-get purge -y suricata
sudo rm -rf /var/log/suricata /etc/suricata
```

#### TheHive + Cortex

```bash
cd /opt/case-management
sudo docker compose down -v
sudo rm -rf /opt/case-management
```

#### Dashboard (systemd)

```bash
sudo systemctl disable --now siem-dashboard 2>/dev/null || true
sudo rm -f /etc/systemd/system/siem-dashboard.service
sudo systemctl daemon-reload
```

### Verify Cleanup

```bash
sudo systemctl list-units --type=service --state=running | grep -E "wazuh|suricata|docker"
sudo docker ps -a
sudo rm -rf /etc/siem-installer /opt/case-management /var/ossec /etc/wazuh-indexer /etc/wazuh-dashboard /var/log/suricata
```

## Web GUI Dashboard

A Flask-based web dashboard served by Waitress monitors the SIEM stack in real time.

```bash
./start-dashboard.sh
```

Open http://127.0.0.1:9800 in your browser. The monitoring dashboard binds to loopback by default. Wazuh's browser UI is normally https://127.0.0.1:443; port 9200 is the Wazuh Indexer API, not the dashboard UI. TheHive and Cortex are plain HTTP on 127.0.0.1:9000 and :9001 only. For remote access, use an authenticated HTTPS reverse proxy; do not expose application ports directly.

```bash
./start-dashboard.sh 9090
```

### Dashboard on Custom Port

```bash
./start-dashboard.sh 9090
```

### Auto-start with systemd

The service unit expects the dashboard application under `/opt/siem-dashboard`.
Install the application files there before enabling the service:

```bash
sudo install -d -m 0755 /opt/siem-dashboard/templates /opt/siem-dashboard/static
sudo install -m 0644 dashboard/app.py /opt/siem-dashboard/app.py
sudo install -m 0644 dashboard/templates/dashboard.html /opt/siem-dashboard/templates/dashboard.html
sudo install -m 0644 dashboard/static/style.css /opt/siem-dashboard/static/style.css
sudo install -m 0644 dashboard/siem-dashboard.service /etc/systemd/system/siem-dashboard.service
sudo apt-get install -y acl
sudo bash scripts/configure-dashboard-access.sh
sudo systemctl daemon-reload
sudo systemctl enable --now siem-dashboard
```

The service runs as the dedicated `siem-dashboard` account, not root. The installer
provisions read-only ACLs for selected SIEM logs and a separate, sandboxed
root-owned oneshot service that refreshes a group-readable Docker status snapshot.
The application uses non-blocking CPU sampling, short subprocess timeouts, bounded
log-tail reads, no-store API responses, and restrictive response headers.
The dashboard never receives Docker socket access, sudo rights, or access to
Wazuh credential archives. The access helper also installs and enables the isolated Docker status service
and timer. Keep the dashboard's loopback-only bind. For remote access, use an authenticated HTTPS reverse
proxy rather than exposing the Flask server.

### Dashboard Tabs

| Tab | Purpose |
|-----|---------|
| **Overview** | System metrics, component health, quick links, installer logs |
| **Wazuh** | Wazuh services status, agent counts, recent alerts |
| **Suricata** | Suricata stats, decoder events, recent eve.json events |
| **Case Mgmt** | TheHive and Cortex container status from Docker |
| **Docker** | Full Docker container inventory for case management |
| **Logs** | Live Suricata logs / OSSEC logs |

### Dashboard API Endpoints

```
/                          Web UI
/api/status                Component running state
/api/metrics               CPU, RAM, disk, network
/api/logs                  Installer logs
/api/health                Endpoint health checks
/api/wazuh/status          Service + agent summary
/api/wazuh/alerts          Recent Wazuh + Suricata alerts
/api/suricata/stats        Decoder and capture stats
/api/suricata/alerts       Recent eve.json events
/api/thehive/status        TheHive container status
/api/cortex/status         Cortex container status
/api/docker/status         Container inventory
/api/logs/suricata         Suricata fast.log / eve.json
/api/logs/wazuh            OSSEC manager logs
/api/events/security       Aggregated event counts
```

### Dashboard Auto-Refresh

The dashboard automatically refreshes every 5 seconds. Log endpoints read only a bounded tail of each file to avoid loading large SIEM logs into memory. You can also click the **🔄 Refresh Now** button in the header to force an immediate update. All API requests use cache-busting parameters to ensure fresh data after component installation.

### System Health

The **Overview** tab shows a System Health card that runs through all dashboard API endpoints and reports:
- Per-component installed state
- Dedicated check endpoint for each component
- Overall health status (`ok` or `degraded`)
- Any endpoint errors

Each component tab also shows its own **Endpoint Health** section with the exact check endpoint and its current status.

### Troubleshooting Dashboard

If the dashboard shows stale data or missing components:

1. Click **🔄 Refresh Now**
2. Verify `/etc/siem-installer/installed_components` exists and contains the component name
3. For a systemd deployment, ensure the service account and ACLs are provisioned:
   ```bash
   sudo bash scripts/configure-dashboard-access.sh
   sudo install -m 0644 dashboard/siem-dashboard.service /etc/systemd/system/siem-dashboard.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now siem-dashboard
   ```
4. Check `journalctl -u siem-dashboard` and the browser console for endpoint errors. Do not run the dashboard as root to work around missing ACLs.

### Files

```
dashboard/
├── app.py                   # Flask backend with all monitoring APIs
├── templates/
│   └── dashboard.html       # Tabbed monitoring UI
├── static/
│   └── style.css            # Dark theme + tables + tabs
└── siem-dashboard.service   # systemd unit for auto-start
```

## Wazuh installer integrity

The Wazuh installation assistant is downloaded and executed with root privileges.
Before execution, this installer now requires an independently obtained SHA-512
pin. Obtain the 128-character digest through a trusted, separate channel (for
example, a verified vendor release artifact or an internally approved mirror),
then pass it explicitly:

```bash
sudo env WAZUH_INSTALLER_SHA512='<128-character trusted SHA-512 digest>' ./install-siem.sh --yes
```

Do not calculate the expected digest from the same downloaded file and treat
that as independent verification. If the digest is missing, malformed, or does
not match, the installer stops before running the Wazuh script. Wazuh's
installation assistant separately verifies package signatures against the
Wazuh signing key; this SHA-512 pin protects the bootstrap script itself.
Update the pin only after independently validating the new installer artifact.

## Post-deployment verification

After installation, run the read-only verification helper as root:

```bash
sudo bash scripts/verify-deployment.sh
```

It checks the dashboard service identity and loopback health endpoint, Wazuh
and Suricata service state when installed, the Wazuh Dashboard listener, Docker
daemon availability, Compose configuration and container health, TheHive's public
readiness endpoint, Cortex's authenticated-listener liveness, published container
ports, and whether the dashboard is bound to a wildcard interface. Warnings are not proof of compromise or failure; investigate
them against the host's intended deployment topology.

### Monitoring accuracy and exposure

The generated Compose health checks use TheHive's public status endpoint (`/api/v1/status/public`). Cortex's API requires authentication, so its unauthenticated probe is deliberately treated as a liveness check (HTTP response from the local API listener), not proof that Cortex analyzers are configured or usable. Cortex analyzer execution requires a separately designed, least-privilege container execution environment; do not casually mount the host Docker socket into Cortex.

- Wazuh alerts are read only from `/var/ossec/logs/alerts/alerts.json`.
- Suricata alerts are read only from `/var/log/suricata/eve.json` and filtered
  to EVE records whose `event_type` is `alert`; flow and other telemetry records
  are not counted as alerts.
- Docker inventory is refreshed by a separate sandboxed root oneshot service;
  the dashboard reads only a group-readable snapshot of names, states, and ports. The dashboard distinguishes running state
  from Docker healthchecks and reports unhealthy containers as degraded.
- Docker installation detection is independent of whether TheHive/Cortex is
  selected in the installer state file.
- The Wazuh agent count shown by the dashboard is a filesystem-based estimate,
  not an authoritative Wazuh API inventory. Confirm agent totals and connectivity
  in the Wazuh UI/API before using them for operational decisions.
- The dashboard is restricted to `127.0.0.1` or `::1`; attempts to configure a public
  bind address are rejected at startup. API responses disable caching. For remote
  operator access, place it behind an authenticated HTTPS reverse proxy and restrict
  access at the network/firewall layer. Do not publish the dashboard server directly.

### Production deployment checklist

1. Use a dedicated, patched Debian/Ubuntu host or VM; do not deploy the SIEM
   control plane on GitHub Pages or a static hosting platform.
2. Restrict inbound ports to management networks; keep TheHive/Cortex and the
   dashboard on loopback unless a hardened proxy is deliberately configured.
3. Configure TLS and strong authentication for every remotely reachable UI.
4. Back up Wazuh data, TheHive/Cortex volumes, installer state, and credentials;
   test restoration before upgrades.
5. Verify sensor interface visibility, time synchronization, log ingestion,
   alert generation, and retention after installation.
6. Review upstream installer integrity and release provenance before each
   privileged Wazuh installer update. The installer currently downloads the
   vendor script over HTTPS but does not pin a checksum or verify a detached
   signature; treat that as a remaining supply-chain hardening task.
7. Run the CI workflow and this host-side verification script after changes.
   CI validates syntax, installer integrity fixtures, and Python unit tests; it
   does not prove the complete SIEM stack works on a production host.
8. Treat Compose image tags as version selections, not cryptographic provenance.
   For production, resolve and pin approved image digests, scan images, and
   rehearse upgrades against backed-up data.
9. The installer resource check is a baseline, not a capacity guarantee. Full
   case-management deployments need materially more RAM, disk IOPS, and retention
   planning than the baseline check alone can establish.

## Manual Service Commands

### Wazuh

```bash
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard

sudo systemctl restart wazuh-manager
sudo systemctl restart wazuh-indexer
sudo systemctl restart wazuh-dashboard

sudo systemctl stop wazuh-manager wazuh-indexer wazuh-dashboard
sudo systemctl disable wazuh-manager wazuh-indexer wazuh-dashboard
```

### Suricata

```bash
sudo systemctl status suricata
sudo systemctl restart suricata
sudo systemctl stop suricata
sudo systemctl disable suricata

sudo suricata-update
sudo journalctl -u suricata -f
```

### TheHive + Cortex

```bash
cd /opt/case-management
sudo docker compose ps
sudo docker compose logs -f
sudo docker compose down
sudo docker compose up -d
```

## Useful Commands

### Check What Was Installed

```bash
cat /etc/siem-installer/installed_components
```

### Extract Wazuh Credentials

```bash
sudo tar -O -xvf /etc/siem-installer/wazuh-credentials/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

### View Installer Logs

```bash
sudo tail -f /var/log/install-siem.log
```

### Check Suricata Alerts

```bash
sudo tail -f /var/log/suricata/fast.log
sudo tail -f /var/log/suricata/eve.json
```

### Check Network Interfaces (for Suricata)

```bash
ip link show
ip route show default
```

### Verify Docker is Running

```bash
sudo systemctl status docker
sudo docker info
```

### Remove State Directory Only

```bash
sudo rm -rf /etc/siem-installer
```

## Troubleshooting

### Existing Wazuh Installation Detected

The installer now refuses to automatically purge an existing Wazuh installation. This protects existing alerts, agent data, configuration, and credentials. Back up the host and use the documented uninstall procedure only when you intentionally want to remove the existing deployment before reinstalling.

### Wazuh Installation Failed

If Wazuh fails with exit code 1, check the detailed logs:

```bash
sudo tail -n 60 /var/log/wazuh-install.log
sudo tail -n 30 /var/log/install-siem.log
```

#### Common fixes

1. If you see `403 Forbidden` from `packages.wazuh.com`, the installer now continues anyway and attempts the direct download. Re-run:
   ```bash
   sudo env WAZUH_INSTALLER_SHA512='<128-character trusted SHA-512 digest>' ./install-siem.sh --yes
   ```
   If it still fails, your environment may be blocking Wazuh's servers. Try from a different network or proxy.

2. Install missing dependencies:
```bash
sudo apt-get update && sudo apt-get install -y apt-transport-https ca-certificates curl gnupg
```

3. Ensure Java is installed and configured:
```bash
sudo apt-get install -y openjdk-17-jre
```

4. On Parrot Security and other Debian-based distros (not Ubuntu), the installer automatically configures the Wazuh repository. If that fails, the script continues and attempts the direct installer download.

5. If a previous Wazuh install partially exists, the installer automatically retries with `--overwrite`.

## Dashboard Overview

The dashboard shows real-time status for all installed components. After installation, click **🔄 Refresh Now** or wait for the 5-second auto-refresh. Each component tab also includes its own endpoint health check.

## Project Structure

```
SIEMTOOL/
├── install-siem.sh              # Main installer script
├── start-dashboard.sh           # Dashboard launcher
├── requirements.txt             # Python dependencies (Flask, psutil)
├── README.md
├── LICENSE
├── .gitignore
├── dashboard/
│   ├── app.py                   # Flask backend with all monitoring APIs
│   ├── templates/
│   │   └── dashboard.html       # Tabbed monitoring UI
│   ├── static/
│   │   └── style.css            # Dark theme + tables + tabs
│   └── siem-dashboard.service   # systemd unit for auto-start
├── tests/
│   └── __init__.py              # Test suite
├── logs/
├── config/
└── docs/
    └── architecture.md
```

## File Locations

| Path | Purpose |
|------|---------|
| `/etc/siem-installer/` | Installer state and credentials |
| `/opt/case-management/` | TheHive + Cortex Docker data |
| `/var/log/suricata/eve.json` | Suricata events (forwarded to Wazuh) |
| `/var/log/suricata/fast.log` | Suricata alerts |
| `/var/ossec/` | Wazuh data and config |
| `/etc/wazuh-indexer/` | Wazuh Indexer config |
| `/etc/wazuh-dashboard/` | Wazuh Dashboard config |
| `/etc/suricata/suricata.yaml` | Suricata configuration |

## Logs

- Installer log: `/var/log/install-siem.log`
- Component state: `/etc/siem-installer/installed_components`

## Note

Real-world SIEM value comes from ongoing rule tuning, not the install. Budget time to trim noisy rules and validate alerts in the first few weeks.
