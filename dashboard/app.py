#!/usr/bin/env python3
"""
SIEM Dashboard - Unified monitoring for Wazuh, Suricata, TheHive, and Cortex
"""

import os
import json
import re
import subprocess
import psutil
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, jsonify

app = Flask(__name__)

STATE_DIR = "/etc/siem-installer"
CASE_MGMT_DIR = "/opt/case-management"
LOG_FILE = "/var/log/install-siem.log"


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


def _installed_components():
    installed_file = Path(STATE_DIR) / "installed_components"
    if installed_file.exists():
        try:
            return [line.strip() for line in installed_file.read_text().splitlines() if line.strip()]
        except Exception:
            return []
    return []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _run(cmd, **kwargs):
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5, **kwargs)
        return result
    except Exception:
        return None


def _is_service_active(name):
    r = _run(["systemctl", "is-active", "--quiet", name])
    if r is None:
        return False
    if r.returncode == 0:
        return True
    if "permission denied" in (r.stderr or "").lower():
        return "unknown"
    return False


def _docker_run(args):
    # Docker inventory is refreshed by a separate, sandboxed root oneshot
    # service. The dashboard reads only its group-readable status snapshot.
    if args == ["ps", "-a", "--format", "{{.Names}}|{{.Status}}|{{.Ports}}"]:
        return _run(["cat", "/run/siem-dashboard/docker-status"])
    return _run(["docker"] + args)


def _tail_lines(path, lines):
    """Read a bounded tail from disk without scanning the complete log file."""
    try:
        limit = min(1000, max(0, int(lines)))
        if limit == 0:
            return []
        with Path(path).open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            position = stream.tell()
            data = b""
            newline_count = 0
            max_bytes = 1024 * 1024
            while position > 0 and newline_count <= limit and len(data) < max_bytes:
                chunk_size = min(8192, position, max_bytes - len(data))
                position -= chunk_size
                stream.seek(position)
                data = stream.read(chunk_size) + data
                newline_count = data.count(b"\\n")
            return data.decode("utf-8", errors="replace").splitlines()[-limit:]
    except (OSError, ValueError, TypeError):
        return []
def _read_file_safe(path, lines=100):
    return _tail_lines(path, lines)


# ---------------------------------------------------------------------------
# Wazuh monitoring
# ---------------------------------------------------------------------------
def _get_wazuh_api_base():
    if _is_service_active("wazuh-dashboard") is True:
        return "https://localhost:9200"
    if _is_service_active("wazuh-indexer") is True:
        return "https://localhost:9200"
    return None


def get_wazuh_summary():
    components = _installed_components()
    if "wazuh" not in components:
        return {"installed": False, "running": False, "url": "https://localhost:443", "details": {"services_healthy": False}}

    installed = True
    dashboard = _is_service_active("wazuh-dashboard")
    indexer = _is_service_active("wazuh-indexer")
    manager = _is_service_active("wazuh-manager")
    running = dashboard is True and indexer is True and manager is True

    agent_count = 0
    enabled_agents = 0
    active_agents = 0
    wazuh_agents_path = Path("/var/ossec/queue/agents")
    if wazuh_agents_path.exists():
        try:
            agents = [f for f in wazuh_agents_path.iterdir() if f.is_file()]
            agent_count = len(agents)
            enabled_agents = agent_count
        except Exception:
            pass

    api_base = _get_wazuh_api_base()
    credential_status = "operator-only; dashboard does not read credential archives"

    return {
        "installed": installed,
        "running": running,
        "url": "https://localhost:443",
        "details": {
            "services_healthy": running,
            "dashboard_url": "https://localhost:443",
            "indexer_api_url": "https://localhost:9200",
            "dashboard": dashboard,
            "indexer": indexer,
            "manager": manager,
            "agents_total": agent_count,
            "agents_enabled": enabled_agents,
            "agents_count_note": "Approximate filesystem count; verify authoritative totals and connectivity in the Wazuh API.",
            "api_base": api_base,
            "credentials": credential_status,
        },
    }


def _tail_json_lines(path, limit):
    """Read only the requested tail of a JSON-lines log without mixing sources."""
    records = []
    for line in _tail_lines(path, limit):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def get_wazuh_alerts(limit=50):
    """Return Wazuh alerts only; Suricata events have their own endpoint."""
    path = Path("/var/ossec/logs/alerts/alerts.json")
    alerts = []
    for obj in _tail_json_lines(path, limit):
        rule = obj.get("rule") or {}
        alerts.append({
            "source": "alerts.json",
            "timestamp": obj.get("timestamp", ""),
            "rule": rule.get("id") or obj.get("rule_id"),
            "level": rule.get("level"),
            "description": rule.get("description") or rule.get("mail", {}).get("subject") or obj.get("decoder", {}).get("name"),
            "src_ip": obj.get("srcip"),
            "dst_ip": obj.get("dstip"),
        })
    return alerts[-limit:]


def get_suricata_alerts(limit=50):
    """Return Suricata EVE alert events only, not every EVE event type."""
    path = Path("/var/log/suricata/eve.json")
    alerts = []
    for obj in _tail_json_lines(path, limit * 5):
        if obj.get("event_type") != "alert":
            continue
        alert = obj.get("alert") or {}
        alerts.append({
            "source": "eve.json",
            "timestamp": obj.get("timestamp", ""),
            "rule": alert.get("signature_id"),
            "level": alert.get("severity", obj.get("severity")),
            "description": alert.get("signature", "Suricata alert"),
            "src_ip": obj.get("src_ip"),
            "dst_ip": obj.get("dest_ip") or obj.get("dst_ip"),
        })
    return alerts[-limit:]


# ---------------------------------------------------------------------------
# Suricata monitoring
# ---------------------------------------------------------------------------
def get_suricata_stats():
    stats_path = Path("/var/log/suricata/stats.log")
    if not stats_path.exists():
        return None
    try:
        lines = _tail_lines(stats_path, 200)
        for line in reversed(lines[-200:]):
            if line.startswith("|-") or not line.strip():
                continue
            if line.startswith("|") and "decoder" in line.lower():
                parts = [p.strip() for p in line.strip().strip("|").split("|")]
                return {
                    "decoder_events": parts[1] if len(parts) > 1 else "",
                    "decoder_packets": parts[2] if len(parts) > 2 else "",
                    "source": "stats.log",
                }
    except Exception:
        pass
    return None


def get_suricata_stats_json():
    stats = {"uptime": None, "capture": {}}
    stats_path = Path("/var/log/suricata/stats.log")
    if not stats_path.exists():
        return stats
    try:
        text = "\n".join(_tail_lines(stats_path, 200))
        for key in ["uptime", "pcap_cnt", "pkts", "drop", "overrun", "errors"]:
            m = re.search(rf"{re.escape(key)}\s*[:=]\s*(\S+)", text, re.IGNORECASE)
            if m:
                stats["capture"][key] = m.group(1)
                if key == "uptime" and not stats["uptime"]:
                    stats["uptime"] = m.group(1)
    except Exception:
        pass
    return stats


# ---------------------------------------------------------------------------
# Docker / Case management / TheHive / Cortex
# ---------------------------------------------------------------------------
def get_docker_status():
    version = _docker_run(["--version"])
    if version is None or version.returncode != 0:
        return {"installed": False, "running": False, "containers": []}

    result = _docker_run(["ps", "-a", "--format", "{{.Names}}|{{.Status}}|{{.Ports}}"])
    if result is None or result.returncode != 0:
        return {"installed": True, "running": False, "containers": []}
    if result.stdout.strip() == "__DOCKER_DAEMON_UNAVAILABLE__":
        return {"installed": True, "running": False, "containers": []}

    containers = []
    for line in result.stdout.strip().splitlines():
        if not line.strip():
            continue
        name, status, ports = (line + "||").split("|", 2)
        status = status.strip()
        lowered = status.lower()
        is_running = lowered.startswith("up ")
        health = "unhealthy" if "(unhealthy)" in lowered else (
            "healthy" if "(healthy)" in lowered else (
                "starting" if "(health: starting)" in lowered else (
                    "not-configured" if is_running else "not-running"
                )
            )
        )
        containers.append({
            "name": name.strip(),
            "status": status,
            "running": is_running,
            "health": health,
            "ports": ports.strip(),
        })

    return {"installed": True, "running": True, "containers": containers}


def get_thehive_status():
    docker = get_docker_status()
    if not docker.get("installed"):
        return {"installed": False, "running": False, "url": "http://localhost:9000", "port": "9000"}
    container = next((c for c in docker.get("containers", []) if c["name"] == "thehive"), None)
    if container:
        return {"installed": True, "running": container["running"], "health": container["health"], "url": "http://localhost:9000", "port": "9000", "status": container["status"]}
    return {"installed": True, "running": False, "url": "http://localhost:9000", "port": "9000", "status": "not running"}


def get_cortex_status():
    docker = get_docker_status()
    if not docker.get("installed"):
        return {"installed": False, "running": False, "url": "http://localhost:9001", "port": "9001"}
    container = next((c for c in docker.get("containers", []) if c["name"] == "cortex"), None)
    if container:
        return {"installed": True, "running": container["running"], "health": container["health"], "url": "http://localhost:9001", "port": "9001", "status": container["status"]}
    return {"installed": True, "running": False, "url": "http://localhost:9001", "port": "9001", "status": "not running"}


# ---------------------------------------------------------------------------
# Component status (generic)
# ---------------------------------------------------------------------------
def get_component_status():
    status = {
        "wazuh": {"installed": False, "running": False, "url": "https://localhost:443"},
        "suricata": {"installed": False, "running": False, "url": None},
        "thehive": {"installed": False, "running": False, "url": "http://localhost:9000"},
        "cortex": {"installed": False, "running": False, "url": "http://localhost:9001"},
        "docker": {"installed": False, "running": False, "containers": []},
    }

    components = _installed_components()
    docker = get_docker_status()
    status["docker"] = {
        "installed": docker.get("installed", False),
        "running": docker.get("running", False),
        "containers": docker.get("containers", []),
    }

    if "wazuh" in components:
        status["wazuh"]["installed"] = True
        wazuh_summary = get_wazuh_summary()
        status["wazuh"]["running"] = wazuh_summary.get("running", False)

    if "suricata" in components:
        status["suricata"]["installed"] = True
        status["suricata"]["running"] = _is_service_active("suricata") is True

    if "case-mgmt" in components:
        status["thehive"]["installed"] = True
        status["cortex"]["installed"] = True
        containers = docker.get("containers", [])
        thehive = next((c for c in containers if c["name"] == "thehive"), None)
        cortex = next((c for c in containers if c["name"] == "cortex"), None)
        status["thehive"]["running"] = bool(thehive and thehive.get("running"))
        status["cortex"]["running"] = bool(cortex and cortex.get("running"))
        status["thehive"]["health"] = thehive.get("health") if thehive else "not-running"
        status["cortex"]["health"] = cortex.get("health") if cortex else "not-running"

    return status


# ---------------------------------------------------------------------------
# System metrics
# ---------------------------------------------------------------------------
def get_system_metrics():
    cpu_percent = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    net = psutil.net_io_counters()

    return {
        "cpu": cpu_percent,
        "memory": {"total": mem.total, "used": mem.used, "percent": mem.percent},
        "disk": {"total": disk.total, "used": disk.used, "free": disk.free, "percent": disk.percent},
        "network": {"bytes_sent": net.bytes_sent, "bytes_recv": net.bytes_recv},
    }


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------
def get_recent_logs(lines=100):
    log_path = Path(LOG_FILE)
    if log_path.exists():
        return _read_file_safe(log_path, lines)
    return ["Log file not found at " + LOG_FILE]


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
def get_health():
    components = _installed_components()
    health = {
        "status": "ok",
        "components": {},
        "endpoints": {
            "/": "ok",
            "/api/status": "ok",
            "/api/metrics": "ok",
            "/api/logs": "ok",
            "/api/wazuh/status": "ok",
            "/api/wazuh/alerts": "ok",
            "/api/suricata/stats": "ok",
            "/api/suricata/alerts": "ok",
            "/api/docker/status": "ok",
            "/api/thehive/status": "ok",
            "/api/cortex/status": "ok",
            "/api/logs/suricata": "ok",
            "/api/logs/wazuh": "ok",
            "/api/events/security": "ok",
        },
        "errors": [],
    }

    component_status = {}
    try:
        component_status = get_component_status()
    except Exception as e:
        health["endpoints"]["/api/status"] = "error"
        health["errors"].append(f"/api/status: {e}")

    try:
        get_system_metrics()
    except Exception as e:
        health["endpoints"]["/api/metrics"] = "error"
        health["errors"].append(f"/api/metrics: {e}")

    try:
        get_wazuh_summary()
    except Exception as e:
        health["endpoints"]["/api/wazuh/status"] = "error"
        health["errors"].append(f"/api/wazuh/status: {e}")

    try:
        get_wazuh_alerts()
    except Exception as e:
        health["endpoints"]["/api/wazuh/alerts"] = "error"
        health["errors"].append(f"/api/wazuh/alerts: {e}")

    try:
        get_suricata_stats_json()
    except Exception as e:
        health["endpoints"]["/api/suricata/stats"] = "error"
        health["errors"].append(f"/api/suricata/stats: {e}")

    try:
        get_suricata_alerts()
    except Exception as e:
        health["endpoints"]["/api/suricata/alerts"] = "error"
        health["errors"].append(f"/api/suricata/alerts: {e}")

    try:
        get_docker_status()
    except Exception as e:
        health["endpoints"]["/api/docker/status"] = "error"
        health["errors"].append(f"/api/docker/status: {e}")

    try:
        get_thehive_status()
    except Exception as e:
        health["endpoints"]["/api/thehive/status"] = "error"
        health["errors"].append(f"/api/thehive/status: {e}")

    try:
        get_cortex_status()
    except Exception as e:
        health["endpoints"]["/api/cortex/status"] = "error"
        health["errors"].append(f"/api/cortex/status: {e}")

    try:
        get_recent_logs()
    except Exception as e:
        health["endpoints"]["/api/logs"] = "error"
        health["errors"].append(f"/api/logs: {e}")

    try:
        _read_file_safe(Path("/var/log/suricata/fast.log"))
    except Exception as e:
        health["endpoints"]["/api/logs/suricata"] = "error"
        health["errors"].append(f"/api/logs/suricata: {e}")

    try:
        _read_file_safe(Path("/var/ossec/logs/ossec.log"))
    except Exception as e:
        health["endpoints"]["/api/logs/wazuh"] = "error"
        health["errors"].append(f"/api/logs/wazuh: {e}")

    try:
        get_wazuh_alerts(200)
        get_suricata_alerts(200)
    except Exception as e:
        health["endpoints"]["/api/events/security"] = "error"
        health["errors"].append(f"/api/events/security: {e}")

    if health["errors"]:
        health["status"] = "degraded"

    component_checks = {
        "wazuh": ("/api/wazuh/status", "wazuh" in components),
        "suricata": ("/api/suricata/stats", "suricata" in components),
        "thehive": ("/api/thehive/status", "case-mgmt" in components),
        "cortex": ("/api/cortex/status", "case-mgmt" in components),
        "docker": ("/api/docker/status", bool(component_status.get("docker", {}).get("installed"))),
    }
    for name, (check, installed) in component_checks.items():
        running = bool(component_status.get(name, {}).get("running")) if installed else False
        state = "not_installed" if not installed else ("running" if running else "stopped")
        health["components"][name] = {
            "installed": installed,
            "running": running if installed else None,
            "state": state,
            "check": check,
        }
        if installed and not running:
            health["status"] = "degraded"
            health["errors"].append(f"{name} is installed but not running")

    # A running container can still have a failed application healthcheck.
    for container in component_status.get("docker", {}).get("containers", []):
        if container.get("health") == "unhealthy":
            health["status"] = "degraded"
            health["errors"].append(f"Docker container {container.get('name', 'unknown')} is unhealthy")
    return health


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------
@app.route("/api/status")
def api_status():
    return jsonify(get_component_status())


@app.route("/api/metrics")
def api_metrics():
    return jsonify(get_system_metrics())


@app.route("/api/logs")
def api_logs():
    return jsonify(get_recent_logs())


@app.route("/api/wazuh/status")
def api_wazuh_status():
    return jsonify(get_wazuh_summary())


@app.route("/api/wazuh/alerts")
def api_wazuh_alerts():
    limit = 50
    return jsonify(get_wazuh_alerts(limit))


@app.route("/api/suricata/stats")
def api_suricata_stats():
    return jsonify(get_suricata_stats_json())


@app.route("/api/suricata/alerts")
def api_suricata_alerts():
    limit = 50
    return jsonify(get_suricata_alerts(limit))


@app.route("/api/docker/status")
def api_docker_status():
    return jsonify(get_docker_status())


@app.route("/api/thehive/status")
def api_thehive_status():
    return jsonify(get_thehive_status())


@app.route("/api/cortex/status")
def api_cortex_status():
    return jsonify(get_cortex_status())


@app.route("/api/logs/suricata")
def api_logs_suricata():
    paths = [Path("/var/log/suricata/fast.log"), Path("/var/log/suricata/eve.json")]
    for p in paths:
        if p.exists():
            return jsonify(_read_file_safe(p, 200))
    return jsonify(["Suricata logs not found."])


@app.route("/api/logs/wazuh")
def api_logs_wazuh():
    candidate = Path("/var/ossec/logs/ossec.log")
    if candidate.exists():
        return jsonify(_read_file_safe(candidate, 200))
    return jsonify(["Wazuh logs not found."])


@app.route("/api/events/security")
def api_security_events():
    return jsonify({
        "wazuh_alerts": len(get_wazuh_alerts(200)),
        "suricata_alerts": len(get_suricata_alerts(200)),
    })


@app.route("/api/health")
def api_health():
    response = jsonify(get_health())
    response.headers["Cache-Control"] = "no-store"
    return response


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cache-Control", "no-store")
    if request_path_is_api(response):
        response.headers["Cache-Control"] = "no-store"
    return response


def request_path_is_api(response):
    # Keep API responses, including sensitive telemetry, out of shared caches.
    from flask import request
    return request.path.startswith("/api/")


def _dashboard_bind_host():
    """Only bind the unauthenticated telemetry dashboard to loopback."""
    host = _dashboard_bind_host().strip()
    if host not in {"127.0.0.1", "::1"}:
        raise SystemExit(
            "SIEM_DASHBOARD_HOST must be 127.0.0.1 or ::1. "
            "Use an authenticated HTTPS reverse proxy for remote access."
        )
    return host

if __name__ == "__main__":
    import sys

    port = 9800
    if len(sys.argv) > 1:
        try:
            port = int(sys.argv[1])
        except ValueError as exc:
            raise SystemExit("Port must be an integer between 1 and 65535.") from exc

    if not 1 <= port <= 65535:
        raise SystemExit("Port must be an integer between 1 and 65535.")

    # The dashboard exposes sensitive host and SIEM telemetry. Keep it local by
    # default; use a separately secured reverse proxy for remote access.
    host = os.environ.get("SIEM_DASHBOARD_HOST", "127.0.0.1")
    from waitress import serve
    serve(app, host=host, port=port, threads=8, channel_timeout=30, cleanup_interval=30)
