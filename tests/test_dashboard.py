"""Unit tests for SIEM dashboard status helpers."""

import unittest
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dashboard import app as dashboard


def command_result(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


class LogTailTests(unittest.TestCase):
    def test_tail_lines_returns_only_requested_trailing_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.log"
            path.write_text("one\ntwo\nthree\n", encoding="utf-8")
            self.assertEqual(dashboard._tail_lines(path, 2), ["two", "three"])

    def test_tail_helpers_do_not_use_read_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.json"
            path.write_text('{"event":1}\n{"event":2}\n', encoding="utf-8")
            with patch.object(Path, "read_text", side_effect=AssertionError("unbounded read")):
                self.assertEqual(dashboard._read_file_safe(path, 1), ['{"event":2}'])
                self.assertEqual(dashboard._tail_json_lines(path, 1), [{"event": 2}])

    def test_non_positive_tail_limit_returns_empty(self):
        self.assertEqual(dashboard._tail_lines("/does/not/matter", 0), [])


class DashboardSecurityTests(unittest.TestCase):
    def test_dashboard_bind_host_rejects_public_interfaces(self):
        with patch.dict(os.environ, {"SIEM_DASHBOARD_HOST": "0.0.0.0"}):
            with self.assertRaises(SystemExit):
                dashboard._dashboard_bind_host()

    def test_dashboard_bind_host_accepts_loopback_only(self):
        with patch.dict(os.environ, {"SIEM_DASHBOARD_HOST": "::1"}):
            self.assertEqual(dashboard._dashboard_bind_host(), "::1")

    def test_dashboard_security_headers_are_present(self):
        with dashboard.app.test_client() as client:
            response = client.get("/")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")


class ComponentNavigationTests(unittest.TestCase):
    def test_default_wazuh_component_url_uses_dashboard_port(self):
        with patch.object(dashboard, "_installed_components", return_value=[]):
            with patch.object(dashboard, "get_docker_status", return_value={"installed": False, "running": False, "containers": []}):
                status = dashboard.get_component_status()
        self.assertEqual(status["wazuh"]["url"], "https://localhost:443")


class WazuhHealthTests(unittest.TestCase):
    def test_indexer_stopped_means_wazuh_not_healthy(self):
        with patch.object(dashboard, "_installed_components", return_value=["wazuh"]), \
             patch.object(dashboard, "_is_service_active", side_effect=[True, False, True]), \
             patch.object(dashboard, "_get_wazuh_api_base", return_value=None):
            summary = dashboard.get_wazuh_summary()
        self.assertFalse(summary["running"])
        self.assertFalse(summary["details"]["services_healthy"])
        self.assertTrue(summary["details"]["dashboard"])
        self.assertFalse(summary["details"]["indexer"])
        self.assertTrue(summary["details"]["manager"])

    def test_all_wazuh_core_services_must_be_active(self):
        with patch.object(dashboard, "_installed_components", return_value=["wazuh"]), \
             patch.object(dashboard, "_is_service_active", return_value=True), \
             patch.object(dashboard, "_get_wazuh_api_base", return_value="https://localhost:9200"):
            summary = dashboard.get_wazuh_summary()
        self.assertTrue(summary["running"])
        self.assertTrue(summary["details"]["services_healthy"])
        self.assertEqual(summary["url"], "https://localhost:443")
        self.assertEqual(summary["details"]["indexer_api_url"], "https://localhost:9200")


class DockerStatusTests(unittest.TestCase):
    def test_reports_docker_missing(self):
        with patch.object(dashboard, "_docker_run", return_value=None):
            self.assertEqual(
                dashboard.get_docker_status(),
                {"installed": False, "running": False, "containers": []},
            )

    def test_reports_daemon_stopped_when_docker_cli_exists(self):
        with patch.object(
            dashboard,
            "_docker_run",
            side_effect=[command_result(), command_result(returncode=1)],
        ):
            self.assertEqual(
                dashboard.get_docker_status(),
                {"installed": True, "running": False, "containers": []},
            )

    def test_parses_running_containers(self):
        output = "thehive|Up 2 minutes (healthy)|127.0.0.1:9000->9000/tcp\n"
        with patch.object(
            dashboard,
            "_docker_run",
            side_effect=[command_result(), command_result(stdout=output)],
        ):
            status = dashboard.get_docker_status()

        self.assertTrue(status["installed"])
        self.assertTrue(status["running"])
        self.assertEqual(status["containers"][0]["name"], "thehive")
        self.assertTrue(status["containers"][0]["running"])
        self.assertEqual(status["containers"][0]["health"], "healthy")

    def test_reports_unhealthy_container_separately_from_running(self):
        output = "thehive|Up 2 minutes (unhealthy)|127.0.0.1:9000->9000/tcp\n"
        with patch.object(
            dashboard,
            "_docker_run",
            side_effect=[command_result(), command_result(stdout=output)],
        ):
            status = dashboard.get_docker_status()
        self.assertTrue(status["running"])
        self.assertTrue(status["containers"][0]["running"])
        self.assertEqual(status["containers"][0]["health"], "unhealthy")

    def test_reports_stopped_container_from_all_containers_inventory(self):
        output = "cortex|Exited (1) 2 minutes ago||\n"
        with patch.object(
            dashboard,
            "_docker_run",
            side_effect=[command_result(), command_result(stdout=output)],
        ):
            status = dashboard.get_docker_status()
        self.assertTrue(status["running"])
        self.assertFalse(status["containers"][0]["running"])
        self.assertEqual(status["containers"][0]["health"], "not-running")


class DashboardHealthTests(unittest.TestCase):
    def test_docker_detection_does_not_depend_on_case_management_marker(self):
        docker = {"installed": True, "running": True, "containers": []}
        with patch.object(dashboard, "_installed_components", return_value=["wazuh"]), \
             patch.object(dashboard, "get_docker_status", return_value=docker), \
             patch.object(dashboard, "get_wazuh_summary", return_value={"running": True}):
            status = dashboard.get_component_status()
        self.assertTrue(status["docker"]["installed"])
        self.assertTrue(status["docker"]["running"])

    def test_unhealthy_container_degrades_health(self):
        component_status = {
            "wazuh": {"installed": False, "running": False},
            "suricata": {"installed": False, "running": False},
            "thehive": {"installed": True, "running": True, "health": "unhealthy"},
            "cortex": {"installed": True, "running": True, "health": "healthy"},
            "docker": {"installed": True, "running": True, "containers": [
                {"name": "thehive", "running": True, "health": "unhealthy"}
            ]},
        }
        with patch.object(dashboard, "_installed_components", return_value=["case-mgmt"]), \
             patch.object(dashboard, "get_component_status", return_value=component_status), \
             patch.object(dashboard, "get_system_metrics", return_value={}), \
             patch.object(dashboard, "get_wazuh_summary", return_value={}), \
             patch.object(dashboard, "get_wazuh_alerts", return_value=[]), \
             patch.object(dashboard, "get_suricata_stats_json", return_value={}), \
             patch.object(dashboard, "get_suricata_alerts", return_value=[]), \
             patch.object(dashboard, "get_docker_status", return_value={}), \
             patch.object(dashboard, "get_thehive_status", return_value={}), \
             patch.object(dashboard, "get_cortex_status", return_value={}), \
             patch.object(dashboard, "get_recent_logs", return_value=[]), \
             patch.object(dashboard, "_read_file_safe", return_value=[]):
            health = dashboard.get_health()
        self.assertEqual(health["status"], "degraded")
        self.assertIn("Docker container thehive is unhealthy", health["errors"])



class AlertSourceTests(unittest.TestCase):
    def test_wazuh_alerts_do_not_mix_suricata_events(self):
        records = [
            {
                "timestamp": "2026-12-22T10:00:00Z",
                "rule": {"id": "5710", "level": 5, "description": "SSH authentication failed"},
                "srcip": "192.0.2.10",
            }
        ]
        with patch.object(dashboard, "_tail_json_lines", return_value=records):
            alerts = dashboard.get_wazuh_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source"], "alerts.json")
        self.assertEqual(alerts[0]["rule"], "5710")

    def test_suricata_alerts_filter_non_alert_events(self):
        records = [
            {"event_type": "flow", "timestamp": "2026-12-22T10:00:00Z"},
            {
                "event_type": "alert",
                "timestamp": "2026-12-22T10:00:01Z",
                "src_ip": "198.51.100.2",
                "dest_ip": "203.0.113.8",
                "alert": {"signature_id": 900001, "severity": 2, "signature": "Test signature"},
            },
        ]
        with patch.object(dashboard, "_tail_json_lines", return_value=records):
            alerts = dashboard.get_suricata_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source"], "eve.json")
        self.assertEqual(alerts[0]["description"], "Test signature")
        self.assertEqual(alerts[0]["dst_ip"], "203.0.113.8")

if __name__ == "__main__":
    unittest.main()
