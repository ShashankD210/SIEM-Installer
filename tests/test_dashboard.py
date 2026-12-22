"""Unit tests for SIEM dashboard status helpers."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dashboard import app as dashboard


def command_result(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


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
        output = "thehive|Up 2 minutes|127.0.0.1:9000->9000/tcp\n"
        with patch.object(
            dashboard,
            "_docker_run",
            side_effect=[command_result(), command_result(stdout=output)],
        ):
            status = dashboard.get_docker_status()

        self.assertTrue(status["installed"])
        self.assertTrue(status["running"])
        self.assertEqual(status["containers"][0]["name"], "thehive")
        self.assertEqual(status["containers"][0]["status"], "Up 2 minutes")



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
