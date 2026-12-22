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


if __name__ == "__main__":
    unittest.main()
