import unittest
from unittest.mock import patch

import scanner


class PortAlertTests(unittest.TestCase):
    def setUp(self):
        self.server = {
            "host": "localhost",
            "allowed_ports": [443, 80],
            "recipients": ["admin@example.com"],
        }

    def test_missing_ports_are_optional_by_default(self):
        self.assertIsNone(scanner.port_alert(self.server, set()))
        self.server["required_ports"] = []
        self.assertEqual(scanner.port_alert(self.server, {22}), ("Unexpected open TCP ports", "22"))

    def test_required_port_is_automatically_allowed(self):
        self.server["required_ports"] = [8443]
        self.assertIsNone(scanner.port_alert(self.server, {8443}))

    def test_missing_ports_are_sorted(self):
        self.server["required_ports"] = [443, 80]
        title, detail = scanner.port_alert(self.server, set())
        self.assertIn("not detected as open", title)
        self.assertEqual(detail, "80, 443")

    def test_reject_invalid_ports(self):
        for key in ("allowed_ports", "required_ports"):
            for value in ("443", [True], [0], [65536]):
                with self.subTest(key=key, value=value):
                    server = {**self.server, key: value}
                    with self.assertRaisesRegex(ValueError, key):
                        scanner.validate({}, [server])

    @patch("scanner.send")
    @patch("scanner.scan", return_value={80, 22})
    def test_single_email_for_both_issues(self, scan, send):
        self.server["required_ports"] = [443]
        config = scanner.read_json(scanner.BASE / "config.sample.json")
        with patch("scanner.read_json", side_effect=[config, {"servers": [self.server]}]):
            self.assertEqual(scanner.main(), 1)
        send.assert_called_once()
        detail = send.call_args.args[-1]
        self.assertIn("Unexpected open TCP ports: 22", detail)
        self.assertIn("not detected as open: 443", detail)


class CliTests(unittest.TestCase):
    @patch("scanner.main", return_value=0)
    def test_default_paths(self, run):
        self.assertEqual(scanner.cli([]), 0)
        run.assert_called_once_with(False, scanner.BASE / "config.json", scanner.BASE / "scan.json")

    @patch("scanner.send")
    @patch("scanner.scan", return_value=set())
    def test_custom_paths_and_dry_run(self, scan, send):
        config = scanner.BASE / "config.sample.json"
        servers = scanner.BASE / "scan.sample.json"
        result = scanner.cli(["--config", str(config), "--scan", str(servers), "--dry-run"])
        self.assertEqual(result, 1)
        scan.assert_called_once_with("127.0.0.1", scanner.read_json(config)["scan_timeout_seconds"])
        send.assert_not_called()
