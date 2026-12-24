import unittest
from datetime import datetime, timezone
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


class AdminEmailTests(unittest.TestCase):
    def setUp(self):
        self.config = scanner.read_json(scanner.BASE / "config.sample.json")
        self.config["smtp"]["username"] = ""
        self.server = {
            "host": "localhost", "allowed_ports": [], "required_ports": [443],
            "recipients": ["ops@example.com"],
        }

    @patch("scanner.datetime")
    def test_scan_time_in_utc(self, clock):
        clock.now.return_value = datetime(2026, 12, 24, 9, 5, 3, tzinfo=timezone.utc)
        message = scanner.build_message("sender@example.com", self.server, "Scan failed", "timeout")
        clock.now.assert_called_once_with(timezone.utc)
        for subtype in ("plain", "html"):
            self.assertIn("2026-12-24 09:05:03 UTC", message.get_body((subtype,)).get_content())

    def test_invalid_admin_email(self):
        self.config["admin_email"] = "invalid"
        with self.assertRaisesRegex(ValueError, "admin_email"):
            scanner.validate(self.config, [self.server])

    @patch("scanner.ssl.create_default_context")
    @patch("scanner.smtplib.SMTP_SSL")
    @patch("scanner.scan", side_effect=[{443, 22}, set(), OSError("failed"), {443}])
    def test_admin_copied_only_on_alerts(self, scan, smtp, context):
        send = smtp.return_value.send_message
        send.return_value = {}
        with patch("scanner.read_json", side_effect=[self.config, {"servers": [self.server]}] * 4):
            self.assertEqual([scanner.main() for _ in range(4)], [1, 1, 2, 0])
        self.assertEqual(send.call_count, 3)
        for call in send.call_args_list:
            message = call.args[0]
            self.assertEqual(message["To"], "ops@example.com")
            self.assertEqual(message["Bcc"], self.config["admin_email"])

    @patch("scanner.ssl.create_default_context")
    @patch("scanner.smtplib.SMTP_SSL")
    def test_no_copy_if_admin_already_listed_or_unconfigured(self, smtp, context):
        send = smtp.return_value.send_message
        send.return_value = {}
        self.config["admin_email"] = "OPS@example.com"
        for _ in range(2):
            scanner.validate(self.config, [self.server])
            scanner.send(self.config, self.server, "Scan failed", "timeout")
            self.assertNotIn("Bcc", send.call_args.args[0])
            self.config.pop("admin_email", None)


class CliTests(unittest.TestCase):
    @patch("scanner.main", return_value=0)
    def test_default_paths(self, run):
        self.assertEqual(scanner.cli([]), 0)
        run.assert_called_once_with(False, scanner.BASE / "config.json", scanner.BASE / "scan.json",
                                    "full")

    @patch("scanner.send")
    @patch("scanner.scan", return_value=set())
    def test_custom_paths_and_dry_run(self, scan, send):
        config = scanner.BASE / "config.sample.json"
        servers = scanner.BASE / "scan.sample.json"
        result = scanner.cli(["--config", str(config), "--scan", str(servers), "--dry-run"])
        self.assertEqual(result, 1)
        scan.assert_called_once_with("127.0.0.1", scanner.read_json(config)["scan_timeout_seconds"], None)
        send.assert_not_called()

    @patch("scanner.main", return_value=2)
    def test_each_mode_runs_once_on_failure(self, run):
        for mode in ("quick", "full"):
            run.reset_mock()
            self.assertEqual(scanner.cli(["--mode", mode]), 2)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[-1], mode)


class QuickScanTests(unittest.TestCase):
    @patch("scanner.send")
    @patch("scanner.socket.getaddrinfo", return_value=[(None, None, None, None, ("127.0.0.1", 0))])
    @patch("scanner.subprocess.run")
    def test_required_only(self, run, resolve, send):
        config = scanner.read_json(scanner.BASE / "config.sample.json")
        servers = [
            {"host": "localhost", "allowed_ports": [80], "recipients": ["ops@example.com"]},
            {"host": "127.0.0.1", "allowed_ports": [80], "required_ports": [443, 22, 443],
             "recipients": ["ops@example.com"]},
        ]
        run.return_value.returncode = 0
        run.return_value.stdout = b"""<nmaprun><host><ports>
          <port portid="22"><state state="open"/></port>
          <extraports state="closed" count="1"/>
          </ports></host><runstats><finished exit="success"/></runstats></nmaprun>"""
        with patch("scanner.read_json", side_effect=[config, {"servers": servers}]):
            self.assertEqual(scanner.cli(["--mode", "quick"]), 1)
        run.assert_called_once()
        self.assertIn("-p22,443", run.call_args.args[0])
        send.assert_called_once()
        self.assertEqual(send.call_args.args[-1], "443")
        with self.assertRaises(ValueError):
            scanner.open_ports(run.return_value.stdout)
        with self.assertRaises(ValueError):
            scanner.open_ports(run.return_value.stdout, {22, 443, 80})
        with self.assertRaises(ValueError):
            scanner.open_ports(run.return_value.stdout, {80, 443})
