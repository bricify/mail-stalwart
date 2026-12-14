#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Local-only acceptance tests; never contacts a public URL or SMTP server."""

import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch, MagicMock

import mail_health_watch as watch


def step(state, healthy, timestamp, **overrides):
    options = dict(failures=3, recoveries=2, cooldown=300, retry_interval=60)
    options.update(overrides)
    return watch.tick(state, healthy, timestamp, **options)


class Handler(http.server.BaseHTTPRequestHandler):
    healthy = True
    requests = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/unexpected")
            self.end_headers()
            return
        body = b"<html>login</html>" if self.path.startswith("/html") else json.dumps({"status": 200 if self.healthy else 503}).encode()
        self.send_response(200 if self.healthy else 503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        self.requests.append((self.path, self.rfile.read(size)))
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/unexpected")
            self.end_headers()
            return
        self.send_response(204)
        self.end_headers()


class WatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        Handler.healthy = True
        Handler.requests = []

    def test_failure_threshold_recovery_and_reminder_cooldown(self):
        state = watch.initial_state()
        self.assertNotIn("event", step(state, False, 100))
        self.assertNotIn("event", step(state, False, 160))
        self.assertEqual(step(state, False, 220)["event"], "down")
        self.assertEqual(state["outageSince"], 100)
        self.assertNotIn("event", step(state, False, 280))
        self.assertEqual(step(state, False, 520)["event"], "down")
        self.assertNotIn("event", step(state, True, 580))
        recovery = step(state, True, 640)
        self.assertEqual(recovery["event"], "recovered")
        self.assertEqual(state["status"], "up")
        self.assertIsNone(state["outageSince"])
        self.assertNotIn("event", step(state, True, 700))

    def test_failed_notification_retries_and_recovery_keeps_incident(self):
        state = watch.initial_state()
        result = step(state, False, 100, failures=1, send=lambda _: False)
        self.assertEqual(result["notification"], "failed")
        self.assertEqual(state["pendingEvent"], "down")
        self.assertNotIn("notification", step(state, False, 130, send=lambda _: True))
        self.assertEqual(step(state, False, 160, send=lambda _: True)["notification"], "accepted")
        step(state, True, 220)
        self.assertEqual(step(state, True, 280, send=lambda _: False)["event"], "recovered")
        self.assertEqual(state["outageSince"], 100)
        seen = []
        step(state, True, 340, send=lambda payload: seen.append(payload) or True)
        self.assertEqual(seen[0]["outageSince"], 100)
        self.assertEqual(seen[0]["incidentId"], 100)
        self.assertIsNone(state["pendingEvent"])

    def test_dry_run_never_sends_and_leaves_pending_alert(self):
        state = watch.initial_state()
        seen = []
        result = step(state, False, 100, failures=1, dry_run=True, send=seen.append)
        self.assertEqual(result["notification"], "dry-run")
        self.assertEqual(seen, [])
        self.assertEqual(state["pendingEvent"], "down")
        self.assertEqual(state["lastNotification"], 0)

    def test_probe_and_webhook_using_real_local_server(self):
        endpoint = watch.parse_endpoint(self.base + "/healthz/live", test_loopback=True)
        self.assertTrue(watch.probe(endpoint, 2))
        self.assertFalse(watch.probe(watch.parse_endpoint(self.base + "/html", test_loopback=True), 2))
        self.assertFalse(watch.probe(watch.parse_endpoint(self.base + "/redirect", test_loopback=True), 2))
        Handler.healthy = False
        self.assertFalse(watch.probe(endpoint, 2))
        sink = watch.parse_endpoint(self.base + "/notify?token=PRIVATE", webhook=True, test_loopback=True)
        self.assertTrue(watch.notify(sink, {"event": "down"}, 2))
        self.assertEqual(json.loads(Handler.requests[0][1]), {"event": "down"})
        redirect = watch.parse_endpoint(self.base + "/redirect", webhook=True, test_loopback=True)
        self.assertFalse(watch.notify(redirect, {"event": "down"}, 2))
        self.assertEqual(len(Handler.requests), 2)

    def test_https_and_public_webhook_address_are_enforced(self):
        for url in ["http://example.com/", "http://127.0.0.1/", "ftp://example.com/", "https://user:secret@example.com/", "https://example.com/#secret", "https://example.com/通知?token=PRIVATE", "https://example.com:0/"]:
            with self.assertRaises(watch.WatchError):
                watch.parse_endpoint(url)
        with self.assertRaises(watch.WatchError):
            watch.parse_endpoint("http://example.com/", test_loopback=True)
        with self.assertRaises(watch.WatchError):
            watch.parse_endpoint("https://example.com:4444/", webhook=True)
        endpoint = watch.parse_endpoint("https://example.com/notify?token=PRIVATE", webhook=True)
        for address in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "192.0.2.1"]:
            with patch.object(watch.socket, "getaddrinfo", return_value=[(2, 1, 6, "", (address, 443))]):
                with self.assertRaises(watch.WatchError):
                    watch.resolve_endpoint(endpoint)
        with patch.object(watch.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            self.assertEqual(watch.resolve_endpoint(endpoint), "93.184.216.34")
        with patch.object(watch.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("10.0.0.1", 443))]):
            with self.assertRaises(watch.WatchError):
                watch.resolve_endpoint(endpoint)
        connection = watch.PinnedHTTPSConnection(endpoint, "93.184.216.34", 2)
        self.assertTrue(connection._context.check_hostname)
        self.assertEqual(connection._context.verify_mode, ssl.CERT_REQUIRED)

    def test_pinned_tls_preserves_original_certificate_hostname(self):
        endpoint = watch.parse_endpoint("https://example.com/", webhook=True)
        connection = watch.PinnedHTTPSConnection(endpoint, "93.184.216.34", 2)
        with patch.object(watch.socket, "create_connection") as create, patch.object(connection._context, "wrap_socket") as wrap:
            connection.connect()
            create.assert_called_once_with(("93.184.216.34", 443), 2)
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], "example.com")

    def test_smtp_starttls_verifies_hostname_and_never_sends_mail(self):
        client = MagicMock()
        client.__enter__.return_value = client
        client.ehlo.return_value = (250, b"STARTTLS")
        client.sock.getpeercert.return_value = {"notAfter": "Jan 20 00:00:00 2030 GMT"}
        with patch.object(watch.smtplib, "SMTP", return_value=client) as smtp, patch.object(watch.time, "time", return_value=1893456000):
            result = watch.smtp_probe("smtp.example.test", 25, "starttls", 2)
        self.assertTrue(result["healthy"])
        self.assertEqual(result["status"], "pass")
        smtp.assert_called_once_with("smtp.example.test", 25, timeout=2)
        context = client.starttls.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(client.ehlo.call_count, 2)
        client.login.assert_not_called()
        client.mail.assert_not_called()
        client.rcpt.assert_not_called()
        client.data.assert_not_called()

    def test_smtp_implicit_tls_and_certificate_warning(self):
        client = MagicMock()
        client.__enter__.return_value = client
        client.ehlo.return_value = (250, b"ok")
        client.sock.getpeercert.return_value = {"notAfter": "Jan 02 00:00:00 2030 GMT"}
        with patch.object(watch.smtplib, "SMTP_SSL", return_value=client) as smtp, patch.object(watch.time, "time", return_value=1893456000):
            result = watch.smtp_probe("smtp.example.test", 465, "implicit", 2)
        self.assertEqual(result["status"], "certificate_expiring")
        self.assertEqual(result["certificateDaysRemaining"], 1)
        self.assertTrue(smtp.call_args.kwargs["context"].check_hostname)
        client.starttls.assert_not_called()

    def test_smtp_tls_failure_does_not_echo_server_or_exception(self):
        with patch.object(watch.smtplib, "SMTP", side_effect=ssl.SSLError("private-host secret banner")):
            result = watch.smtp_probe("private-host", 25, "starttls", 2)
        self.assertEqual(result, {"healthy": False, "status": "smtp_tls_probe_failed"})
        self.assertNotIn("private-host", json.dumps(result))

    def test_atomic_state_reopen_corruption_and_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state = watch.initial_state()
            step(state, False, 100, failures=1, send=lambda _: False)
            watch.save_state(path, state)
            self.assertEqual(watch.load_state(path), state)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(path.parent.glob(".mail-watch-*")), [])
            with watch.state_lock(path):
                with self.assertRaises(watch.WatchError):
                    with watch.state_lock(path):
                        pass
            path.write_text("{bad", encoding="utf-8")
            with self.assertRaises(watch.WatchError):
                watch.load_state(path)
            path.unlink()
            other = Path(directory) / "private"
            other.write_text("secret", encoding="utf-8")
            path.symlink_to(other)
            with self.assertRaises(watch.WatchError):
                watch.load_state(path)
            self.assertEqual(other.read_text(), "secret")

    def test_main_persists_incident_without_leaking_sink_secret(self):
        Handler.healthy = False
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"MAIL_WATCH_WEBHOOK": self.base + "/notify?token=PRIVATE"}, clear=True), patch.object(watch.signal, "signal"):
            output = io.StringIO()
            path = Path(directory) / "state.json"
            with contextlib.redirect_stdout(output):
                code = watch.main(["--url", self.base + "/healthz/live", "--state", str(path), "--once", "--failures", "1", "--allow-test-http-loopback"])
            self.assertEqual(code, 0)
            self.assertEqual(len(Handler.requests), 1)
            self.assertNotIn("PRIVATE", output.getvalue())
            self.assertNotIn("PRIVATE", path.read_text())
            self.assertNotIn("127.0.0.1", output.getvalue())
            self.assertEqual(json.loads(output.getvalue())["notification"], "accepted")
            self.assertEqual(watch.load_state(path)["status"], "down")


if __name__ == "__main__":
    unittest.main()
