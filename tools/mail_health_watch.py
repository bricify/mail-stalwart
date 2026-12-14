#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent Bricify Mail health probe; no mailbox or administrator credentials."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import http.client
import ipaddress
import json
import os
import signal
import socket
import smtplib
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY = 64 * 1024


class WatchError(Exception):
    """Messages are deliberately fixed strings, without URLs or response bodies."""


@dataclass(frozen=True)
class Endpoint:
    scheme: str
    host: str
    port: int
    path: str
    webhook: bool = False
    test_loopback: bool = False


def parse_endpoint(value: str, *, webhook: bool = False, test_loopback: bool = False) -> Endpoint:
    try:
        url = urlsplit(value)
        port = url.port
        host = url.hostname
    except ValueError:
        raise WatchError("invalid_endpoint") from None
    if not host or url.username is not None or url.password is not None or url.fragment:
        raise WatchError("invalid_endpoint")
    # Require an already URL-encoded ASCII endpoint. This also prevents a
    # transport encoding exception from echoing a secret-bearing URL.
    if any(ord(c) < 33 or ord(c) >= 127 for c in value) or port == 0:
        raise WatchError("invalid_endpoint")
    if url.scheme != "https":
        try:
            loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if not (url.scheme == "http" and test_loopback and loopback):
            raise WatchError("https_required")
    if webhook and url.scheme == "https" and port not in (None, 443):
        raise WatchError("webhook_requires_standard_https_port")
    return Endpoint(url.scheme, host, port or (443 if url.scheme == "https" else 80),
                    (url.path or "/") + ("?" + url.query if url.query else ""), webhook, test_loopback)


def resolve_endpoint(endpoint: Endpoint) -> str:
    try:
        results = socket.getaddrinfo(endpoint.host, endpoint.port, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(result[4][0] for result in results))
    except (OSError, ValueError):
        raise WatchError("endpoint_resolution_failed") from None
    if not addresses:
        raise WatchError("endpoint_resolution_failed")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if endpoint.scheme == "http" and not ip.is_loopback:
            raise WatchError("test_http_requires_loopback")
        if endpoint.webhook and endpoint.scheme == "https" and not ip.is_global:
            raise WatchError("webhook_requires_public_address")
    return addresses[0]


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, endpoint: Endpoint, address: str, timeout: float):
        # The default context validates the certificate against the original
        # hostname, while the socket uses the address that passed validation.
        super().__init__(endpoint.host, endpoint.port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def request(endpoint: Endpoint, method: str, timeout: float, payload: bytes | None = None) -> tuple[int, bytes]:
    address = resolve_endpoint(endpoint)
    connection = (PinnedHTTPSConnection(endpoint, address, timeout) if endpoint.scheme == "https"
                  else http.client.HTTPConnection(address, endpoint.port, timeout=timeout))
    headers = {"Accept": "application/json", "User-Agent": "Bricify-Mail-Health/1"}
    # HTTPConnection is pinned too; provide the configured hostname explicitly.
    host = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
    headers["Host"] = host if endpoint.port in (80, 443) else f"{host}:{endpoint.port}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
    try:
        connection.request(method, endpoint.path, body=payload, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise WatchError("response_too_large")
        # Redirects are intentionally never followed, including for webhooks.
        return response.status, body
    except WatchError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError):
        raise WatchError("endpoint_request_failed") from None
    finally:
        connection.close()


def probe(endpoint: Endpoint, timeout: float) -> bool:
    try:
        status, body = request(endpoint, "GET", timeout)
        document = json.loads(body)
        # A proxy login page or arbitrary HTML 200 is not healthy Stalwart.
        return status == 200 and isinstance(document, dict) and document.get("status") == 200
    except (WatchError, ValueError, UnicodeError):
        return False


def smtp_probe(host: str, port: int, mode: str, timeout: float, warning_days: int = 14) -> dict:
    """Probe only EHLO/STARTTLS; never AUTH, MAIL FROM, RCPT TO or DATA.

    Certificates are always verified against the configured SMTP hostname.
    No server banner, hostname, endpoint or exception text enters output.
    """
    try:
        context = ssl.create_default_context()
        client_type = smtplib.SMTP_SSL if mode == "implicit" else smtplib.SMTP
        options = {"context": context} if mode == "implicit" else {}
        with client_type(host, port, timeout=timeout, **options) as client:
            if client.ehlo()[0] != 250:
                return {"healthy": False, "status": "smtp_ehlo_failed"}
            if mode == "starttls":
                client.starttls(context=context)
                if client.ehlo()[0] != 250:
                    return {"healthy": False, "status": "smtp_tls_ehlo_failed"}
            cert = client.sock.getpeercert()
            expires_at = int(ssl.cert_time_to_seconds(cert["notAfter"]))
            days = int((expires_at - time.time()) // 86400)
            return {"healthy": days >= 0, "status": "certificate_expiring" if days < warning_days else "pass",
                    "certificateExpiresAt": expires_at, "certificateDaysRemaining": days}
    except (OSError, smtplib.SMTPException, ssl.SSLError, KeyError, ValueError):
        return {"healthy": False, "status": "smtp_tls_probe_failed"}


def notify(endpoint: Endpoint, payload: dict, timeout: float) -> bool:
    try:
        status, _ = request(endpoint, "POST", timeout, json.dumps(payload, separators=(",", ":")).encode())
        return 200 <= status < 300
    except WatchError:
        return False


def initial_state() -> dict:
    return {"version": 1, "status": "unknown", "consecutiveFailures": 0, "consecutiveSuccesses": 0,
            "lastCheck": 0, "lastSuccess": 0, "outageSince": None, "incidentId": None,
            "pendingEvent": None, "lastNotification": 0, "lastAttempt": 0}


def load_state(path: Path) -> dict:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return initial_state()
    except OSError:
        raise WatchError("state_read_failed") from None
    try:
        with os.fdopen(descriptor, "rb") as stream:
            data = stream.read(MAX_BODY + 1)
        state = json.loads(data)
        if not isinstance(state, dict) or set(state) != set(initial_state()) or state["version"] != 1:
            raise ValueError
        if state["status"] not in ("unknown", "up", "down") or state["pendingEvent"] not in (None, "down", "recovered"):
            raise ValueError
        for name in ("consecutiveFailures", "consecutiveSuccesses", "lastCheck", "lastSuccess", "lastNotification", "lastAttempt"):
            if type(state[name]) is not int or state[name] < 0:
                raise ValueError
        for name in ("outageSince", "incidentId"):
            if state[name] is not None and (type(state[name]) is not int or state[name] < 0):
                raise ValueError
        return state
    except (OSError, ValueError, TypeError, UnicodeError):
        # Never silently reset a corrupted incident state and lose pending alerts.
        raise WatchError("state_invalid") from None


def save_state(path: Path, state: dict) -> None:
    temporary = None
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".mail-watch-", delete=False) as stream:
            temporary = stream.name
            os.chmod(temporary, 0o600)
            json.dump(state, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        raise WatchError("state_write_failed") from None
    finally:
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)


@contextlib.contextmanager
def state_lock(path: Path):
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(str(path) + ".lock", os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        if "descriptor" in locals():
            os.close(descriptor)
        raise WatchError("state_locked_or_unwritable") from None
    try:
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def tick(state: dict, healthy: bool, timestamp: int, *, failures: int, recoveries: int, cooldown: int,
         retry_interval: int, send=None, dry_run: bool = False) -> dict:
    """Update state and return a log entry with no endpoint/credential data."""
    previous = state["status"]
    state["lastCheck"] = timestamp
    if healthy:
        state["lastSuccess"] = timestamp
        state["consecutiveSuccesses"] += 1
        state["consecutiveFailures"] = 0
        if previous != "down":
            state["status"] = "up"
            if state["pendingEvent"] != "recovered":
                state["outageSince"] = None
        elif state["consecutiveSuccesses"] >= recoveries:
            state["status"] = "up"
            state["pendingEvent"] = "recovered"
            state["lastAttempt"] = 0
    else:
        state["consecutiveSuccesses"] = 0
        state["consecutiveFailures"] += 1
        if state["outageSince"] is None:
            state["outageSince"] = timestamp
        if state["consecutiveFailures"] >= failures and previous != "down":
            state["status"] = "down"
            state["incidentId"] = state["outageSince"]
            state["pendingEvent"] = "down"
            state["lastAttempt"] = 0
    if state["status"] == "down" and state["pendingEvent"] is None and timestamp - state["lastNotification"] >= cooldown:
        state["pendingEvent"] = "down"
    result = {"service": "Bricify Mail", "checkedAt": timestamp, "healthy": healthy,
              "status": state["status"], "consecutiveFailures": state["consecutiveFailures"]}
    pending = state["pendingEvent"]
    if pending and (pending != "recovered" or healthy) and (state["lastAttempt"] == 0 or timestamp - state["lastAttempt"] >= retry_interval):
        payload = {"service": "Bricify Mail", "event": pending, "checkedAt": timestamp,
                   "consecutiveFailures": state["consecutiveFailures"], "outageSince": state["outageSince"],
                   "incidentId": state["incidentId"]}
        result["event"] = pending
        if dry_run:
            result["notification"] = "dry-run"
        else:
            state["lastAttempt"] = timestamp
            accepted = send(payload) if send else True  # stdout is the default local sink
            result["notification"] = "accepted" if accepted else "failed"
            if accepted:
                state["lastNotification"] = timestamp
                state["pendingEvent"] = None
                if pending == "recovered":
                    state["outageSince"] = None
                    state["incidentId"] = None
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Trusted Stalwart HTTPS /healthz/live endpoint")
    parser.add_argument("--state", type=Path, default=Path("/var/lib/mail-watch/state.json"))
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--failures", type=int, default=3)
    parser.add_argument("--recoveries", type=int, default=2)
    parser.add_argument("--cooldown", type=int, default=900)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--smtp-host", help="Optional SMTP hostname for EHLO and verified TLS checks; no mail is sent")
    parser.add_argument("--smtp-port", type=int, default=25)
    parser.add_argument("--smtp-tls", choices=["starttls", "implicit"], default="starttls")
    parser.add_argument("--cert-warning-days", type=int, default=14)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-test-http-loopback", action="store_true", help="Tests only: permit HTTP on loopback")
    parser.add_argument("--webhook-env", default="MAIL_WATCH_WEBHOOK", help="Environment variable containing an explicitly authorized HTTPS notification sink")
    args = parser.parse_args(argv)
    if not all(1 <= value <= 86400 for value in (args.interval, args.failures, args.recoveries, args.cooldown, args.timeout)):
        parser.error("Numeric options must be between 1 and 86400")
    if not 1 <= args.smtp_port <= 65535 or not 1 <= args.cert_warning_days <= 365:
        parser.error("SMTP port must be 1–65535 and certificate warning days 1–365")
    if args.smtp_host and (any(ord(c) < 33 or ord(c) >= 127 for c in args.smtp_host) or any(c in args.smtp_host for c in "/@?#")):
        parser.error("Use a hostname or IP address for --smtp-host")
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    try:
        endpoint = parse_endpoint(args.url, test_loopback=args.allow_test_http_loopback)
        webhook_url = os.environ.get(args.webhook_env)
        webhook = parse_endpoint(webhook_url, webhook=True, test_loopback=args.allow_test_http_loopback) if webhook_url else None
        with state_lock(args.state):
            state = load_state(args.state)
            while not stop.is_set():
                checks = {"http": {"healthy": probe(endpoint, args.timeout)}}
                if args.smtp_host:
                    checks["smtpTls"] = smtp_probe(args.smtp_host, args.smtp_port, args.smtp_tls, args.timeout, args.cert_warning_days)
                healthy = all(check["healthy"] and check.get("status") != "certificate_expiring" for check in checks.values())
                result = tick(state, healthy, int(time.time()), failures=args.failures,
                              recoveries=args.recoveries, cooldown=args.cooldown, retry_interval=args.interval,
                              send=(lambda payload: notify(webhook, payload, args.timeout)) if webhook else None,
                              dry_run=args.dry_run)
                result["checks"] = checks
                save_state(args.state, state)
                print(json.dumps(result, separators=(",", ":")), flush=True)
                if args.once:
                    break
                stop.wait(args.interval)
        return 0
    except WatchError as error:
        print(json.dumps({"service": "Bricify Mail", "error": str(error)}), flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
