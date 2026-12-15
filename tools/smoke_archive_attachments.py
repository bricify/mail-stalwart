#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Real isolated HTTP acceptance for retained-MIME attachment export.

Seeds only a newly created temporary SQLite store. Never connects to production,
sends mail, imports current mailbox messages, or prints a credential.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from email.message import EmailMessage
from email.policy import SMTP


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory(prefix='bricify-archive-attachment-http-') as owned:
        root = Path(owned)
        database = root / 'archive.db'
        config = root / 'config.json'
        config.write_text(json.dumps({'@type': 'Sqlite', 'path': str(database)}))
        config.chmod(0o600)
        bundle = root / 'webui.zip'
        with zipfile.ZipFile(bundle, 'w') as archive:
            archive.writestr('index.html', '<!doctype html><title>Isolated archive test</title>')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        base = f'http://127.0.0.1:{port}'
        password = secrets.token_urlsafe(32)
        authorization = 'Basic ' + base64.b64encode(f'archive-local:{password}'.encode()).decode()
        env = dict(os.environ, STALWART_RECOVERY_MODE='true', STALWART_RECOVERY_MODE_BIND='127.0.0.1',
                   STALWART_RECOVERY_MODE_PORT=str(port), STALWART_RECOVERY_ADMIN=f'archive-local:{password}',
                   STALWART_PUBLIC_URL=base, STALWART_WEBUI_RESOURCE_URL=bundle.as_uri(),
                   STALWART_OPERATIONS_DISK_PATH=str(root))
        process = None
        stamp = int(time.time())
        fixture_ids = {name: f'{stamp:020}-{index:020}' for index, name in enumerate(
            ['legacy-archive', 'expired-archive', 'missing-blob', 'malformed-archive', 'filename-archive', 'oversized-archive'], start=100)}

        def call(route, authenticated=True):
            headers = {'Accept': 'application/json'}
            if authenticated:
                headers['Authorization'] = authorization
            request = urllib.request.Request(base + route, headers=headers)
            try:
                response = opener.open(request, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                body = response.read(4 * 1024 * 1024)
                try:
                    payload = json.loads(body)
                except (ValueError, UnicodeDecodeError):
                    payload = body
                return response.code, payload, response.headers

        def ok(condition, label):
            if not condition:
                raise AssertionError(label)
            print('PASS ' + label, flush=True)

        def start():
            nonlocal process
            with (root / 'server.log').open('ab') as log:
                process = subprocess.Popen([str(binary), '--config', str(config)], cwd=root, env=env,
                                           stdout=log, stderr=subprocess.STDOUT)
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError('Isolated server exited; private temporary log retained until cleanup')
                try:
                    if call('/healthz/live', authenticated=False)[0] == 200:
                        return
                except (OSError, urllib.error.URLError):
                    pass
                time.sleep(0.1)
            raise RuntimeError('Isolated archive server failed readiness')

        def stop():
            nonlocal process
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            process = None

        def seed(identifier, raw, *, expired=False, blob=True):
            # Fixture keys are synthetic content-address-sized bytes. Plain blob
            # encoding uses the existing trailing 0x00 marker; no codec is changed.
            digest = hashlib.sha256(raw).digest()
            identifier = fixture_ids[identifier]
            at = int(time.time())
            metadata = {'id': identifier, 'createdAt': at, 'expiresAt': at - 1 if expired else at + 86400,
                        'queueId': '100', 'spanId': '101', 'direction': 'outbound',
                        'from': 'fixture@example.test', 'to': ['sink@example.test'],
                        'subject': 'Retained original only', 'blobHash': digest.hex(),
                        'size': len(raw), 'status': 'archived'}
            with sqlite3.connect(database) as conn:
                conn.execute('INSERT OR REPLACE INTO u(k,v) VALUES(?,?)',
                             (b'\xffbricify.operations.v1/archive/' + identifier.encode(), json.dumps(metadata).encode()))
                if blob:
                    conn.execute('INSERT OR REPLACE INTO t(k,v) VALUES(?,?)', (digest, raw + b'\x00'))
            return digest

        attachment_route = lambda identifier, part: f'/api/operations/archive/{fixture_ids[identifier]}/attachments/{part}/download'
        message = EmailMessage(policy=SMTP)
        message['From'] = 'fixture@example.test'
        message['To'] = 'sink@example.test'
        message['Subject'] = 'Retained MIME fixture'
        message.set_content('This fixture exists only in the independent archive.')
        binary_bytes = b'\x00\x01\xff\x80Bricify archive\r\n'
        quoted_bytes = b'quoted=printable\x00\xff\r\n'
        message.add_attachment(binary_bytes, maintype='application', subtype='octet-stream',
                               filename='测试.bin', cte='base64')
        message.add_attachment(quoted_bytes, maintype='application', subtype='octet-stream',
                               filename='quoted.bin', cte='quoted-printable')
        nested = EmailMessage(policy=SMTP)
        nested['Subject'] = 'Inner retained message'
        nested.set_content('Nested body')
        nested.add_attachment(b'nested data', maintype='application', subtype='octet-stream', filename='inner.bin')
        message.add_attachment(nested, filename='forward.eml')
        raw = message.as_bytes()
        try:
            start()
            # A pre-extension archive row contains no attachment IDs; only retained
            # MIME is seeded, with no current mailbox or JMAP attachment source.
            seed('legacy-archive', raw)
            seed('expired-archive', raw, expired=True)
            seed('missing-blob', raw + b'missing', blob=False)
            status, preview, _ = call('/api/operations/archive/' + fixture_ids['legacy-archive'])
            ok(status == 200 and len(preview.get('attachments', [])) == 3, 'old archive dynamically exposes stable attachment IDs')
            parts = {part['name']: part for part in preview['attachments']}
            ok('inner.bin' not in parts and parts['forward.eml']['nestedMessage'], 'nested message is one retained EML attachment')
            part = parts['测试.bin']['partId']
            route = attachment_route('legacy-archive', part)
            ok(call(route, authenticated=False)[0] == 401, 'anonymous archive attachment export denied')
            status, body, headers = call(route)
            ok(status == 200 and body == binary_bytes, 'retained base64 attachment decodes byte-for-byte')
            ok(headers.get('Content-Type') == 'application/octet-stream'
               and headers.get('X-Content-Type-Options') == 'nosniff'
               and 'no-store' in headers.get('Cache-Control', '')
               and 'sandbox' in headers.get('Content-Security-Policy', ''), 'download is non-executable and not cacheable')
            disposition = headers.get('Content-Disposition', '')
            ok(disposition.startswith('attachment;') and "filename*=UTF-8''%E6%B5%8B%E8%AF%95.bin" in disposition
               and '\r' not in disposition and '\n' not in disposition, 'UTF-8 filename has safe disposition encoding')
            status, body, _ = call(attachment_route('legacy-archive', parts['quoted.bin']['partId']))
            ok(status == 200 and body == quoted_bytes, 'quoted-printable attachment decodes byte-for-byte')
            status, body, _ = call(attachment_route('legacy-archive', parts['forward.eml']['partId']))
            ok(status == 200 and b'Subject: Inner retained message' in body and b'inner.bin' in body,
               'nested message downloads complete EML rather than traversing its private children')
            ok(call(attachment_route('legacy-archive', '0'))[0] == 404, 'non-attachment MIME body is not downloadable')
            ok(call(attachment_route('legacy-archive', '4294967295'))[0] == 404, 'nonexistent bounded part returns not found')
            for invalid in ['01', '-1', '4294967296', 'not-a-part']:
                ok(call(attachment_route('legacy-archive', invalid))[0] == 400, 'invalid part identifier rejected: ' + invalid)
            ok(call(attachment_route('expired-archive', part))[0] == 404, 'expired archive attachment unavailable')
            ok(call(attachment_route('missing-blob', part))[0] == 404, 'missing retained blob does not fall back to current mailbox')
            malformed = b'Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=bad.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nAA!not-base64\r\n'
            seed('malformed-archive', malformed)
            ok(call(attachment_route('malformed-archive', '0'))[0] == 400, 'malformed transfer encoding is not silently exported')
            injected = b"Content-Type: text/html\r\nContent-Disposition: attachment; filename*=utf-8''evil%0D%0AX-Injected%3Ayes.html\r\n\r\n<script>bad()</script>"
            seed('filename-archive', injected)
            status, body, headers = call(attachment_route('filename-archive', '0'))
            ok(status == 200 and headers.get('Content-Type') == 'application/octet-stream'
               and headers.get('X-Injected') is None and headers.get('Content-Disposition', '').startswith('attachment;'),
               'hostile HTML filename cannot inject response headers or execute inline')
            large = b'Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=large.bin\r\n\r\n' + b'x' * (32 * 1024 * 1024 + 1)
            seed('oversized-archive', large)
            ok(call(attachment_route('oversized-archive', '0'))[0] == 413, 'decoded attachment limit enforced before export')
            _, audit, _ = call('/api/operations/audit?text=operations.archive.attachment.export')
            ok(any(row.get('action') == 'operations.archive.attachment.export'
                   and row.get('target') == f'{fixture_ids["legacy-archive"]}/attachments/{part}' for row in audit.get('items', [])),
               'attachment export durably audits exact archive and MIME part')
            # Deliberately reject audit writes only in this isolated database. The
            # handler must fail before disclosing bytes, not silently skip audit.
            prefix = b'\xffbricify.operations.v1/audit/'
            with sqlite3.connect(database) as conn:
                conn.execute(f"CREATE TRIGGER reject_fixture_audit BEFORE INSERT ON u WHEN substr(NEW.k,1,{len(prefix)})=x'{prefix.hex()}' BEGIN SELECT RAISE(ABORT,'isolated audit failure'); END")
            status, body, _ = call(route)
            ok(status >= 500 and body != binary_bytes, 'failed durable audit prevents attachment disclosure')
            with sqlite3.connect(database) as conn:
                conn.execute('DROP TRIGGER reject_fixture_audit')
            stop()
            start()
            status, after, _ = call('/api/operations/archive/' + fixture_ids['legacy-archive'])
            ok(status == 200 and after['attachments'][0]['partId'] == preview['attachments'][0]['partId'],
               'attachment IDs survive process restart without metadata migration')
            print('ARCHIVE_ATTACHMENT_HTTP_SMOKE_PASSED', flush=True)
        finally:
            stop()


if __name__ == '__main__':
    main()
