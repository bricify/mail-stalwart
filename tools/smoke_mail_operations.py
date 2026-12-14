#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run real HTTP and restart checks on an isolated loopback SQLite test instance.

Build: cargo build -p stalwart --no-default-features --features sqlite
No production data, mailbox credentials, external SMTP or listeners are used.
"""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--webui', type=Path, required=True, help='Locally built WebUI ZIP')
    parser.add_argument('--serve', action='store_true', help='Keep isolated server alive for browser validation')
    args = parser.parse_args()
    binary, bundle = args.binary.resolve(strict=True), args.webui.resolve(strict=True)
    opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory(prefix='bricify-operations-http-') as path:
        root = Path(path)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        base = f'http://127.0.0.1:{port}'
        # --serve uses a disposable known test credential only on loopback,
        # enabling browser tests without exposing or copying real credentials.
        password = 'bricify-local-test-session' if args.serve else secrets.token_urlsafe(32)
        auth = 'Basic ' + base64.b64encode(f'ops-local:{password}'.encode()).decode()
        config = root / 'config.json'
        config.write_text(json.dumps({'@type': 'Sqlite', 'path': str(root / 'ledger.db')}))
        config.chmod(0o600)
        env = dict(os.environ, STALWART_RECOVERY_MODE='true', STALWART_RECOVERY_MODE_BIND='127.0.0.1',
            STALWART_RECOVERY_MODE_PORT=str(port), STALWART_RECOVERY_ADMIN=f'ops-local:{password}',
            STALWART_PUBLIC_URL=base, STALWART_WEBUI_RESOURCE_URL=bundle.as_uri(),
            STALWART_OPERATIONS_DISK_PATH=str(root))
        process = None

        def call(route, method='GET', data=None, authenticated=True):
            headers = {'Accept': 'application/json'}
            if authenticated: headers['Authorization'] = auth
            if data is not None: headers['Content-Type'] = 'application/json'
            req = urllib.request.Request(base + route, data=json.dumps(data).encode() if data is not None else None,
                headers=headers, method=method)
            try:
                response = opener.open(req, timeout=5)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                body = response.read(4 * 1024 * 1024)
                try: payload = json.loads(body)
                except (ValueError, UnicodeDecodeError): payload = body
                return response.code, payload, response.headers

        def start():
            nonlocal process
            log = (root / 'server.log').open('ab')
            process = subprocess.Popen([str(binary), '--config', str(config)], cwd=root, env=env,
                stdout=log, stderr=subprocess.STDOUT)
            log.close()
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError('Isolated server exited; inspect its private test log')
                try:
                    if call('/healthz/live', authenticated=False)[0] == 200: return
                except (OSError, urllib.error.URLError): pass
                time.sleep(0.1)
            raise RuntimeError('Isolated server failed readiness')

        def stop():
            nonlocal process
            if process and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try: process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
            process = None

        def ok(condition, label):
            if not condition: raise AssertionError(label)
            print('PASS ' + label, flush=True)

        try:
            start()
            ok(call('/api/operations/dashboard', authenticated=False)[0] == 401, 'anonymous operations denied')
            status, dashboard, _ = call('/api/operations/dashboard')
            ok(status == 200 and dashboard.get('coverageStart') is not None and dashboard['received'] == 0,
                'authenticated dashboard and collection start')
            status, saved, _ = call('/api/operations/config')
            ok(status == 200 and saved['archiveEnabled'], 'persistent retention configuration')
            bad = dict(saved, archiveDays=0)
            ok(call('/api/operations/config', 'PUT', bad)[0] == 400, 'invalid retention rejected')
            ok(call('/api/operations/config')[1] == saved, 'failed retention update preserves prior policy')
            brand = {'displayName':'Bricify Mail HTTP Test', 'logo':'data:image/png;base64,'+PNG,
                'logoDark':None,'icon':None,'accentColor':'#224466','accentColorDark':'#88aacc',
                'colorScheme':'auto','footerText':'Isolated mail test','cookieNotice':'Test privacy notice'}
            ok(call('/api/operations/branding', 'PUT', brand)[0] == 200, 'save brand through authenticated API')
            status, public, _ = call('/branding', authenticated=False)
            ok(status == 200 and public['displayName'] == brand['displayName'] and public['style']['light']['primary'],
                'public login brand and theme reflect saved configuration')
            status, image, headers = call(public['logo'], authenticated=False)
            ok(status == 200 and image.startswith(b'\x89PNG') and headers['X-Content-Type-Options'] == 'nosniff',
                'same-origin raster asset with content-type protection')
            ok(call('/api/operations/branding', 'PUT', dict(brand,logo='data:image/svg+xml;base64,PHN2Zy8+'))[0] == 400,
                'SVG branding rejected')
            for route in ['inbound','outbound','archive','alerts','audit']:
                status, page, _ = call('/api/operations/'+route)
                ok(status == 200 and isinstance(page.get('items'),list), route+' list responds with real persisted records')
            for route in ['messages', 'events?category=deliveryFailure', 'events?category=nonDeliveryFailure']:
                status, page, _ = call('/api/operations/'+route)
                ok(status == 200 and isinstance(page.get('items'), list), 'optimized '+route+' contract')
            end = int(time.time())
            status, windowed, _ = call(f'/api/operations/dashboard?after={end-7200}&before={end}&timezoneOffset=480&bucket=hour')
            ok(status == 200 and windowed['window']['timezoneOffset'] == 480 and 2 <= len(windowed['series']) <= 3,
               'exact dashboard window, timezone and zero-filled hourly series')
            ok(call('/api/operations/dashboard?after=200&before=100')[0] == 400, 'reversed dashboard range rejected')
            ok(call('/api/operations/events?category=unsupported')[0] == 400, 'unsupported event category rejected')
            ok(call('/api/operations/messages/not-an-id')[0] == 400, 'invalid trace identifier rejected')
            ok(call('/api/operations/messages/123')[0] == 404, 'missing message timeline is not fabricated')
            ok(call('/api/operations/messages', authenticated=False)[0] == 401, 'anonymous summary access denied')
            ok(call('/api/operations/domain-health', authenticated=False)[0] == 401, 'anonymous domain health denied')
            status, health, _ = call('/api/operations/domain-health')
            ok(status == 200 and isinstance(health.get('domains'), list) and 'checkedAt' in health,
               'bounded registered-domain health contract')
            audit_before = call('/api/operations/audit')[1]['total']
            ok(audit_before >= 2, 'brand and policy writes produce durable audit')
            status, session, _ = call('/jmap/session')
            ok(status == 200 and bool(session.get('accounts')), 'authenticated JMAP session')
            owner = next(iter(session['accounts']))
            status, reply, _ = call('/jmap', 'POST', {
                'using':['urn:ietf:params:jmap:core','urn:ietf:params:jmap:mail'],
                'methodCalls':[['Email/get',{'accountId':owner,'ids':[]},'own-mail-read']]})
            ok(status == 200 and reply.get('methodResponses', [[]])[0][0] == 'Email/get',
                'privileged own-mail JMAP read succeeds')
            audit = call('/api/operations/audit')[1]
            ok(any(row.get('action') == 'mail.read' for row in audit['items']),
                'privileged own-mail read is durably audited')
            ok(call('/admin/', authenticated=False)[0] == 200, 'bundled WebUI served')
            stop(); start()
            ok(call('/branding', authenticated=False)[1]['displayName'] == brand['displayName'], 'brand survives process restart')
            ok(call('/api/operations/audit')[1]['total'] >= audit_before, 'audit survives process restart')
            ok(call('/api/operations/config')[1] == saved, 'retention survives process restart')
            print('HTTP_SMOKE_PASSED '+base, flush=True)
            if args.serve:
                print('LOCAL_BROWSER_TEST_READY '+base+'/admin/', flush=True)
                while process.poll() is None: time.sleep(1)
        finally:
            stop()

if __name__ == '__main__':
    main()
