# Independent availability monitoring

`tools/mail_health_watch.py` monitors Stalwart's public `/healthz/live` endpoint
without an administrator account, mailbox access, bearer token or API secret.
It runs separately from Stalwart so it can observe a stopped mail container or a
broken reverse proxy. To detect a whole-host or network outage, run it on a
different host; a container on the same host cannot observe that host losing
power. In-process operations alerts remain responsible for queue backlog,
delivery/storage/security failures and available mail-volume disk space.

The default notification destination is local standard output. No external
message is sent unless the operator explicitly configures an authorized webhook.
No production monitoring profile is enabled automatically by this implementation.

## Run

Python 3.11 or later is sufficient; there are no pip dependencies.

```sh
python3 -B tools/mail_health_watch.py \
  --url https://mx.bricify.com/healthz/live \
  --state /var/lib/mail-watch/state.json \
  --interval 60 --failures 3 --recoveries 2 --cooldown 900
```

The state directory must be writable by the monitor's unprivileged user. Use a
dedicated directory and volume; do not mount Stalwart data, configuration,
credentials or the Docker socket. The optional deployment profile should use a
read-only container filesystem, a writable state volume, a non-root user,
`cap_drop: [ALL]` and `no-new-privileges:true`. An official Python runtime can run
the script using a read-only source mount and `python3 -B`.

Use `--once` for one probe, or `--dry-run` to update local incident state and print
what would be notified without calling the webhook. A dry run leaves the event
pending for the next non-dry run. Probe-only mode requires no privileged token;
this monitor deliberately does not call the operations administration API.

## Optional notifications

Set `MAIL_WATCH_WEBHOOK` to an explicitly authorized HTTPS webhook. Supply it
through the container's protected environment/secret configuration; avoid putting
secret-bearing URLs in shell arguments or checked-in configuration. The webhook
must accept a JSON POST with these fields:

```json
{"service":"Bricify Mail","event":"down","checkedAt":1797160000,"consecutiveFailures":3,"outageSince":1797159880,"incidentId":1797159880}
```

`event` is `down` or `recovered`. The payload does not contain endpoint URLs,
credentials, mailbox data or mail contents. A successful HTTP 2xx response means
the notification sink accepted the request, not that a human read it.

The webhook is limited to HTTPS port 443 and public IP addresses. DNS is resolved
and checked on every request; every answer must be public. The connection is
pinned to a checked address while TLS validates the original hostname. Redirects
are not followed, and proxy environment variables are not used. Certificate
validation cannot be disabled. A webhook that redirects or resolves to a private,
loopback, link-local or reserved address is rejected.

## State and alert semantics

- Three consecutive failures trigger a down incident by default. A connection,
  TLS, DNS, timeout or malformed/non-200 JSON health response counts as failure.
  An HTML login page returning HTTP 200 does not count as healthy.
- Two consecutive successful probes resolve a down incident by default. Initial
  healthy startup does not produce a recovery notification.
- A continuous outage can produce a reminder after the cooldown (15 minutes by
  default). Notification failures retain a pending event and retry at the probe
  interval. Recovery carries the original incident ID and outage start time.
- State is saved with mode 0600 using an atomic replace and fsync; a lock prevents
  two processes from updating the same state concurrently. Invalid state fails
  visibly instead of silently resetting incidents. Keep the state volume across
  restarts. No endpoint or notification URL is stored in the state file.
- Delivery is best effort with persisted retries, not exactly once. A crash after
  the remote sink accepts a notification but before saving state can repeat it;
  use `incidentId` plus `event` for sink-side deduplication. Reminders share the
  same incident ID intentionally.
- The monitor's own failures are visible in its JSON standard output and exit
  code 2. Arrange for its supervisor or external monitoring to observe that
  process; it cannot guarantee notification while its own host is unavailable.

## Local verification

```sh
python3 tools/test_mail_health_watch.py
```

Tests use a loopback HTTP mock only, with the explicit
`--allow-test-http-loopback` flag. The flag never permits plain HTTP to a
non-loopback destination. Tests cover thresholds, recovery, reminder cooldown,
failed notification retries, dry runs, atomic state reopening/locking/corruption,
TLS verification and hostname pinning, rejected private DNS answers and redirects,
real local GET/POST delivery, and secret-free output/state. They do not send
notifications or probes to production or a third party.

## Optional container profile

From this repository, `docker compose -f compose.health-watch.yaml --profile monitoring up -d --build`
builds the small independent probe image. It uses an isolated state volume,
non-root UID 65532, a read-only root filesystem and no extra capabilities.
The profile is opt-in. Set `MAIL_WATCH_URL` to change the monitored endpoint;
set `MAIL_WATCH_WEBHOOK` only for an authorized notification destination.
Run on a different host if whole-mail-host outage notification is required.

The mail server image itself sets `STALWART_OPERATIONS_DISK_PATH=/var/lib/stalwart`
to sample the mounted mailbox filesystem. An unsupported/missing filesystem is
shown as unknown rather than zero free space or a healthy disk.

The monitoring image includes its AGPL license and source pointer. Set
`MAIL_WATCH_SOURCE_REVISION` to the exact Git commit when building for distribution;
the verification workflow supplies its immutable commit automatically.

## Optional SMTP and certificate checks

The probe can additionally check SMTP EHLO, STARTTLS (or implicit TLS), and the
certificate expiry without authenticating or submitting a message:

```sh
python3 -B tools/mail_health_watch.py --url https://mx.bricify.com/healthz/live \
  --smtp-host mx.bricify.com --smtp-port 25 --smtp-tls starttls \
  --cert-warning-days 14 --state /var/lib/mail-watch/state.json
```

`--smtp-tls implicit` supports a separately enabled implicit-TLS listener.
Certificates are always validated against the configured SMTP hostname, with no
insecure fallback. A certificate within the warning threshold contributes to the
same incident state as a failing HTTP/SMTP check. Structured stdout `checks`
distinguishes HTTP availability, SMTP/TLS failure and certificate expiry; it never
prints the host, server banner or exception. The monitor does not perform AUTH,
MAIL, RCPT or DATA, so SMTP success is only protocol availability, not delivery.
This feature remains opt-in and has not been deployed to a second host.
