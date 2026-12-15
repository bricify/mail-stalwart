# Bricify Mail first release

Status: implementation, local browser acceptance and final Linux CI verification complete. Production remains on the previously accepted community image.

## Scope

Independent AGPL implementation of Dashboard, inbound/outbound history, persisted searchable events and retention, in-app alerts with rules/acknowledgement/recovery/cooldown, administrator audit, independent SMTP archive with raw EML export, and global brand configuration. All mail remains current mailbox contents, located under Emails with its existing URL. No multi-tenancy, SCIM, database replicas, LDAP failover or AI classification.

## Boundaries

- Release inputs stay on the SEL-free branch and pass existing source/dependency gates. Restricted reference branches are not implementation inputs.
- Native storage uses a dedicated versioned System key prefix. Existing mailbox schema and credentials are unchanged.
- Archive metadata and a separately retained blob reference are committed with SMTP queue acceptance. SMTP rejects have history but no accepted-message archive. Local imports are not claimed as SMTP correspondence.
- History starts with collection activation; missing historical data is explicitly identified. Retries and per-recipient results are not new messages.
- SMTP2GO acceptance means handed to relay, not proof of final external delivery.
- All sensitive APIs require existing administrator permissions. Raw mail access, export and configuration mutations require durable audit; no password, token or message body is copied into audit events.
- Brand images are local bounded raster data, never remote URLs or SVG. Public brand reads expose no administrative configuration or credentials.
- Alerts initially notify in the administrative UI. External notification channels must be independently configured and tested with local sinks before activation.

## Acceptance

Backend build; focused storage/retention, archive lifecycle, permissions, input limits and branding tests; frontend typecheck/lint/tests/build; both community gates and contamination tests; image smoke build. Verify live configuration only after the implementation has passed checks, preserving the production volumes and backup process. Do not equate source completion or a green build with production acceptance.


## Implemented interfaces and validation

The WebUI commit pinned for this feature is `a3f0d91fb5e72f3b23d996d564f7ef439711e769`.
`/api/operations/` exposes authenticated dashboard, inbound, outbound, archive,
audit, alerts, config and branding endpoints. Read access requires both
`impersonate` and `sysAccountQuery`; policy/alert mutation additionally requires
`sysSecurityUpdate`, and branding mutation requires `sysBrandingUpdate`.
Archive detail is plain text plus bounded attachment metadata; raw EML export
includes attachments. Privileged and cross-account JMAP Email/get and HTTP downloads are also
audited before access. The first release does not provide a write API for audit
rows or archive records.

Normal reads are limited to 100 records per page, a 100,000-record scan and
16 MiB metadata/search budgets. Partial results explicitly return `truncated`.
Archive text is separate from list metadata and removed with expired metadata.
This is bounded full-body text matching, not an unbounded attachment-content
search engine. Retention changes apply to new records; old expiries remain fixed.
Detailed transport traces are supplementary telemetry with visible coverage and
heartbeat/gap warnings. They are not represented as a crash-proof journal.
Accepted message history and independent archive retention are transactional.

Local evidence: 16 common operations/brand unit tests, 3 HTTP unit tests,
5 real-store tests (including SQLite close/reopen, independent blob retention
through real purge, alert trigger/ack/recovery and expired body deletion),
8 local health-watch tests, both community source gates, contamination gates,
31 WebUI tests, lint/typecheck/build, and an isolated native server HTTP smoke
with restart all passed. Browser verification covered login/OAuth branding,
instant brand changes, All mail navigation, Dashboard/Archive/history/retention,
actual low-disk alert trigger and ACK, visible audit actor/IP and both themes.
A history status-filter mismatch found in the browser was fixed and covered by
contract tests. No new release has been deployed or external notification sent.

Reproduce backend checks with:

```sh
CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_TEST_INCREMENTAL=false cargo test -p common -p http@1.2.4 --features store/sqlite operations -- --include-ignored
python3 tools/test_mail_health_watch.py
python3 tools/check_community.py
python3 tools/test_community_gate.py
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_INCREMENTAL=false cargo build -p stalwart --no-default-features --features sqlite
python3 tools/smoke_mail_operations.py --binary target/debug/stalwart --webui /path/to/webui.zip
```

`.github/workflows/mail-operations.yml` repeats those tests on Linux with the
pinned WebUI and the official Mozilla sccache action using GitHub cache API v2. It does not publish or deploy. The existing GHCR production build
retains its Cargo Chef/Zig/sccache cache scheme and now pins the new WebUI when
this feature is promoted. Optional independent host monitoring is described in
[MAIL-HEALTH-WATCH.md](MAIL-HEALTH-WATCH.md).

Final Linux verification: [run 49123608951](https://github.com/bricify/mail-stalwart/actions/runs/49123608951) passed for code commit `9aa0c3b94a0bd7864a10a5ab29c74d1cbd34d218` with the pinned WebUI above. The full run took 9m23s; the SQLite server build took 3m49s. Compiler cache reuse was 96.83% (Rust 93.20%), with zero cache write errors. Source, unit/store, WebUI, real HTTP/restart and monitoring image checks all passed. This records source readiness, not a production deployment.
