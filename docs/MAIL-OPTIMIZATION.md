# Mail operations optimization

This is an independently implemented community extension. Existing transactional queue acceptance, independent archive retention, global permissions and durable privileged-read/export audit remain in force. This document records source behavior and local tests; production acceptance is a separate step.

## Dashboard and query contracts

`GET /api/operations/dashboard` accepts `after`/`before` as Unix seconds or RFC3339, `timezoneOffset` in minutes east of UTC (-720 to 840), and `bucket=hour|day`. Bounds are start-inclusive/end-exclusive. The default window is the preceding 30 days; explicit windows are limited to 370 days. This is a fixed-offset selector, not an IANA/DST timezone service. Empty intervals are zero-filled. Each series row preserves `date` and adds a numeric Unix `timestamp`; `series.failed` counts business failure **events**.

The retained legacy `failed` field remains the total failed/rejected event count. New fields are `failureEvents` (queue-linked `delivery.*` failed/rejected events), `failedMessages` (distinct queue IDs with those observed events, including messages that subsequently succeed), and `securityRejectedEvents` (other failed/rejected protocol/auth/security events). There is no fabricated final-delivery success ratio. `recentFailures` contains only queue-linked delivery failures.

`pending`, `alerts`, `unresolvedAlerts` (active plus acknowledged but unresolved), and `archived` are current/retained inventory, separate from window statistics. Disk capacity exposes `diskAvailableBytes`, `diskTotalBytes`, `diskUsedBytes`, `diskUsedPercent`; unknown values remain null. Used space is total minus free blocks; availability can also exclude filesystem-reserved blocks.

History/archive queries gain exact `queueId` filtering and push time bounds into ordered storage iteration. `GET /api/operations/events` merges inbound/outbound/system event collections and supports `category=deliveryFailure|nonDeliveryFailure`, with the same exclusive end bounds and bounded paging. Other existing lists retain their old contracts.

## Message summaries and traces

`GET /api/operations/messages` applies normal address/text/time/direction/status filters and pages **messages**. Items contain `queueId`, `id`, `createdAt`, `lastEventAt`, `from`, `to`, `subject`, `direction`, `status`, `recipients`, `eventCount`, `archiveId`. A recipient has `address`, `status`, `lastEventAt`.

`GET /api/operations/messages/{queueId}` performs exact association and returns `message`, `recipients`, `events`, `archiveId`, coverage/collector warnings and `truncated`. Only live retained events are exposed; at most the latest 1,000 events are returned. Events sort by `(createdAt, numeric event id)`, so multiple events in the same second retain causal ingestion order.

Per-recipient outcomes require explicit recipient evidence; old events whose envelope was filled into an absent recipient field remain `accepted`/`unknown` rather than inventing success for every CC. A retained DSN success is transport acceptance; mixed recipient states are `partial`. SMTP 4xx responses are deferred. No status claims SMTP2GO final mailbox placement or external provider receipt ingestion.

Archive preview adds bounded whitelisted headers, Cc, Message-ID, Date and authentication statements. The statements are explicitly marked as claims in the retained message, not independently verified results. Bcc and private X headers are not added to the preview. Existing audited full EML export remains available.

Audit stores optional bounded `actorName`/`actorEmail` snapshots from the existing account cache alongside the immutable numeric actor. Failed optional identity enrichment cannot erase the actor or bypass durable audit writes.

## Performance and expiry

Dashboard, message summaries and traces share immutable `Arc` source snapshots for up to 60 seconds across different exact time bounds. At most four collections are cached; each retains the existing 100,000-record/16 MiB serialized-metadata scan budget. Deserialized allocation overhead is additional. A generation marker changes **in the same queue transaction** as acceptance and on event ingestion/config/maintenance writes. Cache admission checks the generation before and after reading. Permissions and request audit are never cached.

There is no cached derived response: every request recomputes exact bounds, event expiry and inventory. A record expiring while source rows remain cached is filtered out. Raw event scans remain bounded, not an unlimited historical index; `truncated` continues to be mandatory on incomplete results. This release does not claim attachment-content indexing or full unbounded historical search.

The real ephemeral-store 100,000-event benchmark loaded 10,500,000 serialized metadata bytes. On the local development machine, cold Dashboard took 402.4 ms and a different exact time-window request sharing the same source `Arc` took 158.6 ms. Both counted 100,000 business failure events, one distinct queue ID, and preserved the requested end bound. These are local measurements, not a production latency guarantee.

## Domain health and collector scheduling

`GET /api/operations/domain-health` reads only registered enabled domains. Response: `checkedAt`, `domains:[{domain,checkedAt,checks:[{type,name,status,expected,observed,details}]}]`, `truncated`, `scope`. Checks are root SPF, DMARC policy and each locally published DKIM key's DNS public portion. Status is `pass|fail|warning|unknown`; expected/observed are arrays of public TXT text. No private key object or credential is serialized.

Checks use the existing DNS resolver and typed record parsers. They are limited to 20 registered domains, 10 keys per domain, 3 seconds per DNS check and a 20-second DNS budget; results cache for 30 seconds. The resolver concatenates raw TXT responses, so the scope explicitly excludes exhaustive duplicate-record validation. A root-domain SPF absence is a warning because a relay's custom envelope domain may intentionally provide SPF. `p=none` is monitoring, not enforcement. Resolver failure/timeout is unknown. This is DNS observation, not proof of a delivered message's authentication or signing-policy execution.

Relay quota and external delivery callbacks are explicitly `notConnected`; no provider credential is created. TLS endpoint probes and optional notification hooks are documented separately in `MAIL-HEALTH-WATCH.md`. External notification destinations and a second monitoring host remain outside this release's activation scope.

The collector retains a failed batch and retries on a separate timer while continuing maintenance scheduling. A persisted retry warning distinguishes delayed event ingestion from an otherwise live maintenance heartbeat. Store unavailability can still prevent all writes; transaction guarantees are not weakened to hide it.

## Local validation

- `cargo check -p common -p http@1.2.4 --features store/sqlite`: passed.
- Operations test selection: 21 common unit tests, 4 HTTP unit tests, 8 real-store tests passed, including the 100k benchmark, exact queue association, expiry while source rows remain cached, acknowledged-but-unresolved alerts, same-second partial/retry results, local midnight buckets, archive durability and SQLite reopen.
- Community source audit and nine contamination-gate tests passed.
- Native SQLite server build passed locally. Actual HTTP/browser and production acceptance are recorded by the integration owner after completion.
