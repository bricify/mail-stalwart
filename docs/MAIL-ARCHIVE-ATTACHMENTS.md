# Independent archive attachment export

`GET /api/operations/archive/{archiveId}/attachments/{partId}/download` exports a single attachment from the retained archive blob. It never consults current mailbox/JMAP attachment data. Existing archives need no migration: both the preview and download parse the same retained original MIME with the same parser settings.

Preview `attachments[]` preserves `name`, `contentType`, and `size`, and adds:

- `partId`: canonical decimal MIME part identifier in document order, dynamically derived from the original MIME, stable across repeat reads and server restarts using the same parser.
- `downloadable`: decoded size is within the limit and the declared transfer encoding is supported. Malformed transfer data is still rejected when decoding an actual download.
- `nestedMessage`: this attachment is a parsed attached message.

The preview also returns `attachmentDownloadLimit` (32 MiB), `attachmentsTruncated`, and `attachmentPolicy`. Only the first 256 attachments of the root message are listed and addressable. Body parts are not downloadable through this endpoint. Attached `message/rfc822` messages download as complete EML attachments; inner message attachments are not separately traversed by this API. The existing full EML export remains the fallback for attachments beyond that listing limit or malformed original MIME.

## Data and response boundaries

The existing archived-original limit remains 64 MiB. Before decoding, the selected part's transfer-decoded length must be at most 32 MiB; the decoded result is checked again. Base64 and quoted-printable return the original binary bytes, not charset-converted text. Unsupported or malformed transfer encoding is rejected instead of silently returning best-effort bytes. Compressed attached files are not decompressed.

Downloads always use `Content-Type: application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and a restrictive sandbox CSP. Disposition names have a bounded sanitized ASCII fallback and percent-encoded UTF-8 `filename*`; controls and path separators cannot enter response headers. HTML attachments are downloaded, never rendered inline.

Invalid/out-of-range identifiers return 400, missing/unlisted/non-attachment parts and missing/expired archive blobs return 404, and oversized decoded attachments return 413. The endpoint does not substitute live mailbox contents when archive data is absent.

## Permission and audit

The existing operations access check requires both `impersonate` and `sysAccountQuery`. Before reading the archive metadata/blob, the handler durably records `operations.archive.attachment.export` with target `{archiveId}/attachments/{partId}` and outcome `access`. This records an access attempt, not proof the client received bytes. Audit storage failure stops the export. No attachment bytes, filename or credential is copied into the audit record.

## Verification

Focused HTTP unit tests cover stable IDs, base64/quoted-printable bytes, nested complete EML, inaccessible inner/body parts, hostile filenames, identifier bounds, unsupported/malformed encoding and a 33 MiB decoded part rejection. Existing operations permission tests cover both required global permissions.

`python3 tools/smoke_archive_attachments.py --binary target/debug/stalwart` runs a disposable loopback server and seeds only its temporary SQLite archive/blob storage with legacy metadata. It checks anonymous denial, exact decoded bytes, secure download headers, nested EML, expired/missing parts and blobs, size rejection, exact audit targets, audit-failure rejection using a temporary SQLite trigger, and stable IDs across restart. It neither creates current mailbox messages nor sends mail.

Execution results and production acceptance belong in the final integration receipt; the existence of this test script alone does not claim they passed.
