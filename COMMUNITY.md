# Community distribution

This branch distributes our modifications under AGPL-3.0-only. Original copyright notices and the upstream dual-license notices on reusable AGPL portions are retained. SEL-only files and marked SEL snippets have been removed. This is not an Enterprise edition and does not enable or replace any license validation mechanism.

## Branches

- `upstream` is the unmodified official source snapshot. It is for update comparison and functional reference, and must never publish our production images.
- `reference/original-with-sel` preserves the fork before removal for historical comparison. It is not a release source.
- `main` is the maintained community distribution. Changes enter through a working branch, pass the source audit, tests and builds, and then can be released.

To update the official snapshot, fetch official `main` from the `upstream` Git remote and fast-forward the `upstream` branch on `origin`. Do not merge that branch directly into `main`. Prepare a temporary integration branch, remove newly introduced proprietary material and resolve changes there, then run all community checks. A GitHub fork relationship is not required for this Git workflow; the current hosting relationship can be changed separately.

`python3 tools/check_community.py` rejects SEL-only declarations, marked SEL snippets, enterprise Cargo feature definitions and the full proprietary server schema. Auditing SPDX declarations does not replace reviewing the provenance and licensing of new unmarked or third-party code. Retained `AGPL-3.0-only OR LicenseRef-SEL` notices are used under the AGPL option.

The WebUI user menu links to the exact corresponding WebUI and server revisions used by the image build. Those public repositories include build scripts. Their copyright notices and license texts must remain available to users.

No Dashboard or delivery history replacement is included in this removal change. These features will be independently designed after the community image is built and deployed successfully.

The supported server image release path is `.github/workflows/ghcr.yml`. Inherited upstream multi-platform release workflows are excluded from this branch so they cannot publish around the community gate. The originals remain available on `upstream`.

## Existing data stores

An existing store written by an enterprise-enabled binary is not automatically compatible with the community binary, even when no enterprise license was active. Keep the edition/version check enabled. Back up the stopped store and verify migration on an isolated copy before any production rollout. Do not initialize an empty replacement store or change the production edition marker to suppress a startup error.

`tools/community_auth_format.py` converts one narrowly identified legacy authentication slot into the community wire representation. It preserves the public role maps and the remaining authentication policy bytes. It rejects populated tenant bindings by default. An exact ordered discard list can be supplied only after proving the store has no tenant objects and the bindings are unused templates; mismatched lists fail. Unfamiliar layouts are rejected. The converter does not open a database or change a database version. It is a conversion primitive, not a general store migration utility; a successful conversion alone is not deployment acceptance.

The `community-check` image target builds `tools/store-check/main.rs` against the audited community registry crate. It reads an offline registry console dump from standard input, verifies decoding and a public-field serialization round trip, and prints only object types and counts. It never opens a database or writes records. Keep dump files private because registry values may include credentials. The publishing workflow runs its self-test before publishing either image.

`tools/community_role_format.py` preserves public role descriptions, parent roles and public allow/deny entries while removing only the 42 reviewed permission wire codes that are absent from this community schema. It refuses unknown codes and populated tenant membership. Its permission manifest is checked against the current community enum by the release tests. These data converters do not implement the removed features.
