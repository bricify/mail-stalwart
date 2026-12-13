# Bricify build

The `Build GHCR image` workflow compiles Stalwart for Linux amd64, verifies the pinned `bricify/mail-stalwart-webui` source, and bundles its build at `/opt/stalwart/webui.zip`. Images are published as `ghcr.io/bricify/mail-stalwart:main` and `ghcr.io/bricify/mail-stalwart:sha-<12-character-commit>` after smoke checks pass.

For a new installation, the bundled WebUI is selected during bootstrap through `STALWART_WEBUI_RESOURCE_URL`.

For an existing installation, edit the Stalwart Web Interface application under Settings → Web Applications. Set its resource URL to `file:///opt/stalwart/webui.zip`, save it, and use Management → Actions → Update applications. Existing stored application settings take precedence over bootstrap defaults.

The WebUI adds All mail for administrators with `impersonate`, `sysAccountQuery`, `sysAccountGet`, `jmapEmailQuery`, and `jmapEmailGet` permissions. It lists stored user and group mailbox messages, searches their contents, and reads bodies and attachments. A copy stored in two mailboxes appears twice. Deleted messages and historical SMTP delivery events are outside this view.

Community navigation omits Enterprise-only pages, empty parent groups, unavailable row actions and fields. Only the upstream community schema is distributed; the full proprietary schema is removed.

To build a different WebUI revision, manually run the image workflow with its `webui_ref` input. The default WebUI commit is pinned in the workflow for repeatable builds. Source checkouts used for local Docker builds must provide a `webui` build context containing `webui.zip`, for example `docker buildx build --build-context webui=/path/to/bundle .`.

## Build caches

The GHCR workflow uses upstream `Dockerfile.build` (Cargo Chef and Zig) with the pinned Bricify WebUI context added only to the runtime stages. The release profile and server feature set are unchanged.

- BuildKit layers are stored in `ghcr.io/bricify/mail-stalwart-buildcache:x86_64-unknown-linux-gnu`, using upstream's zstd registry-cache settings.
- Cargo registry/git downloads and apt downloads are restored from GitHub Actions caches into Docker cache mounts using buildkit-cache-dance.
- Upstream sccache uses the GitHub Actions cache backend. Runtime credentials reach build steps through BuildKit secret mounts and are not baked into images. Compiler cache statistics are printed in the build log.

The first build after this migration warms a new cache and cannot reuse the old Dockerfile's compiled layers. Later source edits can reuse unchanged dependencies and cacheable compiler work. Final linking and affected crates still need work; this is not a guarantee of instant incremental builds. WebUI-only changes stay outside the Rust source context. Changes to Rust versions, flags, features or dependencies can invalidate compiler caches.

The production deployment remains pinned to its previously verified image until explicitly updated.

The release gate rejects SEL-only server/WebUI source and enterprise Cargo feature definitions before compilation. The bundled WebUI also audits the modules entering its production bundle. See COMMUNITY.md for the branch and license policy.

Runtime images include application and dependency license notices at `/usr/share/licenses/stalwart`. Local Docker builds must also pass `--build-context licenses=/path/to/AGPL-and-open-source-notices`, excluding SEL text. The GHCR workflow prepares this context automatically.
