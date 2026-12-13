# Bricify build

The `Build GHCR image` workflow compiles Stalwart for Linux amd64, verifies the pinned `bricify/mail-stalwart-webui` source, and bundles its build at `/opt/stalwart/webui.zip`. Images are published as `ghcr.io/bricify/mail-stalwart:main` and `ghcr.io/bricify/mail-stalwart:sha-<12-character-commit>` after smoke checks pass.

For a new installation, the bundled WebUI is selected during bootstrap through `STALWART_WEBUI_RESOURCE_URL`.

For an existing installation, edit the Stalwart Web Interface application under Settings → Web Applications. Set its resource URL to `file:///opt/stalwart/webui.zip`, save it, and use Management → Actions → Update applications. Existing stored application settings take precedence over bootstrap defaults.

The WebUI adds All mail for administrators with `impersonate`, `sysAccountQuery`, `sysAccountGet`, `jmapEmailQuery`, and `jmapEmailGet` permissions. It lists stored user and group mailbox messages, searches their contents, and reads bodies and attachments. A copy stored in two mailboxes appears twice. Deleted messages and historical SMTP delivery events are outside this view.

Community navigation omits Enterprise-only pages, empty parent groups, unavailable row actions and fields. The full server schema is retained so existing settings survive form edits.

To build a different WebUI revision, manually run the image workflow with its `webui_ref` input. The default WebUI commit is pinned in the workflow for repeatable builds. Source checkouts used for local Docker builds must provide a `webui` build context containing `webui.zip`, for example `docker buildx build --build-context webui=/path/to/bundle .`.
