# License notices and review scope

Updated 2026-12-15. Bricify's modifications are distributed under AGPL-3.0-only;
original copyright and applicable third-party license notices remain intact.

The release-source rule excluding SEL-only implementations is an engineering
constraint chosen for this distribution. It does not mean that a normal GitHub
fork, possession of SEL source, retaining reference branches, or retaining Git
history is inherently a license violation. GitHub's platform fork permissions,
SEL source permissions, execution rights, redistribution rights, and prohibitions
on bypassing license-key validation are separate questions. No branch, tag or
history cleanup is part of this notice fix. License notices or lack of audit
evidence alone do not establish infringement.

The notice fix addresses verified omissions in the prior release artifacts:

- Inter, JetBrains Mono and Plus Jakarta Sans retain their original copyrights
  and full SIL Open Font License 1.1 texts in the WebUI third-party notices.
  The build checks every emitted font against its licensed source package.
- Workspace notices, including `crates/fdb/NOTICE` acknowledging FoundationDB
  and fdb-go, are copied under `/usr/share/licenses/stalwart/workspace/` and
  summarized in `THIRD_PARTY_NOTICES.txt`. The original project `NOTICE.md`
  remains separate. Image smoke checks compare the FDB notice byte for byte.

Prepare the image's license build context with:

```sh
python3 tools/prepare_distribution_licenses.py --revision "$(git rev-parse HEAD)" --output .bricify-licenses
```

These changes do not certify all license obligations, all corresponding source
requirements, trademark questions, or every historical release. They correct
specific packaging omissions and add checks against recurrence.
