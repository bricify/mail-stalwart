# Community distribution and maintenance

Bricify modifications are distributed under AGPL-3.0-only. Original copyright,
AGPL-option notices and license texts remain available. SEL-only implementations
are excluded. This is a source policy, not a claim that retaining an upstream
reference or using GitHub fork facilities is itself a license violation.

`main` descends from a reviewed, parentless community baseline (`upstream-community`).
`.community-history.json` maps that root to the exact official upstream revision,
rule and compatibility patch hashes. The entire main ancestry is checked before
release. Existing `upstream` and reference branches/tags remain historical records;
never merge their raw history or legacy development branches into clean main.

The private `bricify/mail-maintenance` repository locks upstream versions and prepares
sanitized candidates. Public reproduction inputs are in `tools/community/`.
Run sanitize.py with --input RAW --output CLEAN --project server|webui and
--upstream-sha from baseline.json, then apply compat.patch to CLEAN. The manifest
locks both sanitized and compatible Git trees. Copyright and license notices
must be retained. Automated scans do not replace provenance review.

Future compatible baselines descend from the previous clean baseline, while
source mapping records official upstream revisions separately. Merge only that
clean lineage into main after review, history gate, tests and build verification.
Changes from old work branches require reviewed content-only cherry-picks/squashes.
See docs/CLEAN-HISTORY.md for the complete ancestry gate and selected-fetch rules.

The application provides exact corresponding source links and bundled licenses.
Existing Bricify community features are preserved by the clean-history migration.
