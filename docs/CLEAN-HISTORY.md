# Community history release gate

The release rule is about every commit reachable from the selected main lineage,
not every ref in the repository. Original upstream/reference branches and tags
are separate records. Retaining them is not itself proof of license-key bypass
or a legal violation. This is the chosen community release-history requirement.

## Policy

Commit `.community-history.json` in the maintained import commit after creating
and reviewing the clean community root:

```json
{"schemaVersion": 1, "approvedRoot": "PENDING_APPROVED_CLEAN_ROOT"}
```

The placeholder above is intentionally invalid. Publication fails until a full
reviewed 40-character root commit SHA is recorded. The root does not need to
contain a self-referential policy file; the maintained import commit does.
Source provenance/mapping metadata can be added without changing these fields.

`python3 tools/check_clean_history.py` reads the policy from the inspected
commit, not from an uncommitted working-tree replacement. For offline review,
`--config FILE` explicitly selects an external policy; release CI does not use
that override.

The checker rejects shallow repositories, replacement refs, grafts, unsupported
submodules/symlinks, a wrong root and multiple roots. It follows every parent,
including merge second parents, and checks all tracked blobs in all ancestors
against the SPDX, restricted path, Cargo enterprise and full-schema rules.
It does not execute historical code. It uses `ls-tree` and `cat-file` so archive
attributes cannot hide restricted files. Matching the approved root alone does
not excuse a dirty intermediate commit.

## Selected fetches

Do not use checkout with `fetch-depth: 0`: that can fetch all original branches
and tags. CI starts with a one-commit checkout and then fetches only the selected
candidate SHA and `refs/heads/main`, with `--no-tags` and an explicit main-only
remote refspec. `--unshallow` completes only those requested histories. An
untrusted candidate can have dirty ancestors; those are necessarily inspected
and rejected before any release build. Other unrequested raw refs are not fetched.

`--main-ref refs/remotes/origin/main` requires the candidate and selected main to
have the same unique approved root. Publishing adds `--require-main-ancestor`,
so the exact release commit must already be on that main lineage. Both the
backend and pinned WebUI are checked. A manual `webui_ref` must be a full SHA;
a clean-looking legacy tip, a different self-approved root or an unmerged feature
commit cannot be published as an approved WebUI release.

The initial workflow pin `PENDING_CLEAN_WEBUI_COMMIT` deliberately fails until
the reviewed new WebUI import SHA is known. Record that same SHA in both backend
workflows. Keep old exact-SHA source URLs available through frozen reference
refs before moving main; replacing main does not rewrite existing images or
historical Actions records.

The backend verification workflow deliberately has no path-ignore filter and
also runs on main pull requests: a merge can import dirty ancestors even when its
resulting tree changes only documentation or no source files. Main protection
must require this check. The image publishing job may still skip documentation
changes; it is not the only history enforcement surface.

## Verification

`python3 tools/test_clean_history.py` constructs temporary real Git graphs. It
covers clean histories, dirty intermediate snapshots, clean `ours` merge trees
with dirty second parents, unrelated extra roots, shallow clones, replace/graft
tricks, archive-hidden files, proprietary feature/package/path cases, and release
pins from the wrong lineage. Fetch tests verify that completing selected history
does not fetch a raw side branch or even an otherwise reachable tag.
