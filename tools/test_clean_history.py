# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise actual Git ancestry; a clean merge tree is not clean history."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).with_name('check_clean_history.py')
AGPL = '// SPDX-License-Identifier: AGPL-3.0-only\n'
SEL = '// SPDX-License-Identifier: LicenseRef-SEL\n'


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'repo'
        self.root.mkdir()
        self.env = {**os.environ, 'GIT_AUTHOR_NAME': 'History test',
                    'GIT_AUTHOR_EMAIL': 'history@example.invalid',
                    'GIT_COMMITTER_NAME': 'History test',
                    'GIT_COMMITTER_EMAIL': 'history@example.invalid'}
        self.git('init', '-q', '-b', 'main')
        self.write('src/public.rs', AGPL + 'pub fn public() {}\n')
        self.base = self.commit('Clean community root')
        self.policy(self.base)
        self.commit('Record approved root')

    def git(self, *args):
        return subprocess.check_output(
            ['git', '-C', str(self.root), *args], env=self.env,
            stderr=subprocess.DEVNULL,
        ).decode().strip()

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def policy(self, root):
        self.write('.community-history.json', json.dumps({
            'schemaVersion': 1, 'approvedRoot': root,
        }))

    def commit(self, name):
        self.git('add', '.')
        self.git('commit', '-q', '-m', name)
        return self.git('rev-parse', 'HEAD')

    def gate(self, expected, *args, directory=None, error=None):
        result = subprocess.run(
            [sys.executable, str(CHECK), '--repo', str(directory or self.root), *args],
            env=self.env, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode == 0, expected, result.stdout + result.stderr)
        if error:
            self.assertIn(error, result.stderr)
        return result

    def test_clean_full_lineage(self):
        self.gate(True)

    def test_sel_at_tip(self):
        self.write('src/proprietary.rs', SEL)
        self.commit('Contaminate current tree')
        self.gate(False, error='proprietary license')

    def test_removed_sel_remains_in_history(self):
        self.write('src/proprietary.rs', SEL)
        self.commit('Historical contamination')
        (self.root / 'src/proprietary.rs').unlink()
        self.commit('Current tree clean again')
        self.gate(False, error='proprietary license')

    def test_clean_ours_merge_rejects_dirty_second_parent(self):
        self.git('checkout', '-q', '-b', 'dirty')
        self.write('src/hidden.rs', SEL)
        self.commit('Dirty parallel ancestry')
        self.git('checkout', '-q', 'main')
        self.git('merge', '-q', '--no-ff', '-s', 'ours', 'dirty', '-m', 'Clean tree merge')
        self.assertFalse((self.root / 'src/hidden.rs').exists())
        self.gate(False, error='proprietary license')

    def test_full_extra_clean_root_is_rejected(self):
        self.git('checkout', '-q', '--orphan', 'unrelated')
        self.git('rm', '-q', '-r', '-f', '--ignore-unmatch', '.')
        self.write('other.rs', AGPL)
        self.commit('Other clean root')
        self.git('checkout', '-q', 'main')
        self.git('merge', '-q', '--no-ff', '--allow-unrelated-histories', '-s', 'ours',
                 'unrelated', '-m', 'Merge unrelated clean tree')
        self.gate(False, error='unique approved root')

    def test_shallow_clone_is_rejected(self):
        clone = Path(self.temp.name) / 'shallow'
        subprocess.run(['git', 'clone', '-q', '--depth', '1', '--no-tags',
                        self.root.as_uri(), str(clone)], check=True, env=self.env)
        self.gate(False, directory=clone, error='Shallow history')

    def test_wrong_root_is_rejected(self):
        self.policy('1' * 40)
        self.commit('Wrong approval')
        self.gate(False, error='unique approved root')

    def test_placeholder_root_is_rejected(self):
        self.policy('PENDING_CLEAN_ROOT')
        self.commit('Unapproved placeholder')
        self.gate(False, error='placeholders are forbidden')

    def test_uncommitted_policy_cannot_replace_commit_policy(self):
        self.policy('PENDING_UNCOMMITTED_ROOT')
        self.gate(True)

    def test_missing_policy_is_rejected(self):
        (self.root / '.community-history.json').unlink()
        self.commit('Missing policy')
        self.gate(False, error='Invalid or missing')

    def test_replace_ref_is_rejected(self):
        tip = self.git('rev-parse', 'HEAD')
        self.git('replace', tip, self.base)
        self.gate(False, error='Replacement refs')

    def test_legacy_graft_is_rejected(self):
        (self.root / '.git/info/grafts').write_text(self.git('rev-parse', 'HEAD') + '\n')
        self.gate(False, error='graft')

    def test_export_ignore_cannot_hide_source(self):
        self.write('.gitattributes', 'src/hidden.rs export-ignore\n')
        self.write('src/hidden.rs', SEL)
        self.commit('Archive-hidden contamination')
        self.gate(False, error='proprietary license')

    def test_cargo_enterprise_is_rejected(self):
        self.write('Cargo.toml', '[package]\nname="test"\nversion="0.1.0"\n'
                   '[features]\nenterprise=[]\n')
        self.commit('Restricted feature')
        self.gate(False, error='enterprise Cargo feature')

    def test_transitive_enterprise_is_rejected(self):
        self.write('Cargo.toml', '[features]\nother=["dependency/enterprise"]\n')
        self.commit('Restricted transitive feature')
        self.gate(False, error='enterprise Cargo feature')

    def test_cargo_sel_license_is_rejected(self):
        self.write('Cargo.toml', '[package]\nlicense="LicenseRef-SEL"\n')
        self.commit('Restricted package')
        self.gate(False, error='proprietary Cargo package license')

    def test_restricted_paths_are_rejected(self):
        self.write('src/hidden.sel.ts', 'export {};\n')
        self.write('resources/schema/schema.json.gz', 'binary fixture')
        self.write('crates/common/src/enterprise/hidden.rs', AGPL)
        self.commit('Restricted paths')
        self.gate(False, error='proprietary module path')

    def test_dual_license_option_is_allowed(self):
        self.write('src/option.rs', '// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL\n')
        self.commit('Allowed AGPL option')
        self.gate(True)

    def test_release_pin_must_be_on_main(self):
        self.git('checkout', '-q', '-b', 'candidate')
        self.write('src/new.rs', AGPL)
        self.commit('Unmerged candidate')
        self.gate(True, '--main-ref', 'main')
        self.gate(False, '--main-ref', 'main', '--require-main-ancestor',
                  error='exact commit on selected main')

    def test_main_pin_from_different_approved_root_is_rejected(self):
        self.git('checkout', '-q', '--orphan', 'candidate')
        self.git('rm', '-q', '-r', '-f', '--ignore-unmatch', '.')
        self.write('src/other.rs', AGPL)
        other_root = self.commit('Other approved root')
        self.policy(other_root)
        self.commit('Self-approved candidate')
        self.gate(False, '--main-ref', 'main', error='different approved roots')

    def test_selected_fetch_excludes_raw_branch_and_tags(self):
        self.git('checkout', '-q', '-b', 'raw-reference')
        self.write('src/sel.rs', SEL)
        dirty = self.commit('Raw reference content')
        self.git('tag', 'raw-tag')
        self.git('checkout', '-q', 'main')
        self.git('tag', 'main-tag')
        clone = Path(self.temp.name) / 'selected-main'
        subprocess.run(['git', 'clone', '-q', '--depth', '1', '--single-branch',
                        '--no-tags', '--branch', 'main', self.root.as_uri(), str(clone)],
                       check=True, env=self.env)
        subprocess.run(['git', '-C', str(clone), 'fetch', '-q', '--no-tags',
                        '--unshallow', 'origin', self.git('rev-parse', 'main'),
                        '+refs/heads/main:refs/remotes/origin/main'], check=True, env=self.env)
        self.gate(True, '--main-ref', 'refs/remotes/origin/main',
                  '--require-main-ancestor', directory=clone)
        tags = subprocess.check_output(['git', '-C', str(clone), 'tag'], env=self.env)
        self.assertEqual(tags, b'')
        refs = subprocess.check_output(['git', '-C', str(clone), 'for-each-ref',
                                        '--format=%(refname)'], env=self.env)
        self.assertNotIn(b'raw-reference', refs)
        missing = subprocess.run(['git', '-C', str(clone), 'cat-file', '-e', dirty],
                                 env=self.env, capture_output=True)
        self.assertNotEqual(missing.returncode, 0)

    def test_selected_feature_fetch_can_complete_its_own_ancestry(self):
        self.git('checkout', '-q', '-b', 'candidate')
        self.write('src/new.rs', AGPL)
        candidate = self.commit('Clean feature branch')
        clone = Path(self.temp.name) / 'selected-feature'
        subprocess.run(['git', 'clone', '-q', '--depth', '1', '--single-branch',
                        '--no-tags', '--branch', 'candidate', self.root.as_uri(), str(clone)],
                       check=True, env=self.env)
        subprocess.run(['git', '-C', str(clone), 'config', 'remote.origin.fetch',
                        '+refs/heads/main:refs/remotes/origin/main'], check=True, env=self.env)
        subprocess.run(['git', '-C', str(clone), 'fetch', '-q', '--no-tags',
                        '--unshallow', 'origin', candidate,
                        '+refs/heads/main:refs/remotes/origin/main'], check=True, env=self.env)
        self.gate(True, '--main-ref', 'refs/remotes/origin/main', directory=clone)

    def test_approved_main_pin_is_allowed(self):
        self.gate(True, '--main-ref', 'main', '--require-main-ancestor')


if __name__ == '__main__':
    unittest.main()
