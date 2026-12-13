# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the release gate against deliberately contaminated source trees."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

AUDIT = pathlib.Path(__file__).with_name('check_community.py')

class CommunityGateTests(unittest.TestCase):
    def check_tree(self, files, expected_success):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            subprocess.run(['git', 'init', '-q', directory], check=True)
            (root / 'tools').mkdir()
            shutil.copy(AUDIT, root / 'tools/check_community.py')
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            result = subprocess.run(
                ['python3', str(root / 'tools/check_community.py')],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode == 0, expected_success, result.stdout + result.stderr)

    def test_sel_file_is_rejected(self):
        self.check_tree({'src/file.rs': '// SPDX-License-Identifier: LicenseRef-SEL\n'}, False)

    def test_sel_snippet_in_agpl_file_is_rejected(self):
        self.check_tree({'src/file.rs': '// SPDX-License-Identifier: AGPL-3.0-only\n// SPDX-SnippetBegin\n// SPDX-License-Identifier: LicenseRef-SEL\n'}, False)

    def test_sidecar_license_is_rejected(self):
        self.check_tree({'asset.svg.license': 'SPDX-License-Identifier: LicenseRef-SEL\n'}, False)

    def test_cargo_package_license_is_rejected(self):
        self.check_tree({'Cargo.toml': '[package]\nname = "fixture"\nlicense = "LicenseRef-SEL"\n'}, False)

    def test_agpl_option_and_copyright_are_allowed(self):
        self.check_tree({'src/file.rs': '// SPDX-FileCopyrightText: Upstream author\n// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL\n'}, True)

    def test_enterprise_feature_is_rejected(self):
        self.check_tree({'Cargo.toml': '[features]\nenterprise = []\n'}, False)

    def test_transitive_enterprise_feature_is_rejected(self):
        self.check_tree({'Cargo.toml': '[features]\nother = ["dependency/enterprise"]\n'}, False)

    def test_sel_frontend_entry_is_rejected(self):
        self.check_tree({'src/entry.sel.ts': 'export {};\n'}, False)

    def test_full_schema_is_rejected(self):
        self.check_tree({'resources/schema/schema.json.gz': 'fixture'}, False)

if __name__ == '__main__':
    unittest.main()
