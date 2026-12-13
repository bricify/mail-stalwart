# SPDX-License-Identifier: AGPL-3.0-only
"""Fail builds if proprietary Stalwart implementation is reintroduced."""
from pathlib import Path
import re
import subprocess
import sys
import tomllib

root = Path(__file__).resolve().parents[1]
paths = subprocess.check_output(
    ['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=root
).decode().split('\0')
restricted = re.compile(
    r'^\s*(?:(?:\*|//|/\*+|#)\s*)?SPDX-License-Identifier:\s*(.*LicenseRef-SEL.*)$', re.M
)
errors = []
checked = 0
for name in sorted(set(paths)):
    path = root / name
    if not name or not path.is_file():
        continue
    try:
        text = path.read_text()
    except UnicodeError:
        continue
    checked += 1
    restricted_licenses = restricted.findall(text)
    if any(license.removesuffix('*/').strip() != 'AGPL-3.0-only OR LicenseRef-SEL' for license in restricted_licenses):
        errors.append(f'{name}: proprietary license declaration or snippet')
    if path.name == 'Cargo.toml':
        manifest = tomllib.loads(text)
        license = manifest.get('package', {}).get('license', '')
        if 'LicenseRef-SEL' in license and license != 'AGPL-3.0-only OR LicenseRef-SEL':
            errors.append(f'{name}: proprietary Cargo package license')
        features = manifest.get('features', {})
        if 'enterprise' in features or any(
            'enterprise' in values or any(v.endswith('/enterprise') for v in values)
            for values in features.values()
        ):
            errors.append(f'{name}: enterprise Cargo feature')
    if name.startswith('crates/common/src/enterprise/') or re.search(r'\.sel\.[cm]?[jt]sx?$', name):
        errors.append(f'{name}: proprietary module path')
if (root / 'resources/schema/schema.json.gz').exists():
    errors.append('resources/schema/schema.json.gz: full proprietary schema')
if errors:
    print('\n'.join(errors), file=sys.stderr)
    raise SystemExit(1)
print(f'Community source audit passed ({checked} text files).')
