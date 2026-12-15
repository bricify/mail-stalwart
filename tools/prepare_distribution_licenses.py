# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare image notices, including attribution from workspace crates."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def prepare(output, revision):
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('Expected the complete source commit SHA')
    output.mkdir(parents=True, exist_ok=True)
    for name in ('AGPL-3.0-only.txt', 'Apache-2.0.txt', 'MIT.txt', 'Unlicense.txt'):
        shutil.copyfile(ROOT / 'LICENSES' / name, output / name)
    shutil.copyfile(ROOT / 'COMMUNITY.md', output / 'NOTICE.md')
    (output / 'SOURCE.txt').write_text(
        f'Corresponding source: https://github.com/bricify/mail-stalwart/tree/{revision}\n'
    )
    tracked = subprocess.check_output(
        ['git', 'ls-files', '-z', 'crates'], cwd=ROOT
    ).decode().split('\0')
    notices = [name for name in tracked if name and re.match(
        r'^(?:licen[sc]e|notice|copying)(?:[.-]|$)', Path(name).name, re.I
    )]
    if 'crates/fdb/NOTICE' not in notices:
        raise ValueError('FoundationDB attribution must be included')
    sections = []
    for name in sorted(notices):
        target = output / 'workspace' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
        sections.append(f'{name}\n\n{(ROOT / name).read_text()}')
    (output / 'THIRD_PARTY_NOTICES.txt').write_text('\n\n-----\n\n'.join(sections))
    print(f'Prepared distribution licenses and {len(notices)} workspace notices.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.output, args.revision)
