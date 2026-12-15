# SPDX-License-Identifier: AGPL-3.0-only
"""Audit real commit ancestry and tracked blobs without executing historical code."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
POLICY = '.community-history.json'
SHA = re.compile(r'[0-9a-f]{40}')
RESTRICTED = re.compile(
    r'^\s*(?:(?:\*|//|/\*+|#)\s*)?SPDX-License-Identifier:\s*(.*LicenseRef-SEL.*)$',
    re.M,
)


class GateError(Exception):
    pass


def git(repo, *args):
    env = os.environ.copy()
    env['GIT_NO_REPLACE_OBJECTS'] = '1'
    result = subprocess.run(
        ['git', '--no-replace-objects', '-C', str(repo), *args],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode:
        raise GateError(f'Git inspection failed ({args[0]}): '
                        + result.stderr.decode(errors='replace').strip())
    return result.stdout


def resolve(repo, ref):
    return git(repo, 'rev-parse', '--verify', '--end-of-options',
               ref + '^{commit}').decode().strip()


def read_policy(repo, commit, override=None):
    try:
        raw = override.read_bytes() if override else git(
            repo, 'cat-file', 'blob', f'{commit}:{POLICY}'
        )
        policy = json.loads(raw)
        approved = policy['approvedRoot']
        if policy.get('schemaVersion') != 1 or not isinstance(approved, str):
            raise ValueError('Expected schemaVersion 1 and approvedRoot string')
        if not SHA.fullmatch(approved) or approved == '0' * 40:
            raise ValueError('approvedRoot must be an approved full commit SHA; placeholders are forbidden')
        return approved
    except (OSError, ValueError, KeyError, TypeError, GateError) as error:
        raise GateError(f'Invalid or missing {POLICY}: {error}') from error


def path_errors(name):
    errors = []
    if name.startswith('crates/common/src/enterprise/') or re.search(
        r'\.sel\.[cm]?[jt]sx?$', name
    ):
        errors.append('proprietary module path')
    if name == 'resources/schema/schema.json.gz':
        errors.append('full proprietary schema')
    return errors


def blob_errors(data, cargo):
    try:
        text = data.decode()
    except UnicodeError:
        return ['Cargo manifest is not UTF-8'] if cargo else []
    errors = []
    if any(value.removesuffix('*/').strip() != 'AGPL-3.0-only OR LicenseRef-SEL'
           for value in RESTRICTED.findall(text)):
        errors.append('proprietary license declaration or snippet')
    if cargo:
        try:
            manifest = tomllib.loads(text)
            license_id = manifest.get('package', {}).get('license', '')
            if isinstance(license_id, str) and 'LicenseRef-SEL' in license_id and (
                license_id != 'AGPL-3.0-only OR LicenseRef-SEL'
            ):
                errors.append('proprietary Cargo package license')
            features = manifest.get('features', {})
            if not isinstance(features, dict) or any(
                not isinstance(values, list) or any(not isinstance(v, str) for v in values)
                for values in features.values()
            ):
                errors.append('unrecognized Cargo feature definitions')
            elif 'enterprise' in features or any(
                value == 'enterprise' or value.endswith('/enterprise')
                for values in features.values() for value in values
            ):
                errors.append('enterprise Cargo feature')
        except (tomllib.TOMLDecodeError, AttributeError, TypeError) as error:
            errors.append(f'invalid Cargo manifest: {error}')
    return errors


class BlobReader:
    def __init__(self, repo):
        env = os.environ.copy()
        env['GIT_NO_REPLACE_OBJECTS'] = '1'
        self.process = subprocess.Popen(
            ['git', '--no-replace-objects', '-C', str(repo), 'cat-file', '--batch'],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )

    def read(self, oid):
        self.process.stdin.write(oid.encode() + b'\n')
        self.process.stdin.flush()
        header = self.process.stdout.readline().decode().strip().split()
        if len(header) != 3 or header[1] != 'blob' or header[0] != oid:
            raise GateError(f'Could not read tracked blob {oid}')
        size = int(header[2])
        data = self.process.stdout.read(size)
        if len(data) != size or self.process.stdout.read(1) != b'\n':
            raise GateError(f'Incomplete tracked blob {oid}')
        return data

    def close(self):
        self.process.stdin.close()
        self.process.stdout.close()
        self.process.wait()


def audit(repo, ref='HEAD', config=None, main_ref=None, require_main_ancestor=False):
    for name in ('GIT_SHALLOW_FILE', 'GIT_GRAFT_FILE', 'GIT_REPLACE_REF_BASE'):
        if os.environ.get(name):
            raise GateError(f'Custom ancestry environment {name} is forbidden')
    if git(repo, 'rev-parse', '--is-shallow-repository').strip() != b'false':
        raise GateError('Shallow history is forbidden; fetch the complete selected lineage only')
    if git(repo, 'for-each-ref', '--format=%(refname)', 'refs/replace/').strip():
        raise GateError('Replacement refs are forbidden')
    graft = Path(git(repo, 'rev-parse', '--git-path', 'info/grafts').decode().strip())
    if not graft.is_absolute():
        graft = repo / graft
    if graft.exists():
        raise GateError('Legacy graft files are forbidden')
    commit = resolve(repo, ref)
    approved = read_policy(repo, commit, config)
    roots = git(repo, 'rev-list', '--max-parents=0', commit).decode().splitlines()
    if roots != [approved]:
        raise GateError(f'Expected the unique approved root {approved}; observed {roots}')
    if main_ref:
        main = resolve(repo, main_ref)
        if read_policy(repo, main) != approved:
            raise GateError('Candidate and selected main have different approved roots')
        main_roots = git(repo, 'rev-list', '--max-parents=0', main).decode().splitlines()
        if main_roots != [approved]:
            raise GateError('Selected main has an unapproved root or additional parent lineage')
        if require_main_ancestor:
            result = subprocess.run(
                ['git', '--no-replace-objects', '-C', str(repo), 'merge-base',
                 '--is-ancestor', commit, main],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={**os.environ, 'GIT_NO_REPLACE_OBJECTS': '1'},
            )
            if result.returncode:
                raise GateError('Release reference must be an exact commit on selected main')
    elif require_main_ancestor:
        raise GateError('--require-main-ancestor requires --main-ref')
    # All parents are traversed, including merge second parents. No historical
    # code is imported/executed. ls-tree avoids export-ignore/export-subst hiding
    # tracked material from an archive-based audit.
    commits = git(repo, 'rev-list', '--topo-order', commit).decode().splitlines()
    cache = {}
    issues = []
    reader = BlobReader(repo)
    try:
        for oid in commits:
            entries = git(repo, 'ls-tree', '-r', '-z', oid).split(b'\0')
            for entry in entries:
                if not entry:
                    continue
                metadata, raw_name = entry.split(b'\t', 1)
                mode, kind, blob = metadata.decode().split()
                name = raw_name.decode('utf-8', errors='surrogateescape')
                errors = path_errors(name)
                if kind != 'blob' or mode == '120000':
                    errors.append('submodules/symlinks require explicit source review')
                else:
                    key = (blob, Path(name).name == 'Cargo.toml')
                    if key not in cache:
                        cache[key] = blob_errors(reader.read(blob), key[1])
                    errors.extend(cache[key])
                issues.extend(f'{oid[:12]}:{name}: {error}' for error in errors)
                if len(issues) >= 100:
                    raise GateError('\n'.join(issues[:100]) + '\nFurther issues omitted')
    finally:
        reader.close()
    if issues:
        raise GateError('\n'.join(issues))
    return {'commit': commit, 'approvedRoot': approved,
            'commits': len(commits), 'checkedBlobKinds': len(cache)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=ROOT)
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--main-ref')
    parser.add_argument('--require-main-ancestor', action='store_true')
    args = parser.parse_args()
    try:
        result = audit(args.repo.resolve(), args.ref, args.config,
                       args.main_ref, args.require_main_ancestor)
    except (GateError, OSError, ValueError) as error:
        sys.exit(f'Clean history audit failed: {error}')
    print('Clean history audit passed: ' + json.dumps(result, sort_keys=True))
