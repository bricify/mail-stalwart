# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministically export the public-license portion; never execute upstream code."""
import argparse
from pathlib import Path
import re
import shutil
import tomllib

LICENSE = re.compile(r'^\s*(?:(?:\*|//|/\*+|#)\s*)?SPDX-License-Identifier:\s*(.*?)\s*$', re.M)
BEGIN = re.compile(r'^(?P<prefix>.*?)//\s*SPDX-SnippetBegin\s*$')
END = re.compile(r'^(?P<prefix>.*?)//\s*SPDX-SnippetEnd\s*$')
ALLOW = 'AGPL-3.0-only OR LicenseRef-SEL'


def licenses(source):
    return [value.removesuffix('*/').strip() for value in LICENSE.findall(source)]


def split_args(source):
    parts = []; start = 0; depth = 0; quoted = False; escaped = False
    for index, char in enumerate(source):
        if quoted:
            if escaped: escaped = False
            elif char == '\\': escaped = True
            elif char == '"': quoted = False
        elif char == '"': quoted = True
        elif char == '(': depth += 1
        elif char == ')': depth -= 1
        elif char == ',' and depth == 0:
            parts.append(source[start:index].strip()); start = index + 1
    parts.append(source[start:].strip())
    return [part for part in parts if part]


def cfg(expression):
    expression = expression.strip()
    if re.fullmatch(r'feature\s*=\s*"enterprise"', expression): return False
    match = re.fullmatch(r'(all|any|not)\s*\((.*)\)', expression, re.S)
    if not match: return expression
    name, inner = match.groups(); args = [cfg(part) for part in split_args(inner)]
    if name == 'not':
        if len(args) != 1: raise ValueError('Unexpected cfg not expression')
        return not args[0] if isinstance(args[0], bool) else f'not({args[0]})'
    if name == 'all':
        if False in args: return False
        args = [arg for arg in args if arg is not True]
        if not args: return True
    else:
        if True in args: return True
        args = [arg for arg in args if arg is not False]
        if not args: return False
    return args[0] if len(args) == 1 else name + '(' + ', '.join(args) + ')'


def rewrite_cfg(source):
    def replace(match):
        kind, expression = match.groups()
        if 'enterprise' not in expression: return match.group()
        if kind == 'cfg_attr':
            args = split_args(expression); condition = cfg(args[0]); attributes = args[1:]
            if condition is False: return ''
            if condition is True: return '\n'.join('#[' + value + ']' for value in attributes)
            return '#[cfg_attr(' + str(condition) + ', ' + ', '.join(attributes) + ')]'
        condition = cfg(expression)
        if condition is True: return ''
        if condition is False: return '#[cfg(any())]'
        return '#[cfg(' + condition + ')]'
    source = re.sub(r'#\[\s*(cfg|cfg_attr)\s*\((.*?)\)\s*\]', replace, source, flags=re.S)
    source = re.sub(r'cfg!\(\s*feature\s*=\s*"enterprise"\s*\)', 'false', source)
    return source


def strip_snippets(source, filename):
    lines = source.splitlines(keepends=True); output = []; index = 0
    while index < len(lines):
        begin = BEGIN.match(lines[index].rstrip('\r\n'))
        if not begin:
            output.append(lines[index]); index += 1; continue
        end = index + 1
        while end < len(lines) and not END.match(lines[end].rstrip('\r\n')):
            if BEGIN.match(lines[end].rstrip('\r\n')): raise ValueError(f'Nested snippet: {filename}:{end+1}')
            end += 1
        if end == len(lines): raise ValueError(f'Unclosed snippet: {filename}:{index+1}')
        block = ''.join(lines[index:end+1]); identifiers = licenses(block)
        if any('LicenseRef-SEL' in value and value != ALLOW for value in identifiers):
            # Code before a begin comment is outside the marked region. Code
            # before the end marker is inside the region and is removed.
            prefix = begin.group('prefix')
            if prefix.strip(): output.append(prefix.rstrip() + '\n')
        else: output.extend(lines[index:end+1])
        index = end + 1
    return ''.join(output)


def cargo(source, removed_packages=()):
    lines = source.splitlines(keepends=True); output = []; section = ''; index = 0
    while index < len(lines):
        line = lines[index]; table = re.match(r'^\s*\[([^\]]+)\]', line)
        if table: section = table.group(1)
        if section == 'features' and re.match(r'^\s*enterprise\s*=', line):
            assignment = line; index += 1
            while True:
                try: tomllib.loads(assignment); break
                except tomllib.TOMLDecodeError:
                    if index >= len(lines): raise ValueError('Unclosed enterprise feature definition')
                    assignment += lines[index]; index += 1
            continue
        if 'dependencies' in section and any(re.match(
            r'^\s*' + re.escape(name) + r'\s*=', line
        ) for name in removed_packages):
            index += 1
            continue
        for name in removed_packages:
            line = re.sub(r'([\"\'])crates/' + re.escape(name) + r'\1\s*,?', '', line)
        # Remove only literal enterprise feature selectors, not dual-license
        # declarations or original copyright notices.
        line = re.sub(r'([\"\'])(?:[^\"\'\n]*/)?enterprise\1\s*,?', '', line)
        output.append(line); index += 1
    result = ''.join(output); tomllib.loads(result)
    return result


def sanitize(root):
    workflows = root / '.github/workflows'
    if workflows.exists(): shutil.rmtree(workflows)
    for relative in ['resources/schema/schema.json.gz', 'resources/schema/schema.json.sha256']:
        path = root / relative
        if path.exists(): path.unlink()
    removed_packages = []
    for manifest in sorted(root.glob('crates/*/Cargo.toml')):
        lib = manifest.parent / 'src/lib.rs'
        if lib.is_file() and licenses(lib.read_text())[:1] == ['LicenseRef-SEL']:
            rust = list(manifest.parent.rglob('*.rs'))
            if all(licenses(p.read_text())[:1] == ['LicenseRef-SEL'] for p in rust):
                removed_packages.append(tomllib.loads(manifest.read_text())['package']['name'])
                shutil.rmtree(manifest.parent)
    for path in sorted(root.rglob('*')):
        if not path.is_file(): continue
        try: source = path.read_text()
        except UnicodeError: continue
        identifiers = licenses(source)
        if identifiers and identifiers[0] == 'LicenseRef-SEL':
            if path.suffix == '.license':
                asset = path.with_suffix('')
                if asset.is_file(): asset.unlink()
            path.unlink(); continue
        if re.search(r'\.sel\.[cm]?[jt]sx?$', path.name):
            raise ValueError(f'Unclassified proprietary entry point: {path.relative_to(root)}')
        updated = source
        if path.suffix in {'.rs', '.ts', '.tsx', '.js', '.jsx', '.css'}:
            updated = strip_snippets(updated, str(path.relative_to(root)))
        if path.suffix == '.rs': updated = rewrite_cfg(updated)
        if path.name == 'Cargo.toml': updated = cargo(updated, removed_packages)
        if path.name.startswith('Dockerfile'):
            updated = re.sub(r'(?<=\s)enterprise(?=\s|\")', '', updated)
        if updated != source: path.write_text(updated)
    for path in root.rglob('*'):
        if not path.is_file(): continue
        try: source = path.read_text()
        except UnicodeError: continue
        if any('LicenseRef-SEL' in value and value != ALLOW for value in licenses(source)):
            raise ValueError(f'Remaining restricted license: {path.relative_to(root)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--project', choices=['server', 'webui'], required=True)
    parser.add_argument('--upstream-sha', required=True)
    args = parser.parse_args()
    if not re.fullmatch('[0-9a-f]{40}', args.upstream_sha): parser.error('Expected complete upstream SHA')
    if args.output.exists(): parser.error('Output must not exist')
    shutil.copytree(args.input, args.output, ignore=shutil.ignore_patterns('.git'))
    sanitize(args.output)
    print(f'Sanitized {args.project} from {args.upstream_sha}; workflows excluded.')


if __name__ == '__main__': main()
