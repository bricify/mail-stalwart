#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Emit only aggregate cache failure classes; never print raw cache URLs/tokens."""
import collections
import json
import os
from pathlib import Path
import re

path = os.environ.get('SCCACHE_ERROR_LOG')
counts = collections.Counter()
if path and Path(path).is_file():
    with Path(path).open(errors='replace') as stream:
        for line in stream:
            if not any(word in line.lower() for word in ('error', 'failed', 'warn')):
                continue
            for code in re.findall(r'\b(?:400|401|403|409|413|429|500|502|503|504)\b', line):
                counts['http_' + code] += 1
            for name in ('AlreadyExists', 'RateLimited', 'PermissionDenied', 'Timeout', 'quota'):
                if name.lower() in line.lower():
                    counts[name] += 1
print(json.dumps({'cacheDiagnosticClasses':dict(counts), 'logAvailable': bool(path and Path(path).is_file())}))
