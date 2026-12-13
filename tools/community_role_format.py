# SPDX-License-Identifier: AGPL-3.0-only
"""Remove only known unavailable permission codes from a legacy role record.

Public role bindings, descriptions, and public allow/deny entries are preserved.
No database access is performed. The numeric removed codes are compatibility
facts from the same upstream schema version, not enterprise implementations.
"""
from community_auth_format import read_integer, write_integer, write_block_length

REMOVED_PERMISSIONS = frozenset([
    2, 218, 219, 221, 250, 251, 252, 253, 254, 255, 256, 257, 258, 259,
    280, 281, 282, 283, 363, 364, 414, 415, 418, 419, 545, 546, 594, 597,
    613, 614, 615, 616, 617, 627, 628, 634, 635, 686, 687, 688, 689, 690,
])


def convert_role(record: bytes, allowed: frozenset[int]) -> tuple[bytes, int]:
    if not record or record[0] != 0:
        raise ValueError('Unsupported role record version or compression')
    length, start = read_integer(record, 1)
    if start + length != len(record):
        raise ValueError('Invalid role block length')
    fields, p = read_integer(record, start)
    flags, p = read_integer(record, p)
    if fields != 5 or flags != 1 or p >= len(record) or record[p] != 0:
        raise ValueError('Unexpected role layout or populated tenant membership')
    p += 1
    size, p = read_integer(record, p)
    if p + size > len(record):
        raise ValueError('Truncated role description')
    record[p:p + size].decode('utf-8')
    p += size
    count, p = read_integer(record, p)
    if count > len(record) - p:
        raise ValueError('Invalid parent role count')
    for _ in range(count):
        _, p = read_integer(record, p)
    prefix = record[start:p]
    permission_maps = []
    removed = 0
    for _ in range(2):
        count, p = read_integer(record, p)
        if count > len(record) - p:
            raise ValueError('Invalid permission count')
        retained = []
        for _ in range(count):
            permission, p = read_integer(record, p)
            if permission in allowed:
                retained.append(permission)
            elif permission in REMOVED_PERMISSIONS:
                removed += 1
            else:
                raise ValueError('Unknown permission outside the reviewed removed-code set')
        permission_maps.append(write_integer(len(retained)) + b''.join(map(write_integer, retained)))
    if p != len(record):
        raise ValueError('Trailing role fields')
    body = prefix + b''.join(permission_maps)
    return b'\x00' + write_block_length(len(body)) + body, removed
