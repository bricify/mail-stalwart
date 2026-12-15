# SPDX-License-Identifier: AGPL-3.0-only
"""Convert the empty legacy authentication slot to the community wire format.

This handles data, not enterprise functionality. It refuses populated tenant
bindings unless their exact IDs are explicitly identified as unused templates.
It also refuses compressed records, unknown versions and unexpected layouts. Run only
against an offline, backed-up store after validating an isolated copy. Database
edition changes and store writes are deliberately outside this converter.
"""
import argparse
import base64
from pathlib import Path


def read_integer(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError('Truncated integer')
    first = data[offset]
    width = 9 if first == 0 else (first & -first).bit_length()
    end = offset + width
    if end > len(data):
        raise ValueError('Truncated integer payload')
    if width == 9:
        return int.from_bytes(data[offset + 1:end], 'little'), end
    return int.from_bytes(data[offset:end], 'little') >> width, end


def write_integer(value: int) -> bytes:
    if not 0 <= value < 1 << 64:
        raise ValueError('Integer outside u64 range')
    width = max(1, (value.bit_length() + 6) // 7)
    if width > 8:
        return b'\x00' + value.to_bytes(8, 'little')
    return ((value << width) | (1 << (width - 1))).to_bytes(width, 'little')


def write_block_length(value: int) -> bytes:
    """Match the public registry serializer's reserved short-block header."""
    return ((value << 2) | 2).to_bytes(2, 'little') if value < 1 << 14 else write_integer(value)


def convert_authentication(record: bytes, *, discard_role_ids: tuple[int, ...] | None = None) -> bytes:
    if not record or record[0] != 0:
        raise ValueError('Only uncompressed authentication record version 0 is supported')
    size, body_start = read_integer(record, 1)
    if body_start + size != len(record):
        raise ValueError('Authentication block length does not match its payload')
    fields, offset = read_integer(record, body_start)
    flags, offset = read_integer(record, offset)
    if fields != 13 or flags != 5 or offset >= len(record):
        raise ValueError('Unexpected authentication field layout')
    bitmap = record[offset]
    offset += 1
    if bitmap & ~31:
        raise ValueError('Unknown authentication flags')
    if bitmap & 1:
        _, offset = read_integer(record, offset)
    # Preserve the two public role maps byte for byte.
    for _ in range(2):
        count, offset = read_integer(record, offset)
        if count > len(record) - offset:
            raise ValueError('Invalid public role map length')
        for _ in range(count):
            _, offset = read_integer(record, offset)
    slot_start = offset
    count, slot_end = read_integer(record, slot_start)
    if count > len(record) - slot_end:
        raise ValueError('Invalid legacy role map length')
    roles = []
    for _ in range(count):
        role, slot_end = read_integer(record, slot_end)
        roles.append(role)
    if roles and tuple(roles) != discard_role_ids:
        raise ValueError('Nonempty legacy tenant bindings require an exact, reviewed discard list')
    if discard_role_ids is not None and tuple(roles) != discard_role_ids:
        raise ValueError('Reviewed discard list does not match the record')
    if slot_end >= len(record):
        raise ValueError('Missing public authentication settings')
    # The community serializer reserves an empty, length-delimited block here.
    empty_block = bytes.fromhex('0a000101')
    body = record[body_start:slot_start] + empty_block + record[slot_end:]
    return b'\x00' + write_block_length(len(body)) + body


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='File containing one base64 legacy record')
    parser.add_argument('output', type=Path, help='New base64 record; must not already exist')
    parser.add_argument('--discard-unused-tenant-role-ids',
                        help='Exact ordered IDs, comma separated; requires a verified tenant-free store')
    args = parser.parse_args()
    source = base64.b64decode(args.input.read_text().strip(), validate=True)
    discard_ids = (tuple(int(value) for value in args.discard_unused_tenant_role_ids.split(','))
                   if args.discard_unused_tenant_role_ids else None)
    converted = convert_authentication(source, discard_role_ids=discard_ids)
    with args.output.open('x', encoding='ascii') as output:
        output.write(base64.b64encode(converted).decode('ascii') + '\n')
    args.output.chmod(0o600)
    print('Authentication format converted; no database was opened or modified.')


if __name__ == '__main__':
    main()
