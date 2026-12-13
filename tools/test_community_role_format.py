# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import re
import unittest
from community_auth_format import read_integer, write_integer as enc
from community_role_format import convert_role, REMOVED_PERMISSIONS


def fixture(enabled=(0, 2, 3), disabled=(1, 218), tenant=False):
    prefix = enc(5) + enc(1) + bytes([tenant]) + enc(4) + b'role' + enc(1) + enc(42)
    body = prefix + enc(len(enabled)) + b''.join(map(enc, enabled))
    body += enc(len(disabled)) + b''.join(map(enc, disabled))
    return b'\x00' + enc(len(body)) + body, prefix


class RoleFormatTests(unittest.TestCase):
    def test_public_allow_and_deny_maps_are_preserved(self):
        record, prefix = fixture()
        converted, removed = convert_role(record, frozenset([0, 1, 3]))
        _, start = read_integer(converted, 1)
        expected = prefix + enc(2) + enc(0) + enc(3) + enc(1) + enc(1)
        self.assertEqual(converted[start:], expected)
        self.assertEqual(removed, 2)

    def test_unknown_permission_and_tenant_membership_are_refused(self):
        for record in [fixture(enabled=(9999,))[0], fixture(tenant=True)[0]]:
            with self.assertRaises(ValueError):
                convert_role(record, frozenset([0, 1, 3]))

    def test_malformed_frames_are_refused(self):
        record = fixture()[0]
        for malformed in [record[:-1], b'\x80' + record[1:], record + b'\x00']:
            with self.assertRaises(ValueError):
                convert_role(malformed, frozenset([0, 1, 3]))

    def test_manifest_tracks_community_permission_schema(self):
        root = Path(__file__).resolve().parents[1]
        schema = (root/'crates/registry/src/schema/enums.rs').read_text()
        body = schema.split('pub enum Permission {', 1)[1].split('\n}', 1)[0]
        codes = {int(v) for v in re.findall(r'^\s+\w+ = (\d+),', body, re.M)}
        manifest = set(json.loads((root/'tools/community_permission_ids.json').read_text()))
        self.assertEqual(codes, manifest)
        self.assertFalse(codes & REMOVED_PERMISSIONS)


if __name__ == '__main__':
    unittest.main()
