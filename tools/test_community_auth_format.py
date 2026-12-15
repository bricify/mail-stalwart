# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from community_auth_format import convert_authentication, read_integer, write_integer


def fixture(directory=False, tenant_count=0):
    encode = write_integer
    prefix = encode(13) + encode(5) + bytes([1 if directory else 0])
    if directory:
        prefix += encode(42)
    prefix += encode(2) + encode(100) + encode(200)
    prefix += encode(1) + encode(300)
    # Remaining public fields are opaque to the converter and must be preserved.
    suffix = encode(1) + encode(400) + encode(0) + encode(8) + encode(128) + encode(2)
    body = prefix + encode(tenant_count) + b''.join(encode(700 + i) for i in range(tenant_count)) + suffix
    return b'\x00' + encode(len(body)) + body, prefix, suffix


class FormatTests(unittest.TestCase):
    def test_integer_boundaries(self):
        for value in [0, 1, 127, 128, 16383, 16384, 2**21, 2**28, 2**56 - 1, 2**56, 2**64 - 1]:
            encoded = write_integer(value)
            self.assertEqual(read_integer(encoded, 0), (value, len(encoded)))

    def test_public_fields_are_preserved(self):
        for directory in [False, True]:
            record, prefix, suffix = fixture(directory)
            converted = convert_authentication(record)
            size, start = read_integer(converted, 1)
            self.assertEqual(converted[start:], prefix + bytes.fromhex('0a000101') + suffix)
            self.assertEqual(start + size, len(converted))

    def test_populated_tenant_bindings_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'Nonempty'):
            convert_authentication(fixture(tenant_count=1)[0])

    def test_only_exact_reviewed_template_ids_can_be_discarded(self):
        record, prefix, suffix = fixture(tenant_count=2)
        converted = convert_authentication(record, discard_role_ids=(700, 701))
        _, start = read_integer(converted, 1)
        self.assertEqual(converted[start:], prefix + bytes.fromhex('0a000101') + suffix)
        for wrong in [(), (700,), (701, 700), (700, 702)]:
            with self.assertRaises(ValueError):
                convert_authentication(record, discard_role_ids=wrong)

    def test_truncated_and_compressed_records_are_refused(self):
        record = fixture()[0]
        for invalid in [b'', record[:-1], b'\x80' + record[1:], b'\x01' + record[1:]]:
            with self.assertRaises(ValueError):
                convert_authentication(invalid)

    def test_unknown_layout_is_refused(self):
        record = bytearray(fixture()[0])
        _, start = read_integer(record, 1)
        record[start] = write_integer(14)[0]
        with self.assertRaisesRegex(ValueError, 'layout'):
            convert_authentication(bytes(record))

    def test_repeated_conversion_is_refused(self):
        with self.assertRaises(ValueError):
            convert_authentication(convert_authentication(fixture()[0]))


if __name__ == '__main__':
    unittest.main()
