import unittest

from src.crypto.fingerprint import (
    format_fingerprint,
    get_fingerprint,
    verify_fingerprint,
)
from src.crypto.key_exchange import (
    deserialize_public_key,
    generate_key_pair,
    serialize_public_key,
)
from src.crypto.session_key import derive_session_key


class TestSessionKey(unittest.TestCase):
    def setUp(self):
        self.private_a, public_a = generate_key_pair()
        self.private_b, public_b = generate_key_pair()

        self.public_b_at_a = deserialize_public_key(serialize_public_key(public_b))
        self.public_a_at_b = deserialize_public_key(serialize_public_key(public_a))

        # Fingerprint từ khóa gốc mô phỏng giá trị nhận qua kênh độc lập.
        self.fingerprint_a = format_fingerprint(get_fingerprint(public_a))
        self.fingerprint_b = format_fingerprint(get_fingerprint(public_b))

    def test_accepts_matching_fingerprints_on_both_sides(self):
        self.assertTrue(
            verify_fingerprint(self.public_b_at_a, self.fingerprint_b)
        )
        self.assertTrue(
            verify_fingerprint(self.public_a_at_b, self.fingerprint_a)
        )

    def test_both_sides_derive_same_32_byte_session_key(self):
        key_a = derive_session_key(
            self.private_a, self.public_b_at_a, self.fingerprint_b
        )
        key_b = derive_session_key(
            self.private_b, self.public_a_at_b, self.fingerprint_a
        )

        self.assertEqual(len(key_a), 32)
        self.assertEqual(key_a, key_b)

    def test_rejects_wrong_fingerprint_when_deriving_session_key(self):
        with self.assertRaisesRegex(ValueError, "Fingerprint không khớp"):
            derive_session_key(
                self.private_a, self.public_b_at_a, self.fingerprint_a
            )

    def test_rejects_public_key_with_invalid_length(self):
        # AQID là Base64 hợp lệ nhưng chỉ giải mã thành 3 byte.
        with self.assertRaisesRegex(ValueError, "Định dạng khóa công khai"):
            deserialize_public_key("AQID")