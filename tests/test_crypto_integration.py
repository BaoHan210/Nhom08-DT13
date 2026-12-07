
"""
Kiểm thử tích hợp ECDH, fingerprint, HKDF và AES-GCM.
Đề tài ĐT13 - CV10 - Lê Thị A Na.
"""

import unittest

from src.crypto.key_exchange import generate_key_pair

from src.crypto.fingerprint import get_fingerprint

from src.crypto.session_key import derive_session_key

from src.crypto.encryption import (
    encrypt_message,
    decrypt_message,
    EncryptionError,
)

from src.crypto.message_format import (
    create_encrypted_message,
    serialize_message,
    deserialize_message,
    extract_encrypted_data,
)


class TestCryptoIntegration(unittest.TestCase):

    def setUp(self):
        # Tạo cặp khóa cho Client A và Client B
        self.private_a, self.public_a = generate_key_pair()
        self.private_b, self.public_b = generate_key_pair()

        # Fingerprint tham chiếu trong môi trường kiểm thử
        self.fingerprint_a = get_fingerprint(self.public_a)
        self.fingerprint_b = get_fingerprint(self.public_b)

        # Dẫn xuất khóa phiên của Client A
        self.key_a = derive_session_key(
            self.private_a,
            self.public_b,
            self.fingerprint_b,
        )

        # Dẫn xuất khóa phiên của Client B
        self.key_b = derive_session_key(
            self.private_b,
            self.public_a,
            self.fingerprint_a,
        )

    # IT01 - Hai Client tạo cùng khóa phiên
    def test_same_session_key(self):
        self.assertEqual(self.key_a, self.key_b)

    # IT02 - Kiểm tra độ dài và kiểu dữ liệu khóa phiên
    def test_session_key_length(self):
        self.assertIsInstance(self.key_a, bytes)
        self.assertIsInstance(self.key_b, bytes)

        self.assertEqual(len(self.key_a), 32)
        self.assertEqual(len(self.key_b), 32)

    # IT03 - Client A mã hóa, Client B giải mã
    def test_encrypt_a_to_b(self):
        plaintext = "Xin chào Client B!"

        nonce, ciphertext = encrypt_message(
            self.key_a,
            plaintext,
        )

        result = decrypt_message(
            self.key_b,
            nonce,
            ciphertext,
        )

        self.assertEqual(result, plaintext)

    # IT04 - Client B mã hóa, Client A giải mã
    def test_encrypt_b_to_a(self):
        plaintext = "Xin chào Client A!"

        nonce, ciphertext = encrypt_message(
            self.key_b,
            plaintext,
        )

        result = decrypt_message(
            self.key_a,
            nonce,
            ciphertext,
        )

        self.assertEqual(result, plaintext)

    # IT05 - Fingerprint không khớp
    def test_invalid_fingerprint(self):
        wrong_fingerprint = "0" * 64

        if wrong_fingerprint == self.fingerprint_b:
            wrong_fingerprint = "1" * 64

        with self.assertRaises(ValueError):
            derive_session_key(
                self.private_a,
                self.public_b,
                wrong_fingerprint,
            )

    # IT06 - Giải mã bằng khóa phiên khác
    def test_wrong_session_key(self):
        private_c, public_c = generate_key_pair()

        fingerprint_c = get_fingerprint(public_c)

        wrong_key = derive_session_key(
            self.private_a,
            public_c,
            fingerprint_c,
        )

        self.assertNotEqual(wrong_key, self.key_a)

        nonce, ciphertext = encrypt_message(
            self.key_a,
            "Kiem thu khoa phien",
        )

        with self.assertRaises(EncryptionError):
            decrypt_message(
                wrong_key,
                nonce,
                ciphertext,
            )

    # IT07 - Dữ liệu mã hóa bị chỉnh sửa
    def test_modified_ciphertext(self):
        nonce, ciphertext = encrypt_message(
            self.key_a,
            "Kiem thu tinh toan ven",
        )

        modified = bytearray(ciphertext)
        modified[0] ^= 1

        with self.assertRaises(EncryptionError):
            decrypt_message(
                self.key_b,
                nonce,
                bytes(modified),
            )

    # IT08 - Tích hợp khóa phiên, AES-GCM và JSON
    def test_encrypted_json_integration(self):
        plaintext = "Kiểm thử tích hợp CV10 - ĐT13."

        nonce, ciphertext = encrypt_message(
            self.key_a,
            plaintext,
        )

        message = create_encrypted_message(
            "A",
            "B",
            nonce,
            ciphertext,
        )

        payload = serialize_message(message)

        # Kiểm tra nội dung rõ không nằm trong JSON
        self.assertNotIn(
            plaintext.encode("utf-8"),
            payload,
        )

        received_message = deserialize_message(payload)

        received_nonce, received_ciphertext = (
            extract_encrypted_data(received_message)
        )

        result = decrypt_message(
            self.key_b,
            received_nonce,
            received_ciphertext,
        )

        self.assertEqual(result, plaintext)


if __name__ == "__main__":
    unittest.main()
