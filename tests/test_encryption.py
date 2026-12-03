
"""
Kiểm thử chức năng mã hóa và giải mã AES-256-GCM.
Đề tài ĐT13 - CV06.
"""

import os
import unittest

from src.crypto.encryption import (
    encrypt_message,
    decrypt_message,
    EncryptionError
)


class TestEncryption(unittest.TestCase):

    def setUp(self):
        self.key = os.urandom(32)
        self.message = "Xin chào Client B!"

    # Kiểm thử mã hóa và giải mã
    def test_encrypt_decrypt(self):
        nonce, ciphertext = encrypt_message(
            self.key, self.message
        )

        result = decrypt_message(
            self.key, nonce, ciphertext
        )

        self.assertEqual(result, self.message)

    # Kiểm thử độ dài nonce
    def test_nonce_length(self):
        nonce, _ = encrypt_message(
            self.key, self.message
        )

        self.assertEqual(len(nonce), 12)

    # Kiểm thử tạo nonce mới
    def test_unique_nonce(self):
        nonce1, _ = encrypt_message(
            self.key, self.message
        )

        nonce2, _ = encrypt_message(
            self.key, self.message
        )

        self.assertNotEqual(nonce1, nonce2)

    # Kiểm thử giải mã bằng khóa sai
    def test_wrong_key(self):
        nonce, ciphertext = encrypt_message(
            self.key, self.message
        )

        wrong_key = os.urandom(32)

        with self.assertRaises(EncryptionError):
            decrypt_message(
                wrong_key, nonce, ciphertext
            )

    # Kiểm thử ciphertext bị chỉnh sửa
    def test_modified_ciphertext(self):
        nonce, ciphertext = encrypt_message(
            self.key, self.message
        )

        modified = bytearray(ciphertext)
        modified[0] ^= 1

        with self.assertRaises(EncryptionError):
            decrypt_message(
                self.key, nonce, bytes(modified)
            )

    # Kiểm thử authentication tag bị chỉnh sửa
    def test_modified_tag(self):
        nonce, ciphertext = encrypt_message(
            self.key, self.message
        )

        modified = bytearray(ciphertext)
        modified[-1] ^= 1

        with self.assertRaises(EncryptionError):
            decrypt_message(
                self.key, nonce, bytes(modified)
            )

    # Kiểm thử khóa không đúng độ dài
    def test_invalid_key(self):
        with self.assertRaises(EncryptionError):
            encrypt_message(
                b"invalid_key", self.message
            )

    # Kiểm thử tin nhắn rỗng
    def test_empty_message(self):
        nonce, ciphertext = encrypt_message(
            self.key, ""
        )

        result = decrypt_message(
            self.key, nonce, ciphertext
        )

        self.assertEqual(result, "")


if __name__ == "__main__":
    unittest.main()
