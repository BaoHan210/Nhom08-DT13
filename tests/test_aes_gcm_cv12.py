
"""
Kiểm thử bổ sung AES-256-GCM.
Đề tài ĐT13 - CV12 - Lê Thị A Na.
"""

import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto.encryption import (
    encrypt_message,
    decrypt_message,
    EncryptionError,
)


class TestAESGCMCV12(unittest.TestCase):

    def setUp(self):
        self.key = AESGCM.generate_key(bit_length=256)
        self.text = "Kiểm thử CV12"

        self.nonce, self.ciphertext = encrypt_message(
            self.key, self.text
        )

    # TC01 - Kiểm thử tin nhắn dài và Unicode
    def test_long_unicode_message(self):
        text = "Tiếng Việt 🔐\n" * 1000

        nonce, data = encrypt_message(self.key, text)

        result = decrypt_message(
            self.key, nonce, data
        )

        self.assertEqual(result, text)

    # TC02 - Tin nhắn sai kiểu dữ liệu
    def test_invalid_plaintext_type(self):
        with self.assertRaises(EncryptionError):
            encrypt_message(self.key, b"invalid")

    # TC03 - Khóa giải mã sai độ dài
    def test_invalid_decryption_key_length(self):
        with self.assertRaises(EncryptionError):
            decrypt_message(
                b"x" * 16,
                self.nonce,
                self.ciphertext
            )

    # TC04 - Khóa AES sai kiểu dữ liệu
    def test_invalid_key_type(self):
        with self.assertRaises(EncryptionError):
            encrypt_message("x" * 32, self.text)

    # TC05 - Nonce sai độ dài
    def test_invalid_nonce_length(self):
        for length in (0, 11, 13):
            with self.subTest(length=length):
                with self.assertRaises(EncryptionError):
                    decrypt_message(
                        self.key,
                        b"x" * length,
                        self.ciphertext
                    )

    # TC06 - Nonce sai kiểu dữ liệu
    def test_invalid_nonce_type(self):
        with self.assertRaises(EncryptionError):
            decrypt_message(
                self.key,
                "x" * 12,
                self.ciphertext
            )

    # TC07 - Nonce bị chỉnh sửa
    def test_modified_nonce(self):
        nonce = (
            bytes([self.nonce[0] ^ 1])
            + self.nonce[1:]
        )

        with self.assertRaisesRegex(
            EncryptionError, "DECRYPTION_FAILED"
        ):
            decrypt_message(
                self.key,
                nonce,
                self.ciphertext
            )

    # TC08 - Bản mã sai kiểu dữ liệu
    def test_invalid_ciphertext_type(self):
        with self.assertRaises(EncryptionError):
            decrypt_message(
                self.key,
                self.nonce,
                "invalid"
            )

    # TC09 - Bản mã ngắn hơn authentication tag
    def test_ciphertext_shorter_than_tag(self):
        with self.assertRaises(EncryptionError):
            decrypt_message(
                self.key,
                self.nonce,
                b"x" * 15
            )

    # TC10 - Bản mã bị cắt ngắn
    def test_truncated_ciphertext(self):
        with self.assertRaisesRegex(
            EncryptionError, "DECRYPTION_FAILED"
        ):
            decrypt_message(
                self.key,
                self.nonce,
                self.ciphertext[:-1]
            )

    # TC11 - Kiểm tra độ dài authentication tag
    def test_authentication_tag_length(self):
        self.assertEqual(
            len(self.ciphertext),
            len(self.text.encode("utf-8")) + 16
        )

    # TC12 - Dữ liệu không hợp lệ UTF-8
    def test_authenticated_invalid_utf8(self):
        nonce = b"\x00" * 12
        key = AESGCM.generate_key(bit_length=256)

        data = AESGCM(key).encrypt(
            nonce, b"\xff", None
        )

        with self.assertRaisesRegex(
            EncryptionError, "UTF-8"
        ):
            decrypt_message(
                key,
                nonce,
                data
            )


if __name__ == "__main__":
    unittest.main()
