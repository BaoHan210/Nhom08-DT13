import unittest
from unittest.mock import patch

from src.crypto.encryption import encrypt_message, decrypt_message


class TestAES256GCMNISTKAT(unittest.TestCase):
    def test_nist_aes256_gcm_test_case_14(self):
        key = bytes.fromhex("00" * 32)
        nonce = bytes.fromhex("00" * 12)
        plaintext = "\x00" * 16

        expected_ciphertext = bytes.fromhex(
            "cea7403d4d606b6e074ec5d3baf39d18"
        )
        expected_tag = bytes.fromhex(
            "d0d1c8a799996bf0265b98b5d48ab919"
        )

        # Kiểm tra mã hóa với nonce cố định theo vector NIST.
        with patch("src.crypto.encryption.os.urandom", return_value=nonce):
            actual_nonce, actual_ciphertext_and_tag = encrypt_message(
                key, plaintext
            )

        self.assertEqual(actual_nonce, nonce)
        self.assertEqual(
            actual_ciphertext_and_tag[:-16],
            expected_ciphertext,
            "Ciphertext không khớp vector NIST."
        )
        self.assertEqual(
            actual_ciphertext_and_tag[-16:],
            expected_tag,
            "Authentication tag không khớp vector NIST."
        )

        # Kiểm tra giải mã độc lập bằng ciphertext và tag chuẩn.
        decrypted = decrypt_message(
            key,
            nonce,
            expected_ciphertext + expected_tag
        )
        self.assertEqual(decrypted, plaintext)


if __name__ == "__main__":
    unittest.main()
