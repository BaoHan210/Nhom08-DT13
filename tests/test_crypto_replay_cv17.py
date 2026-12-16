
"""
Kiem thu nonce va tinh toan ven thong diep.
DT13 - CV17 - Le Thi A Na.
"""

import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto.encryption import (
    encrypt_message,
    decrypt_message,
    EncryptionError,
)

from src.crypto.message_format import (
    MessageFormatError,
    encode_base64,
    create_encrypted_message,
    serialize_message,
    deserialize_message,
    extract_encrypted_data,
)


class TestCryptoReplayCV17(unittest.TestCase):

    def setUp(self):
        self.key = AESGCM.generate_key(bit_length=256)
        self.text = "Kiem thu CV17"

        self.nonce, self.ciphertext = encrypt_message(
            self.key, self.text
        )

        self.message = create_encrypted_message(
            "A", "B", self.nonce, self.ciphertext
        )

    # TC01 - Kiem tra nonce moi cho moi tin nhan
    def test_fresh_nonce(self):
        nonces = set()

        for _ in range(100):
            nonce, _ = encrypt_message(
                self.key, self.text
            )

            self.assertEqual(len(nonce), 12)
            self.assertNotIn(nonce, nonces)

            nonces.add(nonce)

        self.assertEqual(len(nonces), 100)

    # TC02 - Bao toan nonce qua JSON va Base64
    def test_nonce_json_roundtrip(self):
        payload = serialize_message(self.message)
        received = deserialize_message(payload)

        nonce, ciphertext = extract_encrypted_data(
            received
        )

        self.assertEqual(nonce, self.nonce)
        self.assertEqual(ciphertext, self.ciphertext)

        result = decrypt_message(
            self.key, nonce, ciphertext
        )

        self.assertEqual(result, self.text)

    # TC03 - Tu choi nonce bi chinh sua
    def test_modified_nonce_in_message(self):
        modified = dict(self.message)

        nonce = bytes([self.nonce[0] ^ 1]) + self.nonce[1:]

        modified["nonce"] = encode_base64(nonce)

        received = deserialize_message(
            serialize_message(modified)
        )

        nonce, ciphertext = extract_encrypted_data(
            received
        )

        with self.assertRaisesRegex(
            EncryptionError, "DECRYPTION_FAILED"
        ):
            decrypt_message(
                self.key, nonce, ciphertext
            )

    # TC04 - Tu choi nonce sai do dai
    def test_invalid_nonce_length(self):
        for length in (0, 11, 13):
            with self.subTest(length=length):
                with self.assertRaises(MessageFormatError):
                    create_encrypted_message(
                        "A",
                        "B",
                        b"x" * length,
                        self.ciphertext
                    )

    # TC05 - Tu choi nonce Base64 khong hop le
    def test_invalid_nonce_base64(self):
        modified = dict(self.message)
        modified["nonce"] = "###INVALID###"

        with self.assertRaises(MessageFormatError):
            serialize_message(modified)

    # TC06 - Hai tin nhan giong nhau co nonce khac nhau
    def test_same_plaintext_different_nonce(self):
        nonce1, data1 = encrypt_message(
            self.key, self.text
        )

        nonce2, data2 = encrypt_message(
            self.key, self.text
        )

        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(data1, data2)

        self.assertEqual(
            decrypt_message(self.key, nonce1, data1),
            self.text
        )

        self.assertEqual(
            decrypt_message(self.key, nonce2, data2),
            self.text
        )


if __name__ == "__main__":
    unittest.main()
