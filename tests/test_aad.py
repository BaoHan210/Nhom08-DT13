"""Vấn đề 2 - Lê Thị A Na: kiểm thử AAD cho AES-GCM và JSON."""
import json
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from src.crypto.encryption import EncryptionError, encrypt_message, decrypt_message
from src.crypto.message_format import (
    MessageFormatError, build_message_aad, create_encrypted_message,
    serialize_message, deserialize_message, extract_encrypted_data,
)


class TestMessageAAD(unittest.TestCase):
    def setUp(self):
        self.key = AESGCM.generate_key(bit_length=256)
        self.text = "Kiểm thử AAD"
        self.aad = build_message_aad("A", "B")
        self.nonce, self.ciphertext = encrypt_message(self.key, self.text, aad=self.aad)
        self.packet = create_encrypted_message("A", "B", self.nonce, self.ciphertext)

    def decode_packet(self, packet):
        received = deserialize_message(serialize_message(packet))
        nonce, ciphertext = extract_encrypted_data(received)
        aad = build_message_aad(received["sender"], received["receiver"])
        return decrypt_message(self.key, nonce, ciphertext, aad=aad)

    def test_canonical_aad(self):
        self.assertEqual(self.aad, b"dt13-message-v1|A|B")
        self.assertEqual(build_message_aad("B", "A"), b"dt13-message-v1|B|A")

    def test_invalid_client_id(self):
        for sender, receiver in (("C", "B"), ("A", "C"), (None, "B")):
            with self.subTest(sender=sender, receiver=receiver):
                with self.assertRaises(MessageFormatError):
                    build_message_aad(sender, receiver)

    def test_correct_aad(self):
        self.assertEqual(self.decode_packet(self.packet), self.text)

    def test_reverse_direction_valid(self):
        aad = build_message_aad("B", "A")
        nonce, ciphertext = encrypt_message(self.key, self.text, aad=aad)
        self.assertEqual(self.decode_packet(
            create_encrypted_message("B", "A", nonce, ciphertext)), self.text)

    def test_wrong_aad(self):
        with self.assertRaisesRegex(EncryptionError, "DECRYPTION_FAILED"):
            decrypt_message(self.key, self.nonce, self.ciphertext, aad=b"wrong")

    def test_changed_sender(self):
        # Kiểm tra trực tiếp lớp mật mã; Client/Relay còn kiểm tra định tuyến.
        with self.assertRaisesRegex(EncryptionError, "DECRYPTION_FAILED"):
            self.decode_packet(dict(self.packet, sender="B"))

    def test_changed_receiver(self):
        with self.assertRaisesRegex(EncryptionError, "DECRYPTION_FAILED"):
            self.decode_packet(dict(self.packet, receiver="A"))

    def test_swapped_direction(self):
        with self.assertRaisesRegex(EncryptionError, "DECRYPTION_FAILED"):
            self.decode_packet(dict(self.packet, sender="B", receiver="A"))

    def test_missing_aad_on_decrypt(self):
        with self.assertRaisesRegex(EncryptionError, "DECRYPTION_FAILED"):
            decrypt_message(self.key, self.nonce, self.ciphertext)

    def test_legacy_ciphertext_rejected_with_aad(self):
        nonce, ciphertext = encrypt_message(self.key, self.text)
        with self.assertRaisesRegex(EncryptionError, "DECRYPTION_FAILED"):
            decrypt_message(self.key, nonce, ciphertext, aad=self.aad)

    def test_invalid_aad_type(self):
        with self.assertRaises(EncryptionError):
            encrypt_message(self.key, self.text, aad="A|B")
        with self.assertRaises(EncryptionError):
            decrypt_message(self.key, self.nonce, self.ciphertext, aad="A|B")

    def test_json_schema_unchanged(self):
        payload = serialize_message(self.packet)
        obj = json.loads(payload)
        self.assertEqual(set(obj), {"type", "sender", "receiver", "nonce", "ciphertext_and_tag"})
        self.assertNotIn(self.text.encode("utf-8"), payload)
        self.assertEqual(self.decode_packet(obj), self.text)


if __name__ == "__main__":
    unittest.main()
