
"""
Kiểm thử định dạng JSON, Base64 và TCP framing.
Đề tài ĐT13 - CV07 - Lê Thị A Na.
"""

import os
import socket
import struct
import unittest

from src.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)

from src.crypto.key_exchange import (
    generate_key_pair,
    serialize_public_key,
)

from src.crypto.message_format import (
    MessageFormatError,
    FramingError,
    MAX_PAYLOAD_SIZE,
    encode_base64,
    decode_base64,
    create_register_message,
    create_registered_message,
    create_key_exchange_message,
    create_encrypted_message,
    create_error_message,
    serialize_message,
    deserialize_message,
    extract_encrypted_data,
    send_message,
    receive_message,
)


class TestMessageFormat(unittest.TestCase):

    # 1. Kiểm thử Base64
    def test_base64_roundtrip(self):
        original = os.urandom(32)

        encoded = encode_base64(original)
        decoded = decode_base64(encoded)

        self.assertEqual(decoded, original)

    # 2. Base64 không hợp lệ
    def test_invalid_base64(self):
        with self.assertRaises(MessageFormatError):
            decode_base64("###INVALID###")

    # 3. Thông điệp đăng ký
    def test_register_message(self):
        message = create_register_message("A")

        self.assertEqual(message["type"], "register")
        self.assertEqual(message["client_id"], "A")

    # 4. Thông điệp xác nhận đăng ký
    def test_registered_message(self):
        message = create_registered_message("B")

        self.assertEqual(message["type"], "registered")
        self.assertEqual(message["client_id"], "B")

    # 5. Định danh Client không hợp lệ
    def test_invalid_client_id(self):
        with self.assertRaises(MessageFormatError):
            create_register_message("C")

    # 6. Thông điệp trao đổi khóa
    def test_key_exchange_message(self):
        _, public_key = generate_key_pair()

        encoded_key = serialize_public_key(public_key)

        message = create_key_exchange_message(
            "A", "B", encoded_key
        )

        self.assertEqual(message["type"], "key_exchange")
        self.assertEqual(message["public_key"], encoded_key)

    # 7. Thông điệp tin nhắn mã hóa
    def test_encrypted_message(self):
        key = os.urandom(32)

        nonce, ciphertext = encrypt_message(
            key, "Xin chào Client B!"
        )

        message = create_encrypted_message(
            "A", "B", nonce, ciphertext
        )

        received_nonce, received_ciphertext = (
            extract_encrypted_data(message)
        )

        self.assertEqual(received_nonce, nonce)
        self.assertEqual(received_ciphertext, ciphertext)

    # 8. Thông điệp lỗi
    def test_error_message(self):
        message = create_error_message(
            "INVALID_MESSAGE",
            "Thông điệp không hợp lệ."
        )

        self.assertEqual(message["type"], "error")
        self.assertEqual(message["code"], "INVALID_MESSAGE")

    # 9. Chuyển đổi JSON UTF-8
    def test_json_roundtrip(self):
        original = create_error_message(
            "CONNECTION_ERROR",
            "Mất kết nối máy chủ."
        )

        payload = serialize_message(original)
        result = deserialize_message(payload)

        self.assertEqual(result, original)

    # 10. JSON không hợp lệ
    def test_invalid_json(self):
        with self.assertRaises(MessageFormatError):
            deserialize_message(b"invalid json")

    # 11. Loại thông điệp không hợp lệ
    def test_invalid_message_type(self):
        with self.assertRaises(MessageFormatError):
            serialize_message({
                "type": "unknown"
            })

    # 12. Nonce không đúng độ dài
    def test_invalid_nonce(self):
        with self.assertRaises(MessageFormatError):
            create_encrypted_message(
                "A", "B", b"123", os.urandom(32)
            )

    # 13. Payload vượt quá giới hạn
    def test_oversized_payload(self):
        payload = b"x" * (MAX_PAYLOAD_SIZE + 1)

        with self.assertRaises(MessageFormatError):
            deserialize_message(payload)

    # 14. Gửi và nhận qua socket
    def test_tcp_send_receive(self):
        sender, receiver = socket.socketpair()

        with sender, receiver:
            sender.settimeout(2)
            receiver.settimeout(2)

            original = create_register_message("A")

            send_message(sender, original)
            received = receive_message(receiver)

            self.assertEqual(received, original)

    # 15. TCP frame có độ dài bằng 0
    def test_zero_length_frame(self):
        sender, receiver = socket.socketpair()

        with sender, receiver:
            sender.settimeout(2)
            receiver.settimeout(2)

            sender.sendall(struct.pack("!I", 0))

            with self.assertRaises(FramingError):
                receive_message(receiver)

    # 16. TCP frame vượt giới hạn
    def test_oversized_frame(self):
        sender, receiver = socket.socketpair()

        with sender, receiver:
            sender.settimeout(2)
            receiver.settimeout(2)

            header = struct.pack(
                "!I", MAX_PAYLOAD_SIZE + 1
            )

            sender.sendall(header)

            with self.assertRaises(FramingError):
                receive_message(receiver)

    # 17. Kiểm thử phối hợp AES-GCM, JSON và TCP
    def test_encryption_integration(self):
        key = os.urandom(32)
        plaintext = "Xin chào! Kiểm thử tích hợp ĐT13."

        nonce, ciphertext = encrypt_message(
            key, plaintext
        )

        message = create_encrypted_message(
            "A", "B", nonce, ciphertext
        )

        sender, receiver = socket.socketpair()

        with sender, receiver:
            sender.settimeout(2)
            receiver.settimeout(2)

            send_message(sender, message)
            received = receive_message(receiver)

            received_nonce, received_ciphertext = (
                extract_encrypted_data(received)
            )

            decrypted = decrypt_message(
                key,
                received_nonce,
                received_ciphertext
            )

            self.assertEqual(decrypted, plaintext)


if __name__ == "__main__":
    unittest.main()
