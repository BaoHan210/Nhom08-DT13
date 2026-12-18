"""Kiểm thử định tuyến và kiểm tra cấu trúc thông điệp của Relay."""

import json
import unittest

from src.crypto.key_exchange import (
    generate_key_pair,
    serialize_public_key,
)
from src.crypto.message_format import (
    create_key_exchange_message,
    serialize_message,
)
from src.server.relay import Relay


class FakeClientManager:
    """Giả lập ClientManager để kiểm thử Relay độc lập."""

    def __init__(self, fail_for=None):
        self.clients = {
            "A": object(),
            "B": object(),
        }
        self.sent_messages = []
        self.fail_for = fail_for or set()

    def get_socket(self, client_id):
        return self.clients.get(client_id)

    def send_to(self, client_id, payload):
        self.sent_messages.append((client_id, payload))

        if client_id in self.fail_for:
            return False

        return client_id in self.clients


class TestRelay(unittest.TestCase):

    def setUp(self):
        self.manager = FakeClientManager()
        self.relay = Relay(self.manager)

        _, public_key = generate_key_pair()
        self.public_key = serialize_public_key(public_key)

    def make_key_exchange(self, sender="A", receiver="B"):
        message = create_key_exchange_message(
            sender,
            receiver,
            self.public_key,
        )
        return serialize_message(message)

    def get_last_error(self):
        """Lấy thông báo lỗi cuối cùng gửi về Client A."""
        for client_id, payload in reversed(
            self.manager.sent_messages
        ):
            if client_id == "A":
                response = json.loads(payload.decode("utf-8"))

                if response.get("type") == "error":
                    return response

        return None

    def test_forward_valid_payload_unchanged(self):
        payload = self.make_key_exchange()

        result = self.relay.handle_payload("A", payload)

        self.assertTrue(result)
        self.assertEqual(
            self.manager.sent_messages[-1],
            ("B", payload),
        )

    def test_invalid_json(self):
        result = self.relay.handle_payload(
            "A",
            b"{invalid",
        )

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_json_must_be_object(self):
        result = self.relay.handle_payload(
            "A",
            b"[]",
        )

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_unsupported_message_type(self):
        payload = json.dumps({
            "type": "unknown",
            "sender": "A",
            "receiver": "B",
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_sender_mismatch(self):
        payload = self.make_key_exchange(
            sender="B",
            receiver="A",
        )

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "SENDER_MISMATCH",
        )

    def test_invalid_receiver(self):
        # Public key hợp lệ; receiver C không thuộc giao thức.
        payload = json.dumps({
            "type": "key_exchange",
            "sender": "A",
            "receiver": "C",
            "public_key": self.public_key,
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_client_cannot_send_to_itself(self):
        payload = self.make_key_exchange(
            sender="A",
            receiver="A",
        )

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_extra_field_is_rejected(self):
        message = {
            "type": "key_exchange",
            "sender": "A",
            "receiver": "B",
            "public_key": self.public_key,
            "unexpected": "extra",
        }

        payload = json.dumps(message).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_forward_failure(self):
        self.manager.fail_for.add("B")
        payload = self.make_key_exchange()

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "CONNECTION_ERROR",
        )


if __name__ == "__main__":
    unittest.main()