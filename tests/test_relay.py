import json
import unittest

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
        """Relay chuyển tiếp nguyên vẹn payload hợp lệ."""
        payload = json.dumps({
            "type": "key_exchange",
            "sender": "A",
            "receiver": "B",
            "public_key": "test-key",
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertTrue(result)
        self.assertEqual(
            self.manager.sent_messages[-1],
            ("B", payload),
        )

    def test_invalid_json(self):
        """Từ chối dữ liệu không phải JSON."""
        result = self.relay.handle_payload("A", b"{invalid")

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_json_must_be_object(self):
        """Từ chối JSON không có dạng object."""
        result = self.relay.handle_payload("A", b"[]")

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_unsupported_message_type(self):
        """Từ chối loại thông điệp không được hỗ trợ."""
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
        """Từ chối khi sender không khớp Client đã đăng ký."""
        payload = json.dumps({
            "type": "message",
            "sender": "B",
            "receiver": "A",
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "SENDER_MISMATCH",
        )

    def test_invalid_receiver(self):
        """Từ chối mã định danh Client nhận không hợp lệ."""
        payload = json.dumps({
            "type": "message",
            "sender": "A",
            "receiver": "C",
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_client_cannot_send_to_itself(self):
        """Không cho phép Client gửi thông điệp cho chính mình."""
        payload = json.dumps({
            "type": "message",
            "sender": "A",
            "receiver": "A",
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "INVALID_MESSAGE",
        )

    def test_forward_failure(self):
        """Thông báo lỗi khi không thể chuyển tiếp đến Client nhận."""
        self.manager.fail_for.add("B")

        payload = json.dumps({
            "type": "message",
            "sender": "A",
            "receiver": "B",
        }).encode("utf-8")

        result = self.relay.handle_payload("A", payload)

        self.assertFalse(result)
        self.assertEqual(
            self.get_last_error()["code"],
            "CONNECTION_ERROR",
        )


if __name__ == "__main__":
    unittest.main()
