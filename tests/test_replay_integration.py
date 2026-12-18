"""CV17 - Kiểm thử chống phát lại qua Relay Server TCP thật trên loopback."""
import socket
import threading
import time
import unittest

from src.client.client import SecureChatClient
from src.crypto.encryption import encrypt_message
from src.crypto.message_format import build_message_aad, create_encrypted_message, serialize_message
from src.server.framing import send_frame
from src.server.server import RelayServer


class TestReplayIntegration(unittest.TestCase):
    def setUp(self):
        # Port 0 để hệ điều hành chọn cổng trống; không dùng cổng demo 5000.
        self.server = RelayServer(host="127.0.0.1", port=0)
        self.thread = threading.Thread(target=self.server.start, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with self.server._clients_lock:
                if self.server._running:
                    self.port = self.server.server_socket.getsockname()[1]
                    break
            if not self.thread.is_alive():
                self.fail("Relay Server không khởi chạy.")
            time.sleep(0.01)
        else:
            self.fail("Quá thời gian chờ Relay Server.")

        self.a = self.connect_client("A")
        self.b = self.connect_client("B")

        self.a.send_public_key()
        self.b.send_public_key()
        self.assertEqual(self.a.receive_event()["type"], "key_exchange")
        self.assertEqual(self.b.receive_event()["type"], "key_exchange")

        # Lấy fingerprint từ Client đối phương, không lấy từ gói Relay.
        self.a.verify_peer(self.b.local_fingerprint)
        self.b.verify_peer(self.a.local_fingerprint)
        self.assertTrue(self.a.session_ready and self.b.session_ready)

    def stop_server(self):
        # Đánh thức accept() để RelayServer.start() tự dừng và dọn tài nguyên.
        with self.server._clients_lock:
            self.server._running = False
            listener = self.server.server_socket
            port = listener.getsockname()[1] if listener is not None else 0
        if port:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
            except OSError:
                pass
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            self.server.stop()
            self.fail("Luồng Relay Server chưa dừng.")

    def connect_client(self, client_id):
        client = SecureChatClient(host="127.0.0.1", port=self.port,
                                  client_id=client_id, timeout=3)
        self.addCleanup(client.disconnect)
        self.assertEqual(client.connect(),
                         {"type": "registered", "client_id": client_id})
        client._socket.settimeout(3)
        return client

    def test_replay_through_real_relay(self):
        plaintext = "Trinh - kiem thu replay CV17"
        nonce, ciphertext = encrypt_message(self.a._session_key, plaintext, aad=build_message_aad("A", "B"))
        packet = create_encrypted_message("A", "B", nonce, ciphertext)
        payload = serialize_message(packet)

        # Chỉ tạo bản mã một lần; lần thứ hai gửi lại đúng JSON ban đầu.
        # Toàn bộ dữ liệu đều là dữ liệu tự tạo trong phiên TCP loopback.
        send_frame(self.a._socket, payload)
        self.assertEqual(self.b.receive_event(), {
            "type": "message", "sender": "A", "plaintext": plaintext
        })

        send_frame(self.a._socket, payload)
        self.assertEqual(self.b.receive_event(), {"type": "replay_rejected"})
        self.assertTrue(self.b.is_connected and self.b.session_ready)

        # Cùng nội dung nhưng được mã hóa bằng nonce mới vẫn được nhận.
        self.a.send_text(plaintext)
        self.assertEqual(self.b.receive_event(), {
            "type": "message", "sender": "A", "plaintext": plaintext
        })

        # Phiên tiếp tục hoạt động theo chiều ngược lại.
        self.b.send_text("B phan hoi sau replay")
        self.assertEqual(self.a.receive_event(), {
            "type": "message", "sender": "B",
            "plaintext": "B phan hoi sau replay"
        })


if __name__ == "__main__":
    unittest.main()
