"""CV17 - Kiểm thử replay qua Relay Server TLS thật."""

import socket
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.client.client import SecureChatClient
from src.crypto.encryption import encrypt_message
from src.crypto.message_format import (
    build_message_aad,
    create_encrypted_message,
    serialize_message,
)
from src.server.framing import send_frame
from src.server.server import RelayServer
from scripts.generate_dev_cert import generate_dev_certificate


class TestReplayIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = TemporaryDirectory()
        cls.cert_path = Path(cls.temp_dir.name) / "server.crt"
        cls.key_path = Path(cls.temp_dir.name) / "server.key"

        generate_dev_certificate(
            cls.cert_path,
            cls.key_path,
            dns_names=("localhost",),
            ip_addresses=("127.0.0.1",),
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    @staticmethod
    def find_free_port():
        """Lấy một cổng TCP đang trống cho bài kiểm thử."""
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def setUp(self):
        self.port = self.find_free_port()

        self.server = RelayServer(
            host="127.0.0.1",
            port=self.port,
            certfile=str(self.cert_path),
            keyfile=str(self.key_path),
        )

        self.server_thread = threading.Thread(
            target=self.server.start,
            daemon=True,
        )
        self.server_thread.start()

        self.clients = []

        deadline = time.monotonic() + 5

        while time.monotonic() < deadline:
            with self.server._clients_lock:
                running = self.server._running

            if running:
                break

            if not self.server_thread.is_alive():
                self.fail("Relay Server không khởi chạy.")

            time.sleep(0.01)

        else:
            self.fail("Quá thời gian chờ Relay Server khởi chạy.")


    def tearDown(self):
        for client in self.clients:
            client.disconnect()

        with self.server._clients_lock:
            self.server._running = False
            listener = self.server.server_socket

        if listener is not None:
            try:
                with socket.create_connection(
                    ("127.0.0.1", self.port),
                    timeout=1,
                ):
                    pass
            except OSError:
                pass

        self.server.stop()
        self.server_thread.join(timeout=5)

        self.assertFalse(
            self.server_thread.is_alive(),
            "Luồng Relay Server chưa dừng.",
        )

    def connect_client(self, client_id):
        client = SecureChatClient(
            host="127.0.0.1",
            port=self.port,
            client_id=client_id,
            timeout=3,
            cafile=str(self.cert_path),
        )

        self.clients.append(client)

        response = client.connect()

        self.assertEqual(
            response,
            {
                "type": "registered",
                "client_id": client_id,
            },
        )

        # Timeout chỉ dùng trong test để tránh treo vô hạn.
        client._socket.settimeout(3)

        return client

    def establish_e2ee_session(self):
        """Thiết lập phiên E2EE thật giữa Client A và Client B."""
        self.a = self.connect_client("A")
        self.b = self.connect_client("B")

        self.a.send_public_key()
        self.b.send_public_key()

        event_a = self.a.receive_event()
        event_b = self.b.receive_event()

        self.assertEqual(event_a["type"], "key_exchange")
        self.assertEqual(event_b["type"], "key_exchange")

        # Fingerprint được đối chiếu độc lập, không lấy từ Relay.
        self.a.verify_peer(self.b.local_fingerprint)
        self.b.verify_peer(self.a.local_fingerprint)

        self.assertTrue(self.a.session_ready)
        self.assertTrue(self.b.session_ready)

        self.assertEqual(
            self.a._session_key,
            self.b._session_key,
        )

        self.assertEqual(len(self.a._session_key), 32)

    def test_bidirectional_e2ee_and_replay_through_tls_relay(self):
        self.establish_e2ee_session()

        # Chiều A -> B.
        self.a.send_text("Tin nhắn từ A đến B")

        self.assertEqual(
            self.b.receive_event(),
            {
                "type": "message",
                "sender": "A",
                "plaintext": "Tin nhắn từ A đến B",
            },
        )

        # Chiều B -> A.
        self.b.send_text("Tin nhắn từ B đến A")

        self.assertEqual(
            self.a.receive_event(),
            {
                "type": "message",
                "sender": "B",
                "plaintext": "Tin nhắn từ B đến A",
            },
        )

        # Tạo một bản mã duy nhất bằng AES-256-GCM.
        plaintext = "Kiểm thử phát lại qua TLS"

        nonce, ciphertext = encrypt_message(
            self.a._session_key,
            plaintext,
            aad=build_message_aad("A", "B"),
        )

        packet = create_encrypted_message(
            "A",
            "B",
            nonce,
            ciphertext,
        )

        payload = serialize_message(packet)

        # Gửi bản mã lần thứ nhất.
        send_frame(self.a._socket, payload)

        self.assertEqual(
            self.b.receive_event(),
            {
                "type": "message",
                "sender": "A",
                "plaintext": plaintext,
            },
        )

        # Gửi lại chính xác payload cũ, không tạo nonce mới.
        send_frame(self.a._socket, payload)

        self.assertEqual(
            self.b.receive_event(),
            {"type": "replay_rejected"},
        )

        # Replay không làm hỏng phiên E2EE.
        self.assertTrue(self.a.session_ready)
        self.assertTrue(self.b.session_ready)

        # Kiểm tra hai chiều vẫn hoạt động sau khi từ chối replay.
        self.b.send_text("B vẫn gửi được sau replay")

        self.assertEqual(
            self.a.receive_event(),
            {
                "type": "message",
                "sender": "B",
                "plaintext": "B vẫn gửi được sau replay",
            },
        )

        self.a.send_text("A vẫn gửi được sau replay")

        self.assertEqual(
            self.b.receive_event(),
            {
                "type": "message",
                "sender": "A",
                "plaintext": "A vẫn gửi được sau replay",
            },
        )


if __name__ == "__main__":
    unittest.main()
