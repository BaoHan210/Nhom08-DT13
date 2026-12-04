"""Kiểm thử Client TCP ĐT13 bằng kết nối TCP loopback thực tế.

Dùng ClientConnection, ClientManager và Relay nguyên bản của nhóm;
listener kiểm thử chọn cổng tự do để không xung đột Server demo.
"""
import socket
import socketserver
import threading
import time
import unittest

from src.client.client import ChatClient, ClientError
from src.crypto.key_exchange import generate_key_pair, serialize_public_key
from src.crypto.message_format import create_key_exchange_message
from src.server.client_manager import ClientManager
from src.server.connection import ClientConnection
from src.server.relay import Relay


class TestClient(unittest.TestCase):
    def setUp(self):
        self.manager = ClientManager()
        relay = Relay(self.manager)
        manager = self.manager

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                ClientConnection(self.request, manager, relay).run()

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def client(self, client_id="A"):
        client = ChatClient(port=self.port, client_id=client_id)
        self.addCleanup(client.disconnect)
        return client

    def key_message(self, sender="A", receiver="B"):
        _, public_key = generate_key_pair()
        return create_key_exchange_message(sender, receiver, serialize_public_key(public_key))

    def read(self, client):
        # Giới hạn chờ riêng cho kiểm thử để lỗi không treo cả suite.
        client._socket.settimeout(2)
        return client.receive()

    def wait_unregistered(self, client_id):
        deadline = time.monotonic() + 2
        while self.manager.get_socket(client_id) is not None:
            self.assertLess(time.monotonic(), deadline, "Server chưa hủy đăng ký")
            time.sleep(0.01)

    def test_register_a_and_b(self):
        a, b = self.client("A"), self.client("B")
        self.assertEqual(a.connect(), {"type": "registered", "client_id": "A"})
        self.assertEqual(b.connect(), {"type": "registered", "client_id": "B"})
        self.assertTrue(a.is_connected and b.is_connected)
        self.assertEqual(set(self.manager.get_client_ids()), {"A", "B"})

    def test_duplicate_id(self):
        a, duplicate = self.client(), self.client()
        a.connect()
        with self.assertRaises(ClientError) as result:
            duplicate.connect()
        self.assertEqual(result.exception.code, "CLIENT_ID_IN_USE")
        self.assertFalse(duplicate.is_connected)
        self.assertTrue(a.is_connected)

    def test_send_before_registration(self):
        with self.assertRaises(ClientError) as result:
            self.client().send(self.key_message())
        self.assertEqual(result.exception.code, "NOT_REGISTERED")

    def test_relay_public_key_both_directions(self):
        a, b = self.client("A"), self.client("B")
        a.connect()
        b.connect()
        first = self.key_message("A", "B")
        a.send(first)
        self.assertEqual(self.read(b), first)
        second = self.key_message("B", "A")
        b.send(second)
        self.assertEqual(self.read(a), second)

    def test_recipient_not_found(self):
        a = self.client()
        a.connect()
        a.send(self.key_message())
        response = self.read(a)
        self.assertEqual(response["type"], "error")
        self.assertEqual(response["code"], "RECIPIENT_NOT_FOUND")
        self.assertTrue(a.is_connected)

    def test_invalid_sender_and_plaintext_rejected(self):
        a = self.client()
        a.connect()
        with self.assertRaises(ClientError):
            a.send(self.key_message("B", "A"))
        message = self.key_message()
        message["plaintext"] = "demo"
        with self.assertRaises(ClientError):
            a.send(message)
        self.assertTrue(a.is_connected)

    def test_message_blocked_before_secure_session(self):
        from src.crypto.message_format import create_encrypted_message
        a = self.client()
        a.connect()
        packet = create_encrypted_message("A", "B", bytes(12), bytes(16))
        with self.assertRaises(ClientError) as result:
            a.send(packet)
        self.assertEqual(result.exception.code, "SESSION_NOT_READY")

    def test_disconnect_and_reconnect(self):
        a = self.client()
        a.connect()
        a.disconnect()
        a.disconnect()
        self.assertFalse(a.is_connected)
        self.wait_unregistered("A")
        a.connect()
        self.assertTrue(a.is_connected)

    def test_server_closes_connection(self):
        a = self.client()
        a.connect()
        server_side = self.manager.get_socket("A")
        server_side.shutdown(socket.SHUT_RDWR)
        self.assertIsNone(self.read(a))
        self.assertFalse(a.is_connected)

    def test_invalid_inputs(self):
        for kwargs in ({"client_id": "C"}, {"port": 0}, {"host": " "}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                ChatClient(**kwargs)

    def test_connection_refused(self):
        # Socket đã bind nhưng chưa listen, giữ cổng trong suốt phép thử.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            a = ChatClient(port=sock.getsockname()[1], timeout=1)
            self.addCleanup(a.disconnect)
            with self.assertRaises(ClientError):
                a.connect()
            self.assertFalse(a.is_connected)


if __name__ == "__main__":
    unittest.main()
