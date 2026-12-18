"""Kiểm thử xác minh chứng chỉ TLS của Relay Server."""

import socket
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.client.client import ChatClient, ClientError
from src.server.server import RelayServer
from scripts.generate_dev_cert import generate_dev_certificate


class TestTLSCertificateVerification(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = TemporaryDirectory()
        root = Path(cls.temp_dir.name)

        cls.trusted_cert = root / "trusted.crt"
        cls.trusted_key = root / "trusted.key"

        cls.untrusted_cert = root / "untrusted.crt"
        cls.untrusted_key = root / "untrusted.key"

        cls.wrong_host_cert = root / "wrong-host.crt"
        cls.wrong_host_key = root / "wrong-host.key"

        generate_dev_certificate(
            cls.trusted_cert,
            cls.trusted_key,
            dns_names=("localhost",),
            ip_addresses=("127.0.0.1",),
        )

        generate_dev_certificate(
            cls.untrusted_cert,
            cls.untrusted_key,
            dns_names=("localhost",),
            ip_addresses=("127.0.0.1",),
        )

        # Chứng chỉ được tin cậy nhưng không có SAN 127.0.0.1.
        generate_dev_certificate(
            cls.wrong_host_cert,
            cls.wrong_host_key,
            dns_names=("wrong.example",),
            ip_addresses=(),
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    @staticmethod
    def find_free_port():
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def start_server(self, cert_path, key_path):
        port = self.find_free_port()

        server = RelayServer(
            host="127.0.0.1",
            port=port,
            certfile=str(cert_path),
            keyfile=str(key_path),
        )

        thread = threading.Thread(
            target=server.start,
            daemon=True,
        )
        thread.start()

        deadline = time.monotonic() + 5

        while time.monotonic() < deadline:
            with server._clients_lock:
                running = server._running

            if running:
                return server, thread, port

            if not thread.is_alive():
                self.fail("Relay Server không khởi chạy.")

            time.sleep(0.01)

        server.stop()
        self.fail("Quá thời gian chờ Relay Server.")

    def stop_server(self, server, thread):
        # Đặt trạng thái dừng trước, sau đó đánh thức accept().
        with server._clients_lock:
            server._running = False
            listener = server.server_socket

        if listener is not None:
            try:
                with socket.create_connection(
                    ("127.0.0.1", listener.getsockname()[1]),
                    timeout=1,
                ):
                    pass
            except OSError:
                pass

        server.stop()
        thread.join(timeout=5)

        self.assertFalse(
            thread.is_alive(),
            "Luồng Relay Server chưa dừng.",
        )

    def test_untrusted_certificate_is_rejected(self):
        server, thread, port = self.start_server(
            self.trusted_cert,
            self.trusted_key,
        )

        try:
            client = ChatClient(
                host="127.0.0.1",
                port=port,
                client_id="A",
                timeout=3,
                cafile=str(self.untrusted_cert),
            )

            with self.assertRaises(ClientError) as context:
                client.connect()

            self.assertEqual(
                context.exception.code,
                "CERTIFICATE_VERIFY_FAILED",
            )

            self.assertFalse(client.is_connected)

            client.disconnect()

        finally:
            self.stop_server(server, thread)

    def test_hostname_mismatch_is_rejected(self):
        server, thread, port = self.start_server(
            self.wrong_host_cert,
            self.wrong_host_key,
        )

        try:
            client = ChatClient(
                host="127.0.0.1",
                port=port,
                client_id="A",
                timeout=3,
                # Client tin cậy chứng chỉ này, nhưng SAN không khớp IP.
                cafile=str(self.wrong_host_cert),
            )

            with self.assertRaises(ClientError) as context:
                client.connect()

            self.assertEqual(
                context.exception.code,
                "CERTIFICATE_VERIFY_FAILED",
            )

            self.assertFalse(client.is_connected)

            client.disconnect()

        finally:
            self.stop_server(server, thread)


if __name__ == "__main__":
    unittest.main()
