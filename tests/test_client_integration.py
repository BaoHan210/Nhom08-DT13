"""CV10 - Kiểm thử tích hợp Client E2EE qua Relay Server TCP thật (loopback)."""
import base64
import socketserver
import threading
import unittest

from src.client.client import SecureChatClient, ClientError
from src.crypto.encryption import encrypt_message
from src.crypto.message_format import build_message_aad, create_encrypted_message, send_message
from src.server.client_manager import ClientManager
from src.server.connection import ClientConnection
from src.server.relay import Relay


class TestSecureClient(unittest.TestCase):
    def setUp(self):
        manager = ClientManager()
        self.manager = manager
        self.payloads = []
        payloads = self.payloads

        class RecordingRelay(Relay):
            def handle_payload(self, sender_id, payload):
                payloads.append(payload)
                return super().handle_payload(sender_id, payload)

        relay = RecordingRelay(manager)

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                ClientConnection(self.request, manager, relay).run()

        self.server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.a = self.make_client('A')
        self.b = self.make_client('B')

    def make_client(self, client_id):
        client = SecureChatClient(port=self.server.server_address[1], client_id=client_id)
        self.addCleanup(client.disconnect)
        client.connect()
        client._socket.settimeout(2)
        return client

    def exchange(self):
        self.a.send_public_key()
        self.b.send_public_key()
        self.assertEqual(self.a.receive_event()['type'], 'key_exchange')
        self.assertEqual(self.b.receive_event()['type'], 'key_exchange')

    def verified(self):
        self.exchange()
        # Trong test, fingerprint được cung cấp trực tiếp từ đối tượng peer,
        # tương đương kênh độc lập, không lấy từ Relay.
        self.a.verify_peer(self.b.local_fingerprint)
        self.b.verify_peer(self.a.local_fingerprint)

    def test_key_exchange_and_verification(self):
        self.exchange()
        self.assertFalse(self.a.session_ready)
        self.assertEqual(self.a.peer_fingerprint, self.b.local_fingerprint)
        self.a.verify_peer(self.b.local_fingerprint)
        self.b.verify_peer(self.a.local_fingerprint)
        self.assertTrue(self.a.session_ready and self.b.session_ready)
        self.assertEqual(self.a._session_key, self.b._session_key)
        self.assertEqual(len(self.a._session_key), 32)

    def test_bidirectional_messages(self):
        self.verified()
        self.a.send_text('Xin chào B!')
        self.assertEqual(self.b.receive_event(), {'type': 'message', 'sender': 'A', 'plaintext': 'Xin chào B!'})
        self.b.send_text('Chào A!')
        self.assertEqual(self.a.receive_event()['plaintext'], 'Chào A!')

    def test_relay_only_ciphertext(self):
        import json
        self.verified()
        self.a.send_text('DEMO-CV10-secret-text')
        self.assertEqual(self.b.receive_event()['plaintext'], 'DEMO-CV10-secret-text')
        raw = self.payloads[-1]
        packet = json.loads(raw)
        self.assertEqual(set(packet), {'type','sender','receiver','nonce','ciphertext_and_tag'})
        self.assertNotIn(b'DEMO-CV10-secret-text', raw)
        self.assertNotIn(base64.b64encode(self.a._session_key), raw)
        self.assertEqual(len(base64.b64decode(packet['nonce'])), 12)

    def test_block_before_verification(self):
        self.exchange()
        with self.assertRaises(ClientError) as ctx:
            self.a.send_text('not allowed')
        self.assertEqual(ctx.exception.code, 'SESSION_NOT_READY')

    def test_wrong_fingerprint_stops_session(self):
        self.exchange()
        wrong = '0' * 64
        with self.assertRaises(ClientError) as ctx:
            self.a.verify_peer(wrong)
        self.assertEqual(ctx.exception.code, 'FINGERPRINT_MISMATCH')
        self.assertFalse(self.a.session_ready or self.a.is_connected)
        self.assertIsNone(self.a._private_key)

    def test_receive_before_verification(self):
        self.exchange()
        self.a.verify_peer(self.b.local_fingerprint)
        self.a.send_text('not yet verified on B')
        with self.assertRaises(ClientError) as ctx:
            self.b.receive_event()
        self.assertEqual(ctx.exception.code, 'SESSION_NOT_READY')

    def test_modified_ciphertext_rejected(self):
        self.verified()
        nonce, ciphertext = encrypt_message(self.a._session_key, 'demo', aad=build_message_aad('A', 'B'))
        altered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        # Tiêm gói lỗi chỉ trong kiểm thử loopback, không dùng API chat.
        send_message(self.a._socket, create_encrypted_message('A','B',nonce,altered))
        with self.assertRaises(ClientError) as ctx:
            self.b.receive_event()
        self.assertEqual(ctx.exception.code, 'DECRYPTION_FAILED')
        self.a.send_text('valid')
        self.assertEqual(self.b.receive_event()['plaintext'], 'valid')

    def test_wrong_key_rejected(self):
        self.verified()
        wrong = bytes(x ^ 1 for x in self.a._session_key)
        nonce, ciphertext = encrypt_message(wrong, 'demo', aad=build_message_aad('A', 'B'))
        send_message(self.a._socket, create_encrypted_message('A','B',nonce,ciphertext))
        with self.assertRaises(ClientError) as ctx:
            self.b.receive_event()
        self.assertEqual(ctx.exception.code, 'DECRYPTION_FAILED')

    def test_wrong_aad_rejected(self):
        self.verified()
        # Hai client và Relay thật trên loopback; dữ liệu chỉ dùng cho test.
        nonce, ciphertext = encrypt_message(
            self.a._session_key, 'demo', aad=build_message_aad('B', 'A'))
        send_message(self.a._socket, create_encrypted_message('A', 'B', nonce, ciphertext))
        with self.assertRaises(ClientError) as ctx:
            self.b.receive_event()
        self.assertEqual(ctx.exception.code, 'DECRYPTION_FAILED')
        self.assertNotIn(nonce, self.b._received_nonces)
        self.a.send_text('valid')
        self.assertEqual(self.b.receive_event()['plaintext'], 'valid')

    def test_legacy_message_without_aad_rejected(self):
        self.verified()
        nonce, ciphertext = encrypt_message(self.a._session_key, 'demo')
        send_message(self.a._socket, create_encrypted_message('A', 'B', nonce, ciphertext))
        with self.assertRaises(ClientError) as ctx:
            self.b.receive_event()
        self.assertEqual(ctx.exception.code, 'DECRYPTION_FAILED')

    def test_disconnect_clears_keys(self):
        self.verified()
        self.a.disconnect()
        self.assertFalse(self.a.session_ready)
        self.assertIsNone(self.a._session_key)
        self.assertIsNone(self.a._private_key)
        self.assertIsNone(self.a._peer_public_key)

    def test_fresh_nonce_each_send(self):
        import json
        self.verified()
        self.a.send_text('same')
        self.b.receive_event()
        first = json.loads(self.payloads[-1])['nonce']
        self.a.send_text('same')
        self.b.receive_event()
        self.assertNotEqual(first, json.loads(self.payloads[-1])['nonce'])


if __name__ == '__main__':
    unittest.main()
