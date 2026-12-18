"""CV17 - Kiểm thử chống phát lại cục bộ phía Client nhận.
Dùng dữ liệu thử nghiệm và mock tầng nhận TCP, không dùng dữ liệu bên ngoài.
"""
import socket
import unittest
from queue import Queue
from unittest.mock import Mock, call, patch

from src.client.client import ChatClient, ClientError, SecureChatClient
from src.crypto.encryption import encrypt_message
from src.crypto.message_format import build_message_aad, create_encrypted_message
from src.main import ChatController


class TestReplayClient(unittest.TestCase):
    def setUp(self):
        self.client = SecureChatClient(client_id='B')
        sock, peer = socket.socketpair()
        self.addCleanup(peer.close)
        self.addCleanup(self.client.disconnect)
        self.client._socket = sock
        self.key = b'\x19' * 32
        self.client._session_key = self.key

    def packet(self, text, key=None):
        nonce, ciphertext = encrypt_message(self.key if key is None else key, text, aad=build_message_aad("A", "B"))
        return create_encrypted_message('A', 'B', nonce, ciphertext)

    def receive(self, packet):
        with patch.object(ChatClient, 'receive', return_value=packet):
            return self.client.receive_event()

    def test_first_message_accepted(self):
        self.assertEqual(self.receive(self.packet('Xin chào')),
                         {'type': 'message', 'sender': 'A', 'plaintext': 'Xin chào'})

    def test_duplicate_rejected_without_plaintext(self):
        packet = self.packet('CV17')
        self.receive(packet)
        self.assertEqual(self.receive(packet), {'type': 'replay_rejected'})
        self.assertTrue(self.client.session_ready)

    def test_same_text_new_nonce_accepted(self):
        first, second = self.packet('giống nhau'), self.packet('giống nhau')
        self.assertNotEqual(first['nonce'], second['nonce'])
        self.assertEqual(self.receive(first)['type'], 'message')
        self.assertEqual(self.receive(second)['type'], 'message')

    def test_invalid_ciphertext_does_not_reserve_nonce(self):
        import base64
        packet = self.packet('hợp lệ')
        raw = base64.b64decode(packet['ciphertext_and_tag'])
        altered = dict(packet, ciphertext_and_tag=base64.b64encode(raw[:-1] + bytes([raw[-1] ^ 1])).decode('ascii'))
        with self.assertRaises(ClientError) as ctx:
            self.receive(altered)
        self.assertEqual(ctx.exception.code, 'DECRYPTION_FAILED')
        self.assertEqual(self.receive(packet)['plaintext'], 'hợp lệ')

    def test_valid_message_after_replay(self):
        packet = self.packet('một')
        self.receive(packet)
        self.receive(packet)
        self.assertEqual(self.receive(self.packet('hai'))['plaintext'], 'hai')

    def test_disconnect_clears_received_nonces(self):
        self.receive(self.packet('CV17'))
        self.assertEqual(len(self.client._received_nonces), 1)
        self.client.disconnect()
        self.assertEqual(self.client._received_nonces, set())
        self.assertFalse(self.client.session_ready)

    def test_old_ciphertext_invalid_with_new_key(self):
        packet = self.packet('phiên cũ')
        self.receive(packet)
        # Mô phỏng trạng thái phiên mới với khóa khác, không dùng lại khóa cũ.
        self.client._clear_session()
        self.client._session_key = b'\x29' * 32
        with self.assertRaises(ClientError) as ctx:
            self.receive(packet)
        self.assertEqual(ctx.exception.code, 'DECRYPTION_FAILED')


class TestReplayController(unittest.TestCase):
    def test_ui_warning_and_continue_receiving(self):
        controller = object.__new__(ChatController)
        controller.ui = Mock()
        client = Mock(is_connected=True, session_ready=True)
        client.receive_event.side_effect = [
            {'type': 'message', 'sender': 'A', 'plaintext': 'một'},
            {'type': 'replay_rejected'},
            {'type': 'message', 'sender': 'A', 'plaintext': 'hai'},
            None,
        ]
        controller._receive_worker(client, Queue())
        self.assertEqual(controller.ui.post.call_args_list, [
            call('show_received', 'A', 'một'),
            call('show_error', 'Đã từ chối tin nhắn trùng lặp (replay).'),
            call('show_received', 'A', 'hai'),
            call('set_disconnected', 'Đối phương hoặc Server đã đóng kết nối.'),
        ])
        client.disconnect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
