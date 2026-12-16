"""Điểm khởi chạy GUI cho ứng dụng DT13 Secure Chat."""

import tkinter as tk
import threading
from src.client.client import SecureChatClient, ClientError
from src.client.chat_interface import ChatInterface
from queue import Queue, Empty

class ChatController:
    """Điều phối GUI và SecureChatClient."""
    def __init__(self, root):
        self.root = root
        self.client = None
        self.client_lock = threading.RLock()
        self.receive_thread = None
        self.closing = False
        self.send_queue = Queue()

        self.ui = ChatInterface(
            root,
            on_connect=self.connect,
            on_disconnect=self.disconnect,
            on_verify=self.verify,
            on_send=self.send,
            on_close=self._on_close,
        )

    def _on_close(self):
        """Đánh dấu ứng dụng đang đóng."""
        self.closing = True

    def connect(self, host, port, client_id):
        """Khởi tạo kết nối trên luồng nền, không khóa giao diện."""
        worker = threading.Thread(
            target=self._connect_worker,
            args=(host, port, client_id),
            daemon=True,
        )
        worker.start()

    def _connect_worker(self, host, port, client_id):
        client = SecureChatClient(
            host=host,
            port=port,
            client_id=client_id,
        )

        with self.client_lock:
            self.client = client

        try:
            client.connect()
            self.ui.post('set_registered')

            # Client A chờ khóa từ B.
            # Client B chủ động gửi khóa sau khi đăng ký.
            if client_id == 'B':
                client.send_public_key()

            # Chờ khóa công khai từ Client đối phương.
            while client.is_connected:
                event = client.receive_event()

                if event is None:
                    self.ui.post(
                        'set_disconnected',
                        'Relay Server đã đóng kết nối.',
                    )
                    return

                if event['type'] == 'key_exchange':
                    # A gửi khóa công khai sau khi đã nhận khóa từ B.
                    if client_id == 'A':
                        client.send_public_key()

                    self.ui.post(
                        'set_fingerprints',
                        client.local_fingerprint,
                        event['fingerprint']
                    )
                    return

                if event['type'] == 'error':
                    self.ui.post(
                        'show_error',
                        event.get('message', 'Lỗi từ Relay Server.'),
                    )
                    client.disconnect()
                    self.ui.post('set_disconnected', 'Trao đổi khóa thất bại. Hãy kết nối lại.')
                    return

        except ClientError as exc:
            self.ui.post('show_error', str(exc))
            self.ui.post('set_disconnected', 'Kết nối thất bại.')

        except Exception:
            self.ui.post(
                'show_error',
                'Đã xảy ra lỗi khi kết nối hoặc trao đổi khóa.',
            )
            self.ui.post('set_disconnected', 'Kết nối thất bại.')

    def verify(self, expected_fingerprint):
        """Xác thực fingerprint và thiết lập khóa phiên E2EE."""
        with self.client_lock:
            client = self.client

        if client is None or not client.is_connected:
            raise ClientError("Client chưa kết nối.")

        # Người dùng xác nhận fingerprint không khớp.
        if expected_fingerprint is None:
            client.disconnect()
            return

        try:
            client.verify_peer(expected_fingerprint)

            if not client.session_ready:
                raise ClientError("Không thể thiết lập khóa phiên.")

            self.ui.post('set_session_ready')

            # Tạo hàng đợi riêng cho phiên bảo mật hiện tại.
            self.send_queue = Queue()

            # Bắt đầu luồng nhận.
            self.receive_thread = threading.Thread(
                target=self._receive_worker,
                args=(client, self.send_queue),
                daemon=True,
            )
            self.receive_thread.start()

            # Bắt đầu luồng gửi với hàng đợi riêng của phiên.
            threading.Thread(
                target=self._send_worker,
                args=(client, self.send_queue),
                daemon=True,
            ).start()

        except ClientError as exc:
            print(f"[VERIFY ERROR] {exc!r}", flush=True)
            client.disconnect()
            raise
        except Exception as exc:
            print(f"[VERIFY ERROR] {type(exc).__name__}: {exc}", flush=True)
            client.disconnect()
            raise

    def _receive_worker(self, client, send_queue):
        """Nhận và giải mã tin nhắn trên luồng nền."""

        try:
            while client.is_connected and client.session_ready:
                event = client.receive_event()

                if event is None:
                    self.ui.post(
                        'set_disconnected',
                        'Đối phương hoặc Server đã đóng kết nối.',
                    )
                    return

                if event['type'] == 'message':
                    self.ui.post(
                        'show_received',
                        event['sender'],
                        event['plaintext'],
                    )

                elif event['type'] == 'replay_rejected':
                    # Cảnh báo cục bộ, không hiển thị lại plaintext và không ngắt phiên.
                    self.ui.post('show_error', 'Đã từ chối tin nhắn trùng lặp (replay).')

                elif event['type'] == 'error':
                    self.ui.post(
                        'show_error',
                        event.get('message', 'Lỗi nhận dữ liệu.'),
                    )
                    if not client.is_connected or not client.session_ready:
                        send_queue.put(None)
                        self.ui.post('set_disconnected', 'Phiên bảo mật đã kết thúc.')
                        return

        except ClientError as exc:
            self.ui.post('show_error', str(exc))
            client.disconnect()
            self.ui.post(
                'set_disconnected',
                'Phiên bảo mật đã kết thúc.',
            )

        except Exception:
            client.disconnect()
            self.ui.post(
                'show_error',
                'Lỗi trong quá trình nhận tin nhắn.',
            )
            self.ui.post(
                'set_disconnected',
                'Phiên bảo mật đã kết thúc.',
            )

    def send(self, content):
        """Đưa nội dung cần gửi vào hàng đợi nền."""
        with self.client_lock:
            client = self.client

        if client is None or not client.session_ready:
            raise ClientError("Phiên bảo mật chưa sẵn sàng.")

        self.send_queue.put(content)

    def _send_worker(self, client, send_queue):
        """Mã hóa và gửi tin nhắn trên luồng nền."""

        while True:
            content = send_queue.get()

            if content is None:
                return

            if not client.is_connected or not client.session_ready:
                return

            try:
                client.send_text(content)
                self.ui.post('show_sent', content)

            except ClientError as exc:
                self.ui.post('show_error', str(exc))
                client.disconnect()
                self.ui.post(
                    'set_disconnected',
                    'Không thể gửi tin nhắn. Phiên đã kết thúc.',
                )
                return

            except Exception:
                client.disconnect()
                self.ui.post(
                    'show_error',
                    'Lỗi trong quá trình mã hóa hoặc gửi tin nhắn.',
                )
                self.ui.post(
                    'set_disconnected',
                    'Phiên bảo mật đã kết thúc.',
                )
                return

    def disconnect(self):
        """Yêu cầu ngắt kết nối mà không khóa luồng Tkinter."""
        with self.client_lock:
            client = self.client
            send_queue = self.send_queue
            self.client = None

        threading.Thread(
            target=self._disconnect_worker,
            args=(client, send_queue),
            daemon=True,
        ).start()

    def _disconnect_worker(self, client, send_queue):
        if client is not None:
            client.disconnect()

        # Chỉ đánh thức luồng gửi thuộc phiên vừa ngắt.
        send_queue.put(None)

        if not self.closing:
            self.ui.post(
                'set_disconnected',
                'Đã ngắt kết nối.',
            )

def main():
    root = tk.Tk()
    ChatController(root)
    root.mainloop()


if __name__ == "__main__":
    main()