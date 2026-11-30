"""
Quản lý các client kết nối đến Relay Server ĐT13.
"""

import socket
import threading
from src.server.framing import send_frame

class ClientManager:
    """Quản lý danh sách client đang kết nối."""

    def __init__(self):
        self._clients: dict[str, socket.socket] = {}
        self._lock = threading.Lock()

    def register(self, client_id: str, client_socket: socket.socket) -> None:
        """Đăng ký một client mới."""
        if not client_id:
            raise ValueError("client_id không được để trống.")

        with self._lock:
            if client_id in self._clients:
                raise ValueError("client_id đã tồn tại.")

            self._clients[client_id] = client_socket

    def unregister(self, client_id: str) -> None:
        """Hủy đăng ký một client."""
        with self._lock:
            self._clients.pop(client_id, None)

    def get_socket(self, client_id: str) -> socket.socket | None:
        """Lấy socket của client theo ID."""
        with self._lock:
            return self._clients.get(client_id)

    def send_to(self, client_id: str, payload: bytes) -> bool:
        """
        Chuyển tiếp payload đến client đích theo TCP framing.

        Payload được giữ nguyên, không giải mã hoặc thay đổi.
        """
        with self._lock:
            client_socket = self._clients.get(client_id)

            if client_socket is None:
                return False

            try:
                send_frame(client_socket, payload)
                return True
            except (OSError, ValueError):
                self._clients.pop(client_id, None)
                return False

    def get_client_ids(self) -> list[str]:
        """Trả về danh sách ID của các client đang kết nối."""
        with self._lock:
            return list(self._clients.keys())

    def count(self) -> int:
        """Đếm số client đang kết nối."""
        with self._lock:
            return len(self._clients)
