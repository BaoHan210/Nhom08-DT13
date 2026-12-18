"""
Quản lý các Client kết nối đến Relay Server ĐT13.

Hỗ trợ cả socket TCP thông thường và ssl.SSLSocket.
Không phụ thuộc trực tiếp vào TLS.
"""

import socket
import threading

from src.server.framing import (
    FramingError,
    send_frame,
)


class ClientManager:
    """Quản lý danh sách Client và đồng bộ thao tác gửi dữ liệu."""

    def __init__(self):
        self._clients: dict[str, socket.socket] = {}
        self._send_locks: dict[str, threading.Lock] = {}
        self._lock = threading.RLock()

    def register(
        self,
        client_id: str,
        client_socket: socket.socket,
    ) -> None:
        """Đăng ký Client mới."""
        if (
            not isinstance(client_id, str)
            or client_id not in {"A", "B"}
        ):
            raise ValueError("client_id phải là A hoặc B.")

        if client_socket is None:
            raise ValueError("client_socket không được để trống.")

        with self._lock:
            if client_id in self._clients:
                raise ValueError("client_id đã tồn tại.")

            self._clients[client_id] = client_socket
            self._send_locks[client_id] = threading.Lock()

    def unregister(
        self,
        client_id: str,
        client_socket: socket.socket | None = None,
    ) -> None:
        """
        Hủy đăng ký Client.

        Nếu truyền client_socket, chỉ hủy khi socket hiện tại
        đúng là socket của kết nối cần đóng. Điều này ngăn luồng
        cũ xóa nhầm Client mới đăng ký cùng ID.
        """
        with self._lock:
            current_socket = self._clients.get(client_id)

            if current_socket is None:
                return

            if (
                client_socket is not None
                and current_socket is not client_socket
            ):
                return

            self._clients.pop(client_id, None)
            self._send_locks.pop(client_id, None)

    def get_socket(self, client_id: str) -> socket.socket | None:
        """Lấy socket đang đăng ký theo Client ID."""
        with self._lock:
            return self._clients.get(client_id)

    def get_client_ids(self) -> list[str]:
        """Lấy danh sách ID Client đang kết nối."""
        with self._lock:
            return list(self._clients.keys())

    def count(self) -> int:
        """Đếm số Client đang đăng ký."""
        with self._lock:
            return len(self._clients)

    def send_to(self, client_id: str, payload: bytes) -> bool:
        """
        Gửi một frame đến Client đích.

        Mỗi Client có một send lock riêng để tránh các frame
        bị xen kẽ khi nhiều luồng cùng gửi đến một socket.
        """
        if not isinstance(payload, bytes):
            return False

        with self._lock:
            client_socket = self._clients.get(client_id)
            send_lock = self._send_locks.get(client_id)

        if client_socket is None or send_lock is None:
            return False

        try:
            with send_lock:
                # Kiểm tra socket vẫn là kết nối đang đăng ký.
                with self._lock:
                    if self._clients.get(client_id) is not client_socket:
                        return False

                send_frame(client_socket, payload)

            return True

        except (OSError, FramingError, TypeError):
            # Không xóa một kết nối mới nếu ID đã được đăng ký lại.
            self.unregister(client_id, client_socket)
            return False