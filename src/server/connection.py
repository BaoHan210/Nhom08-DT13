"""
Xử lý kết nối TLS của từng Client đến Relay Server ĐT13.

TLS handshake được thực hiện tại RelayServer trước khi tạo
ClientConnection. Module này chỉ xử lý framing, đăng ký và
vòng đời kết nối; không giải mã nội dung E2EE.
"""

import json
import socket

from src.server.framing import (
    FramingError,
    recv_frame,
    send_frame,
)
from src.server.client_manager import ClientManager
from src.server.relay import Relay


VALID_CLIENT_IDS = {"A", "B"}


class ClientConnection:
    """Quản lý vòng đời của một Client đã kết nối TLS."""

    def __init__(
        self,
        client_socket: socket.socket,
        client_manager: ClientManager,
        relay: Relay,
    ):
        self.client_socket = client_socket
        self.client_manager = client_manager
        self.relay = relay
        self.client_id: str | None = None

    def send_error(self, code: str, message: str) -> None:
        """Gửi thông báo lỗi theo định dạng JSON của giao thức."""
        response = {
            "type": "error",
            "code": code,
            "message": message,
        }

        payload = json.dumps(
            response,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")

        send_frame(self.client_socket, payload)

    @staticmethod
    def _decode_registration(payload: bytes) -> str | None:
        """Kiểm tra JSON và cấu trúc chính xác của yêu cầu đăng ký."""
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

        if not isinstance(message, dict):
            return None

        # Không chấp nhận trường dư thừa hoặc thiếu trường.
        if set(message) != {"type", "client_id"}:
            return None

        if message.get("type") != "register":
            return None

        client_id = message.get("client_id")

        if (
            not isinstance(client_id, str)
            or client_id not in VALID_CLIENT_IDS
        ):
            return None

        return client_id

    def register_client(self, payload: bytes) -> bool:
        """Xác thực và đăng ký Client A hoặc B."""
        client_id = self._decode_registration(payload)

        if client_id is None:
            self.send_error(
                "INVALID_MESSAGE",
                "Yêu cầu đăng ký không hợp lệ.",
            )
            return False

        try:
            self.client_manager.register(
                client_id,
                self.client_socket,
            )

        except ValueError:
            self.send_error(
                "CLIENT_ID_IN_USE",
                "Mã định danh Client đang được sử dụng.",
            )
            return False

        # Chỉ ghi nhận ID sau khi đăng ký thành công.
        self.client_id = client_id

        response = {
            "type": "registered",
            "client_id": client_id,
        }

        response_payload = json.dumps(
            response,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")

        # Nếu gửi xác nhận thất bại, run() sẽ dọn đăng ký trong finally.
        send_frame(self.client_socket, response_payload)

        print(f"Client {client_id} đã đăng ký thành công.")
        return True

    def run(self) -> None:
        """Nhận dữ liệu và chuyển tiếp payload cho đến khi ngắt kết nối."""
        try:
            # Giai đoạn 1: Client phải đăng ký trước.
            registration_payload = recv_frame(self.client_socket)

            if registration_payload is None:
                return

            if not self.register_client(registration_payload):
                return

            # Giai đoạn 2: Chuyển tiếp dữ liệu sau đăng ký.
            while True:
                payload = recv_frame(self.client_socket)

                if payload is None:
                    break

                # Relay chịu trách nhiệm kiểm tra cấu trúc và định tuyến.
                # Payload được giữ nguyên, không giải mã tại Server.
                self.relay.handle_payload(
                    sender_id=self.client_id,
                    payload=payload,
                )

        except (OSError, FramingError) as error:
            print(
                f"Lỗi kết nối Client {self.client_id}: {error}"
            )

        finally:
            # Chỉ hủy đăng ký nếu ID vẫn đang trỏ đến socket này.
            if self.client_id is not None:
                self.client_manager.unregister(
                    self.client_id,
                    self.client_socket,
                )

            try:
                self.client_socket.close()
            except OSError:
                pass

            print(f"Client {self.client_id or 'chưa đăng ký'} đã ngắt kết nối.")