"""
Xử lý kết nối TCP của từng Client đến Relay Server ĐT13.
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
    """Quản lý vòng đời kết nối của một Client."""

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
        """Gửi thông báo lỗi cho Client."""
        response = {
            "type": "error",
            "code": code,
            "message": message,
        }

        payload = json.dumps(
            response,
            ensure_ascii=False,
        ).encode("utf-8")

        send_frame(self.client_socket, payload)

    def register_client(self, payload: bytes) -> bool:
        """Xử lý yêu cầu đăng ký Client ban đầu."""
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_error(
                "INVALID_MESSAGE",
                "Thông điệp đăng ký không hợp lệ.",
            )
            return False

        if not isinstance(message, dict) or message.get("type") != "register":
            self.send_error(
                "NOT_REGISTERED",
                "Client phải đăng ký trước khi gửi dữ liệu.",
            )
            return False

        client_id = message.get("client_id")

        if not isinstance(client_id, str) or client_id not in VALID_CLIENT_IDS:
            self.send_error(
                "INVALID_CLIENT_ID",
                "Mã định danh Client không hợp lệ.",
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

        self.client_id = client_id

        response = {
            "type": "registered",
            "client_id": client_id,
        }

        response_payload = json.dumps(
            response,
            ensure_ascii=False,
        ).encode("utf-8")

        send_frame(self.client_socket, response_payload)
        return True

    def run(self) -> None:
        """Nhận và chuyển tiếp dữ liệu cho đến khi kết nối kết thúc."""
        try:
            # Bước 1: Chờ yêu cầu đăng ký đầu tiên.
            payload = recv_frame(self.client_socket)

            if payload is None:
                return

            if not self.register_client(payload):
                return

            # Bước 2: Nhận và chuyển tiếp thông điệp sau đăng ký.
            while True:
                payload = recv_frame(self.client_socket)

                if payload is None:
                    break

                self.relay.handle_payload(
                    sender_id=self.client_id,
                    payload=payload,
                )

        except (OSError, FramingError) as error:
            print(
                f"Lỗi kết nối Client {self.client_id}: {error}"
            )

        finally:
            if self.client_id is not None:
                self.client_manager.unregister(self.client_id)

            try:
                self.client_socket.close()
            except OSError:
                pass
