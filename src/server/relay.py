"""
Định tuyến và chuyển tiếp dữ liệu giữa các Client ĐT13.

Relay Server chỉ kiểm tra thông tin định tuyến và chuyển tiếp
payload nguyên bản, không giải mã nội dung.
"""

import json

from src.server.client_manager import ClientManager


VALID_CLIENT_IDS = {"A", "B"}
SUPPORTED_MESSAGE_TYPES = {"key_exchange", "message"}


class Relay:
    """Xử lý định tuyến thông điệp giữa các Client."""

    def __init__(self, client_manager: ClientManager):
        self.client_manager = client_manager

    def send_error(
        self,
        sender_id: str,
        code: str,
        message: str,
    ) -> None:
        """Gửi thông báo lỗi về Client gửi."""
        response = {
            "type": "error",
            "code": code,
            "message": message,
        }

        payload = json.dumps(
            response,
            ensure_ascii=False,
        ).encode("utf-8")

        self.client_manager.send_to(sender_id, payload)

    def handle_payload(
        self,
        sender_id: str,
        payload: bytes,
    ) -> bool:
        """
        Kiểm tra và chuyển tiếp payload đến Client nhận.

        Payload gốc được giữ nguyên trong quá trình chuyển tiếp.
        """
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Thông điệp không đúng định dạng JSON.",
            )
            return False

        if not isinstance(message, dict):
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Thông điệp phải có dạng JSON object.",
            )
            return False

        message_type = message.get("type")

        if (
            not isinstance(message_type, str)
            or message_type not in SUPPORTED_MESSAGE_TYPES
        ):
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Loại thông điệp không được hỗ trợ.",
            )
            return False

        if message.get("sender") != sender_id:
            self.send_error(
                sender_id,
                "SENDER_MISMATCH",
                "Trường sender không khớp với Client đã đăng ký.",
            )
            return False

        receiver_id = message.get("receiver")

        if (
            not isinstance(receiver_id, str)
            or receiver_id not in VALID_CLIENT_IDS
        ):
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Mã định danh Client nhận không hợp lệ.",
            )
            return False

        if receiver_id == sender_id:
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Client không thể gửi thông điệp cho chính mình.",
            )
            return False

        if self.client_manager.get_socket(receiver_id) is None:
            self.send_error(
                sender_id,
                "RECIPIENT_NOT_FOUND",
                "Client nhận hiện không kết nối.",
            )
            return False

        if self.client_manager.send_to(receiver_id, payload):
            return True

        self.send_error(
            sender_id,
            "CONNECTION_ERROR",
            "Không thể chuyển tiếp dữ liệu đến Client nhận.",
        )
        return False
