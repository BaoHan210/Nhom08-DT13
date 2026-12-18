"""
Định tuyến và chuyển tiếp dữ liệu giữa các Client ĐT13.

Relay chỉ kiểm tra cấu trúc và thông tin định tuyến.
Không giải mã, sửa đổi hoặc tạo lại nội dung E2EE.
"""

from src.crypto.message_format import (
    MessageFormatError,
    deserialize_message,
    serialize_message,
    create_error_message,
)
from src.server.client_manager import ClientManager


VALID_CLIENT_IDS = {"A", "B"}

MESSAGE_FIELDS = {
    "key_exchange": {
        "type",
        "sender",
        "receiver",
        "public_key",
    },
    "message": {
        "type",
        "sender",
        "receiver",
        "nonce",
        "ciphertext_and_tag",
    },
}


class Relay:
    """Xử lý định tuyến thông điệp giữa Client A và Client B."""

    def __init__(self, client_manager: ClientManager):
        self.client_manager = client_manager

    def send_error(
        self,
        sender_id: str,
        code: str,
        message: str,
    ) -> None:
        """Gửi thông báo lỗi về Client gửi."""
        if sender_id not in VALID_CLIENT_IDS:
            return

        try:
            response = create_error_message(code, message)
            payload = serialize_message(response)
            self.client_manager.send_to(sender_id, payload)

        except (MessageFormatError, OSError, TypeError):
            # Client gửi có thể đã ngắt kết nối.
            pass

    def handle_payload(
        self,
        sender_id: str,
        payload: bytes,
    ) -> bool:
        """
        Kiểm tra và chuyển tiếp payload đến Client nhận.

        Khi hợp lệ, payload gốc được chuyển tiếp nguyên vẹn.
        Relay không giải mã AES-GCM và không thay đổi ciphertext.
        """
        if sender_id not in VALID_CLIENT_IDS:
            return False

        try:
            message = deserialize_message(payload)

        except MessageFormatError:
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Thông điệp không đúng định dạng.",
            )
            return False

        message_type = message["type"]

        if message_type not in MESSAGE_FIELDS:
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Loại thông điệp không được hỗ trợ.",
            )
            return False

        # Không chấp nhận trường bị thiếu hoặc trường dư thừa.
        if set(message) != MESSAGE_FIELDS[message_type]:
            self.send_error(
                sender_id,
                "INVALID_MESSAGE",
                "Cấu trúc thông điệp không hợp lệ.",
            )
            return False

        if message["sender"] != sender_id:
            self.send_error(
                sender_id,
                "SENDER_MISMATCH",
                "Trường sender không khớp Client đã đăng ký.",
            )
            return False

        receiver_id = message["receiver"]

        if receiver_id not in VALID_CLIENT_IDS:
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

        # Chuyển tiếp payload ban đầu, không serialize lại message.
        if self.client_manager.send_to(receiver_id, payload):
            return True

        self.send_error(
            sender_id,
            "CONNECTION_ERROR",
            "Không thể chuyển tiếp dữ liệu đến Client nhận.",
        )
        return False