
"""
Module định dạng thông điệp JSON và TCP framing.
Đề tài ĐT13 - Ứng dụng chat mã hóa đầu cuối.
CV07 - Lê Thị A Na.
"""

import base64
import binascii
import json
import socket

from src.server.framing import (
    FramingError,
    MAX_PAYLOAD_SIZE,
    recv_frame,
    send_frame,
)


VALID_CLIENT_IDS = {"A", "B"}

VALID_MESSAGE_TYPES = {
    "register",
    "registered",
    "key_exchange",
    "message",
    "error",
}


class MessageFormatError(Exception):
    """Lỗi định dạng thông điệp."""
    pass


# 1. Chuyển bytes sang Base64
def encode_base64(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise MessageFormatError("Dữ liệu phải có kiểu bytes.")

    return base64.b64encode(data).decode("ascii")


# 2. Chuyển Base64 về bytes
def decode_base64(data: str) -> bytes:
    if not isinstance(data, str):
        raise MessageFormatError("Base64 phải có kiểu chuỗi.")

    try:
        return base64.b64decode(data, validate=True)

    except (ValueError, binascii.Error):
        raise MessageFormatError(
            "Dữ liệu Base64 không hợp lệ."
        ) from None


# 3. Kiểm tra định danh Client
def validate_client_id(client_id: str) -> None:
    if (
        not isinstance(client_id, str)
        or client_id not in VALID_CLIENT_IDS
    ):
        raise MessageFormatError(
            "Định danh Client phải là A hoặc B."
        )


def build_message_aad(sender: str, receiver: str) -> bytes:
    """Biểu diễn chuẩn AAD; không thay thế kiểm tra định tuyến của Client/Relay.

    Không đưa AAD thành trường mới trong JSON.
    Thứ tự sender, receiver phải được giữ nguyên ở cả hai đầu.
    """
    validate_client_id(sender)
    validate_client_id(receiver)
    return f"dt13-message-v1|{sender}|{receiver}".encode("ascii")


# 4. Kiểm tra cấu trúc thông điệp
def validate_message(message: dict) -> None:
    if not isinstance(message, dict):
        raise MessageFormatError(
            "Thông điệp phải là một JSON object."
        )

    message_type = message.get("type")

    if (
        not isinstance(message_type, str)
        or message_type not in VALID_MESSAGE_TYPES
    ):
        raise MessageFormatError(
            "Loại thông điệp không được hỗ trợ."
        )

    if message_type in {"register", "registered"}:
        validate_client_id(message.get("client_id"))

    elif message_type == "key_exchange":
        validate_client_id(message.get("sender"))
        validate_client_id(message.get("receiver"))

        public_key = decode_base64(
            message.get("public_key")
        )

        if len(public_key) != 65 or public_key[0] != 4:
            raise MessageFormatError(
                "Định dạng khóa công khai không hợp lệ."
            )

    elif message_type == "message":
        validate_client_id(message.get("sender"))
        validate_client_id(message.get("receiver"))

        nonce = decode_base64(
            message.get("nonce")
        )

        ciphertext_and_tag = decode_base64(
            message.get("ciphertext_and_tag")
        )

        if len(nonce) != 12:
            raise MessageFormatError(
                "Nonce phải có độ dài 12 bytes."
            )

        if len(ciphertext_and_tag) < 16:
            raise MessageFormatError(
                "Dữ liệu mã hóa không hợp lệ."
            )

    elif message_type == "error":
        if not isinstance(message.get("code"), str):
            raise MessageFormatError(
                "Mã lỗi không hợp lệ."
            )

        if not isinstance(message.get("message"), str):
            raise MessageFormatError(
                "Nội dung lỗi không hợp lệ."
            )


# 5. Tạo thông điệp đăng ký
def create_register_message(client_id: str) -> dict:
    message = {
        "type": "register",
        "client_id": client_id,
    }

    validate_message(message)
    return message


# 6. Tạo thông điệp xác nhận đăng ký
def create_registered_message(client_id: str) -> dict:
    message = {
        "type": "registered",
        "client_id": client_id,
    }

    validate_message(message)
    return message


# 7. Tạo thông điệp trao đổi khóa
def create_key_exchange_message(
    sender: str,
    receiver: str,
    public_key: str
) -> dict:
    message = {
        "type": "key_exchange",
        "sender": sender,
        "receiver": receiver,
        "public_key": public_key,
    }

    validate_message(message)
    return message


# 8. Tạo thông điệp tin nhắn mã hóa
def create_encrypted_message(
    sender: str,
    receiver: str,
    nonce: bytes,
    ciphertext_and_tag: bytes
) -> dict:
    message = {
        "type": "message",
        "sender": sender,
        "receiver": receiver,
        "nonce": encode_base64(nonce),
        "ciphertext_and_tag": encode_base64(
            ciphertext_and_tag
        ),
    }

    validate_message(message)
    return message


# 9. Tạo thông điệp lỗi
def create_error_message(
    code: str,
    message: str
) -> dict:
    response = {
        "type": "error",
        "code": code,
        "message": message,
    }

    validate_message(response)
    return response


# 10. Chuyển thông điệp thành JSON UTF-8
def serialize_message(message: dict) -> bytes:
    validate_message(message)

    try:
        payload = json.dumps(
            message,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":")
        ).encode("utf-8")

    except (TypeError, ValueError, UnicodeError):
        raise MessageFormatError(
            "Không thể tạo JSON hợp lệ."
        ) from None

    if len(payload) > MAX_PAYLOAD_SIZE:
        raise MessageFormatError(
            "Payload vượt quá giới hạn 1 MiB."
        )

    return payload


# 11. Khôi phục thông điệp từ JSON UTF-8
def deserialize_message(payload: bytes) -> dict:
    if not isinstance(payload, bytes):
        raise MessageFormatError(
            "Payload phải có kiểu bytes."
        )

    if not payload or len(payload) > MAX_PAYLOAD_SIZE:
        raise MessageFormatError(
            "Kích thước payload không hợp lệ."
        )

    try:
        message = json.loads(payload.decode("utf-8"))

    except (UnicodeDecodeError, json.JSONDecodeError):
        raise MessageFormatError(
            "Payload JSON không hợp lệ."
        ) from None

    validate_message(message)
    return message


# 12. Lấy dữ liệu nhị phân từ tin nhắn mã hóa
def extract_encrypted_data(
    message: dict
) -> tuple[bytes, bytes]:
    validate_message(message)

    if message["type"] != "message":
        raise MessageFormatError(
            "Đây không phải thông điệp tin nhắn mã hóa."
        )

    nonce = decode_base64(message["nonce"])

    ciphertext_and_tag = decode_base64(
        message["ciphertext_and_tag"]
    )

    return nonce, ciphertext_and_tag


# 13. Gửi thông điệp qua TCP
def send_message(
    sock: socket.socket,
    message: dict
) -> None:
    payload = serialize_message(message)
    send_frame(sock, payload)


# 14. Nhận thông điệp qua TCP
def receive_message(
    sock: socket.socket
) -> dict | None:
    payload = recv_frame(sock)

    if payload is None:
        return None

    return deserialize_message(payload)
