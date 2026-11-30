"""
TCP framing cho Relay Server ĐT13.

Cấu trúc frame:
- 4 byte đầu: độ dài payload (unsigned integer, Big-endian).
- Phần tiếp theo: payload JSON UTF-8.
"""

import struct
import socket


HEADER_SIZE = 4
MAX_PAYLOAD_SIZE = 1_048_576  # 1 MiB


class FramingError(Exception):
    """Lỗi khi đọc hoặc gửi TCP frame."""


def recv_exactly(sock: socket.socket, size: int) -> bytes | None:
    """
    Đọc chính xác size byte từ socket.

    Trả về None nếu kết nối đóng trước khi nhận được byte nào.
    Ném FramingError nếu kết nối đóng khi dữ liệu chưa đầy đủ.
    """
    if size < 0:
        raise ValueError("Kích thước cần đọc không hợp lệ.")

    data = bytearray()

    while len(data) < size:
        chunk = sock.recv(size - len(data))

        if not chunk:
            if not data:
                return None

            raise FramingError("Kết nối đóng giữa chừng khi đang nhận dữ liệu.")

        data.extend(chunk)

    return bytes(data)


def recv_frame(sock: socket.socket) -> bytes | None:
    """
    Nhận một frame hoàn chỉnh.

    Trả về payload dạng bytes, không bao gồm header.
    Trả về None nếu client đóng kết nối bình thường.
    """
    header = recv_exactly(sock, HEADER_SIZE)

    if header is None:
        return None

    payload_length = struct.unpack("!I", header)[0]

    if payload_length == 0:
        raise FramingError("Payload không được phép có độ dài bằng 0.")

    if payload_length > MAX_PAYLOAD_SIZE:
        raise FramingError("Payload vượt quá giới hạn 1 MiB.")

    payload = recv_exactly(sock, payload_length)

    if payload is None:
        raise FramingError("Kết nối đóng trước khi nhận đủ payload.")

    return payload


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """
    Gửi một frame hoàn chỉnh qua TCP.

    Payload được giữ nguyên, không giải mã hoặc thay đổi nội dung.
    """
    if not isinstance(payload, bytes):
        raise TypeError("Payload phải có kiểu bytes.")

    payload_length = len(payload)

    if payload_length == 0:
        raise FramingError("Payload không được phép có độ dài bằng 0.")

    if payload_length > MAX_PAYLOAD_SIZE:
        raise FramingError("Payload vượt quá giới hạn 1 MiB.")

    header = struct.pack("!I", payload_length)

    sock.sendall(header + payload)
