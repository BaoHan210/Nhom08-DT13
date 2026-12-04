"""ĐT13 - Nguyễn Thị Trinh: Client kết nối TCP với Relay Server.

Module truyền tải độc lập theo docs/protocol.md mục 5, 6.
Chưa tích hợp Tkinter hoặc xác thực fingerprint/HKDF/AES-GCM.
"""

import argparse
import socket
import threading

from src.crypto.message_format import (
    FramingError,
    MessageFormatError,
    create_register_message,
    receive_message,
    send_message,
    validate_message,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_TIMEOUT = 5.0


class ClientError(Exception):
    """Lỗi kết nối hoặc giao thức phía Client."""

    def __init__(self, message: str, code: str = "CONNECTION_ERROR"):
        super().__init__(message)
        self.code = code


class ChatClient:
    """Kết nối, đăng ký và truyền dữ liệu giữa Client và Relay Server.

    connect()/disconnect() quản lý vòng đời; send()/receive() có thể
    chạy trên hai luồng khác nhau. receive() là hàm chờ dữ liệu;
    không gọi trực tiếp từ luồng giao diện Tkinter.
    """

    def __init__(self, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                 client_id: str = "A", timeout: float = DEFAULT_TIMEOUT):
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Địa chỉ Server không được để trống.")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Port phải nằm trong khoảng 1 đến 65535.")
        if client_id not in ("A", "B"):
            raise ValueError("Client ID phải là A hoặc B.")
        if timeout <= 0:
            raise ValueError("Timeout phải lớn hơn 0.")
        self.host = host.strip()
        self.port = port
        self.client_id = client_id
        self.peer_id = "B" if client_id == "A" else "A"
        self.timeout = timeout
        self._socket: socket.socket | None = None
        self._state_lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()

    @property
    def is_connected(self) -> bool:
        """True khi đăng ký thành công và socket chưa bị đóng tại Client."""
        with self._state_lock:
            return self._socket is not None

    @staticmethod
    def _close_socket(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def connect(self) -> dict:
        """Kết nối TCP, gửi register và chờ registered đúng Client ID."""
        with self._state_lock:
            if self._socket is not None:
                raise ClientError("Client đã kết nối.", "ALREADY_CONNECTED")
            sock = None
            try:
                sock = socket.create_connection(
                    (self.host, self.port), timeout=self.timeout
                )
                send_message(sock, create_register_message(self.client_id))
                response = receive_message(sock)
                if response is None:
                    raise ClientError("Server đóng kết nối trước khi đăng ký xong.")
                if response["type"] == "error":
                    raise ClientError(response["message"], response["code"])
                if (response["type"] != "registered" or
                        response["client_id"] != self.client_id):
                    raise ClientError("Phản hồi đăng ký không hợp lệ.", "INVALID_MESSAGE")
                # Timeout chỉ dùng khi thiết lập kết nối/đăng ký.
                # Sau đó chờ dữ liệu trên luồng nhận riêng.
                sock.settimeout(None)
                self._socket = sock
                return response
            except (OSError, FramingError, MessageFormatError) as exc:
                raise ClientError("Không thể kết nối hoặc đăng ký với Relay Server.") from exc
            finally:
                if sock is not None and self._socket is not sock:
                    self._close_socket(sock)

    def _require_socket(self) -> socket.socket:
        with self._state_lock:
            if self._socket is None:
                raise ClientError("Client chưa đăng ký với Server.", "NOT_REGISTERED")
            return self._socket

    def _disconnect_socket(self, sock: socket.socket) -> None:
        """Không làm ảnh hưởng kết nối mới nếu luồng cũ kết thúc muộn."""
        with self._state_lock:
            if self._socket is sock:
                self._socket = None
                self._close_socket(sock)

    def send(self, message: dict) -> None:
        """Gửi thông điệp trao đổi khóa công khai sau khi đăng ký.

        Giai đoạn TCP chưa có phiên bảo mật: từ chối gửi loại message
        cho đến khi tích hợp cơ chế xác thực fingerprint và mã hóa.
        """
        with self._send_lock:
            sock = self._require_socket()
            try:
                validate_message(message)
            except MessageFormatError as exc:
                raise ClientError("Thông điệp không hợp lệ.", "INVALID_MESSAGE") from exc
            if message["type"] == "message":
                raise ClientError("Chưa tích hợp phiên bảo mật.", "SESSION_NOT_READY")
            if (message["type"] != "key_exchange" or
                    set(message) != {"type", "sender", "receiver", "public_key"} or
                    message["sender"] != self.client_id or
                    message["receiver"] != self.peer_id):
                raise ClientError("Loại thông điệp hoặc định tuyến không hợp lệ.", "INVALID_MESSAGE")
            try:
                send_message(sock, message)
            except MessageFormatError as exc:
                raise ClientError("Thông điệp không hợp lệ.", "INVALID_MESSAGE") from exc
            except (OSError, FramingError) as exc:
                self._disconnect_socket(sock)
                raise ClientError("Không thể gửi dữ liệu đến Relay Server.") from exc

    def receive(self) -> dict | None:
        """Nhận JSON đã kiểm tra cấu trúc; không giải mã hoặc hiển thị plaintext.

        None: Server đóng kết nối bình thường. error: trả nguyên thông
        điệp lỗi để tầng điều khiển xử lý. Bản mã (nếu nhận) chỉ là dữ liệu.
        """
        with self._receive_lock:
            sock = self._require_socket()
            try:
                message = receive_message(sock)
                if message is None:
                    self._disconnect_socket(sock)
                    return None
                if message["type"] == "error":
                    return message
                fields = {
                    "key_exchange": {"type", "sender", "receiver", "public_key"},
                    "message": {"type", "sender", "receiver", "nonce", "ciphertext_and_tag"},
                }
                if (message["type"] not in fields or
                        set(message) != fields[message["type"]] or
                        message["sender"] != self.peer_id or
                        message["receiver"] != self.client_id):
                    raise MessageFormatError("Thông điệp nhận không hợp lệ.")
                return message
            except (FramingError, MessageFormatError) as exc:
                self._disconnect_socket(sock)
                raise ClientError("Dữ liệu nhận không hợp lệ.", "INVALID_MESSAGE") from exc
            except OSError as exc:
                self._disconnect_socket(sock)
                raise ClientError("Kết nối với Relay Server đã bị gián đoạn.") from exc

    def disconnect(self) -> None:
        """Đóng socket; có thể gọi nhiều lần một cách an toàn."""
        with self._state_lock:
            if self._socket is not None:
                self._disconnect_socket(self._socket)


def main() -> None:
    """Chạy thử đăng ký Client độc lập, không gửi tin nhắn chat."""
    parser = argparse.ArgumentParser(description="ĐT13 - Kiểm thử kết nối TCP")
    parser.add_argument("client_id", choices=("A", "B"))
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    client = ChatClient(args.host, args.port, args.client_id)
    try:
        response = client.connect()
        print(f"Đăng ký thành công Client {response['client_id']}.")
        print(f"Đã kết nối TCP đến {args.host}:{args.port}.")
        input("Nhấn Enter để ngắt kết nối... ")
    except ClientError as exc:
        parser.exit(1, f"{exc.code}: {exc}\n")
    except (KeyboardInterrupt, EOFError):
        print("\nDừng kiểm thử.")
    finally:
        client.disconnect()
    print("Đã ngắt kết nối.")


if __name__ == "__main__":
    main()
