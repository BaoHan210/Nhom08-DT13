"""ĐT13 - Nguyễn Thị Trinh: Client kết nối TCP với Relay Server.

Module truyền tải độc lập theo docs/protocol.md mục 5, 6.
CV10 bổ sung SecureChatClient; CV17 nhận diện nonce đã xử lý.
"""

import argparse
import socket
import threading

from src.crypto.encryption import EncryptionError, encrypt_message, decrypt_message
from src.crypto.fingerprint import get_fingerprint, format_fingerprint
from src.crypto.key_exchange import generate_key_pair, serialize_public_key, deserialize_public_key
from src.crypto.session_key import derive_session_key
from src.crypto.message_format import (
    build_message_aad,
    create_key_exchange_message,
    create_encrypted_message,
    extract_encrypted_data,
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


class SecureChatClient(ChatClient):
    """CV10: tích hợp các module mật mã hiện có trên Client TCP.

    Một luồng điều khiển quản lý phiên; không gọi các thao tác thiết lập
    phiên đồng thời với connect/disconnect. receive_event có thể chờ TCP.
    Không gọi API truyền tải thô send/receive để xử lý chat.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._clear_session()

    def _clear_session(self):
        self._private_key = None
        self._public_key = None
        self._peer_public_key = None
        self._session_key = None
        self._public_key_sent = False
        # Chỉ lưu nonce của bản mã đã xác thực trong phiên hiện tại.
        self._received_nonces: set[bytes] = set()

    def connect(self):
        with self._state_lock:
            response = super().connect()
            self._clear_session()
            try:
                self._private_key, self._public_key = generate_key_pair()
            except Exception:
                self.disconnect()
                raise
            return response

    def _disconnect_socket(self, sock):
        with self._state_lock:
            if self._socket is sock:
                self._clear_session()
            super()._disconnect_socket(sock)

    @property
    def session_ready(self):
        with self._state_lock:
            return self.is_connected and self._session_key is not None

    @property
    def local_fingerprint(self):
        with self._state_lock:
            if self._public_key is None:
                raise ClientError("Chưa tạo khóa.", "SESSION_NOT_READY")
            return format_fingerprint(get_fingerprint(self._public_key))

    @property
    def peer_fingerprint(self):
        with self._state_lock:
            if self._peer_public_key is None:
                raise ClientError("Chưa nhận khóa đối phương.", "SESSION_NOT_READY")
            return format_fingerprint(get_fingerprint(self._peer_public_key))

    def send(self, message):
        # API thô không được dùng để vượt qua quản lý khóa của CV10.
        raise ClientError("Dùng send_public_key hoặc send_text.", "INVALID_MESSAGE")

    def send_public_key(self):
        with self._state_lock:
            self._require_socket()
            if self._public_key_sent:
                raise ClientError("Đã gửi khóa công khai.", "INVALID_MESSAGE")
            packet = create_key_exchange_message(
                self.client_id, self.peer_id, serialize_public_key(self._public_key))
            # Chỉ luồng điều khiển gọi send_public_key trong quá trình bắt tay.
            super().send(packet)
            self._public_key_sent = True

    def verify_peer(self, expected_fingerprint: str):
        """Fingerprint nhập từ kênh độc lập, không lấy từ gói Relay."""
        with self._state_lock:
            self._require_socket()
            if not self._public_key_sent or self._peer_public_key is None:
                raise ClientError("Chưa hoàn thành trao đổi khóa.", "SESSION_NOT_READY")
            if self._session_key is not None:
                raise ClientError("Phiên đã được xác thực.", "INVALID_MESSAGE")
            try:
                if not isinstance(expected_fingerprint, str):
                    raise ValueError("Fingerprint phải là chuỗi.")
                self._session_key = derive_session_key(
                    self._private_key, self._peer_public_key, expected_fingerprint)
            except ValueError as exc:
                self.disconnect()
                raise ClientError("Fingerprint không khớp; đã dừng phiên.",
                                  "FINGERPRINT_MISMATCH") from exc

    def send_text(self, plaintext: str):
        """Mã hóa tại Client rồi gửi JSON bản mã; không gửi plaintext."""
        with self._state_lock:
            sock = self._require_socket()
            if self._session_key is None:
                raise ClientError("Chưa có phiên bảo mật.", "SESSION_NOT_READY")
            try:
                aad = build_message_aad(self.client_id, self.peer_id)
                nonce, ciphertext = encrypt_message(self._session_key, plaintext, aad=aad)
                packet = create_encrypted_message(self.client_id, self.peer_id, nonce, ciphertext)
                with self._send_lock:
                    send_message(sock, packet)
            except (EncryptionError, MessageFormatError, UnicodeError) as exc:
                raise ClientError("Không thể mã hóa hoặc đóng gói tin nhắn.",
                                  "INVALID_MESSAGE") from exc
            except (OSError, FramingError) as exc:
                self._disconnect_socket(sock)
                raise ClientError("Không thể gửi dữ liệu.") from exc

    def receive_event(self):
        """Nhận sự kiện cục bộ; plaintext chỉ xuất hiện sau xác thực AES-GCM."""
        sock = self._require_socket()
        packet = super().receive()
        if packet is None:
            return None
        with self._state_lock:
            if self._socket is not sock:
                raise ClientError("Kết nối đã thay đổi.")
            kind = packet['type']
            if kind == 'error':
                # Không tiếp tục dùng phiên khi peer không còn kết nối.
                if packet['code'] in ('RECIPIENT_NOT_FOUND', 'CONNECTION_ERROR'):
                    self.disconnect()
                return packet
            if kind == 'key_exchange':
                # Một khóa đối phương cho mỗi kết nối; không tự động đổi khóa.
                if self._peer_public_key is not None:
                    self.disconnect()
                    raise ClientError("Nhận lại khóa công khai; dừng phiên.", "INVALID_MESSAGE")
                try:
                    self._peer_public_key = deserialize_public_key(packet['public_key'])
                except ValueError as exc:
                    self.disconnect()
                    raise ClientError("Khóa công khai không hợp lệ.", "INVALID_MESSAGE") from exc
                return {'type': 'key_exchange', 'sender': self.peer_id,
                        'fingerprint': self.peer_fingerprint}
            if self._session_key is None:
                raise ClientError("Chưa có phiên bảo mật.", "SESSION_NOT_READY")
            try:
                nonce, ciphertext = extract_encrypted_data(packet)
                aad = build_message_aad(packet["sender"], packet["receiver"])
                plaintext = decrypt_message(self._session_key, nonce, ciphertext, aad=aad)
            except (EncryptionError, MessageFormatError) as exc:
                raise ClientError("Xác thực AES-GCM thất bại; từ chối tin nhắn.",
                                  "DECRYPTION_FAILED") from exc
            # CV17: kiểm tra sau xác thực để gói lỗi không làm bẩn bộ nhớ nonce.
            # Khóa trạng thái bao quanh cả kiểm tra và thêm nonce.
            if nonce in self._received_nonces:
                return {'type': 'replay_rejected'}
            # Giới hạn bộ nhớ, không loại bỏ nonce cũ khi phiên còn hoạt động.
            if len(self._received_nonces) >= 100_000:
                self.disconnect()
                raise ClientError("Phiên đã đạt giới hạn nhận; hãy kết nối lại.",
                                  "SESSION_LIMIT")
            self._received_nonces.add(nonce)
            # Đây là sự kiện trong Client, không phải JSON truyền qua Server.
            return {'type': 'message', 'sender': self.peer_id, 'plaintext': plaintext}


def secure_demo(args):
    """Demo CV10 tại Terminal; nhập fingerprint đối phương qua kênh độc lập."""
    client = SecureChatClient(args.host, args.port, args.client_id)
    try:
        client.connect()
        print(f"Client {client.client_id} đã đăng ký.")
        print("Fingerprint của bạn:", client.local_fingerprint)
        input("Khi cả A và B đã đăng ký, nhấn Enter để gửi khóa công khai: ")
        client.send_public_key()
        event = client.receive_event()
        if not event or event['type'] != 'key_exchange':
            raise ClientError("Chưa nhận được khóa công khai đối phương.")
        print("Fingerprint đối phương tính được:", client.peer_fingerprint)
        expected = input("Nhập fingerprint DO ĐỐI PHƯƠNG cung cấp qua kênh độc lập: ")
        client.verify_peer(expected)
        print("Phiên bảo mật cục bộ sẵn sàng.")
        print("Chỉ gửi sau khi cả hai bên đã xác thực.")
        while client.is_connected:
            command = input("[s] Gửi / [r] Nhận / [q] Thoát: ").strip().lower()
            if command == 'q':
                break
            if command == 's':
                client.send_text(input("Tin nhắn: "))
                print("Đã gửi bản mã đến Relay Server.")
            elif command == 'r':
                try:
                    event = client.receive_event()
                except ClientError as exc:
                    if exc.code == 'DECRYPTION_FAILED':
                        print(exc)
                        continue
                    raise
                if event is None:
                    break
                if event['type'] == 'message':
                    print(f"{event['sender']}: {event['plaintext']}")
                elif event['type'] == 'replay_rejected':
                    print("Đã từ chối tin nhắn trùng lặp (replay).")
                elif event['type'] == 'error':
                    print("Relay Server báo lỗi:", event['code'])
    finally:
        client.disconnect()


def main() -> None:
    """Chạy thử đăng ký Client độc lập, không gửi tin nhắn chat."""
    parser = argparse.ArgumentParser(description="ĐT13 - Kiểm thử kết nối TCP")
    parser.add_argument("client_id", choices=("A", "B"))
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--secure", action="store_true", help="Chạy demo CV10")
    args = parser.parse_args()
    if args.secure:
        try:
            secure_demo(args)
        except ClientError as exc:
            parser.exit(1, f"{exc.code}: {exc}\n")
        except (KeyboardInterrupt, EOFError):
            print("\nĐã dừng phiên.")
        return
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
