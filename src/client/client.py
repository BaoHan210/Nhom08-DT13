"""ĐT13: Client kết nối TLS với Relay Server và mã hóa đầu cuối E2EE."""

import argparse
import math
import socket
import ssl
import threading

from src.crypto.encryption import (
    EncryptionError,
    encrypt_message,
    decrypt_message,
)
from src.crypto.fingerprint import get_fingerprint, format_fingerprint
from src.crypto.key_exchange import (
    generate_key_pair,
    serialize_public_key,
    deserialize_public_key,
)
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
DEFAULT_CA_FILE = "certs/server.crt"


class ClientError(Exception):
    """Lỗi kết nối, TLS hoặc giao thức phía Client."""

    def __init__(self, message: str, code: str = "CONNECTION_ERROR"):
        super().__init__(message)
        self.code = code


class ChatClient:
    """Client kết nối TLS, đăng ký và truyền dữ liệu với Relay Server."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        client_id: str = "A",
        timeout: float = DEFAULT_TIMEOUT,
        *,
        cafile: str = DEFAULT_CA_FILE,
        ssl_context: ssl.SSLContext | None = None,
    ):
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Địa chỉ Server không được để trống.")

        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Port phải nằm trong khoảng 1 đến 65535.")

        if client_id not in ("A", "B"):
            raise ValueError("Client ID phải là A hoặc B.")

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("Timeout phải là số hữu hạn lớn hơn 0.")

        if not isinstance(cafile, str) or not cafile.strip():
            raise ValueError("Đường dẫn chứng chỉ CA không hợp lệ.")

        if ssl_context is not None and not isinstance(
            ssl_context, ssl.SSLContext
        ):
            raise TypeError("ssl_context phải là đối tượng SSLContext.")

        self.host = host.strip()
        self.port = port
        self.client_id = client_id
        self.peer_id = "B" if client_id == "A" else "A"
        self.timeout = float(timeout)
        self.cafile = cafile

        self._provided_ssl_context = ssl_context
        self._socket: ssl.SSLSocket | None = None

        self._state_lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()

    def _create_ssl_context(self) -> ssl.SSLContext:
        """Tạo TLS context có xác minh chứng chỉ và hostname Server."""
        if self._provided_ssl_context is not None:
            context = self._provided_ssl_context
        else:
            context = ssl.create_default_context(
                purpose=ssl.Purpose.SERVER_AUTH,
                cafile=self.cafile,
            )

        # Không cho phép sử dụng TLS mà không xác minh chứng chỉ.
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True

        if context.minimum_version < ssl.TLSVersion.TLSv1_2:
            context.minimum_version = ssl.TLSVersion.TLSv1_2

        return context

    @property
    def is_connected(self) -> bool:
        """True khi Client đã đăng ký và socket TLS còn được quản lý."""
        with self._state_lock:
            return self._socket is not None

    @staticmethod
    def _close_socket(sock: socket.socket) -> None:
        """Đóng socket an toàn, kể cả khi kết nối đã bị ngắt."""
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

        try:
            sock.close()
        except OSError:
            pass

    def connect(self) -> dict:
        """Thiết lập TCP, TLS handshake và đăng ký Client với Server."""
        with self._state_lock:
            if self._socket is not None:
                raise ClientError(
                    "Client đã kết nối.",
                    "ALREADY_CONNECTED",
                )

            raw_socket = None
            tls_socket = None

            try:
                # Tạo context trước khi kết nối để phát hiện lỗi chứng chỉ
                # hoặc cấu hình TLS ngay từ đầu.
                context = self._create_ssl_context()

                # Bước 1: Thiết lập kết nối TCP.
                raw_socket = socket.create_connection(
                    (self.host, self.port),
                    timeout=self.timeout,
                )

                # Bước 2: TLS handshake và xác minh danh tính Server.
                # server_hostname được dùng để kiểm tra SAN của chứng chỉ.
                tls_socket = context.wrap_socket(
                    raw_socket,
                    server_hostname=self.host,
                )

                # wrap_socket đã tiếp nhận socket TCP ban đầu.
                raw_socket = None

                # Bước 3: Giữ timeout trong quá trình đăng ký.
                tls_socket.settimeout(self.timeout)

                send_message(
                    tls_socket,
                    create_register_message(self.client_id),
                )

                response = receive_message(tls_socket)

                if response is None:
                    raise ClientError(
                        "Server đóng kết nối trước khi đăng ký hoàn tất.",
                        "REGISTRATION_FAILED",
                    )

                if response["type"] == "error":
                    raise ClientError(
                        response["message"],
                        response["code"],
                    )

                if (
                    response["type"] != "registered"
                    or response["client_id"] != self.client_id
                ):
                    raise ClientError(
                        "Phản hồi đăng ký không hợp lệ.",
                        "INVALID_MESSAGE",
                    )

                # Không đặt timeout sau khi đăng ký thành công.
                # Luồng nhận có thể chờ dữ liệu đến từ Peer.
                tls_socket.settimeout(None)

                self._socket = tls_socket

                print(
                    f"Client {self.client_id} đã kết nối TLS "
                    f"đến {self.host}:{self.port}."
                )

                return response

            except ClientError:
                raise

            except ssl.SSLCertVerificationError as exc:
                raise ClientError(
                    "Không xác minh được chứng chỉ Server. "
                    "Hãy kiểm tra chứng chỉ tin cậy và hostname/SAN.",
                    "CERTIFICATE_VERIFY_FAILED",
                ) from exc

            except ssl.SSLError as exc:
                raise ClientError(
                    "TLS handshake thất bại hoặc kết nối TLS không hợp lệ.",
                    "TLS_ERROR",
                ) from exc

            except (OSError, FramingError, MessageFormatError) as exc:
                raise ClientError(
                    "Không thể kết nối hoặc đăng ký với Relay Server.",
                    "CONNECTION_ERROR",
                ) from exc

            finally:
                # Chỉ giữ socket khi đăng ký thành công.
                if self._socket is not tls_socket:
                    if tls_socket is not None:
                        self._close_socket(tls_socket)

                    if raw_socket is not None:
                        self._close_socket(raw_socket)

    def _require_socket(self) -> ssl.SSLSocket:
        """Lấy socket TLS hiện tại hoặc báo lỗi nếu chưa kết nối."""
        with self._state_lock:
            if self._socket is None:
                raise ClientError(
                    "Client chưa đăng ký với Server.",
                    "NOT_REGISTERED",
                )

            return self._socket

    def _disconnect_socket(self, sock: socket.socket) -> None:
        """Không làm ảnh hưởng kết nối mới nếu luồng cũ kết thúc muộn."""
        with self._state_lock:
            if self._socket is sock:
                self._socket = None
                self._close_socket(sock)

    def send(self, message: dict) -> None:
        """Gửi thông điệp trao đổi khóa công khai qua TLS."""
        with self._send_lock:
            sock = self._require_socket()

            try:
                validate_message(message)
            except MessageFormatError as exc:
                raise ClientError(
                    "Thông điệp không hợp lệ.",
                    "INVALID_MESSAGE",
                ) from exc

            if message["type"] == "message":
                raise ClientError(
                    "Chưa tích hợp phiên bảo mật.",
                    "SESSION_NOT_READY",
                )

            if (
                message["type"] != "key_exchange"
                or set(message)
                != {"type", "sender", "receiver", "public_key"}
                or message["sender"] != self.client_id
                or message["receiver"] != self.peer_id
            ):
                raise ClientError(
                    "Loại thông điệp hoặc định tuyến không hợp lệ.",
                    "INVALID_MESSAGE",
                )

            try:
                send_message(sock, message)

            except MessageFormatError as exc:
                raise ClientError(
                    "Thông điệp không hợp lệ.",
                    "INVALID_MESSAGE",
                ) from exc

            except (OSError, FramingError) as exc:
                self._disconnect_socket(sock)
                raise ClientError(
                    "Không thể gửi dữ liệu đến Relay Server.",
                    "CONNECTION_ERROR",
                ) from exc

    def receive(self) -> dict | None:
        """Nhận JSON đã kiểm tra cấu trúc từ Relay Server."""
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

                if (
                    message["type"] not in fields
                    or set(message) != fields[message["type"]]
                    or message["sender"] != self.peer_id
                    or message["receiver"] != self.client_id
                ):
                    raise MessageFormatError(
                        "Thông điệp nhận không hợp lệ."
                    )

                return message

            except (FramingError, MessageFormatError) as exc:
                self._disconnect_socket(sock)
                raise ClientError(
                    "Dữ liệu nhận không hợp lệ.",
                    "INVALID_MESSAGE",
                ) from exc

            except OSError as exc:
                self._disconnect_socket(sock)
                raise ClientError(
                    "Kết nối TLS với Relay Server đã bị gián đoạn.",
                    "CONNECTION_ERROR",
                ) from exc

    def disconnect(self) -> None:
        """Đóng kết nối TLS; có thể gọi nhiều lần an toàn."""
        with self._state_lock:
            if self._socket is not None:
                self._disconnect_socket(self._socket)


class SecureChatClient(ChatClient):
    """Client E2EE sử dụng TLS làm lớp bảo vệ kết nối truyền tải."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._clear_session()

    def _clear_session(self):
        self._private_key = None
        self._public_key = None
        self._peer_public_key = None
        self._session_key = None
        self._public_key_sent = False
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
                raise ClientError(
                    "Chưa tạo khóa.",
                    "SESSION_NOT_READY",
                )

            return format_fingerprint(
                get_fingerprint(self._public_key)
            )

    @property
    def peer_fingerprint(self):
        with self._state_lock:
            if self._peer_public_key is None:
                raise ClientError(
                    "Chưa nhận khóa đối phương.",
                    "SESSION_NOT_READY",
                )

            return format_fingerprint(
                get_fingerprint(self._peer_public_key)
            )

    def send(self, message):
        raise ClientError(
            "Dùng send_public_key hoặc send_text.",
            "INVALID_MESSAGE",
        )

    def send_public_key(self):
        with self._state_lock:
            self._require_socket()

            if self._public_key_sent:
                raise ClientError(
                    "Đã gửi khóa công khai.",
                    "INVALID_MESSAGE",
                )

            packet = create_key_exchange_message(
                self.client_id,
                self.peer_id,
                serialize_public_key(self._public_key),
            )

            super().send(packet)
            self._public_key_sent = True

    def verify_peer(self, expected_fingerprint: str):
        """Xác minh fingerprint nhận qua kênh độc lập."""
        with self._state_lock:
            self._require_socket()

            if (
                not self._public_key_sent
                or self._peer_public_key is None
            ):
                raise ClientError(
                    "Chưa hoàn thành trao đổi khóa.",
                    "SESSION_NOT_READY",
                )

            if self._session_key is not None:
                raise ClientError(
                    "Phiên đã được xác thực.",
                    "INVALID_MESSAGE",
                )

            try:
                if not isinstance(expected_fingerprint, str):
                    raise ValueError("Fingerprint phải là chuỗi.")

                self._session_key = derive_session_key(
                    self._private_key,
                    self._peer_public_key,
                    expected_fingerprint,
                )

            except ValueError as exc:
                self.disconnect()
                raise ClientError(
                    "Fingerprint không khớp; đã dừng phiên.",
                    "FINGERPRINT_MISMATCH",
                ) from exc

    def send_text(self, plaintext: str):
        """Mã hóa tại Client rồi gửi bản mã qua kết nối TLS."""
        with self._state_lock:
            sock = self._require_socket()

            if self._session_key is None:
                raise ClientError(
                    "Chưa có phiên bảo mật.",
                    "SESSION_NOT_READY",
                )

            try:
                aad = build_message_aad(
                    self.client_id,
                    self.peer_id,
                )

                nonce, ciphertext = encrypt_message(
                    self._session_key,
                    plaintext,
                    aad=aad,
                )

                packet = create_encrypted_message(
                    self.client_id,
                    self.peer_id,
                    nonce,
                    ciphertext,
                )

                with self._send_lock:
                    send_message(sock, packet)

            except (
                EncryptionError,
                MessageFormatError,
                UnicodeError,
            ) as exc:
                raise ClientError(
                    "Không thể mã hóa hoặc đóng gói tin nhắn.",
                    "INVALID_MESSAGE",
                ) from exc

            except (OSError, FramingError) as exc:
                self._disconnect_socket(sock)
                raise ClientError(
                    "Không thể gửi dữ liệu.",
                    "CONNECTION_ERROR",
                ) from exc

    def receive_event(self):
        """Chỉ trả plaintext sau khi AES-GCM xác thực thành công."""
        sock = self._require_socket()
        packet = super().receive()

        if packet is None:
            return None

        with self._state_lock:
            if self._socket is not sock:
                raise ClientError("Kết nối đã thay đổi.")

            kind = packet["type"]

            if kind == "error":
                if packet["code"] in (
                    "RECIPIENT_NOT_FOUND",
                    "CONNECTION_ERROR",
                ):
                    self.disconnect()

                return packet

            if kind == "key_exchange":
                if self._peer_public_key is not None:
                    self.disconnect()
                    raise ClientError(
                        "Nhận lại khóa công khai; dừng phiên.",
                        "INVALID_MESSAGE",
                    )

                try:
                    self._peer_public_key = deserialize_public_key(
                        packet["public_key"]
                    )

                except ValueError as exc:
                    self.disconnect()
                    raise ClientError(
                        "Khóa công khai không hợp lệ.",
                        "INVALID_MESSAGE",
                    ) from exc

                return {
                    "type": "key_exchange",
                    "sender": self.peer_id,
                    "fingerprint": self.peer_fingerprint,
                }

            if self._session_key is None:
                raise ClientError(
                    "Chưa có phiên bảo mật.",
                    "SESSION_NOT_READY",
                )

            try:
                nonce, ciphertext = extract_encrypted_data(packet)

                aad = build_message_aad(
                    packet["sender"],
                    packet["receiver"],
                )

                plaintext = decrypt_message(
                    self._session_key,
                    nonce,
                    ciphertext,
                    aad=aad,
                )

            except (EncryptionError, MessageFormatError) as exc:
                raise ClientError(
                    "Xác thực AES-GCM thất bại; từ chối tin nhắn.",
                    "DECRYPTION_FAILED",
                ) from exc

            # Kiểm tra replay sau khi AES-GCM xác thực thành công.
            if nonce in self._received_nonces:
                return {"type": "replay_rejected"}

            if len(self._received_nonces) >= 100_000:
                self.disconnect()
                raise ClientError(
                    "Phiên đã đạt giới hạn nhận; hãy kết nối lại.",
                    "SESSION_LIMIT",
                )

            self._received_nonces.add(nonce)

            return {
                "type": "message",
                "sender": self.peer_id,
                "plaintext": plaintext,
            }


def secure_demo(args):
    """Demo E2EE qua TLS tại Terminal."""
    client = SecureChatClient(
        args.host,
        args.port,
        args.client_id,
        cafile=args.cafile,
    )

    try:
        client.connect()

        print(f"Client {client.client_id} đã đăng ký qua TLS.")
        print("Fingerprint của bạn:", client.local_fingerprint)

        input(
            "Khi cả A và B đã đăng ký, "
            "nhấn Enter để gửi khóa công khai: "
        )

        client.send_public_key()
        event = client.receive_event()

        if not event or event["type"] != "key_exchange":
            raise ClientError(
                "Chưa nhận được khóa công khai đối phương."
            )

        print(
            "Fingerprint đối phương tính được:",
            client.peer_fingerprint,
        )

        expected = input(
            "Nhập fingerprint DO ĐỐI PHƯƠNG cung cấp "
            "qua kênh độc lập: "
        )

        client.verify_peer(expected)

        print("Phiên E2EE đã được xác thực.")
        print("Chỉ gửi tin nhắn sau khi cả hai bên đã xác thực.")

        while client.is_connected:
            command = input(
                "[s] Gửi / [r] Nhận / [q] Thoát: "
            ).strip().lower()

            if command == "q":
                break

            if command == "s":
                client.send_text(input("Tin nhắn: "))
                print("Đã gửi bản mã đến Relay Server.")

            elif command == "r":
                try:
                    event = client.receive_event()

                except ClientError as exc:
                    if exc.code == "DECRYPTION_FAILED":
                        print(exc)
                        continue
                    raise

                if event is None:
                    break

                if event["type"] == "message":
                    print(
                        f"{event['sender']}: {event['plaintext']}"
                    )

                elif event["type"] == "replay_rejected":
                    print(
                        "Đã từ chối tin nhắn trùng lặp (replay)."
                    )

                elif event["type"] == "error":
                    print(
                        "Relay Server báo lỗi:",
                        event["code"],
                    )

    finally:
        client.disconnect()


def main() -> None:
    """Kiểm thử đăng ký Client độc lập qua TLS."""
    parser = argparse.ArgumentParser(
        description="ĐT13 - Kiểm thử kết nối TLS"
    )

    parser.add_argument("client_id", choices=("A", "B"))
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--cafile",
        default=DEFAULT_CA_FILE,
        help="Đường dẫn chứng chỉ CA dùng để xác minh Relay Server.",
    )
    parser.add_argument(
        "--secure",
        action="store_true",
        help="Chạy demo E2EE qua TLS.",
    )

    args = parser.parse_args()

    if args.secure:
        try:
            secure_demo(args)

        except ClientError as exc:
            parser.exit(1, f"{exc.code}: {exc}\n")

        except (KeyboardInterrupt, EOFError):
            print("\nĐã dừng phiên.")

        return

    client = ChatClient(
        args.host,
        args.port,
        args.client_id,
        cafile=args.cafile,
    )

    try:
        response = client.connect()

        print(
            f"Đăng ký thành công Client {response['client_id']}."
        )
        print(
            f"Đã kết nối TLS đến {args.host}:{args.port}."
        )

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