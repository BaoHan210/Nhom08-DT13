"""
Khởi chạy Relay Server TCP có TLS cho ứng dụng chat mã hóa đầu cuối ĐT13.
"""

import socket
import ssl
import threading

from src.server.client_manager import ClientManager
from src.server.connection import ClientConnection
from src.server.relay import Relay


DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 5000
BACKLOG = 10

MAX_CLIENTS = 2
TLS_HANDSHAKE_TIMEOUT = 5.0


class RelayServer:
    """TCP Relay Server tiếp nhận và chuyển tiếp dữ liệu giữa hai Client."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        certfile: str = "certs/server.crt",
        keyfile: str = "certs/server.key",
    ):
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Địa chỉ Server không được để trống.")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Port phải nằm trong khoảng 1 đến 65535.")

        self.host = host.strip()
        self.port = port
        self.certfile = certfile
        self.keyfile = keyfile

        self.client_manager = ClientManager()
        self.relay = Relay(self.client_manager)

        self.server_socket: socket.socket | None = None
        self._ssl_context: ssl.SSLContext | None = None
        self._running = False

        # Theo dõi cả socket TCP thô đang TLS handshake và socket TLS.
        self._client_sockets: set[socket.socket] = set()
        self._clients_lock = threading.RLock()

        self._threads: list[threading.Thread] = []

    def _handle_client(
        self,
        raw_socket: socket.socket,
        client_address: tuple,
    ) -> None:
        """Thực hiện TLS handshake rồi xử lý giao thức của Client."""
        client_socket = None

        try:
            if self._ssl_context is None:
                return

            # Không để một kết nối chưa hoàn tất TLS handshake giữ luồng vô hạn.
            raw_socket.settimeout(TLS_HANDSHAKE_TIMEOUT)

            client_socket = self._ssl_context.wrap_socket(
                raw_socket,
                server_side=True,
            )

            # Sau handshake, ClientConnection xử lý TCP framing bình thường.
            client_socket.settimeout(None)

            with self._clients_lock:
                self._client_sockets.discard(raw_socket)

                if not self._running:
                    client_socket.close()
                    return

                self._client_sockets.add(client_socket)

            print(f"Client kết nối TLS từ {client_address}")

            connection = ClientConnection(
                client_socket,
                self.client_manager,
                self.relay,
            )
            connection.run()

        except (ssl.SSLError, OSError, TimeoutError) as error:
            print(f"Kết nối từ {client_address} bị đóng: {error}")

        finally:
            with self._clients_lock:
                self._client_sockets.discard(raw_socket)

                if client_socket is not None:
                    self._client_sockets.discard(client_socket)

            # ClientConnection.run() đã đóng socket nếu handshake thành công.
            # Đóng thêm ở đây để bảo đảm giải phóng khi lỗi xảy ra sớm.
            for sock in (client_socket, raw_socket):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

            print(f"Client ngắt kết nối: {client_address}")

    def start(self) -> None:
        """Khởi chạy Server và tiếp nhận kết nối Client."""
        if self._running:
            raise RuntimeError("Relay Server đang chạy.")

        try:
            # Khởi tạo TLS 1.2 trở lên.
            self._ssl_context = ssl.SSLContext(
                ssl.PROTOCOL_TLS_SERVER
            )
            self._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
            self._ssl_context.load_cert_chain(
                certfile=self.certfile,
                keyfile=self.keyfile,
            )

            self.server_socket = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM,
            )
            self.server_socket.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_REUSEADDR,
                1,
            )

            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(BACKLOG)

            with self._clients_lock:
                self._running = True

            print(
                f"Relay Server TLS đang lắng nghe tại "
                f"{self.host}:{self.port}"
            )

            while True:
                try:
                    raw_socket, client_address = (
                        self.server_socket.accept()
                    )

                except OSError:
                    with self._clients_lock:
                        running = self._running

                    if running:
                        raise

                    break

                with self._clients_lock:
                    if not self._running:
                        raw_socket.close()
                        break

                    # Mô hình hiện tại chỉ hỗ trợ Client A và Client B.
                    if len(self._client_sockets) >= MAX_CLIENTS:
                        raw_socket.close()
                        print(
                            f"Từ chối kết nối từ {client_address}: "
                            "đã đạt giới hạn Client."
                        )
                        continue

                    self._client_sockets.add(raw_socket)

                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(raw_socket, client_address),
                        daemon=True,
                    )

                    self._threads.append(thread)
                    thread.start()

        except KeyboardInterrupt:
            print("\nNhận yêu cầu dừng Server.")

        finally:
            self.stop()

    def stop(self) -> None:
        """Dừng Server và giải phóng toàn bộ tài nguyên."""
        with self._clients_lock:
            self._running = False

            client_sockets = list(self._client_sockets)
            self._client_sockets.clear()

            threads = list(self._threads)
            self._threads.clear()

        # Đóng socket lắng nghe để thoát khỏi accept().
        if self.server_socket is not None:
            try:
                self.server_socket.close()
            except OSError:
                pass

            self.server_socket = None

        # Đóng cả kết nối đang handshake và kết nối TLS đã thiết lập.
        for client_socket in client_sockets:
            try:
                client_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            try:
                client_socket.close()
            except OSError:
                pass

        current_thread = threading.current_thread()

        for thread in threads:
            if thread is not current_thread:
                thread.join(timeout=2)

        print("Relay Server đã dừng.")


def main() -> None:
    """Điểm bắt đầu chương trình."""
    server = RelayServer()
    server.start()


if __name__ == "__main__":
    main()
