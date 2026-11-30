"""
Khởi chạy Relay Server TCP cho ứng dụng chat mã hóa đầu cuối ĐT13.
"""

import socket
import threading

from src.server.client_manager import ClientManager
from src.server.connection import ClientConnection
from src.server.relay import Relay


DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 5000
BACKLOG = 10


class RelayServer:
    """TCP Server tiếp nhận và chuyển tiếp dữ liệu giữa các Client."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
    ):
        self.host = host
        self.port = port

        self.client_manager = ClientManager()
        self.relay = Relay(self.client_manager)

        self.server_socket: socket.socket | None = None
        self._running = False

        # Theo dõi tất cả socket, kể cả Client chưa đăng ký.
        self._client_sockets: set[socket.socket] = set()
        self._clients_lock = threading.Lock()

        self._threads: list[threading.Thread] = []

    def _handle_client(
        self,
        client_socket: socket.socket,
        client_address: tuple,
    ) -> None:
        """Xử lý kết nối và loại bỏ socket sau khi kết thúc."""
        try:
            connection = ClientConnection(
                client_socket,
                self.client_manager,
                self.relay,
            )
            connection.run()

        finally:
            with self._clients_lock:
                self._client_sockets.discard(client_socket)

            print(f"Client ngắt kết nối: {client_address}")

    def start(self) -> None:
        """Khởi chạy Server và tiếp nhận kết nối Client."""
        self.server_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        )

        try:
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
                f"Relay Server đang lắng nghe tại "
                f"{self.host}:{self.port}"
            )

            while True:
                try:
                    client_socket, client_address = (
                        self.server_socket.accept()
                    )
                except OSError:
                    with self._clients_lock:
                        running = self._running

                    if running:
                        raise

                    break

                print(f"Client kết nối từ {client_address}")

                with self._clients_lock:
                    # Không tiếp nhận thêm Client khi Server đang dừng.
                    if not self._running:
                        client_socket.close()
                        break

                    self._client_sockets.add(client_socket)

                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address),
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
        # Đồng bộ trạng thái và lấy danh sách kết nối cần đóng.
        with self._clients_lock:
            self._running = False

            client_sockets = list(self._client_sockets)
            self._client_sockets.clear()

            threads = list(self._threads)
            self._threads.clear()

        # Đóng socket lắng nghe.
        if self.server_socket is not None:
            try:
                self.server_socket.close()
            except OSError:
                pass

            self.server_socket = None

        # Đóng tất cả kết nối, kể cả Client chưa đăng ký.
        for client_socket in client_sockets:
            try:
                client_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            try:
                client_socket.close()
            except OSError:
                pass

        # Chờ các luồng xử lý kết nối kết thúc.
        current_thread = threading.current_thread()

        for thread in threads:
            if thread is not current_thread:
                thread.join(timeout=1)

        print("Relay Server đã dừng.")


def main() -> None:
    """Điểm bắt đầu chương trình."""
    server = RelayServer()
    server.start()


if __name__ == "__main__":
    main()
