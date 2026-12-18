"""Tiện ích dùng chung cho kiểm thử tích hợp TLS."""

import socket
import threading
import time

from src.server.server import RelayServer


def get_free_port():
    """Lấy một cổng TCP tự do trên loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_tls_server(relay_factory=None):
    """Khởi chạy RelayServer TLS trên một cổng tự do."""
    port = get_free_port()

    server = RelayServer(
        host="127.0.0.1",
        port=port,
        certfile="certs/server.crt",
        keyfile="certs/server.key",
    )

    if relay_factory is not None:
        server.relay = relay_factory(server.client_manager)

    thread = threading.Thread(
        target=server.start,
        daemon=True,
    )
    thread.start()

    deadline = time.monotonic() + 5

    while time.monotonic() < deadline:
        with server._clients_lock:
            ready = (
                server._running
                and server.server_socket is not None
            )

        if ready:
            return server, thread, port

        if not thread.is_alive():
            raise RuntimeError("Relay Server TLS không khởi động được.")

        time.sleep(0.01)

    stop_tls_server(server, thread)
    raise TimeoutError("Relay Server TLS khởi động quá thời gian chờ.")


def stop_tls_server(server, thread):
    """Đánh thức accept(), dừng server và chờ luồng kết thúc."""
    with server._clients_lock:
        server._running = False
        listener = server.server_socket

    if listener is not None:
        try:
            with socket.create_connection(
                ("127.0.0.1", server.port),
                timeout=1,
            ):
                pass
        except OSError:
            pass

    server.stop()
    thread.join(timeout=5)

    if thread.is_alive():
        raise RuntimeError("Luồng Relay Server TLS chưa dừng.")