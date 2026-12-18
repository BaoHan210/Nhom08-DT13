"""CV12 - Kiểm thử Client và GUI Tkinter qua TLS loopback."""

import gc
import socket
import threading
import time
import tkinter as tk
import unittest

from unittest.mock import Mock, patch

from src.client.chat_interface import ChatInterface
from src.main import ChatController
from tls_test_utils import start_tls_server, stop_tls_server


def setUpModule():
    # Tk objects must be collected on the main thread.
    gc.collect()
    gc.disable()


def tearDownModule():
    gc.enable()
    gc.collect()


def drain_tk_timers(root):
    time.sleep(0.07)
    root.update()


class TestUI(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(
                f"Tkinter display unavailable: {exc}"
            )

        self.root.withdraw()

        self.ui = ChatInterface(
            self.root,
            on_connect=Mock(),
            on_send=Mock(),
            on_verify=Mock(),
        )

        self.addCleanup(self.close_ui)

    def close_ui(self):
        self.ui.closing = True
        drain_tk_timers(self.root)
        self.root.destroy()

    def test_initial_lock(self):
        self.assertEqual(
            str(self.ui.send_btn["state"]),
            "disabled",
        )
        self.assertEqual(
            str(self.ui.match_btn["state"]),
            "disabled",
        )

    def test_invalid_connection_input(self):
        with patch(
            "src.client.chat_interface.messagebox.showwarning"
        ) as warn:
            cases = [
                ("", "5000", "A"),
                ("127.0.0.1", "abc", "A"),
                ("127.0.0.1", "0", "A"),
                ("127.0.0.1", "65536", "A"),
                ("127.0.0.1", "5000", "C"),
            ]

            for host, port, cid in cases:
                with self.subTest(
                    host=host,
                    port=port,
                    cid=cid,
                ):
                    self.ui.host.set(host)
                    self.ui.port.set(port)
                    self.ui.client_id.set(cid)
                    self.ui._connect()

                    self.assertEqual(
                        self.ui.state,
                        "disconnected",
                    )

            self.assertEqual(warn.call_count, 5)

        self.ui.on_connect.assert_not_called()

    def test_connect_callback_error(self):
        self.ui.on_connect.side_effect = RuntimeError("demo")

        self.ui._connect()

        self.assertEqual(
            self.ui.state,
            "disconnected",
        )
        self.assertEqual(
            str(self.ui.connect_btn["state"]),
            "normal",
        )
        self.assertIn(
            "Không khởi tạo được kết nối",
            self.ui.status.get(),
        )

    def prepare_verify(self):
        self.ui._connect()
        self.ui.set_registered()
        self.ui.set_fingerprints("1" * 64, "2" * 64)

        self.assertEqual(self.ui.state, "verify")

    def test_invalid_fingerprint_input(self):
        self.prepare_verify()
        self.ui.expected_fingerprint.set("xyz")

        with patch(
            "src.client.chat_interface.messagebox.showwarning"
        ) as warn:
            self.ui._verify(True)

        warn.assert_called_once()
        self.ui.on_verify.assert_not_called()

        self.assertEqual(
            str(self.ui.send_btn["state"]),
            "disabled",
        )

    def test_empty_message_ignored(self):
        self.prepare_verify()

        self.ui.state = "deriving"
        self.ui.set_session_ready()

        for message in ("", "   "):
            self.ui.message.set(message)
            self.ui._send()

        self.ui.on_send.assert_not_called()

    def test_send_callback_error(self):
        self.prepare_verify()

        self.ui.state = "deriving"
        self.ui.set_session_ready()
        self.ui.on_send.side_effect = RuntimeError("demo")
        self.ui.message.set("Tin nhắn demo")

        self.ui._send()

        self.assertEqual(
            self.ui.message.get(),
            "Tin nhắn demo",
        )
        self.assertIn(
            "Không thể yêu cầu gửi tin nhắn",
            self.ui.chat_log.get("1.0", "end"),
        )


class TestGUIIntegration(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(
                f"Tkinter display unavailable: {exc}"
            )

        self.root.withdraw()
        self.controllers = []

        self.server, self.thread, self.port = (
            start_tls_server()
        )

        self.addCleanup(self.cleanup)

    def cleanup(self):
        for controller in self.controllers:
            controller.closing = True
            controller.ui.closing = True

            if controller.client is not None:
                controller.client.disconnect()

            controller.send_queue.put(None)

        for controller in self.controllers:
            if controller.receive_thread is not None:
                controller.receive_thread.join(2)

        stop_tls_server(self.server, self.thread)

        drain_tk_timers(self.root)
        self.root.destroy()

    def wait(self, predicate, reason):
        deadline = time.monotonic() + 5

        while time.monotonic() < deadline:
            self.root.update()

            if predicate():
                return

            time.sleep(0.02)

        self.fail(reason)

    def controller(self, cid, port=None):
        window = tk.Toplevel(self.root)
        window.withdraw()

        controller = ChatController(window)
        self.controllers.append(controller)

        controller.ui.client_id.set(cid)
        controller.ui.port.set(
            str(port or self.port)
        )

        controller.ui._connect()

        return controller

    def pair(self):
        a = self.controller("A")

        self.wait(
            lambda: a.ui.state == "registered",
            "A chưa đăng ký",
        )

        b = self.controller("B")

        self.wait(
            lambda: (
                a.ui.state == "verify"
                and b.ui.state == "verify"
            ),
            "Chưa trao đổi khóa",
        )

        return a, b

    def verified_pair(self):
        a, b = self.pair()

        with patch(
            "src.client.chat_interface.messagebox.askyesno",
            return_value=True,
        ):
            a.ui.expected_fingerprint.set(b.ui.local_fp)
            a.ui._verify(True)

            b.ui.expected_fingerprint.set(a.ui.local_fp)
            b.ui._verify(True)

        self.wait(
            lambda: (
                a.ui.state == "ready"
                and b.ui.state == "ready"
            ),
            "Chưa sẵn sàng",
        )

        return a, b

    def test_connection_refused(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            unused_port = unused.getsockname()[1]

            controller = self.controller(
                "A",
                unused_port,
            )

            self.wait(
                lambda: (
                    controller.ui.state == "disconnected"
                ),
                "GUI chưa phục hồi sau lỗi kết nối",
            )

            self.assertIn(
                "Kết nối thất bại",
                controller.ui.status.get(),
            )
            self.assertEqual(
                str(controller.ui.send_btn["state"]),
                "disabled",
            )

    def test_duplicate_id(self):
        a = self.controller("A")

        self.wait(
            lambda: a.ui.state == "registered",
            "A chưa đăng ký",
        )

        duplicate = self.controller("A")

        self.wait(
            lambda: duplicate.ui.state == "disconnected",
            "GUI chưa phục hồi sau trùng ID",
        )

        self.assertTrue(a.client.is_connected)
        self.assertEqual(
            str(duplicate.ui.send_btn["state"]),
            "disabled",
        )

    def test_two_way_messages_and_disconnect(self):
        a, b = self.verified_pair()

        messages = [
            (a, b, "Xin chào B – CV12"),
            (b, a, "Chào A – CV12"),
        ]

        for sender, receiver, message in messages:
            sender.ui.message.set(message)
            sender.ui._send()

            self.wait(
                lambda: (
                    message
                    in receiver.ui.chat_log.get("1.0", "end")
                ),
                "Không nhận được tin nhắn",
            )

            self.wait(
                lambda: (
                    message
                    in sender.ui.chat_log.get("1.0", "end")
                ),
                "Không hiện tin đã gửi",
            )

        a.ui._disconnect()

        self.wait(
            lambda: a.ui.state == "disconnected",
            "A chưa ngắt kết nối",
        )

        self.assertEqual(
            str(a.ui.send_btn["state"]),
            "disabled",
        )
        self.assertEqual(a.ui.local_fp, "")
        self.assertEqual(a.ui.peer_fp, "")

    def test_wrong_fingerprint_blocks_send(self):
        a, b = self.pair()

        a.ui.expected_fingerprint.set("0" * 64)

        with patch(
            "src.client.chat_interface.messagebox.askyesno",
            return_value=True,
        ):
            a.ui._verify(True)

        self.assertEqual(a.ui.state, "blocked")
        self.assertFalse(a.client.is_connected)

        self.assertEqual(
            str(a.ui.send_btn["state"]),
            "disabled",
        )

    def test_b_first_error_resets_ui(self):
        b = self.controller("B")

        self.wait(
            lambda: (
                "Client nhận hiện không kết nối"
                in b.ui.chat_log.get("1.0", "end")
            ),
            "Chưa nhận lỗi peer vắng mặt",
        )

        self.assertFalse(b.client.is_connected)

        self.wait(
            lambda: b.ui.state == "disconnected",
            "GUI phải cho phép kết nối lại",
        )

    def test_peer_disconnect_error_resets_ui(self):
        a, b = self.verified_pair()

        b.ui._disconnect()

        self.wait(
            lambda: b.ui.state == "disconnected",
            "B chưa ngắt kết nối",
        )

        a.ui.message.set("CV12 peer offline")
        a.ui._send()

        self.wait(
            lambda: (
                "Client nhận hiện không kết nối"
                in a.ui.chat_log.get("1.0", "end")
            ),
            "Chưa nhận lỗi peer vắng mặt",
        )

        self.assertFalse(a.client.is_connected)

        self.wait(
            lambda: a.ui.state == "disconnected",
            "GUI không được cho gửi khi socket đã đóng",
        )


if __name__ == "__main__":
    unittest.main()