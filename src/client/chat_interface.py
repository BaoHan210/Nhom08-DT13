"""Giao diện Tkinter cho ĐT13 - phần Nguyễn Thị Trinh.

Chạy riêng: python -m src.client.chat_interface
Các callback là giao diện nội bộ đề xuất, chưa phải API đã thống nhất của nhóm.
Không thực hiện kết nối mạng hoặc mật mã trong module giao diện.
Căn cứ: README.md mục 4, 5, 8, 9; docs/architecture.md mục 3-5;
docs/protocol.md mục 3.3, 3.4, 4, 5.1, 5.4 và 7.
"""

import re
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime
from queue import Queue, Empty


class ChatInterface:
    def __init__(self, root, on_connect=None, on_disconnect=None,
             on_verify=None, on_send=None, on_close=None):
        self.root = root
        self.on_connect = on_connect
        self.on_disconnect = on_disconnect
        self.on_verify = on_verify
        self.on_send = on_send
        self.on_close = on_close
        self.state = 'disconnected'
        self.local_fp = ''
        self.peer_fp = ''
        self.events = Queue()

        root.title('ĐT13 | Secure Chat')
        root.geometry('950x850')
        root.minsize(850, 750)
        root.configure(bg='#f1f5f9')
        root.protocol('WM_DELETE_WINDOW', self._close)

        self.host = tk.StringVar(value='127.0.0.1')
        self.port = tk.StringVar(value='5000')
        self.client_id = tk.StringVar(value='A')
        self.status = tk.StringVar(value='Chưa kết nối')
        self.local_display = tk.StringVar(value='Chưa tạo khóa')
        self.peer_display = tk.StringVar(value='Chưa nhận khóa công khai')
        self.expected_fingerprint = tk.StringVar()
        self.message = tk.StringVar()
        self.security = tk.StringVar(value='Chưa thiết lập phiên bảo mật')
        self.closing = False
        self._build()
        self._refresh()
        self._append('Hệ thống', 'Giao diện sẵn sàng. Chưa thiết lập phiên bảo mật.', 'system')
        root.after(50, self._poll_events)

    def _build(self):
        style = ttk.Style(self.root)
        style.theme_use('clam')
        style.configure('TFrame', background='#f1f5f9')
        style.configure('TLabelframe', background='#f1f5f9')
        style.configure('TLabelframe.Label', background='#f1f5f9', foreground='#173354',
                        font=('Segoe UI', 11, 'bold'))
        style.configure('TLabel', background='#f1f5f9', font=('Segoe UI', 10))
        style.configure('TButton', font=('Segoe UI', 10), padding=5)
        style.configure('Accent.TButton', background='#2563eb', foreground='white')
        style.map('Accent.TButton', background=[('disabled', '#e2e8f0'), ('active', '#1d4ed8')],
                  foreground=[('disabled', '#64748b')])

        header = tk.Frame(self.root, bg='#173354', padx=18, pady=12)
        header.pack(fill='x')
        tk.Label(header, text='DT13 | Secure Chat', bg='#173354', fg='white',
                 font=('Segoe UI', 19, 'bold')).pack(anchor='w')
        tk.Label(header, text='Ứng dụng chat mã hóa đầu cuối · Nhóm 08', bg='#173354',
                 fg='#dbeafe', font=('Segoe UI', 10)).pack(anchor='w')

        # Vùng cuộn toàn bộ nội dung giao diện
        main_container = ttk.Frame(self.root)
        main_container.pack(fill='both', expand=True)

        canvas = tk.Canvas(main_container, bg='#f1f5f9', highlightthickness=0)
        scrollbar = ttk.Scrollbar(
            main_container,
            orient='vertical',
            command=canvas.yview
        )

        canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')

        canvas.configure(yscrollcommand=scrollbar.set)

        body = ttk.Frame(canvas, padding=(15, 10))
        body_window = canvas.create_window(
            (0, 0),
            window=body,
            anchor='nw'
        )

        def update_scroll_region(event):
            canvas.configure(scrollregion=canvas.bbox('all'))

        def update_body_width(event):
            canvas.itemconfigure(body_window, width=event.width)

        body.bind('<Configure>', update_scroll_region)
        canvas.bind('<Configure>', update_body_width)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(2, weight=1)

        connection = ttk.LabelFrame(body, text='01. Kết nối Relay Server', padding=9)
        connection.grid(row=0, column=0, sticky='ew', pady=(0, 8))
        connection.columnconfigure(1, weight=1)
        ttk.Label(connection, text='Server IP').grid(row=0, column=0, sticky='w', padx=(0, 6))
        self.host_entry = ttk.Entry(connection, textvariable=self.host)
        self.host_entry.grid(row=0, column=1, sticky='ew', padx=(0, 10))
        ttk.Label(connection, text='Port').grid(row=0, column=2, sticky='w', padx=(0, 6))
        self.port_entry = ttk.Entry(connection, textvariable=self.port, width=8)
        self.port_entry.grid(row=0, column=3, padx=(0, 10))
        ttk.Label(connection, text='Client ID').grid(row=0, column=4, padx=(0, 6))
        self.id_box = ttk.Combobox(connection, textvariable=self.client_id,
                                  values=('A', 'B'), state='readonly', width=5)
        self.id_box.grid(row=0, column=5)
        self.connect_btn = ttk.Button(connection, text='Kết nối', style='Accent.TButton', command=self._connect)
        self.connect_btn.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(8, 0), padx=(0, 5))
        self.disconnect_btn = ttk.Button(connection, text='Ngắt kết nối', command=self._disconnect)
        self.disconnect_btn.grid(row=1, column=2, columnspan=4, sticky='ew', pady=(8, 0))
        self.status_label = ttk.Label(connection, textvariable=self.status, foreground='#64748b', wraplength=570)
        self.status_label.grid(row=2, column=0, columnspan=6, sticky='w', pady=(6, 0))

        fingerprint = ttk.LabelFrame(body, text='02. Xác thực fingerprint SHA-256', padding=9)
        fingerprint.grid(row=1, column=0, sticky='ew', pady=(0, 8))
        fingerprint.columnconfigure(0, weight=1)
        ttk.Label(fingerprint, text='Fingerprint của bạn (chia nhóm ký tự)').grid(row=0, column=0, sticky='w')
        ttk.Entry(fingerprint, textvariable=self.local_display, state='readonly',
                  font=('Consolas', 10)).grid(row=1, column=0, sticky='ew', pady=(2, 5))
        ttk.Label(fingerprint, text='Fingerprint của đối phương').grid(row=2, column=0, sticky='w')
        ttk.Entry(fingerprint, textvariable=self.peer_display, state='readonly',
                  font=('Consolas', 10)).grid(row=3, column=0, sticky='ew', pady=(2, 5))
        ttk.Label(
            fingerprint,
            text='Nhập fingerprint do đối phương cung cấp qua kênh độc lập. So sánh với fingerprint đối phương hiển thị phía trên.',
            foreground='#475569',
            wraplength=570
        ).grid(row=4, column=0, sticky='w')

        self.expected_entry = ttk.Entry(
            fingerprint,
            textvariable=self.expected_fingerprint,
            font=('Consolas', 10),
            state='normal'
        )
        self.expected_entry.grid(
            row=5, column=0, sticky='ew', pady=(4, 5)
        )

        actions = ttk.Frame(fingerprint)
        actions.grid(row=6, column=0, sticky='ew', pady=(5, 0))
        actions.columnconfigure((0, 1), weight=1)
        self.match_btn = ttk.Button(actions, text='Khớp fingerprint', command=lambda: self._verify(True))
        self.match_btn.grid(row=0, column=0, sticky='ew', padx=(0, 5))
        self.mismatch_btn = ttk.Button(actions, text='Không khớp', command=lambda: self._verify(False))
        self.mismatch_btn.grid(row=0, column=1, sticky='ew')
        self.security_label = ttk.Label(fingerprint, textvariable=self.security, foreground='#64748b', wraplength=570)
        self.security_label.grid(row=7, column=0, sticky='w', pady=(5, 0))

        chat = ttk.LabelFrame(body, text='03. Cuộc trò chuyện', padding=9)
        chat.grid(row=2, column=0, sticky='nsew')
        chat.columnconfigure(0, weight=1)
        chat.rowconfigure(0, weight=1)
        self.chat_log = tk.Text(chat, wrap='word', state='disabled', bg='white', fg='#1e293b',
                                relief='flat', padx=10, pady=8, font=('Segoe UI', 11), height=16)
        self.chat_log.grid(row=0, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(chat, orient='vertical', command=self.chat_log.yview)
        scroll.grid(row=0, column=1, sticky='ns')
        self.chat_log.configure(yscrollcommand=scroll.set)
        self.chat_log.tag_configure('system', foreground='#64748b')
        self.chat_log.tag_configure('mine', foreground='#1d4ed8')
        self.chat_log.tag_configure('peer', foreground='#166534')
        self.chat_log.tag_configure('error', foreground='#b91c1c')
        composer = ttk.Frame(chat)
        composer.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(8, 0))
        composer.columnconfigure(0, weight=1)
        self.message_entry = ttk.Entry(composer, textvariable=self.message, font=('Segoe UI', 11))
        self.message_entry.grid(row=0, column=0, sticky='ew', padx=(0, 8), ipady=5)
        self.message_entry.bind('<Return>', lambda event: self._send())
        self.send_btn = ttk.Button(composer, text='Gửi', style='Accent.TButton', command=self._send)
        self.send_btn.grid(row=0, column=1, sticky='ew')
        ttk.Label(body, text='ECDH P-256 · SHA-256 · HKDF · AES-256-GCM',
                  foreground='#64748b').grid(row=3, column=0, pady=(8, 0))

    def _refresh(self):
        idle = self.state == 'disconnected'
        connected = self.state not in ('disconnected', 'closing')
        verify = self.state == 'verify' and bool(self.local_fp and self.peer_fp)
        ready = self.state == 'ready'
        self.connect_btn.configure(state='normal' if idle else 'disabled')
        self.disconnect_btn.configure(state='normal' if connected else 'disabled')
        self.host_entry.configure(state='normal' if idle else 'disabled')
        self.port_entry.configure(state='normal' if idle else 'disabled')
        self.id_box.configure(state='readonly' if idle else 'disabled')
        self.match_btn.configure(state='normal' if verify else 'disabled')
        self.mismatch_btn.configure(state='normal' if verify else 'disabled')
        self.expected_entry.configure(
            state='normal' if verify else 'disabled'
        )
        self.message_entry.configure(state='normal' if ready else 'disabled')
        self.send_btn.configure(state='normal' if ready else 'disabled')

    def _append(self, sender, content, tag='system'):
        self.chat_log.configure(state='normal')
        self.chat_log.insert('end', f'[{datetime.now():%H:%M:%S}] {sender}: {content}\n', tag)
        self.chat_log.configure(state='disabled')
        self.chat_log.see('end')

    def _connect(self):
        if self.state != 'disconnected':
            return
        host = self.host.get().strip()
        try:
            port = int(self.port.get())
            if not host or not 1 <= port <= 65535 or self.client_id.get() not in ('A', 'B'):
                raise ValueError
        except ValueError:
            messagebox.showwarning('Dữ liệu không hợp lệ', 'Nhập địa chỉ Server, port từ 1 đến 65535 và Client A/B.')
            return
        if self.on_connect is None:
            messagebox.showinfo('Chế độ giao diện', 'Chưa tích hợp client.py. Không có kết nối TCP thật.')
            return
        self.state = 'connecting'
        self.status.set('Đang kết nối và đăng ký Client...')
        self._refresh()
        try:
            self.on_connect(host, port, self.client_id.get())
        except Exception:
            self.set_disconnected('Không khởi tạo được kết nối.')

    def _disconnect(self):
        if self.state in ('disconnected', 'closing'):
            return
        self.state = 'closing'
        self.security.set('Đã khóa gửi tin nhắn')
        self.status.set('Đang ngắt kết nối...')
        self._refresh()
        if self.on_disconnect is None:
            self.set_disconnected()
        else:
            try:
                self.on_disconnect()
            except Exception as exc:
                self.state = 'blocked'
                self.security.set('Lỗi xác thực - phiên bị khóa')
                self._refresh()
                self.show_error(f'Không thể xử lý xác thực: {exc}')

    def _verify(self, matched):
        if self.state != 'verify' or not self.local_fp or not self.peer_fp:
            return

        if self.on_verify is None:
            self.show_error('Chưa tích hợp xử lý xác thực fingerprint.')
            return

        if not matched:
            self.state = 'blocked'
            self.security.set('Fingerprint không khớp - phiên bị từ chối')
            self.security_label.configure(foreground='#b91c1c')
            self._refresh()
            self._append(
                'Hệ thống',
                'Fingerprint không khớp. Dừng thiết lập phiên.',
                'error'
            )
            messagebox.showwarning(
                'Xác thực thất bại',
                'Fingerprint không khớp. Phiên bảo mật bị từ chối.'
            )
            try:
                self.on_verify(None)
            except Exception:
                self.show_error('Không thể xử lý xác thực.')
            return

        expected = self.expected_fingerprint.get().strip()

        try:
            raw = re.sub(r'[ :\-\s]', '', expected)
            if not re.fullmatch(r'[0-9a-fA-F]{64}', raw):
                raise ValueError

            expected = ' '.join(
                raw[i:i+4].upper() for i in range(0, 64, 4)
            )

            if not messagebox.askyesno(
                'Xác thực fingerprint',
                'Bạn đã đối chiếu fingerprint đối phương nhập vào với fingerprint hiển thị và xác nhận chúng trùng khớp?'
            ):
                return

            self.state = 'deriving'
            self.security.set('Đang thiết lập khóa phiên...')
            self.security_label.configure(foreground='#475569')
            self._refresh()

            self.on_verify(expected)

        except ValueError:
            messagebox.showwarning(
                'Fingerprint không hợp lệ',
                'Fingerprint phải gồm đúng 64 ký tự hexadecimal.'
            )
        except Exception:
            self.state = 'blocked'
            self.security.set('Lỗi xác thực - phiên bị khóa')
            self._refresh()
            self.show_error('Không thể xử lý xác thực.')

    def _send(self):
        if self.state != 'ready' or self.on_send is None:
            return
        content = self.message.get()
        if not content.strip():
            return
        try:
            # Client phải tự kiểm tra phiên, mã hóa và gửi; UI không gửi socket.
            self.on_send(content)
        except Exception:
            self.show_error('Không thể yêu cầu gửi tin nhắn.')
            return
        self.message.set('')

    # Các phương thức dưới đây được gọi từ bộ điều khiển Client,
    # chỉ trên luồng Tkinter. Luồng mạng có thể dùng post().
    def post(self, method, *args):
        """Đưa một callback giao diện vào hàng đợi từ luồng mạng."""
        self.events.put((method, args))

    def _poll_events(self):
        if self.closing:
            return

        for _ in range(100):
            try:
                method, args = self.events.get_nowait()
            except Empty:
                break

            if self.closing:
                return

            getattr(self, method)(*args)

        if not self.closing:
            self.root.after(50, self._poll_events)

    def set_registered(self):
        """Chỉ gọi sau khi nhận được phản hồi registered hợp lệ."""
        if self.state != 'connecting':
            return
        self.state = 'registered'
        self.status.set(f'Đã đăng ký Client {self.client_id.get()}')
        self.status_label.configure(foreground='#166534')
        self.security.set('Đang chờ khóa công khai')
        self._append('Hệ thống', 'Đã đăng ký với Relay Server.')
        self._refresh()

    def set_fingerprints(self, local, peer):
        """Hiển thị fingerprint đã tính bởi module mật mã, không tự xác thực."""
        if self.state not in ('registered', 'verify') or not local or not peer:
            return
        # Chỉ chuẩn hóa cách hiển thị, không tính hoặc xác thực khóa tại UI.
        # Chấp nhận hex liền hoặc nhóm cách nhau bởi dấu cách, : hoặc -.
        def format_fp(value):
            raw = re.sub(r'[ :\-\s]', '', value)
            if not re.fullmatch(r'[0-9a-fA-F]{64}', raw):
                raise ValueError('Fingerprint SHA-256 không hợp lệ')
            return ' '.join(raw[i:i+4].upper() for i in range(0, 64, 4))
        try:
            local_text, peer_text = format_fp(local), format_fp(peer)
        except (TypeError, ValueError):
            self.state = 'blocked'
            self.local_fp = self.peer_fp = ''
            self.local_display.set('Fingerprint không hợp lệ')
            self.peer_display.set('Fingerprint không hợp lệ')
            self.security.set('Fingerprint không hợp lệ - phiên bị từ chối')
            self.security_label.configure(foreground='#b91c1c')
            self._refresh()
            self.show_error('Fingerprint SHA-256 không hợp lệ.')
            return
        self.local_fp, self.peer_fp = local_text, peer_text
        self.local_display.set(local_text)
        self.peer_display.set(peer_text)
        self.state = 'verify'
        self.security.set('Chờ đối chiếu fingerprint qua kênh độc lập')
        self._refresh()

    def set_session_ready(self):
        """Chỉ gọi sau khi xác thực và dẫn xuất khóa phiên thành công."""
        if self.state != 'deriving':
            return
        self.state = 'ready'
        self.security.set('Phiên bảo mật sẵn sàng')
        self.security_label.configure(foreground='#166534')
        self._append('Hệ thống', 'Phiên bảo mật sẵn sàng.')
        self._refresh()
        self.message_entry.focus_set()

    def show_sent(self, content):
        """Chỉ gọi sau khi Client mã hóa và gửi thành công."""
        if self.state == 'ready':
            self._append(f'Bạn ({self.client_id.get()})', content, 'mine')

    def show_received(self, sender, content):
        """Chỉ gọi sau khi AES-GCM xác thực và giải mã thành công."""
        peer = 'B' if self.client_id.get() == 'A' else 'A'
        if self.state == 'ready' and sender == peer:
            self._append(f'Client {sender}', content, 'peer')

    def show_error(self, message):
        """Chỉ truyền thông báo lỗi an toàn, không chứa khóa hay plaintext lỗi."""
        self._append('Lỗi', message, 'error')

    def set_disconnected(self, reason='Đã ngắt kết nối'):
        self.state = 'disconnected'
        self.local_fp = self.peer_fp = ''
        self.expected_fingerprint.set('')
        self.local_display.set('Chưa tạo khóa')
        self.peer_display.set('Chưa nhận khóa công khai')
        self.message.set('')
        self.status.set(reason)
        self.status_label.configure(foreground='#64748b')
        self.security.set('Chưa thiết lập phiên bảo mật')
        self.security_label.configure(foreground='#64748b')
        self._append('Hệ thống', reason)
        self._refresh()

    def _close(self):
        if self.closing:
            return

        self.closing = True

        if self.on_close:
            try:
                self.on_close()
            except Exception:
                pass

        if self.state not in ('disconnected', 'closing') and self.on_disconnect:
            try:
                self.on_disconnect()
            except Exception:
                pass

        self.root.destroy()


def main():
    root = tk.Tk()
    ChatInterface(root)
    root.mainloop()


if __name__ == '__main__':
    main()
