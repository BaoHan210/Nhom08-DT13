# ĐT13 – Ứng dụng chat mã hóa đầu cuối

Ứng dụng chat mã hóa đầu cuối (End-to-End Encryption - E2EE) được xây dựng bằng Python và Tkinter. Hai client trao đổi tin nhắn thông qua Relay Server sử dụng TCP Socket; nội dung tin nhắn được mã hóa bằng AES-256-GCM trước khi gửi và chỉ được giải mã tại client nhận.

## 1. Mục tiêu

- Thiết lập khóa chung giữa hai client bằng ECDH trên đường cong SECP256R1 (P-256).
- Xác thực khóa công khai thông qua fingerprint SHA-256 được đối chiếu bằng kênh độc lập.
- Dẫn xuất khóa phiên bằng HKDF-SHA256.
- Mã hóa và xác thực nội dung tin nhắn bằng AES-256-GCM.
- Sử dụng Relay Server để định tuyến và chuyển tiếp dữ liệu; server không nắm giữ khóa phiên và không giải mã nội dung tin nhắn.
- Sử dụng Wireshark để kiểm tra dữ liệu truyền qua mạng.

## 2. Công nghệ sử dụng

| Thành phần | Công nghệ |
|---|---|
| Ngôn ngữ | Python |
| Giao diện | Tkinter |
| Giao tiếp mạng | TCP Socket |
| Trao đổi khóa | ECDH – SECP256R1 (P-256) |
| Xác thực khóa công khai | SHA-256 fingerprint |
| Dẫn xuất khóa phiên | HKDF-SHA256 |
| Mã hóa tin nhắn | AES-256-GCM |
| Thư viện mật mã | `cryptography` |
| Phân tích lưu lượng mạng | Wireshark |
| Quản lý mã nguồn | Git và GitHub |

## 3. Cấu trúc repository

```text
Nhom08-DT13/
├── main.py
├── README.md
├── .gitignore
├── docs/
│   ├── architecture.md
│   └── protocol.md
├── src/
│   ├── server/
│   │   ├── server.py
│   │   ├── relay.py
│   │   └── connection.py
│   ├── client/
│   │   ├── client.py
│   │   └── chat_interface.py
│   └── crypto/
│       ├── key_exchange.py
│       ├── fingerprint.py
│       ├── encryption.py
│       └── message_format.py
├── tests/
├── data/
│   └── demo_keys/
│       └── README.txt
└── evidence/
    ├── screenshots/
    └── captures/
```

Các tệp mã nguồn trong cấu trúc trên là vị trí dự kiến theo phân công. Một số tệp có thể chưa được triển khai; cấu trúc sẽ được bổ sung trong quá trình phát triển.

## 4. Tài liệu thiết kế

- [Kiến trúc hệ thống](docs/architecture.md): mô tả Client A, Relay Server, Client B và luồng giao tiếp.
- [Đặc tả giao thức](docs/protocol.md): quy định ECDH, fingerprint, HKDF, AES-GCM, định dạng JSON và TCP framing.

Các thành viên cần tuân thủ hai tài liệu này khi triển khai. Nếu cần thay đổi giao diện module hoặc quy ước giao thức, hãy trao đổi với nhóm trước và cập nhật tài liệu tương ứng.

## 5. Phân công thành viên và nhánh làm việc

| Thành viên | Phần việc chính | Nhánh |
|---|---|---|
| Phan Thị Bảo Hân | Nhóm trưởng; Relay Server, tích hợp và quản lý repository | `feature/server` |
| Nguyễn Thị Ngọc Bình | ECDH và xác thực fingerprint | `feature/key-exchange` |
| Lê Thị A Na | AES-GCM và định dạng thông điệp | `feature/encryption` |
| Nguyễn Thị Trinh | Client, giao diện Tkinter và kiểm thử giao diện | `feature/client-ui-testing` |

Mỗi thành viên làm việc trên nhánh được phân công. Không commit trực tiếp lên `main`.

## 6. Thiết lập môi trường

Yêu cầu: Python đã được cài đặt và có thể sử dụng lệnh `python` hoặc `python3` trong terminal.

Tạo môi trường ảo:

```bash
python -m venv .venv
```

Kích hoạt môi trường ảo:

Windows (PowerShell):

```powershell
.venv\Scripts\Activate.ps1
```

Windows (Command Prompt):

```bat
.venv\Scripts\activate.bat
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Cài thư viện mật mã:

```bash
python -m pip install cryptography
```

Khi nhóm bổ sung `requirements.txt`, sử dụng tệp đó làm danh sách phụ thuộc thống nhất để cài đặt môi trường.

## 7. Quy trình Git và Pull Request

### 7.1. Lấy mã nguồn

```bash
git clone https://github.com/BaoHan210/Nhom08-DT13.git
cd Nhom08-DT13
```

Chuyển sang nhánh được phân công, ví dụ:

```bash
git switch feature/server
```

### 7.2. Cập nhật nhánh trước khi làm việc

```bash
git switch main
git pull origin main
git switch feature/server
git merge main
```

Thay `feature/server` bằng nhánh của thành viên tương ứng. Nếu phát sinh xung đột, cần xử lý và kiểm tra lại trước khi tiếp tục.

### 7.3. Commit và đẩy thay đổi

```bash
git status
git add .
git commit -m "feat: Mô tả chức năng đã thực hiện"
git push -u origin feature/server
```

Quy ước tiền tố commit:

- `feat:` – thêm chức năng.
- `fix:` – sửa lỗi.
- `test:` – bổ sung hoặc điều chỉnh kiểm thử.
- `docs:` – cập nhật tài liệu.
- `refactor:` – tái cấu trúc mã nguồn mà không thay đổi chức năng.

Nội dung commit cần mô tả đúng thay đổi thực tế; không gom các thay đổi không liên quan vào cùng một commit.

### 7.4. Tạo Pull Request

Sau khi push nhánh lên GitHub:

1. Mở repository và chọn **Compare & pull request**.
2. Chọn nhánh đích (**base**) là `main`.
3. Chọn nhánh nguồn (**compare**) là nhánh thành viên đang làm.
4. Đặt tiêu đề PR rõ ràng, mô tả các tệp đã thay đổi, chức năng hoàn thành và kết quả kiểm thử.
5. Liên kết Issue liên quan, ví dụ `Closes #2`, nếu PR hoàn thành toàn bộ Issue đó.
6. Gửi PR để nhóm trưởng xem xét.

### 7.5. Quy tắc review và merge

- Không đẩy commit trực tiếp lên `main`; mọi thay đổi phải đi qua Pull Request.
- Nhóm trưởng kiểm tra phạm vi thay đổi, tính tương thích với kiến trúc/giao thức, chất lượng mã nguồn và kết quả kiểm thử.
- Thành viên phải xử lý các góp ý hoặc yêu cầu chỉnh sửa trước khi merge.
- Chỉ merge khi PR đã được xem xét và không còn lỗi/xung đột chưa xử lý.
- Sau khi merge, thành viên cập nhật nhánh làm việc từ `main` trước khi bắt đầu nhiệm vụ tiếp theo.
- Chỉ đóng Issue khi các tiêu chí hoàn thành của Issue đã được đáp ứng.

Các quy tắc trên được nhóm thống nhất thực hiện trong quá trình phát triển; nhóm trưởng chịu trách nhiệm theo dõi và kiểm soát việc tuân thủ quy trình Pull Request.

## 8. Quy tắc bảo mật khi làm việc với repository

- Không commit private key, khóa phiên, mật khẩu, token, thông tin xác thực hoặc dữ liệu bí mật thật.
- Chỉ sử dụng khóa demo phục vụ kiểm thử; không dùng khóa cá nhân hoặc khóa đang sử dụng cho mục đích khác.
- Không gửi plaintext qua Relay Server; server chỉ định tuyến và chuyển tiếp dữ liệu theo giao thức.
- Không tự ý thay đổi tham số mật mã, tên trường JSON hoặc TCP framing mà chưa thống nhất với nhóm.
- Kiểm tra `git status` và nội dung thay đổi trước khi commit/push.
- Nếu phát hiện bí mật đã bị commit, cần báo nhóm trưởng và thay thế/thu hồi bí mật đó; xóa tệp khỏi commit mới không làm bí mật cũ tự động an toàn.

## 9. Kiểm thử và minh chứng

- Mã kiểm thử được đặt trong `tests/`.
- Ảnh giao diện và kết quả kiểm thử được lưu trong `evidence/screenshots/`.
- Tệp bắt gói Wireshark được lưu trong `evidence/captures/`; cần kiểm tra kích thước và loại bỏ dữ liệu không liên quan trước khi đưa lên repository.
- Kết quả kiểm thử phải ghi rõ điều kiện, thao tác, kết quả mong đợi và kết quả thực tế.

## 10. Trạng thái phát triển

Repository hiện là nền tảng tổ chức mã nguồn và phối hợp nhóm. Các module sẽ được triển khai theo Issues và phân công tại mục 5. Hướng dẫn chạy ứng dụng hoàn chỉnh sẽ được cập nhật sau khi nhóm tích hợp xong Client, Relay Server và các module mật mã.

### 10.1. Chạy chương trình

Hiện tại repository đang trong giai đoạn phát triển các module. Chưa có phiên bản ứng dụng hoàn chỉnh để chạy thử.

Sau khi tích hợp xong, nhóm sẽ cập nhật hướng dẫn khởi chạy Relay Server và Client tại mục này.
