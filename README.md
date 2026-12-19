# ĐT13 – Ứng dụng chat mã hóa đầu cuối

| Thành phần | Công nghệ |
|---|---|
| Ngôn ngữ | Python |
| Giao diện | Tkinter |
| Giao tiếp mạng | TCP Socket kết hợp TLS 1.2 trở lên |
| Trao đổi khóa | ECDH – SECP256R1 (P-256) |
| Xác thực khóa công khai | SHA-256 fingerprint |
| Dẫn xuất khóa phiên | HKDF-SHA256 |
| Mã hóa tin nhắn | AES-256-GCM |
| Bảo mật tầng truyền tải | TLS, xác minh chứng chỉ và hostname Server |
| Thư viện mật mã | `cryptography` |
| Phân tích lưu lượng mạng | Wireshark |
| Quản lý mã nguồn | Git và GitHub |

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

Cấu trúc trên phản ánh các module chính hiện có của ứng dụng. Thư mục `tests` chứa các bài kiểm thử; `evidence` lưu ảnh chụp kết quả kiểm thử và dữ liệu bắt gói mạng phục vụ đánh giá.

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

### 6.1. Yêu cầu hệ thống

- Python 3.10 trở lên.
- Git để lấy mã nguồn.
- Hệ điều hành Windows, Linux hoặc macOS.
- Tkinter để hiển thị giao diện đồ họa.
- Thư viện `cryptography` để thực hiện các chức năng mật mã.

Python 3.10 trở lên được yêu cầu do mã nguồn sử dụng cú pháp kiểu dữ liệu được hỗ trợ từ phiên bản này. Cần bảo đảm Tkinter đã được cài đặt và có thể sử dụng trên hệ điều hành đang chạy ứng dụng. Trên một số bản phân phối Linux, Tkinter có thể cần được cài đặt bổ sung thông qua trình quản lý gói của hệ điều hành.

### 6.2. Lấy mã nguồn

```bash
git clone https://github.com/BaoHan210/Nhom08-DT13.git
cd Nhom08-DT13
```

### 6.3. Tạo và kích hoạt môi trường ảo

Tạo môi trường ảo:

```bash
python -m venv .venv
```

Windows (Git Bash):

```bash
source .venv/Scripts/activate
```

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

### 6.4. Cài đặt thư viện

Cập nhật pip và cài đặt các thư viện cần thiết từ tệp `requirements.txt`:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Kiểm tra phiên bản các thư viện đã cài đặt:

```bash
python -m pip show cryptography pytest
```

Trong đó:
- `cryptography`: thư viện hỗ trợ các thuật toán mật mã.
- `pytest`: framework hỗ trợ thực thi kiểm thử.


### 6.5. Tạo chứng chỉ TLS cho Relay Server

Trước khi khởi chạy ứng dụng, cần tạo cặp chứng chỉ và khóa riêng TLS dùng cho môi trường phát triển:

```bash
python scripts/generate_dev_cert.py
```

Sau khi chạy thành công, hệ thống tạo:

- `certs/server.crt`: chứng chỉ công khai, được Client sử dụng để xác minh Relay Server.
- `certs/server.key`: khóa riêng của Relay Server, không được chia sẻ hoặc đưa lên Git.

Tệp `certs/server.key` được loại khỏi repository thông qua `.gitignore`. Vì vậy, mỗi máy clone dự án cần tự tạo cặp chứng chỉ và khóa riêng tương ứng.

**Lưu ý:** Chứng chỉ tự ký chỉ phục vụ môi trường phát triển và kiểm thử của đồ án, không sử dụng thay cho chứng chỉ CA đáng tin cậy trong môi trường production.

## 7. Khởi chạy ứng dụng

Ứng dụng gồm một Relay Server và hai Client. Relay Server tiếp nhận kết nối TCP và chuyển tiếp dữ liệu giữa Client A và Client B.


### 7.1. Khởi chạy Relay Server

Trước khi chạy Server, bảo đảm đã thực hiện bước tạo chứng chỉ TLS tại mục 6.5.

Mở terminal thứ nhất tại thư mục gốc repository và chạy:

```bash
python -m src.server.server
```

Server sử dụng TLS 1.2 trở lên, lắng nghe tại địa chỉ `0.0.0.0` và cổng `5000`.

Giữ terminal này hoạt động trong suốt quá trình sử dụng ứng dụng.

### 7.2. Khởi chạy Client A

Mở terminal thứ hai tại thư mục gốc repository và chạy:

```bash
python main.py
```

Trên giao diện:

- Địa chỉ Server: `127.0.0.1`
- Cổng: `5000`
- Định danh Client: `A`

Nhấn nút kết nối.

### 7.3. Khởi chạy Client B

Mở terminal thứ ba tại cùng thư mục repository và chạy:

```bash
python main.py
```

Trên giao diện:

- Địa chỉ Server: `127.0.0.1`
- Cổng: `5000`
- Định danh Client: `B`

Nhấn nút kết nối.

### 7.4. Xác minh khóa và trao đổi tin nhắn

Sau khi hai Client kết nối thành công:

1. Hai Client thực hiện trao đổi khóa công khai thông qua Relay Server.
2. Mỗi Client hiển thị fingerprint của khóa công khai tương ứng.
3. Hai người dùng đối chiếu fingerprint thông qua một kênh liên lạc độc lập, chẳng hạn cuộc gọi điện thoại hoặc gặp trực tiếp.
4. Mỗi người dùng kiểm tra fingerprint của Client đối phương và chỉ xác nhận khi giá trị hiển thị khớp hoàn toàn với giá trị đã đối chiếu.
5. Không xác nhận khóa nếu fingerprint không khớp hoặc không thể xác minh.
6. Sau khi xác minh thành công, hai Client sử dụng khóa phiên được dẫn xuất để mã hóa và giải mã tin nhắn.
7. Thử gửi tin nhắn từ A sang B và từ B sang A để kiểm tra giao tiếp hai chiều.

Việc đối chiếu fingerprint qua kênh độc lập giúp người dùng phát hiện trường hợp khóa công khai bị thay thế trong quá trình trao đổi.

### 7.5. Dừng ứng dụng

- Đóng cửa sổ Client để ngắt kết nối.
- Nhấn `Ctrl + C` tại terminal đang chạy Relay Server để dừng Server.


### 7.6. Lưu ý khi chạy

- Relay Server phải được khởi chạy trước hai Client.
- Hai Client phải sử dụng cùng địa chỉ và cổng của Relay Server.
- Mỗi định danh A/B chỉ được sử dụng bởi một kết nối tại cùng thời điểm.
- Khi chạy hai Client trên cùng một máy với Relay Server, sử dụng địa chỉ `127.0.0.1` và cổng `5000`.
- Khi chạy trên nhiều máy, Client cần sử dụng địa chỉ IP LAN của máy chạy Relay Server. Chứng chỉ TLS phải có SAN tương ứng với địa chỉ IP mà Client sử dụng để kết nối.
- Firewall trên máy Server cần cho phép kết nối đến cổng `5000`.

Hệ thống sử dụng hai lớp bảo vệ độc lập:

- **E2EE:** AES-256-GCM mã hóa nội dung tin nhắn tại Client gửi và giải mã tại Client nhận. Relay Server không nắm giữ khóa phiên.
- **TLS:** Bảo vệ kết nối giữa từng Client và Relay Server, đồng thời hỗ trợ Client xác minh chứng chỉ và hostname của Server.

TLS không thay thế E2EE. Relay Server kết thúc kết nối TLS nhưng vẫn chỉ nhận được nội dung tin nhắn đã mã hóa bằng AES-GCM.

## 8. Quy trình Git và Pull Request

### 8.1. Lấy mã nguồn

```bash
git clone https://github.com/BaoHan210/Nhom08-DT13.git
cd Nhom08-DT13
```

Chuyển sang nhánh được phân công, ví dụ:

```bash
git switch feature/server
```

### 8.2. Cập nhật nhánh trước khi làm việc

```bash
git switch main
git pull origin main
git switch feature/server
git merge main
```

Thay `feature/server` bằng nhánh của thành viên tương ứng. Nếu phát sinh xung đột, cần xử lý và kiểm tra lại trước khi tiếp tục.

### 8.3. Commit và đẩy thay đổi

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

### 8.4. Tạo Pull Request

Sau khi push nhánh lên GitHub:

1. Mở repository và chọn **Compare & pull request**.
2. Chọn nhánh đích (**base**) là `main`.
3. Chọn nhánh nguồn (**compare**) là nhánh thành viên đang làm.
4. Đặt tiêu đề PR rõ ràng, mô tả các tệp đã thay đổi, chức năng hoàn thành và kết quả kiểm thử.
5. Liên kết Issue liên quan, ví dụ `Closes #2`, nếu PR hoàn thành toàn bộ Issue đó.
6. Gửi PR để nhóm trưởng xem xét.

### 8.5. Quy tắc review và merge

- Không đẩy commit trực tiếp lên `main`; mọi thay đổi phải đi qua Pull Request.
- Nhóm trưởng kiểm tra phạm vi thay đổi, tính tương thích với kiến trúc/giao thức, chất lượng mã nguồn và kết quả kiểm thử.
- Thành viên phải xử lý các góp ý hoặc yêu cầu chỉnh sửa trước khi merge.
- Chỉ merge khi PR đã được xem xét và không còn lỗi/xung đột chưa xử lý.
- Sau khi merge, thành viên cập nhật nhánh làm việc từ `main` trước khi bắt đầu nhiệm vụ tiếp theo.
- Chỉ đóng Issue khi các tiêu chí hoàn thành của Issue đã được đáp ứng.

Các quy tắc trên được nhóm thống nhất thực hiện trong quá trình phát triển; nhóm trưởng chịu trách nhiệm theo dõi và kiểm soát việc tuân thủ quy trình Pull Request.

## 9. Quy tắc bảo mật khi làm việc với repository

- Không commit private key, khóa phiên, mật khẩu, token, thông tin xác thực hoặc dữ liệu bí mật thật.
- Chỉ sử dụng khóa demo phục vụ kiểm thử; không dùng khóa cá nhân hoặc khóa đang sử dụng cho mục đích khác.
- Không gửi plaintext qua Relay Server; server chỉ định tuyến và chuyển tiếp dữ liệu theo giao thức.
- Không tự ý thay đổi tham số mật mã, tên trường JSON hoặc TCP framing mà chưa thống nhất với nhóm.
- Kiểm tra `git status` và nội dung thay đổi trước khi commit/push.
- Nếu phát hiện bí mật đã bị commit, cần báo nhóm trưởng và thay thế/thu hồi bí mật đó; xóa tệp khỏi commit mới không làm bí mật cũ tự động an toàn.

## 10. Kiểm thử và minh chứng

### 10.1. Tổ chức kiểm thử và minh chứng

- Mã kiểm thử được đặt trong thư mục `tests/`.
- Ảnh giao diện và kết quả kiểm thử được lưu trong `evidence/screenshots/`.
- Tệp bắt gói Wireshark được lưu trong `evidence/captures/`; cần kiểm tra kích thước và loại bỏ dữ liệu không liên quan trước khi đưa lên repository.

### 10.2. Thực thi kiểm thử

Dự án hỗ trợ thực thi kiểm thử bằng cả `unittest` và `pytest`. Các lệnh sau được chạy tại thư mục gốc của repository.

**Sử dụng unittest:**

```bash
python -m unittest discover -s tests -p "test*.py" -v
```

**Sử dụng pytest:**

```bash
python -m pytest -v
```

Cả hai phương thức cần phát hiện và thực thi đầy đủ các trường hợp kiểm thử trong thư mục `tests/`.

### 10.3. Đánh giá và lưu kết quả

- Kết quả kiểm thử phải ghi rõ điều kiện, thao tác, kết quả mong đợi và kết quả thực tế.
- Kiểm tra trạng thái thực thi, tổng số test và các trường hợp thất bại (nếu có).
- Ảnh chụp kết quả kiểm thử và các minh chứng liên quan được lưu trong thư mục tương ứng của `evidence/`.

### 10.4. Môi trường và kết quả kiểm thử

**Môi trường thực thi:**

| Thành phần | Phiên bản |
|---|---|
| Python | `3.14.3` |
| pytest | `9.2.0` |
| cryptography | `51.0.1` |
| Commit SHA | `d6ee68f` |

**Kết quả thực thi:**

| Nội dung | Kết quả |
|---|---|
| Framework sử dụng | `unittest` |
| Tổng số kiểm thử | 125 |
| Số kiểm thử thành công | 125 |
| Số kiểm thử thất bại | 0 |
| Trạng thái | PASS |
| Thời gian thực thi | 14.568 giây |

Lượt kiểm thử được thực hiện bằng lệnh `python -m unittest discover -s tests -v` tại thư mục gốc của repository.

## 11. Trạng thái phát triển

Ứng dụng ĐT13 Secure Chat đã tích hợp các thành phần chính gồm giao diện Client, Relay Server, trao đổi khóa ECDH, xác minh fingerprint, dẫn xuất khóa phiên HKDF-SHA256 và mã hóa tin nhắn AES-256-GCM.

Điểm khởi chạy chính của ứng dụng là `main.py`, sử dụng bộ điều khiển tại `src/main.py`. Relay Server được khởi chạy độc lập thông qua module `src.server.server`.

### 11.1. Kiểm thử

Các bài kiểm thử được tổ chức trong thư mục `tests/`, bao gồm kiểm thử chức năng, kiểm thử mật mã, kiểm thử tích hợp TCP và kiểm thử cơ chế chống phát lại.

Ảnh chụp kết quả kiểm thử và dữ liệu bắt gói Wireshark được lưu trong thư mục `evidence/`.

Kết quả kiểm thử cần được đối chiếu với môi trường thực tế và cập nhật khi có thay đổi mã nguồn.