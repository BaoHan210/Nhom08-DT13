
# Kiến trúc hệ thống

## 1. Tổng quan hệ thống

Đề tài xây dựng ứng dụng chat mã hóa đầu cuối (End-to-End Encryption - E2EE), cho phép hai người dùng A và B trao đổi tin nhắn thông qua một máy chủ trung gian (Relay Server).

Hệ thống được phát triển bằng Python, sử dụng Tkinter để xây dựng giao diện người dùng, TCP Socket để truyền dữ liệu và thư viện `cryptography` để triển khai các cơ chế mật mã.

Mục tiêu bảo mật chính là bảo đảm nội dung tin nhắn chỉ có người gửi và người nhận đọc được. Máy chủ trung gian chỉ thực hiện tiếp nhận, định tuyến và chuyển tiếp dữ liệu đã mã hóa, không có chức năng giải mã nội dung tin nhắn.

## 2. Kiến trúc tổng thể

Hệ thống gồm ba thành phần chính:

- **Client A:** Ứng dụng phía người gửi, cung cấp giao diện chat, thực hiện trao đổi khóa, mã hóa tin nhắn và gửi dữ liệu đến máy chủ.
- **Relay Server:** Máy chủ trung gian sử dụng TCP Socket để tiếp nhận và chuyển tiếp dữ liệu giữa các client. Máy chủ chỉ xử lý thông tin kết nối và định tuyến, không lưu trữ hoặc sử dụng khóa phiên để giải mã tin nhắn.
- **Client B:** Ứng dụng phía người nhận, tiếp nhận dữ liệu từ máy chủ, kiểm tra tính hợp lệ và giải mã tin nhắn bằng khóa phiên tương ứng.

### 2.1. Sơ đồ kiến trúc

```mermaid
flowchart LR
    A["Client A<br/>Tkinter"] 
    S["Relay Server<br/>TCP Socket"]
    B["Client B<br/>Tkinter"]

    A -->|"Bản mã AES-GCM"| S
    S -->|"Chuyển tiếp bản mã"| B
    B -->|"Phản hồi / dữ liệu gửi"| S
    S -->|"Chuyển tiếp dữ liệu"| A

    subgraph CA["Phía người gửi"]
        A
    end

    subgraph SERVER["Máy chủ trung gian"]
        S
    end

    subgraph CB["Phía người nhận"]
        B
    end
```

## 3. Chức năng của từng thành phần

### 3.1. Client

Client là ứng dụng được cài đặt và vận hành ở phía người dùng. Mỗi client có giao diện Tkinter và các module xử lý tương ứng.

Các chức năng chính:

- Hiển thị giao diện chat và trạng thái kết nối.
- Kết nối đến Relay Server thông qua TCP Socket.
- Sinh cặp khóa và thực hiện trao đổi khóa ECDH.
- Xác thực khóa công khai thông qua việc đối chiếu fingerprint với người dùng còn lại qua kênh độc lập.
- Dẫn xuất khóa phiên từ bí mật chung bằng HKDF.
- Mã hóa tin nhắn bằng AES-GCM trước khi gửi.
- Tiếp nhận bản mã và thực hiện giải mã, kiểm tra tính toàn vẹn khi nhận được dữ liệu.

### 3.2. Relay Server

Relay Server đóng vai trò trung gian truyền dữ liệu giữa các client.

Các chức năng chính:

- Khởi tạo máy chủ TCP Socket và chấp nhận kết nối từ các client.
- Quản lý thông tin kết nối của người dùng.
- Tiếp nhận dữ liệu từ client gửi.
- Xác định client đích dựa trên thông tin định tuyến.
- Chuyển tiếp dữ liệu đến client nhận.
- Xử lý các tình huống mất kết nối và lỗi truyền dữ liệu.

**Nguyên tắc bảo mật:** Relay Server không được tiếp nhận khóa phiên, không gọi hàm giải mã và không xử lý nội dung tin nhắn ở dạng văn bản rõ.

## 4. Các module dự kiến

| Thành phần | Module | Trách nhiệm |
|---|---|---|
| Server | `server.py` | Khởi tạo và quản lý máy chủ |
| Server | `relay.py` | Chuyển tiếp dữ liệu giữa các client |
| Server | `connection.py` | Quản lý kết nối TCP |
| Client | `client.py` | Gửi và nhận dữ liệu qua server |
| Client | `chat_interface.py` | Xây dựng giao diện chat Tkinter |
| Crypto | `key_exchange.py` | Sinh khóa và trao đổi khóa ECDH |
| Crypto | `fingerprint.py` | Tạo và xác thực fingerprint |
| Crypto | `encryption.py` | Mã hóa và giải mã AES-GCM |
| Crypto | `message_format.py` | Chuẩn hóa cấu trúc dữ liệu trao đổi |

Các module được phân chia theo trách nhiệm để thuận tiện cho việc phát triển độc lập và tích hợp hệ thống.

## 5. Nguyên tắc bảo mật kiến trúc

Hệ thống tuân thủ các nguyên tắc sau:

1. Mã hóa đầu cuối: Tin nhắn được mã hóa tại client gửi và chỉ được giải mã tại client nhận.
2. Bảo vệ khóa: Khóa riêng và khóa phiên được quản lý ở phía client, không gửi đến Relay Server.
3. Xác thực khóa: Người dùng phải đối chiếu fingerprint khóa công khai qua một kênh độc lập trước khi tin tưởng khóa của đối phương.
4. Bảo vệ tính toàn vẹn: AES-GCM được sử dụng để phát hiện dữ liệu bị chỉnh sửa trong quá trình truyền.
5. Phân tách trách nhiệm: Server chỉ đảm nhiệm truyền dữ liệu, không xử lý chức năng mật mã phía client.
6. Sử dụng thư viện an toàn: Các thuật toán mật mã được triển khai thông qua thư viện `cryptography`, không tự xây dựng thuật toán.

## 6. Phạm vi và giới hạn

Phiên bản triển khai tập trung vào mô phỏng cuộc trò chuyện giữa hai người dùng A và B thông qua Relay Server.

Các yêu cầu bảo mật bắt buộc gồm:

- Trao đổi khóa ECDH và xác thực khóa công khai.
- Mã hóa, giải mã tin nhắn bằng AES-GCM.
- Sử dụng Wireshark để thu thập và phân tích dữ liệu truyền qua mạng, chứng minh server chỉ tiếp nhận và chuyển tiếp bản mã.

Chức năng chống phát lại tin nhắn (Replay Protection) đã được triển khai ở phía ứng dụng. Cơ chế này theo dõi nonce của các thông điệp đã nhận để phát hiện và từ chối thông điệp bị phát lại.

Danh sách nonce đã xử lý được lưu trong bộ nhớ RAM và giới hạn tối đa 100.000 mục. Vì vậy, cơ chế chỉ duy trì trạng thái chống phát lại trong thời gian tiến trình hoạt động; dữ liệu theo dõi sẽ mất khi ứng dụng khởi động lại. Đây là giới hạn của phiên bản hiện tại, chưa phải cơ chế lưu trạng thái chống phát lại bền vững qua các lần khởi động.

Các chi tiết về trình tự trao đổi khóa, định dạng thông điệp và quy tắc truyền dữ liệu được trình bày riêng trong tài liệu `protocol.md`.
