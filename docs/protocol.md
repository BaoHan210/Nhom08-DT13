
# Đặc tả giao thức giao tiếp

## 1. Tổng quan

Tài liệu này quy định giao thức trao đổi dữ liệu giữa hai ứng dụng Client A và Client B thông qua máy chủ trung gian Relay Server trong hệ thống chat mã hóa đầu cuối (E2EE).

Giao thức sử dụng:

- TCP Socket để thiết lập kết nối và truyền dữ liệu.
- JSON để biểu diễn thông điệp trao đổi giữa các thành phần.
- ECDH để thiết lập bí mật chung giữa hai client.
- HKDF để dẫn xuất khóa phiên từ bí mật chung.
- AES-GCM để mã hóa và xác thực nội dung tin nhắn.
- Fingerprint để xác thực khóa công khai thông qua kênh độc lập.

Relay Server chỉ chuyển tiếp dữ liệu, không được biết khóa phiên hoặc nội dung tin nhắn ở dạng văn bản rõ.

## 2. Các thành phần tham gia

| Thành phần | Vai trò trong giao thức |
|---|---|
| Client A | Khởi tạo trao đổi khóa, mã hóa và gửi tin nhắn |
| Relay Server | Tiếp nhận, định tuyến và chuyển tiếp thông điệp |
| Client B | Trao đổi khóa, nhận và giải mã tin nhắn |

## 3. Quy trình thiết lập phiên giao tiếp

### 3.1. Kết nối đến Relay Server

1. Client A và Client B khởi tạo kết nối TCP đến Relay Server.
2. Mỗi client gửi thông tin định danh để server xác định người gửi và người nhận.
3. Server quản lý các kết nối đang hoạt động và hỗ trợ chuyển tiếp dữ liệu giữa hai client.

### 3.2. Trao đổi khóa ECDH

1. Client A tạo cặp khóa ECDH gồm khóa riêng và khóa công khai.
2. Client B thực hiện tương tự.
3. Hai client trao đổi khóa công khai thông qua Relay Server.
4. Mỗi client sử dụng khóa riêng của mình và khóa công khai nhận được để tính toán bí mật chung bằng ECDH.
5. Hai bên sử dụng HKDF để dẫn xuất khóa phiên AES từ bí mật chung.

Khóa riêng và bí mật chung không được gửi đến Relay Server.

### 3.3. Xác thực fingerprint

Trước khi sử dụng khóa công khai nhận được, hai client phải xác thực khóa của đối phương.

Quy trình:

1. Mỗi client tạo fingerprint từ khóa công khai của mình bằng hàm băm mật mã phù hợp.
2. Hai người dùng trao đổi fingerprint qua một kênh độc lập với kết nối chat.
3. Hai bên đối chiếu fingerprint nhận được với fingerprint tương ứng.
4. Chỉ khi fingerprint khớp và được xác nhận, client mới tin tưởng khóa công khai của đối phương.
5. Nếu fingerprint không khớp, client phải cảnh báo và từ chối tiếp tục thiết lập phiên bảo mật.

## 4. Quy trình gửi và nhận tin nhắn

### 4.1. Phía người gửi

Khi người dùng A gửi tin nhắn:

1. Người dùng nhập nội dung trên giao diện Tkinter.
2. Client A lấy khóa phiên đã được dẫn xuất từ ECDH.
3. Client A tạo nonce mới cho lần mã hóa.
4. Nội dung tin nhắn được mã hóa bằng AES-GCM.
5. Client A đóng gói dữ liệu thành thông điệp JSON.
6. Thông điệp được gửi đến Relay Server qua TCP Socket.

### 4.2. Phía Relay Server

Khi nhận được thông điệp:

1. Server tiếp nhận dữ liệu từ Client A.
2. Server phân tích thông tin cần thiết để xác định người nhận.
3. Server chuyển tiếp nguyên dữ liệu mã hóa đến Client B.
4. Server không giải mã, không thay đổi nội dung mã hóa và không lưu giữ khóa phiên.

### 4.3. Phía người nhận

Khi Client B nhận được thông điệp:

1. Client B tiếp nhận dữ liệu từ Relay Server.
2. Client B phân tích cấu trúc JSON.
3. Client B sử dụng khóa phiên tương ứng và nonce nhận được để giải mã bằng AES-GCM.
4. AES-GCM kiểm tra tính toàn vẹn và tính xác thực của dữ liệu.
5. Nếu xác thực thành công, nội dung tin nhắn được hiển thị trên giao diện.
6. Nếu xác thực thất bại, client từ chối dữ liệu và thông báo lỗi.

## 5. Định dạng thông điệp

### 5.1. Nguyên tắc chung

Các thành phần sử dụng JSON để biểu diễn dữ liệu trao đổi qua TCP Socket.

Dữ liệu nhị phân như khóa công khai, nonce, ciphertext và authentication tag cần được mã hóa thành chuỗi Base64 trước khi đưa vào JSON.

Mỗi thông điệp cần có trường `type` để xác định loại dữ liệu và cách xử lý tương ứng.

### 5.2. Thông điệp trao đổi khóa

Ví dụ thông điệp gửi khóa công khai:

```json
{
  "type": "key_exchange",
  "sender": "A",
  "receiver": "B",
  "public_key": "BASE64_ENCODED_PUBLIC_KEY"
}
```

Trong đó:

- `type`: Loại thông điệp, có giá trị `key_exchange`.
- `sender`: Định danh người gửi.
- `receiver`: Định danh người nhận.
- `public_key`: Khóa công khai ECDH đã được mã hóa Base64.

### 5.3. Thông điệp xác thực fingerprint

Ví dụ cấu trúc dữ liệu fingerprint:

```json
{
  "type": "fingerprint",
  "sender": "A",
  "receiver": "B",
  "fingerprint": "PUBLIC_KEY_FINGERPRINT"
}
```

Thông điệp này chỉ phục vụ việc trao đổi và hiển thị fingerprint. Việc xác nhận tin cậy phải được thực hiện qua kênh độc lập, không chỉ dựa vào dữ liệu do Relay Server chuyển tiếp.

### 5.4. Thông điệp chứa tin nhắn đã mã hóa

Ví dụ:

```json
{
  "type": "message",
  "sender": "A",
  "receiver": "B",
  "nonce": "BASE64_ENCODED_NONCE",
  "ciphertext": "BASE64_ENCODED_CIPHERTEXT",
  "tag": "BASE64_ENCODED_AUTHENTICATION_TAG"
}
```

Trong đó:

- `type`: Loại thông điệp, có giá trị `message`.
- `sender`: Định danh người gửi.
- `receiver`: Định danh người nhận.
- `nonce`: Nonce được sử dụng trong AES-GCM.
- `ciphertext`: Nội dung đã mã hóa.
- `tag`: Authentication tag dùng để xác thực dữ liệu.

Nhóm cần thống nhất cách đóng gói ciphertext và authentication tag khi triển khai. Nếu thư viện trả về hai thành phần kết hợp, có thể tách chúng ra khi truyền JSON và ghép lại khi giải mã.

### 5.5. Thông điệp thông báo lỗi

Ví dụ:

```json
{
  "type": "error",
  "code": "RECIPIENT_NOT_FOUND",
  "message": "Recipient is not connected"
}
```

Thông điệp lỗi được sử dụng để thông báo các tình huống như người nhận không tồn tại, kết nối bị gián đoạn hoặc dữ liệu không hợp lệ.

## 6. Quy tắc truyền dữ liệu qua TCP

TCP là giao thức truyền dữ liệu dạng luồng byte, không bảo đảm mỗi lần gửi tương ứng với một thông điệp hoàn chỉnh ở phía nhận.

Vì vậy, nhóm sử dụng cơ chế đóng khung thông điệp (TCP framing).

Quy ước đề xuất:

1. Mỗi thông điệp JSON được chuyển thành chuỗi UTF-8.
2. Phía gửi xác định độ dài dữ liệu JSON theo byte.
3. Phía gửi đóng gói độ dài thông điệp vào phần header có kích thước cố định 4 byte theo thứ tự byte mạng (big-endian).
4. Phía gửi truyền header và nội dung JSON qua TCP.
5. Phía nhận đọc đủ 4 byte header, xác định độ dài thông điệp.
6. Phía nhận tiếp tục đọc đủ số byte dữ liệu đã xác định rồi mới giải mã JSON.

Cấu trúc khung dữ liệu:

```text
+----------------------+-------------------------+
| Length (4 bytes)     | JSON Payload            |
+----------------------+-------------------------+
```

Cần kiểm tra giới hạn kích thước thông điệp trước khi cấp phát bộ nhớ hoặc xử lý dữ liệu để tránh gói tin quá lớn gây ảnh hưởng đến ứng dụng.

## 7. Các nguyên tắc bảo mật

1. Không truyền khóa riêng hoặc khóa phiên qua Relay Server.
2. Chỉ trao đổi khóa công khai và phải xác thực fingerprint trước khi tin tưởng khóa.
3. Mỗi lần mã hóa AES-GCM phải sử dụng nonce duy nhất với cùng một khóa.
4. Không hiển thị nội dung tin nhắn nếu xác thực AES-GCM thất bại.
5. Relay Server chỉ thực hiện định tuyến và chuyển tiếp dữ liệu.
6. Không tự xây dựng thuật toán mật mã; sử dụng thư viện `cryptography`.
7. Dữ liệu đầu vào phải được kiểm tra cấu trúc và kích thước trước khi xử lý.

## 8. Sơ đồ trình tự giao tiếp

```mermaid
sequenceDiagram
    participant A as Client A
    participant S as Relay Server
    participant B as Client B

    A->>S: Kết nối TCP
    B->>S: Kết nối TCP

    A->>S: Gửi khóa công khai ECDH
    S->>B: Chuyển tiếp khóa công khai A

    B->>S: Gửi khóa công khai ECDH
    S->>A: Chuyển tiếp khóa công khai B

    Note over A,B: Hai client tính bí mật chung ECDH và dẫn xuất khóa HKDF

    Note over A,B: Đối chiếu fingerprint qua kênh độc lập

    A->>A: Mã hóa tin nhắn bằng AES-GCM
    A->>S: Gửi thông điệp đã mã hóa
    S->>B: Chuyển tiếp bản mã

    B->>B: Xác thực và giải mã AES-GCM
    B->>B: Hiển thị nội dung tin nhắn

    Note over S: Server không có khóa phiên và không giải mã nội dung
```

## 9. Trách nhiệm triển khai

| Thành phần | Thành viên phụ trách | Nội dung |
|---|---|---|
| Relay Server | Phan Thị Bảo Hân | TCP Socket, định tuyến và chuyển tiếp dữ liệu |
| ECDH và fingerprint | Nguyễn Thị Ngọc Bình | Trao đổi khóa và xác thực khóa công khai |
| AES-GCM và định dạng dữ liệu | Lê Thị A Na | Mã hóa, giải mã và đóng gói thông điệp |
| Client và giao diện | Nguyễn Thị Trinh | Tkinter, kết nối client và hiển thị tin nhắn |

Các thành viên cần tuân thủ giao thức đã thống nhất. Nếu cần thay đổi định dạng thông điệp, tên trường hoặc quy tắc xử lý, phải trao đổi và cập nhật tài liệu trước khi tích hợp.

## 10. Phạm vi áp dụng

Tài liệu này là cơ sở để các thành viên triển khai các module độc lập và tích hợp hệ thống.

Các thay đổi liên quan đến giao thức phải được thống nhất trong nhóm và cập nhật đồng bộ với mã nguồn để bảo đảm khả năng tương thích giữa Client A, Relay Server và Client B.
