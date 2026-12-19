# Đặc tả giao thức giao tiếp

## 1. Tổng quan

Tài liệu này quy định giao thức trao đổi dữ liệu giữa hai ứng dụng Client A và Client B thông qua máy chủ trung gian Relay Server trong hệ thống chat mã hóa đầu cuối (End-to-End Encryption - E2EE).

Hệ thống sử dụng các công nghệ và cơ chế sau:

- **TCP Socket:** Thiết lập kết nối và truyền dữ liệu giữa các thành phần.
- **JSON:** Biểu diễn thông điệp trao đổi.
- **ECDH (SECP256R1):** Thiết lập bí mật chung giữa hai client.
- **HKDF-SHA256:** Dẫn xuất khóa phiên từ bí mật chung.
- **SHA-256:** Tạo fingerprint từ khóa công khai.
- **AES-256-GCM:** Mã hóa và xác thực nội dung tin nhắn.
- **Base64:** Mã hóa dữ liệu nhị phân trước khi đưa vào JSON.
- **TLS 1.2 trở lên:** Bảo vệ kết nối giữa từng Client và Relay Server, xác minh chứng chỉ và hostname của Server.
- **TCP Socket:** Cung cấp kết nối truyền dữ liệu dạng luồng byte bên dưới TLS.
- **TCP Framing:** Phân định ranh giới thông điệp JSON được truyền bên trong kết nối TLS.

Relay Server chỉ thực hiện tiếp nhận, định tuyến và chuyển tiếp dữ liệu. Máy chủ không được biết khóa riêng, khóa phiên hoặc nội dung tin nhắn ở dạng văn bản rõ.

## 2. Các thành phần tham gia

| Thành phần | Vai trò trong giao thức |
|---|---|
| Client A | Khởi tạo trao đổi khóa, xác thực fingerprint, mã hóa và gửi tin nhắn |
| Relay Server | Tiếp nhận, định tuyến và chuyển tiếp thông điệp giữa các client |
| Client B | Trao đổi khóa, xác thực fingerprint, nhận và giải mã tin nhắn |

Trong phạm vi triển khai, hệ thống mô phỏng cuộc trò chuyện giữa hai người dùng A và B.

Các trường `sender` và `receiver` được sử dụng làm thông tin định tuyến. Đây chỉ là nhãn định danh phục vụ chuyển tiếp dữ liệu, không phải bằng chứng xác thực danh tính người gửi.

## 3. Quy trình thiết lập phiên giao tiếp


### 3.1. Kết nối đến Relay Server

1. Client A và Client B thiết lập kết nối TCP đến Relay Server.
2. Mỗi Client thực hiện TLS handshake với Relay Server.
3. Trong quá trình handshake, Client xác minh chứng chỉ của Server và kiểm tra hostname hoặc địa chỉ IP kết nối có khớp với Subject Alternative Name (SAN) của chứng chỉ hay không.
4. Chỉ khi TLS handshake thành công, Client mới gửi thông điệp đăng ký `register` để đăng ký định danh A hoặc B.
5. Relay Server quản lý các kết nối TLS đang hoạt động và sử dụng định danh Client để phục vụ định tuyến.
6. Sau khi đăng ký thành công, hai Client trao đổi khóa công khai ECDH thông qua Relay Server.

TLS bảo vệ kênh truyền giữa từng Client và Relay Server. Việc mã hóa đầu cuối E2EE vẫn được thực hiện độc lập tại hai Client bằng AES-256-GCM. Relay Server kết thúc kết nối TLS nhưng không nắm giữ khóa phiên E2EE và không giải mã nội dung tin nhắn.

### 3.2. Trao đổi khóa ECDH

Hai client sử dụng thuật toán Elliptic Curve Diffie-Hellman (ECDH) để thiết lập bí mật chung.

Các thông số thống nhất:

| Tham số | Giá trị |
|---|---|
| Thuật toán | ECDH |
| Elliptic Curve | SECP256R1 (P-256) |
| Định dạng khóa công khai | X9.62 Uncompressed Point |
| Cách biểu diễn khi truyền | Base64 |

Quy trình thực hiện:

1. Client A tạo cặp khóa ECDH gồm khóa riêng và khóa công khai trên đường cong SECP256R1.
2. Client B thực hiện tương tự.
3. Hai client gửi khóa công khai cho nhau thông qua Relay Server.
4. Mỗi client sử dụng khóa riêng của mình và khóa công khai nhận được để tính toán bí mật chung bằng ECDH.
5. Khóa riêng và bí mật chung chỉ được lưu trữ, xử lý tại client tương ứng, không gửi đến Relay Server.

Khóa công khai phải được tuần tự hóa theo định dạng X9.62 Uncompressed Point trước khi mã hóa Base64 để truyền qua JSON.

### 3.3. Xác thực fingerprint

Sau khi nhận khóa công khai, hai client phải xác thực khóa của đối phương trước khi sử dụng bí mật chung để dẫn xuất khóa phiên.

Các thông số thống nhất:

| Tham số | Giá trị |
|---|---|
| Thuật toán băm | SHA-256 |
| Đầu vào | Dữ liệu khóa công khai đã tuần tự hóa |
| Kết quả | Chuỗi hexadecimal |
| Hiển thị | Chia thành các nhóm ký tự để dễ đối chiếu |

Quy trình thực hiện:

1. Mỗi client tạo fingerprint từ khóa công khai của mình bằng SHA-256.
2. Hai người dùng trao đổi fingerprint thông qua một kênh độc lập với kết nối chat, chẳng hạn cuộc gọi trực tiếp hoặc gặp mặt trực tiếp.
3. Hai bên đối chiếu fingerprint nhận được với fingerprint do client của đối phương hiển thị.
4. Nếu fingerprint trùng khớp, hai bên xác nhận khóa công khai của đối phương là đáng tin cậy.
5. Nếu fingerprint không khớp, client phải cảnh báo và từ chối tiếp tục thiết lập phiên bảo mật.

**Lưu ý:** Việc trao đổi khóa công khai thông qua Relay Server không đồng nghĩa với việc khóa đó đã được xác thực. Fingerprint do client tự tạo chỉ có giá trị xác thực khi được đối chiếu qua kênh độc lập. Không sử dụng thông tin fingerprint do Relay Server chuyển tiếp làm bằng chứng xác thực độc lập.

Chỉ sau khi fingerprint được xác nhận, hai client mới sử dụng bí mật chung ECDH để dẫn xuất khóa phiên.

### 3.4. Dẫn xuất khóa phiên bằng HKDF

Sau khi xác thực fingerprint thành công, hai client sử dụng HKDF để dẫn xuất khóa AES từ bí mật chung ECDH.

Các thông số thống nhất:

| Tham số | Giá trị |
|---|---|
| Thuật toán dẫn xuất | HKDF |
| Hash algorithm | SHA-256 |
| Length | 32 bytes |
| Salt | `None` |
| Info | `b'dt13-e2ee-chat-v1'` |

Quy trình:

1. Client sử dụng bí mật chung được tính từ ECDH làm đầu vào cho HKDF.
2. HKDF sử dụng SHA-256 để dẫn xuất khóa phiên.
3. Hai client có cùng bí mật chung và cùng tham số HKDF sẽ tạo ra cùng một khóa phiên.
4. Khóa phiên được sử dụng cho quá trình mã hóa và giải mã bằng AES-256-GCM.

Khóa phiên chỉ tồn tại và được sử dụng ở phía hai client. Relay Server không được tiếp nhận hoặc lưu trữ khóa này.

## 4. Quy trình gửi và nhận tin nhắn

### 4.1. Phía người gửi

Khi người dùng A gửi tin nhắn:

1. Người dùng nhập nội dung trên giao diện Tkinter.
2. Client A kiểm tra trạng thái phiên bảo mật và lấy khóa phiên đã được dẫn xuất từ HKDF.
3. Client A tạo nonce mới cho lần mã hóa.
4. Nội dung tin nhắn được mã hóa bằng AES-256-GCM.
5. Kết quả mã hóa gồm ciphertext và authentication tag được kết hợp thành một dữ liệu duy nhất.
6. Client A mã hóa nonce và dữ liệu ciphertext kết hợp authentication tag bằng Base64.
7. Client A đóng gói dữ liệu thành thông điệp JSON theo định dạng đã thống nhất.
8. Thông điệp được gửi đến Relay Server thông qua TCP Socket.

Client không được gửi nội dung tin nhắn ở dạng văn bản rõ đến Relay Server.

### 4.2. Phía Relay Server

Khi nhận được thông điệp:

1. Server tiếp nhận dữ liệu từ client gửi.
2. Server kiểm tra cấu trúc khung dữ liệu và thông tin cần thiết để xác định người nhận.
3. Server phân tích trường `type`, `sender` và `receiver` để xử lý định tuyến.
4. Server chuyển tiếp nguyên thông điệp đã mã hóa đến client nhận.
5. Server không giải mã, không thay đổi nội dung mã hóa và không tiếp nhận khóa phiên.

Relay Server chỉ đảm nhiệm chức năng truyền dữ liệu giữa hai client.

### 4.3. Client B nhận thông điệp

Khi Client B nhận được thông điệp từ Relay Server, hệ thống thực hiện các bước sau:

1. Client B nhận dữ liệu được chuyển tiếp từ Relay Server.
2. Client phân tích dữ liệu JSON và kiểm tra cấu trúc thông điệp.
3. Client kiểm tra loại thông điệp và thông tin định tuyến gồm `sender`, `receiver`.
4. Client giải mã Base64 để lấy nonce và dữ liệu ciphertext kết hợp authentication tag.
5. Client sử dụng khóa phiên tương ứng để giải mã thông điệp bằng AES-256-GCM.
6. AES-GCM thực hiện kiểm tra tính toàn vẹn và tính xác thực của dữ liệu.
7. Nếu xác thực AES-GCM thất bại, Client từ chối thông điệp, không hiển thị nội dung và không cập nhật tập nonce.
8. Nếu xác thực AES-GCM thành công, Client kiểm tra nonce trong tập `_received_nonces` được lưu trong bộ nhớ của phiên kết nối hiện tại.
9. Nếu nonce đã tồn tại trong tập `_received_nonces`, Client từ chối thông điệp và trả về sự kiện `replay_rejected`, không hiển thị lại nội dung.
10. Nếu nonce chưa tồn tại, Client thêm nonce vào tập `_received_nonces` trước khi trả về nội dung tin nhắn để hiển thị trên giao diện Tkinter.

Cơ chế kiểm tra nonce giúp phát hiện thông điệp bị phát lại trong phạm vi phiên kết nối hiện tại.

## 5. Định dạng thông điệp

### 5.1. Nguyên tắc chung

Các thành phần sử dụng JSON để biểu diễn dữ liệu trao đổi qua TCP Socket.

Các quy ước thống nhất:

- Mỗi thông điệp JSON sử dụng mã hóa UTF-8.
- Dữ liệu nhị phân như khóa công khai, nonce và dữ liệu mã hóa phải được biểu diễn bằng Base64.
- Mỗi thông điệp phải có trường `type` để xác định loại dữ liệu và cách xử lý tương ứng.
- Các trường `sender` và `receiver` sử dụng định danh client A và B trong phạm vi mô phỏng.
- Không đưa khóa riêng, bí mật chung hoặc khóa phiên vào thông điệp gửi qua server.

Các loại thông điệp được sử dụng:

| Loại thông điệp | Giá trị `type` | Mục đích |
|---|---|---|
| Đăng ký Client | `register` | Client gửi mã định danh khi kết nối đến Relay Server |
| Xác nhận đăng ký | `registered` | Server phản hồi khi Client đăng ký thành công |
| Trao đổi khóa | `key_exchange` | Gửi khóa công khai ECDH |
| Tin nhắn mã hóa | `message` | Gửi nội dung đã mã hóa AES-GCM |
| Thông báo lỗi | `error` | Thông báo lỗi trong quá trình giao tiếp |


### Quy ước đăng ký Client

Khi kết nối TCP đến Relay Server, mỗi Client phải gửi thông điệp đăng ký trước khi thực hiện trao đổi khóa hoặc gửi tin nhắn.

Ví dụ thông điệp đăng ký từ Client A:

```json
{
  "type": "register",
  "client_id": "A"
}
```

Trong đó:

- `type`: Loại thông điệp, có giá trị `register`.
- `client_id`: Mã định danh Client, chỉ chấp nhận `A` hoặc `B`.

Nếu đăng ký thành công, Relay Server phản hồi:

```json
{
  "type": "registered",
  "client_id": "A"
}
```

Trong đó:

- `type`: Loại thông điệp phản hồi, có giá trị `registered`.
- `client_id`: Mã định danh Client đã được đăng ký thành công.

Quy tắc đăng ký:

- Mỗi mã định danh chỉ được gắn với một kết nối đang hoạt động tại cùng thời điểm.
- Client chỉ được gửi thông điệp `key_exchange` và `message` sau khi nhận được phản hồi `registered`.
- Client chưa đăng ký hoặc đăng ký không thành công không được phép gửi dữ liệu trao đổi khóa và tin nhắn.
- Khi Client ngắt kết nối, Relay Server phải xóa thông tin đăng ký tương ứng.
- `client_id` chỉ phục vụ định tuyến, không được xem là cơ chế xác thực danh tính người dùng.


Khi đăng ký không thành công:

- Nếu `client_id` không thuộc danh sách `A` hoặc `B`, Server gửi lỗi `INVALID_CLIENT_ID`.
- Nếu `client_id` đã được một kết nối khác sử dụng, Server gửi lỗi `CLIENT_ID_IN_USE`.
- Nếu Client gửi dữ liệu trước khi đăng ký thành công, Server gửi lỗi `NOT_REGISTERED`.
- Sau khi gửi thông báo lỗi đăng ký, Server đóng kết nối tương ứng để tránh tiếp tục xử lý dữ liệu từ Client không hợp lệ.

Fingerprint không được định nghĩa là một loại thông điệp để Relay Server chuyển tiếp. Việc xác thực fingerprint được thực hiện qua kênh độc lập.

### 5.2. Thông điệp trao đổi khóa

Ví dụ thông điệp gửi khóa công khai từ Client A đến Client B:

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
- `sender`: Định danh client gửi.
- `receiver`: Định danh client nhận.
- `public_key`: Khóa công khai ECDH đã được tuần tự hóa theo định dạng X9.62 Uncompressed Point và mã hóa Base64.

Relay Server chỉ sử dụng `sender` và `receiver` để chuyển tiếp khóa công khai đến đúng client đích.


### Quy tắc kiểm tra và định tuyến thông điệp

Khi tiếp nhận thông điệp từ Client đã đăng ký, Relay Server thực hiện các bước kiểm tra và định tuyến sau:

1. Kiểm tra loại thông điệp có thuộc danh sách được hỗ trợ hay không.
2. Kiểm tra trường `sender` có trùng với `client_id` đã đăng ký của kết nối gửi hay không.
3. Kiểm tra trường `receiver` có phải là mã định danh Client hợp lệ (`A` hoặc `B`) hay không.
4. Kiểm tra Client nhận đang có kết nối hoạt động trên Relay Server hay không.
5. Nếu các điều kiện hợp lệ, Server chuyển tiếp nguyên payload nhận được đến Client đích, không giải mã hoặc thay đổi nội dung dữ liệu.
6. Nếu dữ liệu không hợp lệ hoặc không tìm thấy Client nhận, Server gửi thông báo lỗi phù hợp cho Client gửi.

Các nguyên tắc bổ sung:

- Client chưa đăng ký không được phép gửi thông điệp trao đổi khóa hoặc tin nhắn.
- Server không chấp nhận thông điệp có `sender` không khớp với `client_id` đã đăng ký.
- Server chỉ xử lý thông tin định tuyến và cấu trúc thông điệp cần thiết, không xử lý nội dung bản mã.

### 5.3. Thông điệp chứa tin nhắn đã mã hóa

Ví dụ thông điệp gửi tin nhắn từ Client A đến Client B:

```json
{
  "type": "message",
  "sender": "A",
  "receiver": "B",
  "nonce": "BASE64_ENCODED_NONCE",
  "ciphertext_and_tag": "BASE64_ENCODED_CIPHERTEXT_AND_TAG"
}
```

Trong đó:

- `type`: Loại thông điệp, có giá trị `message`.
- `sender`: Định danh client gửi.
- `receiver`: Định danh client nhận.
- `nonce`: Nonce được sử dụng trong quá trình mã hóa AES-GCM, sau đó được mã hóa Base64.
- `ciphertext_and_tag`: Dữ liệu gồm ciphertext và authentication tag được nối liền theo định dạng trả về của thư viện `cryptography`, sau đó được mã hóa Base64.

Các thông số AES-GCM thống nhất:

| Tham số | Giá trị |
|---|---|
| Thuật toán | AES-256-GCM |
| Độ dài khóa | 32 bytes |
| Độ dài nonce | 12 bytes |
| Authentication tag | 16 bytes |
| Biểu diễn dữ liệu | Base64 |

**Lưu ý khi triển khai:**

- Mỗi lần mã hóa phải tạo nonce mới và không được tái sử dụng nonce với cùng một khóa.
- Thư viện `cryptography` sử dụng `AESGCM` trả về ciphertext nối liền với authentication tag.
- Khi giải mã, client sử dụng trực tiếp dữ liệu `ciphertext_and_tag` kết hợp với nonce và khóa phiên tương ứng.
- Không tách ciphertext và authentication tag thành hai trường JSON riêng biệt trong giao thức thống nhất này.

**Dữ liệu xác thực bổ sung (AAD):**

Ngoài nonce và ciphertext, hệ thống sử dụng Additional Authenticated Data (AAD) để ràng buộc thông điệp với thông tin người gửi và người nhận. AAD được tạo từ chuỗi `dt13-message-v1|sender|receiver` theo mã hóa ASCII. Giá trị này được sử dụng trong quá trình mã hóa và giải mã AES-256-GCM nhưng không được truyền thành trường riêng trong JSON.

Nếu thông tin người gửi hoặc người nhận bị thay đổi, quá trình xác thực AES-GCM sẽ thất bại và Client nhận từ chối thông điệp.

### 5.4. Thông điệp thông báo lỗi

Ví dụ thông điệp thông báo lỗi:

```json
{
  "type": "error",
  "code": "RECIPIENT_NOT_FOUND",
  "message": "Recipient is not connected"
}
```

Trong đó:

- `type`: Loại thông điệp, có giá trị `error`.
- `code`: Mã lỗi dùng để xác định tình huống xảy ra.
- `message`: Nội dung mô tả lỗi.

Một số mã lỗi có thể sử dụng:

| Mã lỗi | Ý nghĩa |
|---|---|
| `INVALID_CLIENT_ID` | Mã định danh Client không hợp lệ |
| `CLIENT_ID_IN_USE` | Mã định danh đã có kết nối đang sử dụng |
| `NOT_REGISTERED` | Client chưa đăng ký nhưng đã gửi dữ liệu |
| `SENDER_MISMATCH` | Trường `sender` không khớp với Client đã đăng ký |
| `RECIPIENT_NOT_FOUND` | Không tìm thấy Client nhận đang kết nối |
| `INVALID_MESSAGE` | Thông điệp không hợp lệ |
| `INVALID_PACKET_SIZE` | Kích thước gói tin không hợp lệ |
| `CONNECTION_ERROR` | Lỗi kết nối |
| `DECRYPTION_FAILED` | Giải mã hoặc xác thực AES-GCM thất bại tại Client nhận |

Relay Server chỉ sử dụng các mã lỗi liên quan đến đăng ký, kiểm tra thông điệp, định tuyến và kết nối. Mã lỗi `DECRYPTION_FAILED` chỉ được sử dụng ở phía Client nhận khi quá trình giải mã hoặc xác thực AES-GCM thất bại, không thuộc phạm vi xử lý của Relay Server.

Thông điệp lỗi không được chứa khóa riêng, khóa phiên hoặc nội dung tin nhắn ở dạng văn bản rõ.

## 6. Quy tắc truyền dữ liệu qua TCP


Các thông điệp JSON được đóng khung bằng TCP Framing và truyền bên trong kết nối TLS đã được thiết lập. Header Length và JSON Payload thuộc dữ liệu ứng dụng của kết nối TLS; TLS chịu trách nhiệm bảo vệ dữ liệu trên đường truyền giữa Client và Relay Server.

TCP là giao thức truyền dữ liệu dạng luồng byte, không bảo đảm mỗi lần gửi tương ứng với một thông điệp hoàn chỉnh ở phía nhận.

Vì vậy, nhóm sử dụng cơ chế đóng khung thông điệp (TCP Framing) để xác định ranh giới giữa các thông điệp.

### 6.1. Cấu trúc khung dữ liệu

Mỗi thông điệp được đóng gói theo cấu trúc:

```text
+----------------------+-------------------------+
| Length (4 bytes)     | JSON Payload            |
+----------------------+-------------------------+
```

Trong đó:

- `Length`: Độ dài phần JSON Payload tính bằng byte.
- Header có kích thước cố định 4 bytes.
- Giá trị Length được biểu diễn dưới dạng số nguyên không dấu 32-bit theo thứ tự byte mạng (Big-endian).
- `JSON Payload`: Nội dung thông điệp JSON được mã hóa UTF-8.

### 6.2. Quy trình gửi dữ liệu

1. Client chuyển đổi thông điệp JSON thành chuỗi byte UTF-8.
2. Client xác định độ dài của chuỗi byte.
3. Client kiểm tra độ dài thông điệp không vượt quá giới hạn cho phép.
4. Client đóng gói độ dài thông điệp thành header 4 bytes theo Big-endian.
5. Client gửi header và JSON Payload qua TCP Socket.

### 6.3. Quy trình nhận dữ liệu

1. Phía nhận đọc đủ 4 bytes header.
2. Phía nhận giải mã header để xác định độ dài JSON Payload.
3. Phía nhận kiểm tra độ dài thông điệp trước khi tiếp tục xử lý.
4. Phía nhận đọc đủ số bytes Payload đã được khai báo trong header.
5. Sau khi nhận đủ dữ liệu, phía nhận mới giải mã UTF-8 và phân tích JSON.

Do TCP có thể chia nhỏ hoặc gộp dữ liệu trong quá trình truyền, chương trình phải sử dụng vòng lặp để đọc đủ số byte yêu cầu, không giả định một lần `recv()` sẽ trả về toàn bộ thông điệp.

### 6.4. Giới hạn kích thước thông điệp

Các thông số thống nhất:

| Tham số | Giá trị |
|---|---|
| Kích thước header | 4 bytes |
| Kiểu dữ liệu độ dài | Số nguyên không dấu 32-bit |
| Thứ tự byte | Big-endian |
| Kích thước Payload tối đa | 1 MiB (1.048.576 bytes) |
| Kích thước Payload tối thiểu | Lớn hơn 0 bytes |

Quy tắc xử lý:

- Từ chối thông điệp có độ dài bằng 0.
- Từ chối thông điệp có độ dài vượt quá 1 MiB.
- Không cấp phát hoặc đọc Payload khi kích thước không hợp lệ.
- Nếu kết nối bị đóng trước khi nhận đủ header hoặc Payload, xem đó là lỗi kết nối và dừng xử lý thông điệp hiện tại.
- Chỉ phân tích JSON sau khi đã nhận đủ Payload.

Các quy tắc này được áp dụng thống nhất cho Client và Relay Server.

### Giới hạn bảo mật của kết nối TCP và TLS

Hệ thống sử dụng TCP Socket kết hợp TLS 1.2 trở lên để bảo vệ kết nối giữa từng Client và Relay Server. Client xác minh chứng chỉ của Server và kiểm tra hostname hoặc địa chỉ IP thông qua Subject Alternative Name (SAN) của chứng chỉ. Phía Server sử dụng chứng chỉ và khóa riêng để thiết lập kết nối TLS.

TLS bảo vệ dữ liệu ứng dụng trên từng kết nối Client – Relay Server, bao gồm thông điệp JSON và dữ liệu TCP Framing. Tuy nhiên, Relay Server là điểm kết thúc kết nối TLS nên vẫn có thể xử lý thông tin định tuyến như `type`, `sender`, `receiver` và khóa công khai ECDH.

Cơ chế E2EE bằng AES-256-GCM tiếp tục bảo vệ nội dung tin nhắn tại tầng ứng dụng. Relay Server có thể tiếp nhận và chuyển tiếp ciphertext nhưng không có khóa phiên để giải mã nội dung tin nhắn.

Hệ thống hiện sử dụng chứng chỉ phát triển tự ký (self-signed certificate), chưa triển khai cơ chế chứng thực công khai hoặc xác thực hai chiều bằng chứng chỉ Client (mTLS). Vì vậy, TLS bảo vệ kênh truyền nhưng không thay thế cơ chế xác minh fingerprint ECDH giữa hai người dùng.

## 7. Các nguyên tắc bảo mật

Hệ thống phải tuân thủ các nguyên tắc bảo mật sau:

1. **Mã hóa đầu cuối:** Tin nhắn được mã hóa tại client gửi và chỉ được giải mã tại client nhận.
2. **Bảo vệ khóa:** Khóa riêng, bí mật chung và khóa phiên chỉ được quản lý ở phía client, không gửi đến Relay Server.
3. **Xác thực khóa công khai:** Fingerprint phải được đối chiếu qua kênh độc lập trước khi tin tưởng khóa công khai của đối phương.
4. **Dẫn xuất khóa an toàn:** Sử dụng HKDF-SHA256 với các tham số đã thống nhất để tạo khóa phiên từ bí mật chung ECDH.
5. **Bảo vệ tính toàn vẹn:** Sử dụng AES-256-GCM để phát hiện dữ liệu bị chỉnh sửa hoặc không hợp lệ trong quá trình truyền.
6. **Quản lý nonce:** Mỗi lần mã hóa AES-GCM phải sử dụng nonce mới, không được tái sử dụng nonce với cùng một khóa.
7. **Kiểm tra dữ liệu:** Kiểm tra cấu trúc JSON, loại thông điệp và kích thước dữ liệu trước khi xử lý.
8. **Bảo vệ nội dung:** Không hiển thị nội dung tin nhắn nếu xác thực AES-GCM thất bại.
9. **Giới hạn trách nhiệm server:** Relay Server chỉ thực hiện định tuyến và chuyển tiếp dữ liệu, không giải mã hoặc xử lý nội dung tin nhắn ở dạng văn bản rõ.
10. **Sử dụng thư viện an toàn:** Triển khai các thuật toán mật mã thông qua thư viện `cryptography`, không tự xây dựng thuật toán mật mã.

**Cơ chế chống phát lại thông điệp (Replay Attack Protection):**

Hệ thống đã triển khai cơ chế chống phát lại thông điệp theo CV17 tại Client nhận. Sau khi xác thực dữ liệu bằng AES-256-GCM thành công, Client kiểm tra nonce trong tập `_received_nonces` được lưu trong bộ nhớ của phiên kết nối hiện tại. Nếu nonce đã tồn tại, thông điệp bị từ chối và không hiển thị lại nội dung. Nếu nonce chưa tồn tại, Client thêm nonce vào tập đã xử lý trước khi trả về nội dung tin nhắn.

Tập nonce được khởi tạo lại khi thiết lập kết nối mới và được xóa khi ngắt kết nối. Vì vậy, cơ chế này chỉ phát hiện thông điệp phát lại trong phạm vi phiên kết nối hiện tại, không duy trì lịch sử chống phát lại lâu dài qua nhiều phiên. Khi tập nonce đạt giới hạn 100.000 phần tử, Client chủ động ngắt kết nối và yêu cầu thiết lập lại phiên thay vì xóa các nonce cũ.

## 8. Sơ đồ trình tự giao tiếp

Sơ đồ dưới đây mô tả trình tự kết nối, trao đổi khóa công khai theo cơ chế Client B gửi trước, Client A gửi sau khi nhận được khóa từ B, xác thực fingerprint, thiết lập khóa phiên và truyền tin nhắn mã hóa giữa hai Client thông qua Relay Server.

```mermaid

sequenceDiagram
    autonumber
    participant A as Client A
    participant S as Relay Server
    participant B as Client B

    A->>S: Thiết lập TCP
    S-->>A: Chấp nhận TCP
    A->>S: TLS ClientHello
    S-->>A: TLS ServerHello + Certificate
    A->>A: Xác minh chứng chỉ và hostname
    A->>S: TLS Finished
    S-->>A: TLS handshake thành công

    B->>S: Thiết lập TCP và TLS handshake
    S-->>B: Certificate
    B->>B: Xác minh chứng chỉ và hostname
    B->>S: TLS Finished
    S-->>B: TLS handshake thành công

    A->>S: register(A) qua TLS
    S-->>A: registered(A) qua TLS
    B->>S: register(B) qua TLS
    S-->>B: registered(B) qua TLS

    B->>B: Tạo cặp khóa ECDH
    B->>S: Gửi khóa công khai ECDH qua TLS
    S->>A: Chuyển tiếp khóa công khai B qua TLS

    A->>A: Tạo cặp khóa ECDH
    A->>S: Gửi khóa công khai ECDH qua TLS
    S->>B: Chuyển tiếp khóa công khai A qua TLS

    Note over A,B: Đối chiếu fingerprint ngoài luồng truyền dữ liệu
    A->>A: Xác thực fingerprint
    B->>B: Xác thực fingerprint

    A->>A: ECDH và HKDF-SHA256
    B->>B: ECDH và HKDF-SHA256

    A->>A: Mã hóa tin nhắn bằng AES-256-GCM
    A->>S: Gửi ciphertext qua TLS
    S->>B: Chuyển tiếp ciphertext qua TLS
    B->>B: Xác thực và giải mã AES-256-GCM
```

**Lưu ý:** Việc đối chiếu fingerprint được thực hiện ngoài luồng truyền dữ liệu qua Relay Server. Sơ đồ chỉ biểu diễn quan hệ giữa hai client, không có thông điệp fingerprint được gửi qua server.

## 9. Trách nhiệm triển khai

| Thành phần | Thành viên phụ trách | Nội dung |
|---|---|---|
| Relay Server | Phan Thị Bảo Hân | TCP Socket, quản lý kết nối, định tuyến và chuyển tiếp dữ liệu |
| ECDH và fingerprint | Nguyễn Thị Ngọc Bình | Sinh cặp khóa ECDH, trao đổi khóa công khai, tính toán bí mật chung và xác thực fingerprint |
| AES-GCM và định dạng dữ liệu | Lê Thị A Na | Tiếp nhận khóa phiên từ module ECDH/HKDF; triển khai mã hóa, giải mã AES-GCM và đóng gói thông điệp |
| Client và giao diện | Nguyễn Thị Trinh | Xây dựng giao diện Tkinter, kết nối client, gửi nhận dữ liệu và hiển thị tin nhắn |

Các tệp triển khai dự kiến:

| Thành viên | Tệp phụ trách |
|---|---|
| Phan Thị Bảo Hân | `src/server/server.py`, `src/server/relay.py`, `src/server/connection.py` |
| Nguyễn Thị Ngọc Bình | `src/crypto/key_exchange.py`, `src/crypto/fingerprint.py` |
| Lê Thị A Na | `src/crypto/encryption.py`, `src/crypto/message_format.py` |
| Nguyễn Thị Trinh | `src/client/client.py`, `src/client/chat_interface.py` |

Các thành viên cần tuân thủ giao thức đã thống nhất khi triển khai module độc lập.

Nếu cần thay đổi thuật toán, tham số mật mã, định dạng thông điệp, tên trường JSON hoặc quy tắc xử lý dữ liệu, thành viên phải trao đổi với nhóm trưởng và cập nhật tài liệu trước khi tích hợp để tránh xung đột giữa các module.

## 10. Phạm vi áp dụng

Tài liệu này là cơ sở kỹ thuật chung để các thành viên triển khai các module độc lập và tích hợp hệ thống chat mã hóa đầu cuối.

Các quy ước trong tài liệu được áp dụng thống nhất cho Client A, Relay Server và Client B.

Mọi thay đổi liên quan đến giao thức phải được thống nhất trong nhóm và cập nhật đồng bộ với mã nguồn, bảo đảm các thành phần có thể giao tiếp và tích hợp với nhau.

Trong quá trình kiểm thử, nhóm sử dụng Wireshark để thu thập và phân tích dữ liệu truyền qua mạng, qua đó kiểm chứng rằng Relay Server chỉ tiếp nhận và chuyển tiếp dữ liệu đã mã hóa, không đọc được nội dung tin nhắn ở dạng văn bản rõ.
