# Mô hình đe dọa của ứng dụng chat ĐT13

## Biện pháp bảo mật
- **ECDH P-256.** Hai client trao đổi khóa công khai qua Relay Server. Mỗi client dùng khóa riêng của mình và khóa công khai của đối phương để tính cùng một bí mật chung. Khóa riêng và bí mật chung được giữ tại client.
- **Fingerprint SHA-256.** Người dùng đối chiếu fingerprint của khóa công khai nhận được với fingerprint do đối phương cung cấp qua kênh độc lập, chẳng hạn qua cuộc gọi. Nếu hai giá trị không khớp, client từ chối tạo khóa phiên.
- **HKDF-SHA256.** Sau khi xác minh fingerprint, client dùng HKDF để dẫn xuất khóa phiên 32 byte từ bí mật chung ECDH. Client dùng khóa phiên này cho AES-256-GCM.
- **AES-256-GCM.** Client gửi mã hóa tin nhắn trước khi chuyển qua Relay Server. Mỗi lần mã hóa cần dùng nonce mới với cùng khóa phiên. Client nhận xác thực thẻ GCM khi giải mã và chỉ hiển thị nội dung sau khi xác thực thành công.

## Bảng giảm thiểu rủi ro
| Rủi ro | Biện pháp giảm thiểu | Giới hạn còn lại |
| --- | --- | --- |
| Nội dung chat bị đọc trên đường truyền hoặc tại Relay Server | Client mã hóa nội dung bằng AES-256-GCM trước khi gửi. Relay chỉ chuyển tiếp bản mã. | Relay vẫn thấy thông tin định tuyến, thời điểm và kích thước gói tin. |
| Khóa công khai của đối phương bị thay thế | Đối chiếu fingerprint SHA-256 qua kênh độc lập trước khi tạo khóa phiên. Nếu fingerprint sai, client từ chối tạo khóa. | Biện pháp phụ thuộc vào kênh đối chiếu và việc người dùng kiểm tra đúng fingerprint. |
| Bản mã hoặc thẻ xác thực bị chỉnh sửa | Client nhận dùng AES-GCM để xác thực dữ liệu và từ chối giải mã khi xác thực thất bại. | Việc kiểm tra thẻ không phát hiện gói tin hợp lệ cũ được gửi lại. |
| Client nhận khóa công khai sai định dạng | Kiểm tra Base64, độ dài và điểm trên đường cong P-256 khi khôi phục khóa công khai. | Khóa đúng định dạng vẫn cần được xác minh bằng fingerprint. |

## Giới hạn bảo mật
- **Thiết bị đầu cuối bị kiểm soát.** Nội dung tin nhắn có thể bị đọc trước khi mã hóa hoặc sau khi giải mã. Việc bảo vệ nội dung phụ thuộc vào độ an toàn của thiết bị chạy client.
- **Gián đoạn kết nối.** Relay Server có thể trì hoãn, bỏ gói tin hoặc ngắt kết nối. Mã hóa đầu cuối bảo vệ nội dung tin nhắn, còn khả năng chuyển tin vẫn phụ thuộc vào kết nối và Relay Server.
- **Lộ siêu dữ liệu.** Relay Server có thể quan sát thông tin định tuyến, thời điểm và kích thước gói. Những dữ liệu này có thể cho thấy các client liên lạc khi nào và với tần suất ra sao.
- **Phát lại gói tin.** Một gói tin cũ có thẻ xác thực hợp lệ vẫn có thể vượt qua bước kiểm tra AES-GCM. Việc phát hiện gói gửi lại cần cơ chế chống phát lại riêng. Tài liệu thiết kế nhóm xếp cơ chế này vào phần mở rộng.