# MÔ HÌNH ĐE DỌA VÀ GIỚI HẠN BẢO MẬT CỦA ỨNG DỤNG CHAT DT13

## I. TỔNG QUAN HỆ THỐNG VÀ PHẠM VI PHÂN TÍCH

### 1.1. Tổng quan hệ thống

DT13 là ứng dụng trò chuyện mã hóa đầu cuối (End-to-End Encryption – E2EE), cho phép hai Client A và Client B trao đổi tin nhắn thông qua Relay Server. Kết nối giữa mỗi Client và Relay Server được bảo vệ bằng TLS 1.2 trở lên. Bên cạnh đó, nội dung tin nhắn được mã hóa độc lập tại Client gửi bằng AES-256-GCM và chỉ được giải mã tại Client nhận.

Kiến trúc hệ thống gồm ba thành phần chính:

- **Client A và Client B:** Thực hiện kết nối đến Relay Server, trao đổi khóa công khai bằng cơ chế ECDH trên đường cong SECP256R1, đối chiếu fingerprint SHA-256 thông qua kênh độc lập, dẫn xuất khóa phiên bằng HKDF-SHA256 và mã hóa, giải mã tin nhắn bằng AES-256-GCM. Khóa riêng, bí mật chung và khóa phiên được xử lý tại phía Client.
- **Relay Server:** Tiếp nhận kết nối TLS từ Client, quản lý đăng ký Client A và Client B, kiểm tra cấu trúc và thông tin định tuyến của thông điệp, sau đó chuyển tiếp dữ liệu đến Client nhận. Relay Server kết thúc kết nối TLS nhưng không nắm giữ khóa phiên E2EE và không giải mã nội dung tin nhắn.
- **Kênh trao đổi fingerprint độc lập:** Được sử dụng để hai Client đối chiếu fingerprint của khóa công khai nhằm phát hiện nguy cơ giả mạo khóa trong quá trình trao đổi khóa qua Relay Server.

Quá trình thiết lập phiên bảo mật được thực hiện thông qua cơ chế trao đổi khóa ECDH. Mỗi Client tạo cặp khóa riêng và khóa công khai, sau đó trao đổi khóa công khai thông qua Relay Server. Người dùng cần đối chiếu fingerprint SHA-256 của khóa công khai đối phương qua một kênh độc lập. Sau khi xác minh thành công, hai Client sử dụng bí mật chung ECDH để dẫn xuất khóa phiên bằng HKDF-SHA256.

Quá trình trao đổi tin nhắn được thực hiện theo nguyên tắc: nội dung tin nhắn được mã hóa tại Client gửi bằng AES-256-GCM, chuyển tiếp dưới dạng bản mã qua Relay Server và chỉ được giải mã tại Client nhận sau khi xác thực thành công. Client nhận đồng thời kiểm tra nonce để phát hiện và từ chối những thông điệp đã được xử lý trước đó trong phiên hiện tại.

### 1.2. Phạm vi phân tích

Mô hình đe dọa tập trung đánh giá các tài sản cần bảo vệ, đối tượng tấn công, ranh giới tin cậy và những nguy cơ bảo mật phát sinh trong quá trình kết nối, trao đổi khóa và truyền nhận tin nhắn giữa hai Client thông qua Relay Server.

Phạm vi phân tích bao gồm:

- Bảo vệ khóa riêng, khóa phiên và nội dung tin nhắn tại Client.
- Bảo mật quá trình trao đổi khóa công khai và xác thực fingerprint.
- Khả năng nghe lén, giả mạo, thay đổi hoặc phát lại thông điệp trên đường truyền.
- Mức độ tin cậy đối với Relay Server và cơ chế kiểm tra dữ liệu định tuyến.
- Khả năng chống phát lại thông điệp bằng cơ chế kiểm tra nonce tại Client nhận.
- Các nguy cơ ảnh hưởng đến tính sẵn sàng của hệ thống, chẳng hạn như ngắt kết nối hoặc gửi dữ liệu không hợp lệ.
- Những giới hạn liên quan đến xác thực danh tính Client, bảo vệ kết nối mạng và an toàn của thiết bị đầu cuối.

Phân tích được thực hiện dựa trên mã nguồn và các cơ chế đã triển khai trong phiên bản hiện tại. Hệ thống đã bổ sung cơ chế chống phát lại thông điệp theo CV17 bằng cách kiểm tra nonce của các bản mã đã được xác thực trong phiên hiện tại. Bên cạnh đó, các trường định tuyến `sender` và `receiver` đã được đưa vào AAD của AES-GCM nhằm bảo vệ tính toàn vẹn trong quá trình truyền nhận. Tuy nhiên, hệ thống vẫn chưa triển khai cơ chế xác thực danh tính Client bằng tài khoản hoặc chứng thư số và chưa tích hợp TLS cho kết nối TCP.

## II. TÀI SẢN CẦN BẢO VỆ (ASSETS)

Trong hệ thống DT13, các tài sản cần bảo vệ bao gồm thông tin mật mã, nội dung trao đổi và dữ liệu phục vụ kết nối, định tuyến giữa các Client. Mỗi tài sản có yêu cầu bảo vệ khác nhau tùy theo vai trò và mức độ ảnh hưởng khi bị tiết lộ, thay đổi hoặc phá hoại.

### 2.1. Khóa riêng (Private Key)

Khóa riêng là thành phần bí mật được tạo tại mỗi Client khi thực hiện trao đổi khóa ECDH trên đường cong SECP256R1. Khóa này được sử dụng cùng khóa công khai của đối phương để tính toán bí mật chung.

- **Vị trí lưu trữ và xử lý:** Phía Client A hoặc Client B.
- **Yêu cầu bảo vệ:** Phải bảo đảm tính bí mật, không được gửi đến Relay Server hoặc tiết lộ cho đối tượng không có quyền.
- **Nguy cơ:** Nếu khóa riêng bị đánh cắp, kẻ tấn công có thể lợi dụng khóa để thực hiện các hoạt động liên quan đến trao đổi khóa và ảnh hưởng đến bảo mật phiên giao tiếp.

### 2.2. Khóa phiên (Session Key)

Khóa phiên được dẫn xuất từ bí mật chung ECDH bằng HKDF-SHA256, có độ dài 32 byte và được sử dụng làm khóa mã hóa, giải mã tin nhắn bằng AES-256-GCM.

- **Vị trí lưu trữ và xử lý:** Chỉ tồn tại và được sử dụng tại hai Client tham gia phiên giao tiếp.
- **Yêu cầu bảo vệ:** Bảo đảm tính bí mật và không được truyền qua Relay Server.
- **Nguy cơ:** Nếu khóa phiên bị lộ, đối tượng tấn công có thể sử dụng khóa để giải mã hoặc tạo dữ liệu mã hóa hợp lệ trong phạm vi phiên tương ứng.

### 2.3. Nội dung tin nhắn (Plaintext và Ciphertext)

Nội dung tin nhắn là dữ liệu do người dùng nhập và trao đổi giữa hai Client. Trước khi truyền đi, nội dung được mã hóa bằng AES-256-GCM. Kết quả mã hóa gồm ciphertext và authentication tag.

- **Vị trí xử lý:** Plaintext được xử lý tại Client gửi và Client nhận; Relay Server chỉ tiếp nhận và chuyển tiếp dữ liệu đã mã hóa.
- **Yêu cầu bảo vệ:** Bảo đảm tính bí mật trong quá trình truyền tải và tính toàn vẹn khi giải mã.
- **Nguy cơ:** Nội dung có thể bị tiết lộ nếu thiết bị đầu cuối bị xâm nhập hoặc khóa phiên bị đánh cắp. Dữ liệu mã hóa có thể bị thay đổi hoặc giả mạo, dẫn đến lỗi xác thực khi giải mã.

### 2.4. Khóa công khai (Public Key)

Khóa công khai ECDH được tạo từ cặp khóa của mỗi Client, tuần tự hóa theo định dạng X9.62 Uncompressed Point và mã hóa Base64 trước khi gửi qua Relay Server.

- **Vị trí lưu trữ và xử lý:** Được tạo tại Client, truyền qua Relay Server và tiếp nhận tại Client đối phương.
- **Yêu cầu bảo vệ:** Không yêu cầu giữ bí mật, nhưng phải bảo đảm tính xác thực và tránh bị thay thế bởi khóa công khai của đối tượng khác.
- **Nguy cơ:** Nếu khóa công khai bị thay thế trong quá trình trao đổi mà không được phát hiện, kẻ tấn công có thể tạo ra nguy cơ tấn công trung gian (Man-in-the-Middle – MITM).

### 2.5. Fingerprint khóa công khai (Public Key Fingerprint)

Fingerprint là giá trị băm SHA-256 được tạo từ dữ liệu khóa công khai đã tuần tự hóa. Hai người dùng sử dụng fingerprint để đối chiếu khóa công khai thông qua một kênh độc lập với kết nối chat.

- **Vị trí tạo và kiểm tra:** Tại Client A và Client B.
- **Yêu cầu bảo vệ:** Không cần giữ bí mật, nhưng phải bảo đảm tính chính xác và độ tin cậy của giá trị được sử dụng để đối chiếu.
- **Nguy cơ:** Nếu người dùng không thực hiện đối chiếu qua kênh độc lập hoặc chấp nhận fingerprint không chính xác, nguy cơ giả mạo khóa công khai và tấn công MITM có thể không được phát hiện.

### 2.6. Metadata và thông tin định tuyến

Metadata là các thông tin đi kèm thông điệp, phục vụ việc nhận diện loại dữ liệu, xác định người gửi và người nhận, cũng như xử lý quá trình truyền tải. Trong hệ thống DT13, các trường quan trọng gồm `type`, ``sender``, ``receiver``, `client_id`; ngoài ra còn có thông tin kết nối mạng như địa chỉ IP và cổng kết nối.

- **Vị trí xử lý:** Client gửi, Relay Server và Client nhận.
- **Yêu cầu bảo vệ:** Bảo đảm tính chính xác của thông tin định tuyến, hạn chế việc giả mạo hoặc thay đổi dữ liệu điều khiển; bảo vệ thông tin kết nối khỏi việc khai thác trái phép.
- **Nguy cơ:** Kẻ tấn công có thể giả mạo thông tin người gửi, thay đổi thông tin người nhận hoặc khai thác metadata để theo dõi hoạt động giao tiếp. Các trường ``sender`` và ``receiver`` hiện chỉ phục vụ định tuyến, không phải bằng chứng xác thực danh tính người gửi.

### 2.7. Trạng thái chống phát lại (Replay Protection State)

Trạng thái chống phát lại là tập hợp các nonce đã được Client nhận xác thực và xử lý trong phiên giao tiếp hiện tại. Cơ chế này được bổ sung theo CV17 nhằm phát hiện thông điệp bị gửi lại.

- **Vị trí lưu trữ và xử lý:** Phía Client nhận, trong bộ nhớ của tiến trình Client.
- **Yêu cầu bảo vệ:** Bảo đảm việc kiểm tra và cập nhật tập nonce được thực hiện nhất quán, tránh xử lý lặp lại cùng một nonce trong một phiên.
- **Nguy cơ:** Nếu trạng thái nonce bị mất khi Client khởi động lại hoặc thiết lập phiên mới, lịch sử nonce của phiên trước không còn được duy trì. Vì vậy, cơ chế này không phải hệ thống lưu vết chống phát lại lâu dài qua nhiều phiên.

### 2.8. Tổng hợp tài sản cần bảo vệ

| STT | Tài sản | Mức độ bí mật | Yêu cầu bảo vệ chính |
|---|---|---|---|
| 1 | Khóa riêng | Rất cao | Tính bí mật |
| 2 | Khóa phiên | Rất cao | Tính bí mật và toàn vẹn |
| 3 | Nội dung tin nhắn | Cao | Tính bí mật và toàn vẹn |
| 4 | Khóa công khai | Công khai | Tính xác thực |
| 5 | Fingerprint | Công khai | Tính chính xác và xác thực |
| 6 | Metadata, thông tin định tuyến | Không yêu cầu bí mật tuyệt đối | Tính chính xác, toàn vẹn và bảo vệ thông tin kết nối |
| 7 | Trạng thái nonce đã xử lý | Nội bộ Client | Tính nhất quán và chính xác trong phiên |

Các tài sản trên có mối quan hệ trực tiếp với hoạt động bảo mật của hệ thống. Trong đó, khóa riêng và khóa phiên là những tài sản mật mã quan trọng nhất; nội dung tin nhắn cần được bảo vệ khỏi việc tiết lộ và chỉnh sửa; còn khóa công khai, fingerprint, metadata và trạng thái nonce cần được kiểm soát để hạn chế nguy cơ giả mạo, theo dõi và xử lý lặp lại thông điệp.

## III. ĐỐI TƯỢNG ĐE DỌA (THREAT ACTORS)

Trong quá trình hoạt động, hệ thống DT13 có thể phải đối mặt với nhiều đối tượng đe dọa khác nhau. Các đối tượng này có thể nhắm đến Client A, Client B, Relay Server hoặc dữ liệu được trao đổi giữa các thành phần nhằm đánh cắp thông tin, giả mạo danh tính, thay đổi dữ liệu hoặc làm gián đoạn hoạt động của hệ thống.

### 3.1. Kẻ nghe lén trên đường truyền (Network Eavesdropper)

Đây là đối tượng có khả năng quan sát và thu thập dữ liệu được truyền qua mạng giữa Client A, Client B và Relay Server mà không nhất thiết phải kiểm soát các thành phần trong hệ thống.

**Năng lực:**
- Thu thập các gói tin được truyền qua kết nối TCP.
- Quan sát thông tin kết nối, địa chỉ IP, cổng mạng và metadata của thông điệp.
- Thu thập khóa công khai ECDH và các dữ liệu được biểu diễn trong thông điệp JSON.
- Phân tích dữ liệu truyền tải để tìm kiếm thông tin có thể khai thác.

**Mục tiêu tấn công:**
- Thu thập nội dung tin nhắn hoặc thông tin nhạy cảm được trao đổi giữa hai Client.
- Khai thác metadata để theo dõi hoạt động giao tiếp.
- Tìm cách thu thập khóa hoặc thông tin có thể hỗ trợ giải mã dữ liệu.

**Thành phần bị nhắm đến:** Kết nối mạng giữa Client A, Client B và Relay Server; dữ liệu truyền tải trên đường truyền.

### 3.2. Relay Server không đáng tin cậy (Malicious or Compromised Relay Server)

Relay Server là thành phần trung gian tiếp nhận, định tuyến và chuyển tiếp dữ liệu giữa hai Client. Mặc dù thiết kế hệ thống không yêu cầu máy chủ nắm giữ khóa phiên hoặc giải mã nội dung tin nhắn, vẫn cần xem xét trường hợp máy chủ hoạt động không trung thực hoặc bị đối tượng khác kiểm soát.

**Năng lực:**
- Quan sát các thông điệp được gửi qua máy chủ, bao gồm loại thông điệp và thông tin định tuyến.
- Thu thập metadata và thông tin kết nối của các Client.
- Từ chối chuyển tiếp, trì hoãn hoặc làm gián đoạn quá trình truyền dữ liệu.
- Thay đổi hoặc thay thế một số trường thông tin định tuyến trong thông điệp trước khi chuyển tiếp.
- Chuyển tiếp khóa công khai không đúng với khóa mà Client gửi ban đầu.

**Mục tiêu tấn công:**
- Thu thập thông tin về hoạt động giao tiếp giữa hai Client.
- Làm gián đoạn hoặc kiểm soát quá trình trao đổi dữ liệu.
- Tạo điều kiện cho các cuộc tấn công trung gian bằng cách can thiệp vào quá trình trao đổi khóa công khai.
- Thay đổi thông tin định tuyến nhằm chuyển hướng hoặc làm sai lệch quá trình giao tiếp.

**Thành phần bị nhắm đến:** Client A, Client B và dữ liệu được chuyển tiếp qua Relay Server.

**Lưu ý:** Relay Server không có khóa phiên nên không thể trực tiếp giải mã nội dung tin nhắn. Các trường định tuyến `sender` và `receiver` đã được đưa vào AAD của AES-GCM. Khi Client nhận giải mã, nếu các trường này bị thay đổi, quá trình xác thực AES-GCM sẽ thất bại. Tuy nhiên, cơ chế này không thay thế việc xác thực danh tính thực sự của người gửi.

### 3.3. Client giả mạo hoặc người dùng trái phép (Impersonating Client)

Đây là đối tượng cố gắng tham gia hệ thống bằng cách giả mạo một trong hai định danh Client A hoặc Client B để gửi, nhận hoặc can thiệp vào dữ liệu giao tiếp.

**Năng lực:**
- Thiết lập kết nối TCP đến Relay Server.
- Gửi thông điệp đăng ký với mã định danh Client A hoặc Client B.
- Gửi các thông điệp trao đổi khóa hoặc tin nhắn nếu đăng ký thành công.
- Thử gửi dữ liệu với thông tin ``sender`` không khớp hoặc ``receiver`` không hợp lệ.

**Mục tiêu tấn công:**
- Chiếm vị trí đăng ký của một Client khi định danh tương ứng chưa có kết nối hoạt động.
- Giả mạo người gửi hoặc người nhận để can thiệp vào quá trình giao tiếp.
- Thực hiện trao đổi khóa với Client hợp lệ nhằm tạo ra nguy cơ giả mạo hoặc tấn công trung gian.

**Thành phần bị nhắm đến:** Cơ chế đăng ký và định tuyến của Relay Server; Client A và Client B.

**Lưu ý:** Mã nguồn hiện tại chỉ kiểm tra định danh Client thuộc A hoặc B và từ chối đăng ký trùng khi đã có kết nối đang hoạt động. Cơ chế này không xác thực danh tính thực sự của người dùng bằng tài khoản, mật khẩu hoặc chứng thư số. Vì vậy, định danh Client không được xem là bằng chứng xác thực danh tính.

### 3.4. Kẻ xâm nhập thiết bị đầu cuối (Compromised Endpoint Attacker)

Đây là đối tượng có khả năng truy cập trái phép vào thiết bị đang chạy Client A hoặc Client B, chẳng hạn thông qua mã độc, chiếm quyền sử dụng thiết bị hoặc khai thác lỗ hổng của hệ điều hành.

**Năng lực:**
- Truy cập dữ liệu được lưu trữ hoặc xử lý trên thiết bị.
- Tìm cách lấy cắp khóa riêng và khóa phiên đang được sử dụng.
- Quan sát nội dung tin nhắn ở dạng văn bản rõ trước khi mã hóa hoặc sau khi giải mã.
- Can thiệp vào quá trình hoạt động của ứng dụng Client.

**Mục tiêu tấn công:**
- Đánh cắp khóa riêng, khóa phiên và nội dung tin nhắn.
- Đọc hoặc thu thập dữ liệu trao đổi của người dùng.
- Giả mạo thao tác gửi tin nhắn từ thiết bị đã bị xâm nhập.
- Làm ảnh hưởng đến tính bí mật và toàn vẹn của phiên giao tiếp.

**Thành phần bị nhắm đến:** Client A hoặc Client B, đặc biệt là khu vực xử lý khóa mật mã và nội dung tin nhắn.

### 3.5. Kẻ tấn công từ chối dịch vụ (Denial-of-Service Attacker)

Đây là đối tượng tìm cách làm gián đoạn hoặc khiến hệ thống không thể phục vụ các Client hợp lệ thông qua việc khai thác tài nguyên kết nối và xử lý dữ liệu.

**Năng lực:**
- Tạo nhiều kết nối TCP đến Relay Server.
- Gửi thông điệp không hợp lệ hoặc dữ liệu vượt giới hạn cho phép.
- Gửi dữ liệu liên tục nhằm tiêu tốn tài nguyên xử lý và kết nối.
- Ngắt kết nối hoặc làm gián đoạn quá trình truyền nhận dữ liệu.

**Mục tiêu tấn công:**
- Làm Relay Server quá tải hoặc không thể tiếp nhận kết nối mới.
- Khiến Client A và Client B không thể trao đổi tin nhắn.
- Làm gián đoạn quá trình trao đổi khóa hoặc thiết lập phiên bảo mật.
- Ảnh hưởng đến tính sẵn sàng của hệ thống.

**Thành phần bị nhắm đến:** Relay Server, các kết nối TCP và hoạt động giao tiếp giữa Client A và Client B.

### 3.6. Kẻ phát lại thông điệp (Replay Attacker)

Đây là đối tượng có khả năng thu thập thông điệp đã được truyền trước đó và gửi lại nhằm khiến Client nhận xử lý dữ liệu cũ.

**Năng lực:**
- Thu thập các thông điệp JSON hợp lệ được truyền qua mạng.
- Lưu lại nonce, ciphertext và authentication tag của một thông điệp.
- Gửi lại thông điệp đã thu thập đến Relay Server hoặc Client nhận.

**Mục tiêu tấn công:**
- Khiến Client nhận xử lý lại nội dung đã được tiếp nhận trước đó.
- Gây nhầm lẫn trong quá trình trao đổi tin nhắn.
- Khai thác những trường hợp trạng thái chống phát lại không còn được duy trì.

**Thành phần bị nhắm đến:** Quá trình tiếp nhận và xử lý tin nhắn tại Client nhận.

**Lưu ý:** Theo CV17, Client nhận đã bổ sung cơ chế kiểm tra nonce trùng sau khi xác thực AES-GCM thành công. Do đó, thông điệp sử dụng lại nonce đã được xử lý trong phiên hiện tại sẽ bị từ chối. Đối tượng tấn công vẫn có thể gửi lại dữ liệu đến hệ thống, nhưng việc gửi lại không đồng nghĩa với việc Client sẽ chấp nhận và hiển thị thông điệp đó.

### 3.7. Tổng hợp đối tượng đe dọa

| STT | Đối tượng đe dọa | Thành phần bị nhắm đến | Mục tiêu chính |
|---|---|---|---|
| 1 | Kẻ nghe lén trên đường truyền | Kết nối mạng, dữ liệu truyền tải | Thu thập thông tin, theo dõi giao tiếp |
| 2 | Relay Server không đáng tin cậy | Client A, Client B, dữ liệu định tuyến | Can thiệp, chuyển hướng hoặc làm gián đoạn dữ liệu |
| 3 | Client giả mạo | Relay Server, Client A, Client B | Chiếm định danh, giả mạo người tham gia |
| 4 | Kẻ xâm nhập thiết bị đầu cuối | Client A hoặc Client B | Đánh cắp khóa và nội dung tin nhắn |
| 5 | Kẻ tấn công từ chối dịch vụ | Relay Server, kết nối TCP | Làm gián đoạn tính sẵn sàng |
| 6 | Kẻ phát lại thông điệp | Client nhận, dữ liệu tin nhắn | Gửi lại thông điệp đã được truyền trước đó |

Các đối tượng trên được xây dựng nhằm mô phỏng những tình huống đe dọa có thể xảy ra đối với hệ thống DT13. Việc xác định năng lực và mục tiêu của từng đối tượng là cơ sở để tiếp tục phân tích ranh giới tin cậy, các mối đe dọa cụ thể và mức độ ảnh hưởng đến tài sản cần bảo vệ.

## IV. RANH GIỚI TIN CẬY (TRUST BOUNDARIES)

Ranh giới tin cậy là phạm vi phân chia giữa các thành phần có mức độ tin cậy khác nhau trong hệ thống. Khi dữ liệu đi qua ranh giới này, dữ liệu có thể đối mặt với nguy cơ bị nghe lén, thay đổi, giả mạo hoặc làm gián đoạn quá trình truyền nhận.

Trong hệ thống DT13, các vùng tin cậy được xác định dựa trên vai trò xử lý dữ liệu và trách nhiệm bảo vệ của Client A, Relay Server, Client B và kênh trao đổi fingerprint độc lập.

### 4.1. Xác định các vùng tin cậy

**Vùng 1 – Client A (Thiết bị người gửi)**

Đây là vùng xử lý dữ liệu và mật mã ở phía người gửi.

Các tài sản và hoạt động thuộc vùng này gồm:
- Khóa riêng ECDH của Client A.
- Khóa phiên được dẫn xuất từ bí mật chung ECDH thông qua HKDF-SHA256.
- Nội dung tin nhắn ở dạng văn bản rõ trước khi mã hóa.
- Quá trình tạo nonce và mã hóa tin nhắn bằng AES-256-GCM.
- Thông tin fingerprint của khóa công khai.
- Trạng thái xử lý các thông điệp nhận được nếu Client A đồng thời là bên nhận trong quá trình giao tiếp.

**Trách nhiệm bảo vệ:** Client A chịu trách nhiệm giữ bí mật khóa riêng, khóa phiên và thực hiện mã hóa nội dung tin nhắn trước khi gửi dữ liệu ra khỏi thiết bị.

**Vùng 2 – Mạng truyền tải và Relay Server**

Đây là vùng trung gian giữa hai Client. Kết nối được thực hiện thông qua TCP Socket. Vùng này không được mặc định là đáng tin cậy vì dữ liệu truyền qua mạng có thể bị quan sát hoặc can thiệp.

Relay Server thực hiện:
- Tiếp nhận kết nối và quản lý định danh Client A, Client B.
- Nhận thông điệp JSON từ Client gửi.
- Kiểm tra loại thông điệp và thông tin định tuyến.
- Chuyển tiếp thông điệp đến Client nhận.
- Xử lý lỗi kết nối và dữ liệu không hợp lệ.

Các dữ liệu có thể xuất hiện trong vùng này gồm khóa công khai ECDH, nonce, ciphertext, authentication tag, loại thông điệp, thông tin người gửi, người nhận và metadata kết nối.

**Trách nhiệm bảo vệ:** Relay Server chịu trách nhiệm kiểm tra cấu trúc dữ liệu, kiểm soát định tuyến và quản lý kết nối. Tuy nhiên, không được xem Relay Server là nơi bảo vệ khóa phiên hoặc giải mã nội dung tin nhắn. Client phải tự bảo vệ dữ liệu mật mã trước khi đưa dữ liệu vào vùng truyền tải này.

**Vùng 3 – Client B (Thiết bị người nhận)**

Đây là vùng tiếp nhận và xử lý dữ liệu mật mã ở phía người nhận.

Các tài sản và hoạt động thuộc vùng này gồm:
- Khóa riêng ECDH của Client B.
- Khóa phiên được dẫn xuất từ bí mật chung.
- Khóa công khai và fingerprint của Client A.
- Quá trình tiếp nhận, kiểm tra và giải mã dữ liệu bằng AES-256-GCM.
- Quá trình kiểm tra nonce để phát hiện thông điệp đã được xử lý trong phiên hiện tại.
- Nội dung tin nhắn ở dạng văn bản rõ sau khi giải mã thành công.

**Trách nhiệm bảo vệ:** Client B chịu trách nhiệm bảo vệ khóa riêng và khóa phiên, kiểm tra dữ liệu nhận được, xác thực dữ liệu mã hóa bằng AES-GCM, kiểm tra nonce trùng và chỉ hiển thị nội dung sau khi giải mã thành công.

**Vùng 4 – Kênh trao đổi fingerprint độc lập**

Đây là kênh được hai người dùng sử dụng để trao đổi và đối chiếu fingerprint khóa công khai, tách biệt với kết nối TCP thông qua Relay Server.

Hoạt động trong vùng này gồm:
- Client A cung cấp fingerprint của khóa công khai cho người dùng B.
- Client B cung cấp fingerprint của khóa công khai cho người dùng A.
- Hai người dùng đối chiếu giá trị nhận được với fingerprint do ứng dụng hiển thị.
- Nếu fingerprint không khớp, quá trình thiết lập phiên bảo mật phải bị từ chối.

**Trách nhiệm bảo vệ:** Hai người dùng chịu trách nhiệm thực hiện đối chiếu fingerprint qua một kênh độc lập đáng tin cậy. Relay Server không tham gia xác thực fingerprint và không thể thay thế vai trò của kênh này.

### 4.2. Các ranh giới truyền dữ liệu

Trong quá trình hoạt động, dữ liệu phải đi qua các ranh giới tin cậy sau:

**Ranh giới 1 – Client A và mạng truyền tải/Relay Server**

Khi gửi dữ liệu, Client A thực hiện mã hóa nội dung tin nhắn bằng AES-256-GCM trước khi truyền qua TCP.

Dữ liệu đi qua ranh giới này gồm:
- Khóa công khai ECDH trong quá trình trao đổi khóa.
- Thông điệp JSON chứa thông tin định tuyến.
- Nonce và ciphertext kèm authentication tag khi gửi tin nhắn.

Khóa riêng, bí mật chung, khóa phiên và nội dung tin nhắn ở dạng văn bản rõ không được gửi đến Relay Server.

**Ranh giới 2 – Relay Server và mạng truyền tải/Client B**

Relay Server chuyển tiếp thông điệp đến Client B dựa trên thông tin định tuyến. Client B tiếp nhận dữ liệu và thực hiện kiểm tra, giải mã tại thiết bị của mình.

Dữ liệu đi qua ranh giới này gồm khóa công khai, metadata, nonce và dữ liệu mã hóa. Client B không được xem dữ liệu nhận từ Relay Server là đáng tin cậy tuyệt đối mà phải kiểm tra cấu trúc và xác thực dữ liệu mã hóa trước khi sử dụng nội dung.

**Ranh giới 3 – Hai Client và kênh trao đổi fingerprint độc lập**

Fingerprint được trao đổi bên ngoài kết nối chat để xác thực khóa công khai của đối phương. Đây là ranh giới quan trọng nhằm hạn chế nguy cơ khóa công khai bị thay thế trong quá trình truyền qua Relay Server.

Nếu người dùng không thực hiện đối chiếu qua kênh độc lập hoặc xác nhận sai fingerprint, nguy cơ tấn công trung gian có thể không được phát hiện.

### 4.3. Trách nhiệm bảo vệ dữ liệu theo từng thành phần

| Thành phần | Dữ liệu xử lý | Trách nhiệm bảo vệ |
|---|---|---|
| Client A | Khóa riêng, khóa phiên, plaintext, khóa công khai, fingerprint, nonce đã nhận | Bảo vệ khóa mật mã; xác thực khóa đối phương; mã hóa trước khi gửi; kiểm tra nonce khi nhận |
| Relay Server | JSON, khóa công khai, metadata, nonce, ciphertext và authentication tag | Kiểm tra cấu trúc, định tuyến, quản lý kết nối; không tiếp nhận khóa phiên hoặc giải mã |
| Client B | Khóa riêng, khóa phiên, dữ liệu mã hóa, plaintext sau giải mã, nonce đã nhận | Bảo vệ khóa mật mã; kiểm tra dữ liệu; xác thực AES-GCM; từ chối nonce trùng |
| Kênh fingerprint độc lập | Fingerprint khóa công khai | Bảo đảm trao đổi và đối chiếu fingerprint chính xác, độc lập với Relay Server |

### 4.4. Nhận xét về ranh giới tin cậy

Qua phân tích kiến trúc và mã nguồn, có thể xác định một số điểm quan trọng:

- Khóa riêng và khóa phiên được xử lý tại Client, không được truyền đến Relay Server.
- Nội dung tin nhắn được mã hóa trước khi đi qua mạng truyền tải, do đó Relay Server chỉ tiếp nhận dữ liệu mã hóa thay vì nội dung văn bản rõ.
- Khóa công khai được trao đổi thông qua Relay Server nên cần đối chiếu fingerprint qua kênh độc lập để xác thực.
- Các trường ``sender`` và ``receiver`` được Relay Server sử dụng để định tuyến nhưng chưa được đưa vào cơ chế xác thực mật mã của AES-GCM.
- Kết nối TCP hiện tại chưa sử dụng TLS. Vì vậy, metadata và các thông tin kết nối vẫn có thể bị quan sát trên đường truyền.
- Client nhận đã bổ sung cơ chế kiểm tra nonce trùng theo CV17, giúp ngăn việc xử lý lại cùng một thông điệp trong phiên hiện tại.
- Trạng thái nonce được lưu tại bộ nhớ Client và không được mô tả là cơ chế lưu vết lâu dài qua nhiều phiên.
- Mỗi Client vẫn phải bảo vệ thiết bị đầu cuối của mình vì khi thiết bị bị xâm nhập, khóa mật mã và nội dung tin nhắn tại thiết bị có thể bị lộ.

Như vậy, ranh giới bảo mật quan trọng nhất của DT13 nằm giữa hai Client và vùng mạng trung gian. Cơ chế mã hóa đầu cuối bảo vệ nội dung tin nhắn trong quá trình truyền tải, trong khi việc xác thực khóa công khai, kiểm tra nonce và bảo vệ thiết bị đầu cuối vẫn là những điều kiện cần thiết để duy trì tính an toàn của phiên giao tiếp.

## V. PHÂN TÍCH CÁC MỐI ĐE DỌA (THREAT ANALYSIS)

Dựa trên các tài sản cần bảo vệ, đối tượng đe dọa và ranh giới tin cậy đã xác định, phần này phân tích những tình huống tấn công có thể xảy ra trong hệ thống DT13. Các mối đe dọa được xem xét trong quá trình kết nối, trao đổi khóa, truyền nhận tin nhắn và xử lý dữ liệu tại thiết bị đầu cuối.

### 5.1. Tiêu chí đánh giá rủi ro

Mức độ rủi ro được đánh giá dựa trên hai tiêu chí:

- **Khả năng xảy ra (Likelihood):** Khả năng đối tượng có thể thực hiện thành công tình huống tấn công trong điều kiện hoạt động của hệ thống.
- **Mức độ tác động (Impact):** Mức độ ảnh hưởng của cuộc tấn công đến tính bảo mật, tính toàn vẹn và tính sẵn sàng của hệ thống.

Mức độ rủi ro được phân thành ba cấp:

| Mức độ | Ý nghĩa |
|---|---|
| Cao | Có thể gây ảnh hưởng nghiêm trọng đến dữ liệu hoặc hoạt động của hệ thống |
| Trung bình | Có thể gây ảnh hưởng đáng kể nhưng còn phụ thuộc điều kiện tấn công |
| Thấp | Phạm vi ảnh hưởng hạn chế hoặc khó xảy ra trong điều kiện thông thường |

Đánh giá trong phần này là đánh giá định tính dựa trên kiến trúc và mã nguồn hiện tại, không phải kết quả đo lường thực nghiệm.

### 5.2. Phân tích các tình huống tấn công

**5.2.1. Nghe lén dữ liệu trên đường truyền (Eavesdropping)**

- **Đối tượng tấn công:** Kẻ nghe lén trên mạng.
- **Mục tiêu:** Thu thập nội dung trao đổi giữa Client A, Relay Server và Client B.
- **Cách thức thực hiện:** Đối tượng có khả năng quan sát lưu lượng TCP có thể thu thập các gói tin, thông tin định tuyến, địa chỉ IP, cổng kết nối, khóa công khai và dữ liệu JSON được truyền qua mạng.
- **Tài sản bị ảnh hưởng:** Metadata, thông tin kết nối và dữ liệu trao đổi.
- **Hậu quả:** Đối tượng có thể phân tích hoạt động giao tiếp, nhận biết các bên tham gia và thời điểm trao đổi. Tuy nhiên, nếu cơ chế E2EE hoạt động đúng và khóa phiên không bị lộ, đối tượng không thể trực tiếp đọc nội dung tin nhắn chỉ bằng việc thu thập ciphertext.
- **Mức độ rủi ro:** Trung bình.

**5.2.2. Tấn công trung gian (Man-in-the-Middle – MITM)**

- **Đối tượng tấn công:** Kẻ tấn công có khả năng can thiệp vào quá trình trao đổi khóa hoặc Relay Server độc hại.
- **Mục tiêu:** Thay thế khóa công khai để thiết lập khóa phiên với các bên mà không bị phát hiện.
- **Cách thức thực hiện:** Đối tượng can thiệp vào thông điệp trao đổi khóa công khai ECDH, thay thế khóa công khai của một bên bằng khóa do mình kiểm soát. Nếu hai người dùng không đối chiếu fingerprint qua kênh độc lập hoặc chấp nhận fingerprint không chính xác, quá trình xác thực khóa có thể thất bại.
- **Tài sản bị ảnh hưởng:** Khóa công khai, fingerprint, khóa phiên và nội dung tin nhắn.
- **Hậu quả:** Đối tượng có thể thiết lập các phiên khóa riêng biệt với hai bên, từ đó có khả năng đọc hoặc can thiệp nội dung trao đổi.
- **Mức độ rủi ro:** Cao.

**5.2.3. Giả mạo định danh Client (Client Impersonation)**

- **Đối tượng tấn công:** Client không được phép hoặc người dùng có ý định giả mạo.
- **Mục tiêu:** Chiếm dụng định danh Client A hoặc Client B để tham gia hệ thống.
- **Cách thức thực hiện:** Đối tượng kết nối đến Relay Server và gửi yêu cầu đăng ký bằng một trong hai định danh A hoặc B. Mã nguồn hiện tại kiểm tra định danh có thuộc tập A/B và có đang được sử dụng hay không, nhưng chưa có cơ chế xác thực danh tính bằng tài khoản, mật khẩu hoặc chứng chỉ.
- **Tài sản bị ảnh hưởng:** Định danh Client, thông tin định tuyến và quá trình trao đổi khóa.
- **Hậu quả:** Đối tượng có thể chiếm một định danh đang chưa được sử dụng, gây nhầm lẫn trong định tuyến hoặc can thiệp vào quá trình giao tiếp.
- **Mức độ rủi ro:** Cao.

**5.2.4. Thay đổi dữ liệu truyền tải (Message Tampering)**

- **Đối tượng tấn công:** Kẻ tấn công trên đường truyền hoặc Relay Server độc hại.
- **Mục tiêu:** Thay đổi nội dung tin nhắn hoặc thông tin định tuyến.
- **Cách thức thực hiện:** Đối tượng sửa đổi ciphertext, nonce hoặc authentication tag trong quá trình truyền. Ngoài ra, đối tượng có thể thay đổi các trường metadata như ``sender`` và ``receiver`` trong thông điệp JSON.
- **Tài sản bị ảnh hưởng:** Nội dung tin nhắn, dữ liệu mã hóa và thông tin định tuyến.
- **Hậu quả:** Nếu ciphertext, nonce, authentication tag hoặc các trường `sender`, `receiver` bị thay đổi, quá trình xác thực AES-GCM tại Client nhận sẽ thất bại do các trường định tuyến được đưa vào AAD. Nội dung tin nhắn không được giải mã thành công.
- **Mức độ rủi ro:** Trung bình đến cao.

**5.2.5. Tấn công phát lại (Replay Attack)**

- **Đối tượng tấn công:** Kẻ tấn công có khả năng thu thập và gửi lại các thông điệp đã truyền trước đó.
- **Mục tiêu:** Làm cho Client nhận xử lý lại một thông điệp hợp lệ đã được gửi trước đó.
- **Cách thức thực hiện:** Đối tượng lưu lại một thông điệp JSON hợp lệ chứa nonce, ciphertext và authentication tag, sau đó gửi lại thông điệp đó vào thời điểm khác.
- **Tài sản bị ảnh hưởng:** Nội dung tin nhắn, trạng thái chống phát lại và tính chính xác của quá trình giao tiếp.
- **Cơ chế bảo vệ hiện có:** Theo CV17, Client nhận thực hiện giải mã và xác thực AES-GCM trước, sau đó kiểm tra nonce trong tập `_received_nonces` chứa các nonce đã được xử lý trong phiên hiện tại. Nếu nonce đã tồn tại, Client trả về sự kiện `replay_rejected` và không hiển thị lại nội dung tin nhắn. Việc kiểm tra và cập nhật trạng thái nonce được bảo vệ bằng cơ chế khóa trạng thái để tránh xử lý đồng thời không nhất quán.
- **Giới hạn còn lại:** Tập nonce được lưu trong bộ nhớ của Client và chỉ phục vụ phiên hiện tại, không phải cơ chế lưu vết lâu dài qua các lần kết nối. Khi số lượng nonce đạt 100.000 phần tử, Client ngắt kết nối và yêu cầu kết nối lại thay vì xóa nonce cũ trong khi phiên vẫn hoạt động.
- **Hậu quả:** Các thông điệp sử dụng lại nonce đã được xử lý trong phiên hiện tại sẽ bị từ chối. Tuy nhiên, cơ chế này không cung cấp lịch sử chống phát lại bền vững qua nhiều phiên kết nối.
- **Mức độ rủi ro:** Thấp hơn so với phiên bản chưa có CV17; rủi ro còn lại liên quan đến phạm vi lưu trạng thái và vòng đời phiên.

**5.2.6. Xâm nhập thiết bị đầu cuối (Endpoint Compromise)**

- **Đối tượng tấn công:** Phần mềm độc hại hoặc người có quyền truy cập trái phép vào thiết bị của người dùng.
- **Mục tiêu:** Thu thập khóa mật mã và nội dung tin nhắn tại Client A hoặc Client B.
- **Cách thức thực hiện:** Đối tượng xâm nhập thiết bị, truy cập bộ nhớ ứng dụng hoặc theo dõi dữ liệu trước khi mã hóa tại Client gửi và sau khi giải mã tại Client nhận.
- **Tài sản bị ảnh hưởng:** Khóa riêng ECDH, khóa phiên, nội dung tin nhắn và thông tin fingerprint.
- **Hậu quả:** Nếu lấy được khóa hoặc nội dung tại thiết bị đầu cuối, đối tượng có thể đọc tin nhắn và làm mất hiệu quả bảo vệ của cơ chế mã hóa đầu cuối.
- **Mức độ rủi ro:** Cao.

**5.2.7. Tấn công từ chối dịch vụ (Denial of Service – DoS)**

- **Đối tượng tấn công:** Kẻ tấn công có khả năng tạo kết nối hoặc gửi lưu lượng bất thường đến Relay Server.
- **Mục tiêu:** Làm gián đoạn hoạt động của Relay Server và quá trình giao tiếp giữa hai Client.
- **Cách thức thực hiện:** Đối tượng tạo nhiều kết nối TCP, gửi dữ liệu không hợp lệ, gửi thông điệp liên tục hoặc cố tình ngắt kết nối trong quá trình truyền nhận.
- **Tài sản bị ảnh hưởng:** Tính sẵn sàng của Relay Server, kết nối Client và dịch vụ nhắn tin.
- **Hậu quả:** Relay Server có thể tiêu tốn tài nguyên xử lý, các Client không thể kết nối hoặc không thể gửi nhận tin nhắn ổn định.
- **Mức độ rủi ro:** Cao.

### 5.3. Bảng tổng hợp và đánh giá rủi ro

| STT | Mối đe dọa | Tài sản bị ảnh hưởng | Khả năng xảy ra | Tác động | Mức độ rủi ro |
|---|---|---|---|---|---|
| 1 | Nghe lén dữ liệu | Metadata, thông tin kết nối | Cao | Trung bình | Trung bình |
| 2 | Tấn công MITM | Khóa công khai, khóa phiên, nội dung tin nhắn | Trung bình | Cao | Cao |
| 3 | Giả mạo Client | Định danh, thông tin định tuyến | Cao | Cao | Cao |
| 4 | Thay đổi dữ liệu | Ciphertext, metadata, nội dung tin nhắn | Trung bình | Cao | Cao |
| 5 | Tấn công Replay | Nội dung tin nhắn, trạng thái nonce | Thấp trong cùng phiên | Trung bình | Thấp |
| 6 | Xâm nhập thiết bị đầu cuối | Khóa riêng, khóa phiên, plaintext | Trung bình | Cao | Cao |
| 7 | Tấn công DoS | Relay Server, kết nối và dịch vụ | Cao | Cao | Cao |

### 5.4. Nhận xét tổng quan

Qua phân tích, các rủi ro đáng chú ý của DT13 tập trung vào quá trình xác thực danh tính, trao đổi khóa, bảo vệ metadata và duy trì tính sẵn sàng của hệ thống.

Cơ chế ECDH, HKDF-SHA256 và AES-256-GCM giúp bảo vệ nội dung tin nhắn trong quá trình truyền tải. Bên cạnh đó, cơ chế CV17 bổ sung việc kiểm tra nonce đã xử lý tại Client nhận, góp phần ngăn chặn việc tiếp nhận và hiển thị lại cùng một thông điệp trong phiên hiện tại.

Tuy nhiên, hệ thống vẫn còn những giới hạn như chưa triển khai cơ chế xác thực danh tính Client bằng tài khoản hoặc chứng thư số, chưa tích hợp TLS và chưa duy trì trạng thái chống phát lại lâu dài qua nhiều phiên. Mặc dù các trường định tuyến `sender` và `receiver` đã được bảo vệ tính toàn vẹn bằng AAD của AES-GCM, cơ chế này không thay thế việc xác thực danh tính thực sự của Client gửi.

Ngoài ra, việc bảo vệ thiết bị đầu cuối vẫn là điều kiện quan trọng vì khóa riêng, khóa phiên và nội dung tin nhắn được xử lý tại Client. Nếu thiết bị bị xâm nhập, cơ chế mã hóa đầu cuối không thể bảo đảm dữ liệu tại thiết bị tiếp tục được giữ bí mật.

Các rủi ro trên là cơ sở để xác định và đánh giá các biện pháp bảo vệ phù hợp, đồng thời làm rõ giới hạn bảo mật hiện tại của hệ thống DT13.

## VI. BIỆN PHÁP BẢO MẬT (SECURITY MECHANISMS)

Hệ thống DT13 triển khai nhiều cơ chế mật mã nhằm bảo vệ nội dung trao đổi giữa hai Client. Các cơ chế được kết hợp theo trình tự trao đổi khóa, xác minh khóa công khai, dẫn xuất khóa phiên, mã hóa và xác thực dữ liệu khi nhận.

### 6.1. Trao đổi khóa bằng ECDH P-256

ECDH (Elliptic Curve Diffie-Hellman) là cơ chế trao đổi khóa dựa trên mật mã đường cong elliptic. DT13 sử dụng đường cong SECP256R1 (P-256) để hai Client có thể tính toán cùng một bí mật chung mà không cần truyền trực tiếp bí mật đó qua mạng.

Quy trình thực hiện:

1. Mỗi Client tạo một cặp khóa gồm khóa riêng và khóa công khai trên đường cong SECP256R1.
2. Client gửi khóa công khai đã tuần tự hóa theo định dạng X9.62 Uncompressed Point và mã hóa Base64 thông qua Relay Server.
3. Client nhận khôi phục khóa công khai của đối phương từ dữ liệu nhận được.
4. Mỗi Client sử dụng khóa riêng của mình kết hợp với khóa công khai của đối phương để tính toán bí mật chung ECDH.

Hai Client có thể tính được cùng một bí mật chung mà không cần gửi khóa riêng hoặc bí mật chung qua Relay Server.

**Biện pháp bảo vệ đạt được:**

- Khóa riêng được giữ tại Client, không truyền qua Relay Server.
- Relay Server không có đủ thông tin để tự tính toán bí mật chung ECDH.
- Việc sử dụng đường cong P-256 cung cấp cơ chế trao đổi khóa dựa trên mật mã đường cong elliptic.

**Giới hạn:**

ECDH tự thân không xác thực danh tính của chủ sở hữu khóa công khai. Nếu khóa công khai bị thay thế mà người dùng không phát hiện, hệ thống có thể đối mặt với nguy cơ tấn công trung gian. Vì vậy, DT13 kết hợp ECDH với cơ chế xác minh fingerprint SHA-256 qua kênh độc lập.

### 6.2. Xác minh khóa công khai bằng Fingerprint SHA-256

Fingerprint là giá trị băm SHA-256 được tạo từ dữ liệu khóa công khai đã tuần tự hóa. Mục đích của cơ chế này là giúp người dùng kiểm tra khóa công khai nhận được có thực sự thuộc về đối phương hay không.

Quy trình thực hiện:

1. Client tạo fingerprint SHA-256 từ dữ liệu khóa công khai của mình.
2. Client hiển thị fingerprint để người dùng có thể trao đổi với đối phương.
3. Hai người dùng trao đổi fingerprint qua một kênh độc lập, chẳng hạn cuộc gọi điện thoại hoặc gặp trực tiếp.
4. Mỗi người dùng so sánh fingerprint do đối phương cung cấp với fingerprint được ứng dụng hiển thị.
5. Nếu fingerprint không khớp, Client từ chối tiếp tục thiết lập khóa phiên.

**Biện pháp bảo vệ đạt được:**

- Phát hiện trường hợp khóa công khai bị thay thế trong quá trình truyền tải.
- Hạn chế nguy cơ tấn công trung gian khi người dùng xác minh fingerprint chính xác.
- Tách hoạt động xác thực khóa khỏi Relay Server.

**Giới hạn:**

Fingerprint không tự xác thực danh tính người dùng. Hiệu quả của cơ chế phụ thuộc vào việc người dùng có thực hiện đối chiếu qua kênh độc lập đáng tin cậy và kiểm tra chính xác giá trị fingerprint hay không.

### 6.3. Dẫn xuất khóa phiên bằng HKDF-SHA256

Sau khi hai Client tính toán được bí mật chung ECDH và xác minh fingerprint thành công, hệ thống sử dụng HKDF-SHA256 để dẫn xuất khóa phiên.

HKDF (HMAC-based Key Derivation Function) là hàm dẫn xuất khóa dựa trên HMAC, giúp chuyển đổi bí mật đầu vào thành khóa có độ dài và mục đích sử dụng phù hợp.

Trong DT13, cấu hình dẫn xuất khóa gồm:

- **Thuật toán băm:** SHA-256.
- **Đầu vào:** Bí mật chung được tính toán từ ECDH.
- **Salt:** Không cung cấp giá trị salt riêng (`None`).
- **Info:** Chuỗi `dt13-e2ee-chat-v1`.
- **Độ dài khóa đầu ra:** 32 byte.

Khóa đầu ra được sử dụng làm khóa phiên AES-256-GCM tại hai Client.

**Biện pháp bảo vệ đạt được:**

- Tạo khóa phiên có độ dài phù hợp với AES-256.
- Tách biệt mục đích sử dụng khóa phiên thông qua tham số `info`.
- Không cần truyền khóa phiên trực tiếp qua Relay Server.

**Giới hạn:**

HKDF không thay thế cơ chế xác thực khóa công khai. Nếu bí mật chung ECDH được tạo từ khóa công khai không đáng tin cậy, khóa phiên được dẫn xuất cũng có thể bị ảnh hưởng. Vì vậy, việc xác minh fingerprint phải được thực hiện trước khi sử dụng khóa phiên.

### 6.4. Mã hóa và xác thực tin nhắn bằng AES-256-GCM

DT13 sử dụng AES-256-GCM để mã hóa nội dung tin nhắn trước khi truyền qua Relay Server. AES-GCM là chế độ mã hóa có xác thực (Authenticated Encryption with Associated Data – AEAD), cung cấp đồng thời tính bí mật và khả năng phát hiện dữ liệu bị chỉnh sửa.

Cấu hình và quá trình thực hiện:

- **Thuật toán:** AES-256-GCM.
- **Độ dài khóa:** 32 byte.
- **Nonce:** 12 byte, được tạo ngẫu nhiên bằng `os.urandom` cho mỗi lần mã hóa.
- **Authentication tag:** 16 byte.
- **AAD:** Sử dụng AAD được xây dựng từ phiên bản giao thức, định danh người gửi ``sender`` và định danh người nhận ``receiver``.

Quy trình thực hiện:

1. Client gửi nhận nội dung tin nhắn ở dạng văn bản rõ.
2. Client sử dụng khóa phiên và nonce mới để mã hóa bằng AES-256-GCM.
3. Kết quả mã hóa gồm ciphertext và authentication tag.
4. Nonce cùng ciphertext và authentication tag được mã hóa Base64 và đưa vào thông điệp JSON.
5. Relay Server tiếp nhận và chuyển tiếp thông điệp mà không giải mã nội dung.
6. Client nhận khôi phục dữ liệu, sử dụng khóa phiên và nonce để xác thực, giải mã.
7. Chỉ khi quá trình xác thực thành công, nội dung tin nhắn mới được trả về để xử lý và hiển thị.

Nếu ciphertext, nonce hoặc authentication tag bị thay đổi, quá trình xác thực AES-GCM thất bại. Client từ chối tin nhắn thay vì trả về nội dung không được xác thực.

**Biện pháp bảo vệ đạt được:**

- Bảo vệ tính bí mật của nội dung tin nhắn trong quá trình truyền tải.
- Phát hiện dữ liệu mã hóa bị chỉnh sửa hoặc giả mạo.
- Chỉ cho phép xử lý nội dung khi xác thực AES-GCM thành công.

**Giới hạn:**

AAD được sử dụng để đưa các trường ``sender`` và ``receiver`` vào phạm vi xác thực toàn vẹn của AES-GCM mà không mã hóa các trường này. Do đó, nếu thông tin định tuyến bị thay đổi trong quá trình truyền, Client nhận sẽ phát hiện thông qua lỗi xác thực AES-GCM và từ chối giải mã. Tuy nhiên, AAD không xác thực danh tính thực sự của người gửi và không ngăn chặn việc Relay Server làm gián đoạn hoặc từ chối chuyển tiếp thông điệp.

### 6.5. Kiểm tra và chống phát lại thông điệp theo CV17

Bên cạnh xác thực AES-GCM, DT13 đã bổ sung cơ chế chống phát lại theo CV17 nhằm ngăn Client nhận xử lý nhiều lần cùng một thông điệp trong phiên hiện tại.

Cơ chế được triển khai tại `SecureChatClient` trong `src/client/client.py`.

Quy trình thực hiện:

1. Client nhận tiếp nhận thông điệp chứa nonce và dữ liệu mã hóa.
2. Client thực hiện xác thực và giải mã bằng AES-GCM.
3. Nếu xác thực thất bại, Client từ chối tin nhắn và không cập nhật tập nonce đã xử lý.
4. Nếu xác thực thành công, Client kiểm tra nonce trong tập `_received_nonces`.
5. Nếu nonce đã tồn tại, Client trả về sự kiện `replay_rejected`, từ chối xử lý lại nội dung.
6. Nếu nonce chưa tồn tại, Client thêm nonce vào tập đã xử lý và trả về nội dung tin nhắn hợp lệ.
7. Khi số lượng nonce đạt 100.000 phần tử, Client ngắt kết nối và yêu cầu thiết lập lại phiên thay vì xóa các nonce cũ trong phiên đang hoạt động.

Việc kiểm tra và thêm nonce được thực hiện trong phạm vi khóa trạng thái nhằm bảo đảm quá trình kiểm tra và cập nhật không bị xen kẽ khi có các hoạt động xử lý đồng thời.

**Biện pháp bảo vệ đạt được:**

- Ngăn Client hiển thị lại cùng một thông điệp đã được xác thực và xử lý trong phiên hiện tại.
- Không cho phép thông điệp có dữ liệu xác thực sai làm thay đổi trạng thái nonce.
- Giới hạn bộ nhớ sử dụng cho việc lưu trữ nonce đã xử lý.
- Khi đạt giới hạn, Client ngắt kết nối thay vì xóa lịch sử nonce cũ trong phiên.

**Giới hạn:**

- Tập nonce được lưu trong bộ nhớ của Client, không phải cơ sở dữ liệu hoặc kho lưu trữ lâu dài.
- Trạng thái chống phát lại không được duy trì qua các lần khởi động lại hoặc phiên kết nối mới.
- Cơ chế này phát hiện nonce đã xử lý trong phạm vi phiên hiện tại, không thay thế cơ chế xác thực danh tính Client.
- Việc ngắt kết nối khi đạt giới hạn nonce có thể làm gián đoạn hoạt động giao tiếp.

### 6.6. Kiểm tra cấu trúc và định tuyến tại Relay Server

Relay Server thực hiện kiểm tra các thông điệp trước khi chuyển tiếp đến Client nhận.

Các nội dung kiểm tra chính gồm:

- Chỉ chấp nhận các loại thông điệp được hỗ trợ như `key_exchange` và `message`.
- Kiểm tra thông tin người gửi trong thông điệp có khớp với Client đang kết nối hay không.
- Kiểm tra định danh người nhận có hợp lệ hay không.
- Từ chối trường hợp Client gửi tin nhắn cho chính mình.
- Kiểm tra người nhận đang có kết nối để thực hiện chuyển tiếp.
- Từ chối dữ liệu JSON không hợp lệ hoặc dữ liệu không đúng cấu trúc yêu cầu.

**Biện pháp bảo vệ đạt được:**

- Hạn chế thông điệp sai định dạng hoặc sai thông tin định tuyến.
- Ngăn Client gửi thông điệp với trường ``sender`` không khớp với định danh đã đăng ký trên kết nối hiện tại.
- Hạn chế các yêu cầu gửi đến người nhận không hợp lệ hoặc không tồn tại.

**Giới hạn:**

Các kiểm tra trên chủ yếu phục vụ xác thực cấu trúc và định tuyến, không thay thế xác thực danh tính người dùng. Relay Server vẫn có thể bị khai thác để gây từ chối dịch vụ hoặc làm gián đoạn quá trình chuyển tiếp.

## VII. BẢNG GIẢM THIỂU RỦI RO (RISK MITIGATION)

Dựa trên các mối đe dọa đã phân tích, DT13 sử dụng các cơ chế mật mã và kiểm tra dữ liệu để giảm thiểu nguy cơ ảnh hưởng đến tính bí mật, toàn vẹn và sẵn sàng của hệ thống. Tuy nhiên, mỗi biện pháp đều có phạm vi bảo vệ nhất định và không thể loại bỏ hoàn toàn mọi nguy cơ.

| STT | Rủi ro | Biện pháp giảm thiểu hiện có | Giới hạn còn lại |
|---|---|---|---|
| 1 | Nội dung chat bị đọc trên đường truyền hoặc tại Relay Server | Client mã hóa nội dung bằng AES-256-GCM trước khi gửi. Relay Server chỉ chuyển tiếp bản mã và không nắm giữ khóa phiên. | Relay vẫn thấy thông tin định tuyến, thời điểm và kích thước gói tin. Thiết bị đầu cuối bị xâm nhập vẫn có thể làm lộ plaintext. |
| 2 | Khóa công khai của đối phương bị thay thế | Đối chiếu fingerprint SHA-256 qua kênh độc lập trước khi tạo khóa phiên. Nếu fingerprint không khớp, Client từ chối tiếp tục thiết lập phiên. | Biện pháp phụ thuộc vào kênh đối chiếu và việc người dùng kiểm tra đúng fingerprint. |
| 3 | Bí mật chung hoặc khóa phiên bị suy đoán từ dữ liệu trao đổi | Sử dụng ECDH P-256 để tính bí mật chung và HKDF-SHA256 để dẫn xuất khóa phiên 32 byte. Khóa riêng và khóa phiên được giữ tại Client. | Nếu khóa riêng hoặc khóa phiên bị lộ tại thiết bị đầu cuối, dữ liệu tương ứng có thể bị ảnh hưởng. |
| 4 | Bản mã hoặc thẻ xác thực bị chỉnh sửa | Client nhận sử dụng AES-256-GCM để xác thực dữ liệu và từ chối giải mã khi xác thực thất bại. | AAD bảo vệ tính toàn vẹn của `sender` và ``receiver``, nhưng chưa có cơ chế xác thực danh tính thực sự của Client gửi. |
| 5 | Client nhận khóa công khai sai định dạng | Kiểm tra dữ liệu Base64, độ dài và tính hợp lệ của điểm trên đường cong P-256 khi khôi phục khóa công khai. | Khóa đúng định dạng vẫn cần được xác minh bằng fingerprint để hạn chế nguy cơ thay thế khóa. |
| 6 | Thông điệp cũ bị gửi lại (Replay Attack) | CV17 bổ sung tập `_received_nonces` tại Client nhận. Client xác thực AES-GCM trước, sau đó từ chối nonce đã được xử lý trong phiên hiện tại. | Trạng thái nonce chỉ được lưu trong bộ nhớ phiên hiện tại, không duy trì lâu dài qua các lần kết nối. |
| 7 | Giả mạo định danh Client A hoặc Client B | Relay Server kiểm tra định danh đăng ký thuộc A/B, từ chối đăng ký trùng khi Client tương ứng đang kết nối và kiểm tra trường ``sender`` trên thông điệp. | Chưa có cơ chế xác thực danh tính người dùng bằng tài khoản, mật khẩu hoặc chứng thư số. |
| 8 | Thay đổi thông tin định tuyến hoặc chuyển hướng thông điệp | Relay Server kiểm tra người gửi, người nhận và loại thông điệp trước khi chuyển tiếp. Client kiểm tra dữ liệu nhận được theo cấu trúc quy định. | Các trường định tuyến đã được xác thực toàn vẹn bằng AAD của AES-GCM tại Client nhận. Tuy nhiên, Relay Server vẫn có thể từ chối chuyển tiếp, làm gián đoạn kết nối hoặc quan sát metadata. |
| 9 | Tấn công từ chối dịch vụ hoặc làm gián đoạn kết nối | Relay Server kiểm tra định dạng dữ liệu, giới hạn kích thước payload và xử lý lỗi kết nối. | Chưa có đầy đủ cơ chế giới hạn tốc độ, chống quá tải hoặc bảo đảm khả năng phục hồi trước các cuộc tấn công DoS. |
| 10 | Thiết bị đầu cuối bị xâm nhập | Khóa riêng và khóa phiên được xử lý tại Client; nội dung được mã hóa trước khi gửi qua Relay Server. | E2EE không bảo vệ được plaintext và khóa mật mã khi thiết bị người dùng đã bị kiểm soát. |
| 11 | Metadata bị thu thập trên đường truyền | Sử dụng TLS 1.2 trở lên để bảo vệ dữ liệu truyền tải giữa Client và Relay Server; nội dung tin nhắn tiếp tục được mã hóa đầu cuối bằng AES-256-GCM. | TLS không che giấu hoàn toàn địa chỉ IP, thời điểm, tần suất và kích thước lưu lượng. Relay Server vẫn có thể quan sát metadata sau khi kết thúc kết nối TLS. |

Các biện pháp trên cho thấy hệ thống đã triển khai nhiều lớp bảo vệ ở phía Client và Relay Server. Trong đó, ECDH, fingerprint, HKDF và AES-256-GCM tạo thành chuỗi cơ chế bảo vệ nội dung tin nhắn; CV17 bổ sung khả năng phát hiện và từ chối thông điệp trùng lặp; còn các kiểm tra tại Relay Server hỗ trợ kiểm soát dữ liệu định tuyến.

Tuy nhiên, các biện pháp này không thay thế hoàn toàn cho xác thực danh tính, bảo vệ tầng truyền tải và bảo vệ thiết bị đầu cuối. Do đó, các giới hạn còn lại cần được xem xét khi đánh giá mức độ an toàn tổng thể của DT13.


#### Trường hợp chạy ứng dụng qua mạng LAN

Nếu Client và Relay Server chạy trên hai máy khác nhau, cần tạo chứng chỉ có SAN chứa địa chỉ IP LAN của máy Server.

Ví dụ, nếu IP LAN của máy Server là `192.168.1.10`, chạy:

```bash
python scripts/generate_dev_cert.py --dns localhost --ip 127.0.0.1 --ip 192.168.1.10
```

Sau khi tạo chứng chỉ:

- Giữ `certs/server.key` trên máy chạy Relay Server.
- Cung cấp `certs/server.crt` cho các máy Client để xác minh Server.
- Trên Client, nhập địa chỉ Server là `192.168.1.10` và cổng `5000`.
- Địa chỉ IP Client sử dụng phải trùng với một SAN IP trong chứng chỉ.

Không gửi hoặc sao chép `server.key` sang máy Client.

## VIII. GIỚI HẠN BẢO MẬT (SECURITY LIMITATIONS)

Mặc dù DT13 đã triển khai các cơ chế mã hóa đầu cuối và kiểm tra dữ liệu nhằm bảo vệ nội dung trao đổi, hệ thống vẫn tồn tại một số giới hạn về xác thực, bảo vệ kết nối, chống phát lại và tính sẵn sàng. Những giới hạn này cần được nhận diện rõ để tránh đánh giá quá mức phạm vi bảo vệ của hệ thống.

### 8.1. Thiết bị đầu cuối bị kiểm soát (Endpoint Compromise)

E2EE bảo vệ nội dung tin nhắn trong quá trình truyền tải giữa hai Client, nhưng không thể bảo vệ dữ liệu khi nội dung đã ở dạng văn bản rõ tại thiết bị gửi hoặc thiết bị nhận.

Nếu thiết bị bị nhiễm mã độc, bị truy cập trái phép hoặc bị kiểm soát, đối tượng tấn công có thể:

- Đọc nội dung tin nhắn trước khi mã hóa hoặc sau khi giải mã.
- Tìm cách truy cập khóa riêng ECDH và khóa phiên trong bộ nhớ ứng dụng.
- Theo dõi hoạt động nhập và nhận tin nhắn của người dùng.
- Can thiệp vào hoạt động của ứng dụng Client.

Vì vậy, việc bảo vệ thiết bị đầu cuối, hệ điều hành và môi trường chạy ứng dụng vẫn là điều kiện quan trọng để duy trì tính bí mật của dữ liệu.

### 8.2. Chưa xác thực đầy đủ danh tính Client

Relay Server hiện kiểm tra định danh Client thuộc tập A/B và từ chối đăng ký trùng khi định danh tương ứng đang có kết nối hoạt động. Tuy nhiên, hệ thống chưa triển khai cơ chế xác thực danh tính người dùng bằng tài khoản, mật khẩu hoặc chứng thư số.

Do đó, một đối tượng có khả năng kết nối đến Relay Server vẫn có thể tìm cách đăng ký bằng định danh chưa được sử dụng. Các trường ``sender`` và ```receiver``` chỉ phục vụ định tuyến, không đủ để chứng minh danh tính thực sự của người gửi.

Đây là giới hạn quan trọng vì việc xác thực danh tính là cơ sở để xác định đúng đối tượng tham gia phiên giao tiếp.


### 8.3. Giới hạn của cơ chế bảo vệ kết nối TLS

Hệ thống đã tích hợp TLS 1.2 trở lên để bảo vệ kết nối giữa từng Client và Relay Server. Client sử dụng cơ chế xác minh chứng chỉ và hostname hoặc địa chỉ IP của Server trước khi tiếp tục trao đổi dữ liệu ứng dụng.

TLS giúp bảo vệ tính bí mật và tính toàn vẹn của dữ liệu trên từng kết nối Client–Relay, đồng thời hỗ trợ xác minh danh tính máy chủ thông qua chứng chỉ được Client tin cậy.

Tuy nhiên, TLS trong DT13 không thay thế cơ chế mã hóa đầu cuối E2EE. Relay Server là điểm kết thúc kết nối TLS nên dữ liệu ứng dụng sau khi được TLS giải mã tại Server vẫn có thể được Relay xử lý. Việc bảo vệ nội dung tin nhắn trước Relay phụ thuộc vào AES-256-GCM được thực hiện tại Client.

Một số giới hạn còn lại:

- Chứng chỉ tự ký trong môi trường phát triển cần được Client tin cậy thông qua việc cung cấp đúng chứng chỉ công khai.
- Nếu chứng chỉ hoặc khóa riêng của Server bị lộ, đối tượng tấn công có thể ảnh hưởng đến độ tin cậy của kết nối.
- TLS không che giấu hoàn toàn metadata như địa chỉ IP, thời điểm, tần suất và kích thước lưu lượng.
- TLS không ngăn Relay Server từ chối chuyển tiếp dữ liệu hoặc làm gián đoạn kết nối.
- TLS không bảo vệ plaintext và khóa phiên khi thiết bị đầu cuối bị xâm nhập.

Do đó, DT13 sử dụng TLS để bảo vệ tầng truyền tải và E2EE để bảo vệ nội dung tin nhắn trước Relay Server. Hai cơ chế có phạm vi bảo vệ khác nhau và bổ trợ cho nhau.

### 8.4. Giới hạn trong xác thực danh tính và bảo vệ thông tin định tuyến

DT13 sử dụng cơ chế Additional Authenticated Data (AAD) của AES-256-GCM để bảo vệ tính toàn vẹn của các trường định tuyến trong thông điệp. Cụ thể, Client gửi xây dựng AAD từ phiên bản giao thức, định danh người gửi `sender` và định danh người nhận ``receiver`` trước khi mã hóa. Client nhận sử dụng các trường tương ứng để xây dựng lại AAD khi giải mã.

AAD không được mã hóa và vẫn có thể được Relay Server quan sát để phục vụ định tuyến. Tuy nhiên, nếu một đối tượng thay đổi các trường `sender` hoặc ``receiver``, giá trị AAD tại Client nhận sẽ không còn khớp với giá trị được sử dụng khi mã hóa, dẫn đến xác thực AES-GCM thất bại.

Mặc dù vậy, AAD chỉ bảo vệ tính toàn vẹn của dữ liệu liên kết với bản mã, không chứng minh danh tính thực sự của người gửi. Hệ thống vẫn chưa triển khai cơ chế xác thực Client bằng tài khoản hoặc chứng thư số. Ngoài ra, Relay Server vẫn có khả năng từ chối chuyển tiếp thông điệp hoặc làm gián đoạn kết nối.

### 8.5. Giới hạn của cơ chế chống phát lại theo CV17

CV17 đã bổ sung cơ chế kiểm tra nonce trùng tại Client nhận. Cơ chế này giúp từ chối các thông điệp sử dụng lại nonce đã được xác thực và xử lý trong phiên hiện tại.

Tuy nhiên, vẫn tồn tại một số giới hạn:

- Tập nonce `_received_nonces` được lưu trong bộ nhớ của Client, không được lưu trữ lâu dài.
- Trạng thái chống phát lại không được duy trì qua các lần khởi động lại hoặc phiên kết nối mới.
- Cơ chế chống phát lại chỉ kiểm tra nonce đã xử lý trong phạm vi phiên hiện tại.
- Khi tập nonce đạt 100.000 phần tử, Client ngắt kết nối và yêu cầu kết nối lại. Điều này có thể làm gián đoạn quá trình giao tiếp.
- Cơ chế chống phát lại không thay thế việc xác thực danh tính người gửi hoặc xác thực toàn vẹn các trường định tuyến.

Do đó, CV17 cải thiện khả năng chống phát lại của hệ thống nhưng không nên được xem là giải pháp chống phát lại toàn diện cho mọi phiên và mọi tình huống hoạt động.

### 8.6. Gián đoạn kết nối và nguy cơ từ chối dịch vụ

Relay Server là thành phần trung gian cần thiết để hai Client trao đổi dữ liệu. Nếu máy chủ ngừng hoạt động, bị quá tải hoặc cố tình không chuyển tiếp thông điệp, quá trình giao tiếp giữa hai Client có thể bị gián đoạn.

Ngoài ra, đối tượng tấn công có thể gửi nhiều kết nối hoặc dữ liệu không hợp lệ nhằm tiêu tốn tài nguyên xử lý của máy chủ.

Mã hóa đầu cuối bảo vệ nội dung tin nhắn nhưng không bảo đảm khả năng chuyển tin trong mọi điều kiện mạng. Vì vậy, tính sẵn sàng của hệ thống vẫn phụ thuộc vào hoạt động của Relay Server và chất lượng kết nối.

### 8.7. Lộ siêu dữ liệu (Metadata Leakage)

Relay Server không nắm giữ khóa phiên và không thể trực tiếp giải mã nội dung tin nhắn, nhưng vẫn có thể quan sát các thông tin phục vụ quá trình chuyển tiếp, chẳng hạn:

- Định danh người gửi và người nhận.
- Loại thông điệp.
- Thời điểm gửi nhận.
- Kích thước dữ liệu truyền tải.
- Thông tin kết nối mạng của Client.

Những thông tin này có thể được sử dụng để suy luận về thời điểm, tần suất và mối quan hệ giao tiếp giữa các Client. Vì vậy, E2EE chỉ bảo vệ nội dung tin nhắn, không loại bỏ hoàn toàn nguy cơ lộ metadata.

### 8.8. Giới hạn của việc xác minh fingerprint

Cơ chế fingerprint SHA-256 giúp phát hiện việc khóa công khai bị thay thế khi người dùng thực hiện đối chiếu chính xác qua kênh độc lập.

Tuy nhiên, hiệu quả của biện pháp này phụ thuộc vào hành vi của người dùng. Nếu người dùng bỏ qua bước đối chiếu, trao đổi fingerprint qua một kênh không đáng tin cậy hoặc xác nhận sai giá trị, nguy cơ tấn công trung gian vẫn có thể xảy ra.

Ngoài ra, fingerprint chỉ xác minh sự tương ứng của khóa công khai được đối chiếu, không trực tiếp chứng minh danh tính pháp lý hoặc danh tính tài khoản của người đang sử dụng Client.

### 8.9. Tổng kết giới hạn bảo mật

Qua phân tích, có thể xác định DT13 đã xây dựng được nền tảng bảo vệ nội dung trao đổi thông qua ECDH P-256, fingerprint SHA-256, HKDF-SHA256 và AES-256-GCM. Cơ chế chống phát lại CV17 tiếp tục bổ sung khả năng phát hiện và từ chối thông điệp trùng lặp trong phiên hiện tại.

Tuy nhiên, hệ thống vẫn còn những giới hạn liên quan đến xác thực danh tính Client, bảo vệ tầng truyền tải bằng TLS, quản lý trạng thái chống phát lại qua nhiều phiên và bảo vệ thiết bị đầu cuối. Bên cạnh đó, mặc dù các trường định tuyến đã được bảo vệ tính toàn vẹn bằng AAD, hệ thống vẫn cần xem xét các biện pháp bảo vệ metadata và kiểm soát định tuyến ở những khía cạnh khác.

Những giới hạn này không làm mất đi vai trò của các cơ chế E2EE đã triển khai, nhưng cho thấy phạm vi bảo vệ của DT13 vẫn tập trung chủ yếu vào tính bí mật và tính toàn vẹn của nội dung tin nhắn trong quá trình truyền tải. Để nâng cao mức độ an toàn tổng thể, cần tiếp tục xem xét bổ sung các cơ chế xác thực danh tính, bảo vệ kết nối mạng, kiểm soát định tuyến và tăng cường khả năng duy trì trạng thái bảo mật giữa các phiên giao tiếp.