# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Liên lạc và chia sẻ bảo vệ quyền riêng tư

{{#include ../banners/hacktricks-training.md}}

Mã hóa đầu cuối bảo vệ nội dung. Tuy nhiên, nó không tự động che giấu tài khoản, số điện thoại, mạng lưới liên hệ, địa chỉ IP, token thông báo đẩy, bản xem trước thông báo, thời điểm, siêu dữ liệu tệp hay hành vi của người nhận. Hãy chọn công cụ dựa trên siêu dữ liệu mà công cụ loại bỏ và các bên quan sát mà công cụ tạo ra.

Để tìm hiểu về rò rỉ siêu dữ liệu đặc thù của ứng dụng nhắn tin, [thời điểm gửi biên nhận đã nhận](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) cho thấy hoạt động của ứng dụng khách và cách suy luận vị trí trên WhatsApp, Signal và Threema, trong khi [làm cạn gói prekey của WhatsApp](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) là một kênh báo hiệu riêng ở phía máy chủ để biết khi nào gói được nạp lại, không cần tin nhắn đã gửi đến người nhận.

## <span class="translation-source-anchor" id="compare-communication-models"></span>So sánh các mô hình liên lạc

| Tool/model | Đặc tính hữu ích | Các bên quan sát và giới hạn còn lại |
|---|---|---|
| Tín hiệu | Mã hóa đầu cuối trưởng thành; có thể dùng tên người dùng để bắt đầu liên hệ mà không cần chia sẻ số điện thoại; tính năng người gửi kín giúp giảm siêu dữ liệu mà dịch vụ thu thập | Cần số điện thoại để đăng ký; dịch vụ, nhà cung cấp thông báo đẩy, danh bạ và thiết bị đầu cuối vẫn thu thập được một số thông tin |
| SimpleX | Không có mã định danh người dùng toàn cục; hàng đợi riêng cho từng liên hệ; tùy chọn truyền tải qua Tor | Thời điểm/vận chuyển qua máy chủ chuyển tiếp, dịch vụ thông báo đẩy, lời mời và thiết bị đầu cuối; hệ sinh thái mới hơn/nhỏ hơn |
| Briar | Đồng bộ trực tiếp; dùng Tor khi trực tuyến; Bluetooth/Wi-Fi khi ngoại tuyến; không có kho lưu trữ tin nhắn tập trung | Danh bạ và thiết bị đầu cuối; bên quan sát vô tuyến cục bộ; tập trung vào Android; cả hai bên phải sẵn sàng hoặc dùng Mailbox |
| OnionShare | Chia sẻ tệp/nhận tệp/trò chuyện/trang web trực tiếp qua dịch vụ onion tạm thời; không cần nhà cung cấp dịch vụ lưu trữ | Máy tính của người gửi đóng vai trò máy chủ; người có liên kết có thể truy cập; thời điểm và thiết bị đầu cuối vẫn bị lộ |
| tệp đã mã hóa `age` | Mã hóa bằng khóa của người nhận đơn giản, độc lập với phương thức truyền tải | Phương thức truyền tải tiết lộ người gửi/người nhận/thời điểm/kích thước; tên tệp/siêu dữ liệu kho lưu trữ và thiết bị đầu cuối vẫn bị lộ |
| Email thông thường + TLS | Mã hóa kênh giữa các máy chủ | Cả hai nhà cung cấp email thường có thể đọc nội dung và lưu giữ siêu dữ liệu định tuyến/tài khoản |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: liên hệ riêng tư mà không tiết lộ số điện thoại

Tên người dùng Signal có thể bắt đầu cuộc trò chuyện mà không tiết lộ số điện thoại của người dùng cho liên hệ mới, nhưng vẫn cần có số điện thoại để đăng ký.<sup>[[1]](#references)</sup> Sealed sender là biện pháp bảo vệ siêu dữ liệu bổ sung, không phải khả năng chống mọi hình thức tương quan IP/thời gian.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Quy trình

1. Cài Signal từ cửa hàng ứng dụng/dự án chính thức và cập nhật hệ điều hành trước.
2. Đăng ký bằng số điện thoại mà bạn có quyền sử dụng hợp pháp. Không dùng dịch vụ kích hoạt SMS cho thuê, số điện thoại của người khác hoặc tài khoản nhà cung cấp có được bằng danh tính giả.
3. Trong **Cài đặt → Quyền riêng tư → Số điện thoại**, hãy chọn ai có thể xem số điện thoại và ai có thể tìm thấy tài khoản bằng số điện thoại, tùy theo mô hình đe dọa.
4. Tạo tên người dùng để người khác có thể tìm bạn khi muốn liên hệ lần đầu. Chia sẻ chính xác liên kết/mã QR qua một kênh đã xác thực; tên người dùng có thể thay đổi và không phải là tên hồ sơ.
5. Tắt tải danh bạ lên/cấp quyền truy cập danh bạ nếu sự tiện lợi không đáng với rủi ro liên kết danh tính; thêm liên hệ thủ công nếu nền tảng hỗ trợ.
6. Mở thông tin chi tiết của liên hệ và so sánh mã an toàn/mã QR qua kênh thứ hai hoặc gặp trực tiếp trước khi gửi nội dung nhạy cảm.
7. Kiểm tra các thiết bị đã liên kết, khóa đăng ký/mã PIN, bản xem trước thông báo, bảo mật màn hình, chuyển tiếp cuộc gọi, cài đặt mặc định của tin nhắn tự biến mất và cách hoạt động của bản sao lưu.
8. Gửi một tin nhắn và thực hiện cuộc gọi thử không chứa thông tin nhạy cảm. Kiểm tra dấu vết trên màn hình khóa, máy tính để bàn, thiết bị đeo và thông báo trên đám mây ở cả hai phía.
9. Hãy xem việc mã an toàn thay đổi hoặc xuất hiện thiết bị liên kết bất ngờ là sự kiện cần điều tra, chứ không phải cảnh báo có thể tự động bỏ qua.

Không dùng chung ảnh hồ sơ, tiểu sử, tư cách thành viên nhóm hoặc lịch trình mang tính bí danh với một ngữ cảnh Signal có thể nhận diện bạn.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: kết nối riêng theo từng liên hệ, không có định danh toàn cục

SimpleX định tuyến tin nhắn qua các hàng đợi một chiều và không cấp định danh người dùng trên toàn mạng. Tuy nhiên, chính sách của dịch vụ vẫn mô tả các phiên truyền tải, dữ liệu tạm thời trên máy chủ, các đánh đổi về thông báo đẩy và trách nhiệm bảo mật ở thiết bị đầu cuối.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Quy trình

1. Tải ứng dụng được duy trì từ dự án/cửa hàng chính thức và xác minh nhà phát hành. Dùng hồ sơ hệ điều hành/ứng dụng riêng nếu cần tránh trộn lẫn các danh tính.
2. Tạo hồ sơ **cục bộ** với tên hiển thị và hình ảnh phù hợp với ngữ cảnh. Xóa ứng dụng mà không có bản sao lưu có thể khiến bạn mất hồ sơ và các kết nối.
3. Khi khởi chạy lần đầu, hãy cân nhắc kỹ chế độ thông báo. Thông báo đẩy tức thời trên thiết bị di động có thể làm lộ thêm siêu dữ liệu cho hạ tầng của Apple/Google.
4. Tạo liên kết mời dùng một lần cho một liên hệ. Chuyển liên kết qua một kênh đã xác thực; bất kỳ ai có được lời mời còn hiệu lực đều có thể thử sử dụng.
5. Sau khi kết nối, mở thông tin chi tiết của liên hệ và so sánh mã bảo mật khi gặp trực tiếp hoặc qua một kênh độc lập đã xác minh.<sup>[[4]](#references)</sup>
6. Nếu được hỗ trợ, hãy dùng hồ sơ ẩn danh riêng cho từng nhóm thay vì dùng lại cùng một hồ sơ ở các nhóm không liên quan.
7. Cấu hình phương thức truyền tải Tor mà ứng dụng hỗ trợ nếu bạn không muốn mạng cục bộ/máy chủ nhìn thấy IP trực tiếp. Xác nhận kết nối sau khi thay đổi; không ép dùng proxy hệ thống không được hỗ trợ.
8. Xem xét biên nhận gửi, bản xem trước liên kết, cuộc gọi, nội dung tự động tải xuống và việc xuất/sao lưu cơ sở dữ liệu. Mỗi mục đều làm thay đổi siêu dữ liệu hoặc mức độ lộ diện của thiết bị đầu cuối.
9. Thử khôi phục trên một thiết bị dự phòng được cách ly, không chạy các bản sao trạng thái hồ sơ đang hoạt động; dự án cảnh báo rằng các bản sao chạy đồng thời có thể làm gián đoạn hội thoại.

Không có mã định danh toàn cục không ngăn được người liên hệ nhận diện người dùng thông qua nội dung, việc tái sử dụng hồ sơ, cách gửi lời mời, thời điểm hoặc mạng lưới quan hệ xã hội.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: nhắn tin trực tiếp, chống chịu gián đoạn

Briar đồng bộ trực tiếp giữa các thiết bị, qua Tor khi có kết nối Internet và qua Bluetooth/Wi-Fi khi mạng cục bộ bị gián đoạn. Mô hình mối đe dọa chính thức chỉ giả định có hoạt động giám sát đối kháng hạn chế đối với sóng vô tuyến tầm ngắn, vì vậy kết nối không dây cục bộ không phải là vô hình.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Quy trình

1. Cài đặt từ kênh phân phối Briar chính thức và xác minh nguồn gói cài đặt. Sử dụng thiết bị Android được hỗ trợ, có các bản cập nhật bảo mật mới nhất.
2. Tạo tài khoản cục bộ với biệt danh riêng, phù hợp với bối cảnh sử dụng và mật khẩu mạnh. Không có cách đặt lại mật khẩu; hãy kiểm tra xem bạn có thể khôi phục bí mật dùng để mở khóa hay không.
3. Khi có thể, hãy thêm liên hệ trực tiếp bằng cách quét mã QR của nhau. Cách này xác thực liên hệ và tránh gửi liên kết qua một kênh có thể bị liên kết với danh tính.
4. Trong phần cài đặt kết nối, chỉ bật những phương thức cần thiết: Tor/Internet, Wi-Fi và/hoặc Bluetooth. Tắt các bộ thu phát không dây cục bộ khi không cần.
5. Để gửi tin không đồng bộ, hãy cân nhắc dùng Briar Mailbox trên một thiết bị chuyên dụng luôn được cấp nguồn; kiểm kê và bảo vệ thiết bị đó về mặt vật lý như một máy chủ tin nhắn.
6. Gửi một tin nhắn thử không nhạy cảm khi có Internet, sau đó thử phương án khi mất kết nối đã lên kế hoạch, với Internet bị tắt tại địa điểm được chủ sở hữu cho phép.
7. Kiểm tra bản sao lưu Android, phần xem trước thông báo, ảnh chụp màn hình và nội dung đã xuất. Bộ nhớ cục bộ được mã hóa sẽ bị lộ khi thiết bị đầu cuối được mở khóa hoặc xâm nhập.
8. Xóa các liên hệ/thiết bị đã mất và ngừng sử dụng toàn bộ bối cảnh nếu thiết bị bị mất quyền kiểm soát vật lý hoặc mật khẩu tài khoản bị xâm phạm.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: truyền tệp trực tiếp, tạm thời

OnionShare chạy một dịch vụ onion trên máy tính của người gửi/người nhận; tệp không được tải lên nhà cung cấp dịch vụ lưu trữ, và lưu lượng được mã hóa đầu cuối bên trong Tor.<sup>[[6]](#references)</sup> Toàn bộ URL onion là một thông tin cấp quyền truy cập cho người nắm giữ và phải được bảo vệ.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Quy trình chia sẻ tệp bằng giao diện đồ họa

1. Cài OnionShare từ bản phân phối chính thức có chữ ký và cài Tor Browser ở phía người nhận.
2. Đặt **bản sao đã loại bỏ dữ liệu nhạy cảm** của các tệp vào một thư mục trung gian riêng. Đừng trỏ OnionShare đến thư mục cá nhân của bạn.
3. Mở **Chia sẻ tệp**, chỉ thêm các tệp đã đưa vào thư mục trung gian, giữ bật tính năng bảo vệ bằng khóa riêng/quyền truy cập, và bật **Dừng chia sẻ sau khi tệp đã được gửi** nếu chỉ gửi cho một người nhận.
4. Bắt đầu chia sẻ và gửi toàn bộ URL onion qua một kênh E2EE đã được xác thực từ trước. Đừng dán URL vào email, hệ thống theo dõi vấn đề hoặc phòng trò chuyện công khai.
5. Người nhận mở URL trong Tor Browser, xác minh tên/kích thước tệp với người gửi rồi tải xuống.
6. Để xác minh tính toàn vẹn khi bản thân tệp là ranh giới bảo mật, hai bên đối chiếu mã băm SHA-256 đã thống nhất trước hoặc được gửi qua một kênh riêng.
7. Xác nhận OnionShare đã dừng sau khi tải xuống; nếu chưa, hãy dừng thủ công rồi đóng ứng dụng.
8. Xóa bản sao đã đưa vào vùng tạm theo chính sách lưu giữ và kiểm tra lịch sử/cài đặt nhật ký của OnionShare để phát hiện việc vô tình tiết lộ tên tệp.

### <span class="translation-source-anchor" id="cli-workflow"></span>Quy trình CLI

CLI chính thức nhận tệp dưới dạng đối số vị trí và dừng sau khi hoàn tất một lượt chia sẻ duy nhất theo mặc định. Trên máy chủ đã cài CLI/Tor chính thức:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Gửi URL đầy đủ thu được một cách an toàn. Không thêm `--public`, `--no-autostop-sharing`, ghi nhật ký tên tệp ở chế độ chi tiết hoặc tính năng lưu giữ, trừ khi mô hình đe dọa yêu cầu rõ ràng mức độ lộ thông tin phát sinh.<sup>[[7]](#references)</sup>

Hãy xem các tài liệu nhận được là nguy hiểm. Mở chúng trong máy ảo dùng một lần hoặc trình kết xuất kiểu Dangerzone, thay vì trên máy chủ gắn với danh tính của bạn.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Mã hóa riêng tệp bằng `age`

Mã hóa độc lập với phương thức truyền tải rất hữu ích khi nhà cung cấp dịch vụ lưu trữ/email có thể xem được đối tượng. Cách này không che giấu người gửi, người nhận, kích thước, thời điểm hoặc tên tệp, trừ khi xử lý riêng các thông tin đó.

### <span class="translation-source-anchor" id="recipient-setup"></span>Thiết lập người nhận

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Xác thực chuỗi định danh công khai của người nhận qua một kênh thứ hai. Sau đó, người gửi chạy:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Người nhận giải mã vào một đường dẫn mới:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

CLI chính thức cảnh báo rằng `-o` sẽ ghi đè tệp đầu ra hiện có, vì vậy hãy dùng thư mục mới và xác minh mã băm/nội dung trước khi di chuyển tệp.<sup>[[8]](#references)</sup> Tuyệt đối không gửi tệp định danh cùng với bản mã.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Quy trình xử lý tệp có thể tái lập để loại bỏ dữ liệu nhạy cảm

Việc loại bỏ siêu dữ liệu tùy thuộc vào định dạng. Hãy giữ lại bản gốc đã mã hóa nếu tính xác thực, điều tra pháp chứng hoặc chuỗi quản lý chứng cứ là quan trọng; chỉ thao tác trên bản sao.

### <span class="translation-source-anchor" id="jpeg-example"></span>Ví dụ JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Cách này làm theo hướng dẫn an toàn hơn của ExifTool dành cho JPEG: xóa bỏ mọi thẻ một cách mù quáng cũng có thể xóa cả thông tin màu sắc.<sup>[[9]](#references)</sup> Sau đó, kiểm tra trực quan từng điểm ảnh để tìm khuôn mặt, hình phản chiếu, màn hình, địa danh và các kiểu hư hại/nhiễu đặc trưng.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Quy trình xử lý Office/PDF

1. Giữ bản gốc có thể chỉnh sửa ở trạng thái mã hóa và tách biệt khỏi môi trường xuất bản.
2. Xóa bình luận, thay đổi được theo dõi, trang chiếu/trang tính ẩn, tệp nhúng, mẫu cá nhân và thuộc tính tài liệu trong ứng dụng soạn thảo.
3. Xuất một PDF mới từ hồ sơ sạch chuyên dụng; đừng “in” ra máy in đám mây.
4. Kiểm tra bằng cả công cụ nhận biết định dạng lẫn trình kết xuất hình ảnh dùng một lần:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Tìm tên, đường dẫn, địa chỉ email và nội dung sửa đổi trong đầu ra đã kết xuất. Chuyển thành ảnh raster có thể loại bỏ cấu trúc chủ động, nhưng làm giảm khả năng tiếp cận/tìm kiếm và không loại bỏ nội dung hiển thị hoặc văn phong.
6. Tạo mã băm cho hiện vật cuối cùng và chỉ chuyển **duy nhất** bản sao đó qua khoang xuất bản.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: ủy quyền ẩn danh dành cho nhà thiết kế dịch vụ

Privacy Pass tách biệt việc **cấp** token khỏi việc **đổi** token. Một dịch vụ có thể biết rằng máy khách sở hữu token được nhà phát hành phê duyệt mà không biết lần tương tác cấp token cụ thể của máy khách. Việc tái sử dụng token, siêu dữ liệu đặc trưng, thời điểm hoặc thông đồng có thể khiến các hoạt động có thể liên kết với nhau trở lại.<sup>[[10]](#references)</sup>

Mẫu triển khai an toàn:

1. Xác định mệnh đề mà token chứng minh (ví dụ: đủ điều kiện giới hạn tốc độ), thay vì một danh tính toàn cục bị ẩn.
2. Sử dụng kiến trúc và giao thức cấp phát đã được chuẩn hóa; không tự triển khai mật mã chữ ký mù từ đầu.
3. Tách biệt việc quản trị bên phát hành/bên chứng thực và bên gốc khi thuộc tính mong muốn đòi hỏi điều đó.
4. Giảm thiểu siêu dữ liệu công khai/riêng tư của token và bảo đảm các tập ẩn danh đủ lớn.
5. Nếu được hỗ trợ, hãy cấp token theo lô trước khi sử dụng để thời điểm cấp không dễ dàng khớp với thời điểm đổi token.
6. Chỉ đổi mỗi token một lần, xác thực thử thách gắn với bên gốc và xóa trạng thái token đã hết hạn.
7. Đảm bảo cookie, ghi nhật ký IP và tài khoản ứng dụng không âm thầm làm mất tính riêng tư của token.
8. Kiểm tra xem nhật ký của bên phát hành và bên gốc có thể liên kết một sự kiện cấp và đổi token được kiểm soát thông qua thời gian, siêu dữ liệu hoặc lỗi duy nhất hay không.

Privacy Pass là một tính năng của ứng dụng, không phải thứ người dùng có thể tự thêm vào một tài khoản bất kỳ.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Danh sách kiểm tra xác minh liên lạc

- [ ] Danh tính liên hệ/lời mời/khóa đã được xác thực độc lập.
- [ ] Đã hiểu rõ nguy cơ lộ số điện thoại, tên người dùng, hồ sơ, nhóm và danh bạ được tải lên.
- [ ] Đã liệt kê các bên quan sát trực tiếp IP, máy chủ chuyển tiếp, Tor, nhà cung cấp thông báo đẩy và sóng vô tuyến cục bộ.
- [ ] Đã kiểm tra bản xem trước thông báo, thiết bị đeo, máy tính để bàn được liên kết và bản sao lưu.
- [ ] Tệp đã được làm sạch, mã hóa nếu cần và mở trong môi trường tạm thời.
- [ ] Có thể khôi phục mà không liên kết các danh tính không liên quan.
- [ ] Nhật ký, lịch sử và dịch vụ chia sẻ tạm thời có quy tắc tắt/xóa lưu trữ.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Signal — Quyền riêng tư số điện thoại và tên người dùng](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Người gửi được niêm phong](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Chính sách quyền riêng tư và điều kiện sử dụng](https://simplex.chat/privacy/) và [Thiết kế giao thức](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Hướng dẫn về quyền riêng tư và bảo mật](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Cách hoạt động](https://briarproject.org/how-it-works/) và [Bắt đầu nhanh](https://briarproject.org/quick-start/)
- [6] [OnionShare — Thiết kế bảo mật](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Sử dụng nâng cao và CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — CLI chính thức và cách sử dụng](https://github.com/FiloSottile/age)
- [9] [FAQ về ExifTool — Xóa siêu dữ liệu an toàn](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Kiến trúc Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — Xác thực HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), và [RFC 9578 — Các giao thức cấp phát](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
