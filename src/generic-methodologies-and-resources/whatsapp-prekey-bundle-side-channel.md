# <span class="translation-source-anchor" id="whatsapp-prekey-bundle-depletion-and-refill-side-channel"></span>Cạn kiệt và bổ sung gói Prekey trên WhatsApp qua kênh kề

{{#include ../banners/hacktricks-training.md}}

WhatsApp lưu trữ khóa danh tính, prekey được ký và một lượng dự trữ prekey dùng một lần cho mỗi thiết bị. Việc truy xuất gói của một thiết bị sẽ tiêu thụ một prekey dùng một lần do máy chủ lưu giữ, ngay cả khi bên yêu cầu không gửi tin nhắn nào. Điều này tạo cho kẻ tấn công có tài khoản WhatsApp và số điện thoại mục tiêu một phép thăm dò **phía máy chủ** , khác với [thời điểm nhận biên nhận gửi từ máy khách](side-channel-attacks-on-messaging-protocols.md). Việc thiếu prekey dùng một lần cũng làm suy yếu tính bí mật chuyển tiếp đối với các tin nhắn *đầu tiên* của một phiên mới được thiết lập; bản thân điều đó không làm lộ văn bản thuần.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="inspect-a-targets-device-bundles"></span>Kiểm tra các gói thiết bị của mục tiêu

[Công cụ Prekey Pogo](https://github.com/sbaresearch/prekey-pogo) ghép nối như một phiên đồng hành WhatsApp và hỗ trợ truy vấn thiết bị, prekey theo cách **thủ công** . Ghép nối công cụ với tài khoản thử nghiệm, sau đó dùng các lệnh tương tác `target`, `devices`, `prekey` (thiết bị chính) và `combine` (tất cả thiết bị). Công cụ được phát hành cố ý không có chức năng làm cạn kiệt tự động và gây nghẽn máy chủ.<sup>[[1]](#references)[[3]](#references)</sup>

```bash
git clone https://github.com/sbaresearch/prekey-pogo
cd prekey-pogo
./setup.sh
go run .
```

Với mỗi phản hồi, hãy ghi lại JID thiết bị, dấu thời gian gói `t`, ID prekey được ký `skey.id`, và liệu `key.id` dùng một lần có xuất hiện hay không. ID thiết bị `0` là điện thoại; các ID khác 0 là thiết bị đồng hành. Trong các bản triển khai được thử nghiệm trong bài báo, ID prekey được ký ban đầu cũng giúp phân biệt một số ứng dụng: Android bắt đầu ở `0`, iOS và macOS dùng giá trị ngẫu nhiên, còn WhatsApp Web và WhatsApp Desktop trên Windows bắt đầu ở `1`. Hãy xem đây là dấu vân tay của bản triển khai, không phải quy tắc giao thức bất biến.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="turn-refills-into-an-online-status-oracle"></span>Biến việc bổ sung thành công cụ dò trạng thái trực tuyến

Trước tiên, hãy hiệu chỉnh trên một thiết bị bạn kiểm soát: liên tục yêu cầu gói của thiết bị đó cho đến khi máy chủ ngừng trả về `key` dùng một lần, đồng thời ghi lại dấu thời gian và ID khóa cuối cùng. Với thiết bị mục tiêu, hãy lặp lại việc làm cạn kiệt rồi truy vấn lại sau một khoảng thời gian được kiểm soát: khóa dùng một lần mới và dấu thời gian gói tăng lên cho thấy thiết bị đã tải lên một đợt khóa mới. Trong các thử nghiệm WhatsApp được báo cáo, máy chủ yêu cầu bổ sung khi còn dưới 11 khóa và các ứng dụng khách tải lên 812 khóa mới. Thực hiện quy trình riêng cho từng JID thiết bị để phân biệt điện thoại với các thiết bị đồng hành. Việc bổ sung bị trì hoãn chỉ **gợi ý** rằng thiết bị đang ngoại tuyến: lịch chạy nền, mất kết nối mạng và độ trễ bổ sung riêng của từng ứng dụng khách đều có thể tạo ra cùng một quan sát. Không giống như RTT của biên nhận, phép thăm dò này không cần ciphertext được gửi đến nơi nhận hay xác nhận từ phía nạn nhân.<sup>[[1]](#references)[[2]](#references)</sup>

Mỗi truy vấn tiêu thụ một khóa dùng một lần, vì vậy để duy trì công cụ dò cần có ứng dụng khách tùy chỉnh có khả năng truy xuất prekey lặp đi lặp lại; công cụ công khai chỉ minh họa các truy vấn thủ công. Việc giữ lượng dự trữ ở mức cạn có thể khiến những người dùng khác thiết lập phiên mới mà không có prekey dùng một lần. Điều đó làm giảm tính bí mật chuyển tiếp của các tin nhắn đầu tiên cho đến bước ratchet mới, nhưng để khai thác ciphertext đã ghi lại còn cần truy cập ciphertext E2EE và sau đó xâm phạm các khóa riêng tư dài hạn và trung hạn có liên quan. Các phiên đã được thiết lập không tự động bị hạ cấp.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Prekey Pogo: Khảo sát các vấn đề bảo mật và quyền riêng tư trong cơ chế bắt tay của WhatsApp](https://www.usenix.org/system/files/woot25-gegenhuber.pdf)
- [2] [Giao thức thỏa thuận khóa X3DH](https://signal.org/docs/specifications/x3dh/)
- [3] [Các cấu phần Prekey Pogo](https://github.com/sbaresearch/prekey-pogo)
{{#include ../banners/hacktricks-training.md}}
