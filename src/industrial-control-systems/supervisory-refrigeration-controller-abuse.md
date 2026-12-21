# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Lạm dụng bộ điều khiển lạnh giám sát

{{#include ../banners/hacktricks-training.md}}

Để xem các điều kiện tiên quyết về an toàn quy trình OT trước khi đánh giá thực tế, hãy xem [Đánh giá OT/ICS và An toàn](README.md#assessment-priorities).

Bộ quản lý hệ thống làm lạnh điều phối các bộ điều khiển máy nén và tủ lạnh, nhưng bản thân nó không làm mát các tủ. Do đó, việc truy cập giao diện quản lý có thể cho phép kiểm soát nhiều thiết bị cấp dưới thông qua hoạt động phân phối cấu hình thông thường. Điều này khác với việc thay đổi một bộ điều nhiệt hoặc điều khiển trực tiếp máy nén.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Đăng nhập bằng mã bảo trì lấy từ ngày tháng

Trên các bộ quản lý hệ thống Danfoss bị ảnh hưởng, một phương thức đăng nhập XML thay thế chấp nhận mã được tạo từ ngày trên bộ điều khiển thay vì mật khẩu tài khoản.<sup>[[1]](#references)[[2]](#references)</sup> Trên SM800 và SC255, Synacktiv đã lần theo các thuộc tính `eds_only` và `quantum_only` qua `xml_load_file` và `check_authorize` đến `check_code_of_day`. Khuyến cáo của họ cũng cho thấy `read_date_time` trên `xml.cgi` tiết lộ ngày của bộ điều khiển mà không cần xác thực.<sup>[[1]](#references)</sup> Claroty phát hiện một đường dẫn `getauth` tương ứng trên AK-SM 800A, nhưng đã lược bỏ các thuộc tính kích hoạt; không nên cho rằng tên thuộc tính của các mẫu cũ sẽ hoạt động trên nền tảng đó.<sup>[[2]](#references)</sup>

Synacktiv mô tả truy vấn ngày không cần xác thực như sau:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Mã này không có bí mật riêng cho từng thiết bị: khôi phục thuật toán từ [phần sụn](../hardware-physical-access/firmware-analysis/) có thể tạo ra thông tin xác thực hợp lệ theo ngày cho các thiết bị có cùng triển khai bị ảnh hưởng.<sup>[[1]](#references)[[2]](#references)</sup> Trước tiên, hãy xác nhận mẫu và phiên bản phần sụn. Chỉ riêng phản hồi ngày không chứng minh rằng có cơ chế đăng nhập thay thế hoặc đã tạo được phiên.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Cấu hình hàng loạt và lạm dụng bộ gia nhiệt xả đá

Sau khi có quyền truy cập quản trị, hãy xác định các bộ điều khiển tủ trưng bày được ánh xạ với bộ quản lý hệ thống và liệu chức năng phân phối cấu hình của nó có thể cập nhật đồng thời các bộ điều khiển đó hay không. Thay đổi điểm đặt của tủ thường chỉ làm tủ ấm lên đến gần nhiệt độ phòng. Để làm tủ nóng hơn nhiệt độ môi trường, bộ phận điều khiển liên quan là bộ gia nhiệt xả đá bằng điện của bộ điều khiển tủ: chế độ xả đá ngừng làm lạnh và chạy bộ gia nhiệt đó cho đến khi cảm biến hoặc bộ hẹn giờ kết thúc chu kỳ. Thay đổi phương pháp xả đá, lịch trình, nhiệt độ kết thúc và giới hạn thời gian có thể khiến bộ gia nhiệt hoạt động liên tục. Bộ quản lý có thể phân phối những thay đổi đó trên nhiều tủ trưng bày và chặn các cảnh báo liên quan, biến một vụ xâm phạm hệ thống giám sát thành thay đổi quy trình trên toàn cửa hàng.<sup>[[3]](#references)</sup>

Đây là mối nguy đối với quy trình vật lý, không phải bằng chứng khái niệm an toàn để thử nghiệm trên hệ thống đang vận hành. Nếu có, bộ ngắt nhiệt có thể hạn chế hoạt động của bộ gia nhiệt, nhưng việc chạy liên tục vẫn có thể làm quá nhiệt một mối nối điện yếu từ trước. Chỉ xác thực cấu hình và tác động trong phòng thí nghiệm được phê duyệt hoặc theo kế hoạch an toàn quy trình của đơn vị vận hành.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Synacktiv - Vượt qua xác thực trên System-Managers SM800 và SC255 của Danfoss](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Đóng băng bộ điều khiển, rã đông thực phẩm](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Không cần đến một quốc gia mới có thể làm ấm tủ lạnh](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
