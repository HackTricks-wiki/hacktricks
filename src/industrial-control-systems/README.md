# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Tấn công hệ thống điều khiển công nghiệp

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Giới thiệu về phần này

Phần này giới thiệu các thành phần, kiến trúc, giao thức và phương pháp đánh giá bảo mật của hệ thống điều khiển công nghiệp (ICS). ICS thuộc lĩnh vực công nghệ vận hành (OT) rộng hơn: các hệ thống và thiết bị lập trình được dùng để giám sát hoặc tạo ra những thay đổi trong quy trình vật lý. Các ví dụ phổ biến gồm hệ thống điều khiển giám sát và thu thập dữ liệu (SCADA), hệ thống điều khiển phân tán (DCS) và bộ điều khiển logic khả trình (PLC).<sup>[[1]](#references)</sup>

Công tác bảo mật trong những môi trường này phải tính đến các yêu cầu khác với CNTT truyền thống, bao gồm an toàn quy trình, độ tin cậy, tính sẵn sàng, hoạt động có tính xác định và vòng đời thiết bị. Một biện pháp kiểm soát bảo mật hợp lệ về mặt kỹ thuật vẫn có thể không phù hợp nếu làm gián đoạn quy trình vật lý; vì vậy, việc kiểm thử và khắc phục cần được phối hợp với chủ sở hữu hệ thống và nhân viên vận hành.<sup>[[1]](#references)</sup>

Sự xâm nhập hoặc gián đoạn ngoài ý muốn có thể làm ngừng sản xuất, gây hư hỏng thiết bị, phát tán vật liệu nguy hiểm, gây hại cho môi trường, hoặc dẫn đến thương tích và tử vong. Khả năng gây tác động vật lý này là lý do cần hiểu quy trình được kiểm soát và các giới hạn vận hành an toàn của quy trình trước khi tiến hành kiểm thử chủ động.<sup>[[1]](#references)</sup>

Nhiều hệ thống OT vẫn sử dụng hệ điều hành, ứng dụng và giao thức cũ vì thiết bị có tuổi thọ sử dụng dài, còn việc thay đổi đòi hỏi kiểm thử vận hành và an toàn. Một số giao thức được thiết kế mà không có cơ chế xác thực hoặc mã hóa hiện đại; việc vá lỗi cũng có thể bị hạn chế bởi hỗ trợ của nhà cung cấp hoặc lịch bảo trì. Khi không thể nâng cấp trực tiếp, hãy bù đắp bằng phân đoạn mạng, kiểm soát truy cập và giám sát.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Ưu tiên đánh giá

Hãy bắt đầu bằng việc tìm hiểu quy trình được kiểm soát, ranh giới hệ thống, cấu trúc liên kết mạng, tài sản, luồng dữ liệu, quan hệ tin cậy và các kết nối bên ngoài. Các loại thiết bị tương tự có thể đảm nhiệm những chức năng khác nhau ở mỗi cơ sở, vì vậy đừng cho rằng kiến trúc hoặc mô hình tác động của một hệ thống có thể áp dụng cho hệ thống khác.<sup>[[1]](#references)</sup>

Nếu có thể, hãy ưu tiên phát hiện thụ động và sử dụng tài liệu kỹ thuật hiện có. Mọi hoạt động quét chủ động hoặc khai thác lỗ hổng cần tuân theo kế hoạch kiểm thử đã được phê duyệt, trong đó xác định các ràng buộc về an toàn, thời gian bảo trì, quy trình khôi phục và điều kiện dừng. Các phát hiện cần được đánh giá cả về tác động an ninh mạng lẫn những ảnh hưởng tiềm tàng đến quy trình vật lý.<sup>[[1]](#references)</sup>

Cùng kiến thức về kiến trúc này cũng hỗ trợ các hoạt động phòng thủ như kiểm kê tài sản, phân đoạn mạng, giám sát, ứng phó sự cố và quản lý lỗ hổng dựa trên rủi ro.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Lạm dụng bộ điều khiển lạnh giám sát

Bộ quản lý hệ thống làm lạnh điều phối các bộ điều khiển máy nén và tủ lạnh, nhưng bản thân nó không làm mát các tủ. Do đó, việc truy cập giao diện quản lý có thể cho phép kiểm soát nhiều thiết bị cấp dưới thông qua hoạt động phân phối cấu hình thông thường. Điều này khác với việc thay đổi một bộ điều nhiệt hoặc trực tiếp điều khiển máy nén.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Đăng nhập bằng mã bảo trì lấy từ ngày tháng

Trên các bộ quản lý hệ thống Danfoss bị ảnh hưởng, một phương thức đăng nhập XML thay thế chấp nhận mã được tạo từ ngày của bộ điều khiển thay vì mật khẩu tài khoản.<sup>[[2]](#references)[[3]](#references)</sup> Trên SM800 và SC255, Synacktiv đã lần theo các thuộc tính `eds_only` và `quantum_only` qua `xml_load_file` và `check_authorize` đến `check_code_of_day`. Thông báo tư vấn cũng cho thấy `read_date_time` trên `xml.cgi` tiết lộ ngày của bộ điều khiển mà không cần xác thực.<sup>[[2]](#references)</sup> Claroty tìm thấy một đường dẫn `getauth` tương ứng trên AK-SM 800A, nhưng đã lược bỏ các thuộc tính kích hoạt; không nên cho rằng tên thuộc tính của các mẫu cũ sẽ hoạt động trên nền tảng đó.<sup>[[3]](#references)</sup>

Synacktiv mô tả truy vấn ngày không cần xác thực như sau:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Mã này không có bí mật riêng cho từng thiết bị: khôi phục thuật toán từ [firmware](../hardware-physical-access/firmware-analysis/) có thể tạo ra thông tin xác thực hợp lệ theo ngày cho các thiết bị dùng cùng cách triển khai bị ảnh hưởng này.<sup>[[2]](#references)[[3]](#references)</sup> Trước tiên hãy xác nhận mẫu và phiên bản firmware. Chỉ riêng phản hồi ngày không chứng minh rằng có cơ chế đăng nhập thay thế hoặc đã tạo được phiên.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Cấu hình hàng loạt và lạm dụng bộ gia nhiệt xả đá

Sau khi có quyền truy cập quản trị, hãy xác định các bộ điều khiển tủ trưng bày được ánh xạ với bộ quản lý hệ thống và liệu chức năng phân phối cấu hình của nó có thể cập nhật đồng thời các bộ điều khiển đó hay không. Thay đổi điểm đặt của tủ thường chỉ làm tủ ấm lên đến gần nhiệt độ phòng. Để làm tủ nóng hơn nhiệt độ môi trường, bộ phận điều khiển liên quan là bộ gia nhiệt xả đá bằng điện của bộ điều khiển tủ: chế độ xả đá ngừng làm lạnh và chạy bộ gia nhiệt đó cho đến khi cảm biến hoặc bộ hẹn giờ kết thúc chu kỳ. Thay đổi phương pháp xả đá, lịch trình, nhiệt độ kết thúc và giới hạn thời gian có thể khiến bộ gia nhiệt hoạt động liên tục. Bộ quản lý có thể phân phối những thay đổi đó đến nhiều tủ và tắt các cảnh báo liên quan, biến một lần xâm phạm hệ thống giám sát thành thay đổi quy trình trên toàn cửa hàng.<sup>[[4]](#references)</sup>

Đây là mối nguy đối với quy trình vật lý, không phải bằng chứng khái niệm an toàn để thử nghiệm trên hệ thống đang vận hành. Nếu có, bộ ngắt nhiệt có thể hạn chế hoạt động của bộ gia nhiệt, nhưng việc chạy liên tục vẫn có thể làm quá nhiệt một mối nối điện yếu từ trước. Chỉ xác thực cấu hình và tác động trong phòng thí nghiệm được phê duyệt hoặc theo kế hoạch an toàn quy trình của đơn vị vận hành.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Các điểm truy cập giao thức

Các chương kiểm thử theo từng giao thức nằm trong mục Dịch vụ mạng; hãy chọn giao thức quan sát được trên mục tiêu thay vì coi phần tổng quan đánh giá OT này là phần thay thế cho các bước kiểm tra dịch vụ tương ứng:

- [Giả mạo khám phá DDS/RTPS và dịch vụ](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) bao quát các ranh giới tin cậy của bên tham gia, chủ đề và cổng dịch vụ trong lĩnh vực robot và các hệ thống thời gian thực khác.
- [Modbus (các biến thể TCP và nối tiếp)](../network-services-pentesting/pentesting-modbus.md) đề cập đến mã chức năng và quyền truy cập thanh ghi.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) đề cập đến dịch vụ MMS và lưu lượng GOOSE/SV liên quan.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) đề cập đến liệt kê dịch vụ và các điểm điều khiển.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) đề cập đến mã chức năng và ngữ nghĩa điều khiển.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) đề cập đến nhận dạng thiết bị và liệt kê CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) đề cập đến DCP, RT và CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) đề cập đến dịch vụ trao đổi dữ liệu công nghiệp.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) bao quát các mạng điều khiển tự động hóa tòa nhà.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [NIST SP 800-82 Rev. 3 - Hướng dẫn bảo mật công nghệ vận hành (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Vượt qua xác thực trong Danfoss System-Managers SM800 và SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - Làm bộ điều khiển đóng băng, rã đông thực phẩm](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Không cần đến một quốc gia mới có thể làm ấm tủ lạnh](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
