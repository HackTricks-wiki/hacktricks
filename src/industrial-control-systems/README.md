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

Để xem ví dụ cụ thể theo từng mẫu về kiểm soát giám sát các tủ lạnh trưng bày, hãy xem [lạm dụng thông tin đăng nhập và cấu hình hàng loạt/máy sưởi rã đông dựa trên mã bảo trì suy ra từ ngày](supervisory-refrigeration-controller-abuse.md).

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

{{#include ../banners/hacktricks-training.md}}
