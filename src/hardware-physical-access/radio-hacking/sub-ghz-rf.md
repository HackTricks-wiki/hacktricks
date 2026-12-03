# <span class="translation-source-anchor" id="sub-ghz-rf"></span>RF dưới GHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Cửa gara

Điều khiển từ xa cửa gara sử dụng nhiều dải tần dưới GHz, tùy theo khu vực và sản phẩm. Có thể gặp các tần số như 300, 310, 315, 390 và 433,92 MHz, nhưng không có dải tần cửa gara phổ quát “300–190 MHz”. Hãy xác định nhãn của thiết bị mục tiêu, khu vực pháp quy và tín hiệu quan sát được trước khi phát.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Cửa ô tô

Nhiều chìa khóa điều khiển ô tô sử dụng **315 MHz hoặc 433,92 MHz**, trong đó quy định của từng khu vực và thiết kế xe ảnh hưởng đến lựa chọn tần số. Chỉ riêng tần số không khiến 433 MHz có tầm xa hơn 315 MHz: công suất phát, hiệu suất ăng-ten, điều chế, độ nhạy của bộ thu, sự lan truyền tín hiệu và quy định địa phương đều có vai trò. Ở châu Âu thường dùng 433,92 MHz, còn 315 MHz phổ biến ở Bắc Mỹ và Nhật Bản.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Tấn công vét cạn**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

Trong hệ thống mã cố định được minh họa, gửi mỗi mã một lần thay vì năm lần giúp giảm thời gian ước tính xuống còn sáu phút:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Bỏ khoảng chờ 2 ms giữa các tín hiệu giúp rút ngắn thời gian của phần minh họa đó xuống còn khoảng ba phút.

Sử dụng chuỗi De Bruijn để chồng lấp các chuỗi bit ứng viên giúp rút ngắn cuộc tấn công được minh họa xuống còn khoảng tám giây, khi bộ thu chấp nhận chuỗi liên tục mà không yêu cầu phần mở đầu hoặc đặt lại khung.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame triển khai cuộc tấn công này nhằm vào các hệ thống mã cố định tương thích.<sup>[[5]](#references)</sup>

Việc yêu cầu **phần mở đầu sẽ tránh được tối ưu hóa Chuỗi De Bruijn** và **mã cuộn sẽ ngăn chặn cuộc tấn công này** (giả sử mã đủ dài để không thể bị dò vét cạn).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Tấn công dưới GHz

Để tấn công các tín hiệu này bằng Flipper Zero, hãy kiểm tra:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Bảo vệ bằng mã cuộn

Bộ mở cửa gara tự động thường sử dụng điều khiển từ xa không dây để mở và đóng cửa gara. Điều khiển từ xa **gửi tín hiệu tần số vô tuyến (RF)** đến bộ mở cửa gara, bộ phận này kích hoạt động cơ để mở hoặc đóng cửa.

Kẻ xấu có thể dùng một thiết bị gọi là thiết bị thu mã để chặn tín hiệu RF và ghi lại để sử dụng sau. Đây gọi là **tấn công phát lại**. Để ngăn kiểu tấn công này, nhiều bộ mở cửa gara hiện đại sử dụng phương thức mã hóa an toàn hơn gọi là hệ thống **mã cuộn** .

**Tín hiệu RF thường được truyền bằng mã cuộn**, nghĩa là mã sẽ thay đổi sau mỗi lần sử dụng. Điều này khiến kẻ xấu **khó** **chặn** tín hiệu và **sử dụng** tín hiệu đó để xâm nhập **trái phép** vào gara.

Trong hệ thống mã cuộn, điều khiển từ xa và bộ mở cửa gara có chung một **thuật toán** để **tạo mã mới** mỗi khi điều khiển được sử dụng. Bộ mở cửa gara chỉ phản hồi với **mã chính xác**, khiến kẻ xấu khó xâm nhập trái phép vào gara hơn nhiều chỉ bằng cách ghi lại một mã.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Tấn công thiếu liên kết**

Về cơ bản, bạn nghe tín hiệu nút bấm rồi **thu tín hiệu khi điều khiển từ xa nằm ngoài phạm vi** của thiết bị (chẳng hạn như ô tô hoặc cửa ga-ra). Sau đó, bạn tiến đến thiết bị và **dùng mã đã thu được để mở khóa**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Tấn công gây nhiễu toàn bộ liên kết

> [!CAUTION]
> Gây nhiễu RF có chủ ý là bất hợp pháp ở nhiều khu vực pháp lý và có thể làm gián đoạn các hệ thống liên quan đến an toàn. Chỉ tiến hành thử nghiệm gây nhiễu trong phòng thí nghiệm được che chắn, được cấp phép và tuân thủ các quy định vô tuyến hiện hành.<sup>[[6]](#references)</sup>

Kẻ tấn công có thể **gây nhiễu tín hiệu gần xe hoặc bộ thu** để bộ thu không thể giải mã mã, đồng thời thu riêng tín hiệu truyền bị chặn, ngừng gây nhiễu rồi phát lại mã đã thu được.<sup>[[2]](#references)</sup>

Đến một lúc nào đó, nạn nhân sẽ dùng **chìa khóa để khóa xe**, nhưng khi ấy kẻ tấn công đã **ghi lại đủ mã “đóng cửa”** để hy vọng có thể gửi lại nhằm mở cửa (có thể cần **thay đổi tần số** vì có những xe dùng cùng một mã để mở và đóng, nhưng nhận lệnh trên các tần số khác nhau).

> [!WARNING]
> **Gây nhiễu có hiệu quả**, nhưng dễ bị phát hiện: nếu **người khóa xe thử cửa** để chắc chắn xe đã khóa, họ sẽ nhận ra xe đang mở khóa. Ngoài ra, nếu biết về kiểu tấn công này, họ thậm chí có thể để ý rằng cửa không phát ra **tiếng khóa** hoặc **đèn xe** không nháy khi họ nhấn nút “khóa”.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Tấn công thu mã (hay “RollJam”)**

Đây là một **kỹ thuật gây nhiễu khó bị phát hiện hơn**. Kẻ tấn công gây nhiễu tín hiệu, khiến nỗ lực khóa cửa của nạn nhân thất bại, nhưng vẫn **ghi lại mã này**. Sau đó, nạn nhân sẽ **thử khóa xe lần nữa** bằng cách nhấn nút, và xe sẽ **ghi lại mã thứ hai này**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Ngay sau đó, **kẻ tấn công có thể gửi mã thứ nhất** để **khóa xe** (nạn nhân sẽ nghĩ rằng lần nhấn thứ hai đã khóa xe). Sau đó, kẻ tấn công có thể **gửi mã thứ hai bị đánh cắp để mở** xe (giả sử **mã “khóa xe” cũng có thể dùng để mở xe**). Có thể cần thay đổi tần số (vì có những xe dùng cùng một mã để mở và đóng, nhưng nhận lệnh trên các tần số khác nhau).

Một cách triển khai RollJam khai thác băng thông của bộ thu: thiết bị gây nhiễu phát tín hiệu đủ gần tần số sóng mang của điều khiển từ xa để làm giảm độ nhạy của bộ thu rộng băng trên xe, trong khi bộ thu hẹp băng của kẻ tấn công vẫn bắt đúng tần số của điều khiển và có thể tiếp tục thu tín hiệu. Độ lệch và băng thông cụ thể tùy thuộc vào phần cứng mục tiêu.<sup>[[2]](#references)</sup>

> [!WARNING]
> Các cách triển khai khác được nêu trong tài liệu đặc tả cho thấy **mã cuộn chỉ là một phần** của toàn bộ mã được gửi. Tức là mã được gửi là một **khóa 24 bit** , trong đó **12 bit đầu là mã cuộn**, **8 bit tiếp theo là lệnh** (chẳng hạn như khóa hoặc mở khóa), còn 4 bit cuối là **mã kiểm tra**. Các xe sử dụng kiểu này đương nhiên cũng dễ bị tấn công, vì kẻ tấn công chỉ cần thay thế phần mã cuộn là có thể **dùng bất kỳ mã cuộn nào trên cả hai tần số**.

> [!CAUTION]
> Lưu ý rằng nếu nạn nhân gửi mã thứ ba trong khi kẻ tấn công đang gửi mã thứ nhất, thì cả mã thứ nhất lẫn mã thứ hai đều sẽ mất hiệu lực.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Tấn công gây nhiễu kích hoạt còi báo động

Khi thử nghiệm với một hệ thống mã cuộn lắp thêm trên ô tô, **gửi cùng một mã hai lần** đã lập tức **kích hoạt báo động** và bộ chống khởi động, tạo ra một cơ hội **từ chối dịch vụ** đặc biệt. Trớ trêu thay, cách **tắt báo động** và bộ chống khởi động lại là **nhấn** **điều khiển từ xa**, cho phép kẻ tấn công **liên tục thực hiện tấn công DoS**. Hoặc kết hợp cuộc tấn công này với **cuộc tấn công trước đó để thu được nhiều mã hơn** , vì nạn nhân có thể muốn dừng cuộc tấn công càng sớm càng tốt.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tài liệu Flipper Zero - tần số Sub-GHz theo khu vực](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Vượt qua hệ thống mã luân phiên - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23: Lái xe như thể bạn đã hack nó (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Cách hack ô tô - tái tạo RollJam bằng YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [Mã nguồn OpenSesame](https://github.com/samyk/opensesame)
- [6] [Khuyến cáo thực thi của FCC - thực thi lệnh cấm thiết bị gây nhiễu](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
