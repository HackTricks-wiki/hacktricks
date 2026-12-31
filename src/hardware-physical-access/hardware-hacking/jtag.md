# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG và SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG và quét biên

JTAG (IEEE 1149.1) hỗ trợ kiểm tra quét biên thông qua các ô được bố trí quanh những chân I/O của thiết bị. Nhiều bộ xử lý cũng cung cấp các chức năng gỡ lỗi riêng của nhà cung cấp thông qua cùng một Cổng truy cập kiểm tra (TAP); quét biên và gỡ lỗi CPU là các ứng dụng liên quan của JTAG, chứ không phải từ đồng nghĩa.<sup>[[7]](#references)</sup>

Tiêu chuẩn JTAG định nghĩa **các lệnh cụ thể để thực hiện quét biên**, bao gồm:

- **BYPASS** chọn một thanh ghi bỏ qua một bit để có thể truy cập các thiết bị khác trong chuỗi quét với chi phí bổ sung tối thiểu.
- **SAMPLE/PRELOAD** ghi nhận giá trị chân trong khi thiết bị hoạt động bình thường và có thể nạp trước thanh ghi quét biên trước khi thực hiện một lệnh khác.
- **EXTEST** thiết lập và đọc trạng thái các chân.

Lệnh này cũng có thể hỗ trợ các lệnh khác, chẳng hạn như:

- **IDCODE** để nhận dạng thiết bị
- **INTEST** để kiểm tra bên trong thiết bị

Bạn có thể gặp các lệnh này khi sử dụng một công cụ như JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Cổng truy cập kiểm tra

**Cổng truy cập kiểm tra (TAP)** cung cấp quyền truy cập vào logic kiểm tra JTAG của một linh kiện. Cần có bốn tín hiệu; `TRST` là tùy chọn:<sup>[[7]](#references)</sup>

- Ngõ vào xung nhịp kiểm tra (**TCK**) TCK là **xung nhịp** xác định tần suất bộ điều khiển TAP thực hiện một thao tác (nói cách khác, chuyển sang trạng thái tiếp theo trong máy trạng thái).
- Ngõ vào chọn chế độ kiểm tra (**TMS**) TMS điều khiển **máy trạng thái hữu hạn**. Ở mỗi nhịp xung nhịp, bộ điều khiển JTAG TAP của thiết bị kiểm tra điện áp trên chân TMS. Nếu điện áp thấp hơn một ngưỡng nhất định, tín hiệu được xem là mức thấp và được diễn giải là 0; nếu điện áp cao hơn ngưỡng đó, tín hiệu được xem là mức cao và được diễn giải là 1.
- Ngõ vào dữ liệu kiểm tra (**TDI**) dịch tuần tự lệnh hoặc dữ liệu kiểm tra vào thanh ghi TAP đã chọn. IEEE 1149.1 quy định cách truyền dữ liệu của TAP, còn các nhà cung cấp định nghĩa các lệnh tùy chọn và thanh ghi gỡ lỗi.
- Ngõ ra dữ liệu kiểm tra (**TDO**) TDO là chân gửi **dữ liệu ra khỏi chip**.
- Ngõ vào đặt lại kiểm tra (**TRST**) TRST tùy chọn sẽ đặt lại máy trạng thái hữu hạn **về một trạng thái tốt đã biết**. Ngoài ra, nếu giữ TMS ở mức 1 trong năm chu kỳ xung nhịp liên tiếp, thiết bị sẽ được đặt lại như khi dùng chân TRST; đó là lý do TRST là tùy chọn.

Đôi khi bạn có thể tìm thấy các chân đó được đánh dấu trên PCB. Trong những trường hợp khác, bạn có thể cần **tìm chúng**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Gỡ lỗi dây nối tiếp (SWD)

SWD là giao diện gỡ lỗi dựa trên gói tin, sử dụng hai chân của Arm.<sup>[[10]](#references)</sup>

Giao diện này sử dụng **SWDIO** hai chiều để truyền dữ liệu và **SWCLK** để truyền xung nhịp. Nhiều thiết bị triển khai **Cổng gỡ lỗi nối tiếp/JTAG (SWJ-DP)** , cho phép chọn giữa SWD và JTAG trên các chân dùng chung.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Dò tìm chân an toàn hơn và thiết lập phần cứng

- Trước tiên, dùng đồng hồ vạn năng xác định Vtref và GND. Nhiều bộ chuyển đổi cần Vtref để thiết lập điện áp I/O.
- Chuyển mức điện áp: ưu tiên bộ chuyển mức hai chiều được thiết kế cho tín hiệu push-pull (các đường JTAG không phải open-drain). Tránh dùng bộ chuyển mức I2C tự động xác định hướng cho JTAG.
- Các bộ chuyển đổi hữu ích: bo mạch FT2232H/FT232H (ví dụ: Tigard), CMSIS-DAP, J-Link, ST-LINK (tùy nhà sản xuất), ESP-USB-JTAG (trên ESP32-Sx). Tối thiểu, hãy kết nối TCK, TMS, TDI, TDO, GND và Vtref; có thể kết nối thêm TRST và SRST.

Với đầu cắm không có tài liệu, hãy xác định GND bằng cách kiểm tra thông mạch tới một mặt phẳng nối đất đã biết **khi thiết bị đích chưa được cấp nguồn**. Sau khi chuyển sang chế độ đo điện áp và cấp nguồn cho thiết bị, đừng phân loại mọi chân có điện áp cao là Vtref: các đầu vào số mức cao có thể cho kết quả tương tự trên đồng hồ. Dò các đường nguồn có khả năng là ứng viên tới những tụ tách nguồn gần đó, rồi so sánh dạng sóng lúc bật/tắt nguồn bằng máy hiện sóng. Điện áp tăng hoặc giảm chậm theo dạng đặc trưng của tụ điện là dấu hiệu cho thấy đó có thể là đường nguồn/điện áp tham chiếu, nhưng hãy kiểm tra điện áp và cách đi dây trước khi kết nối đầu dò có chuyển mức. Trên PiFex, có thể chọn điện áp tham chiếu bên ngoài có mức thấp hơn của thiết bị đích qua `VCCA_IN` thay cho mức mặc định 3.3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Xác định chân JTAG

Một lựa chọn nhanh, chuyên dụng nhưng tương đối đắt tiền để phát hiện cổng JTAG là **JTAGulator**, thiết bị này cũng có thể xác định sơ đồ chân UART.<sup>[[8]](#references)</sup>

Thiết bị có **24 kênh** có thể kết nối với các điểm kiểm tra trên bo mạch. Thiết bị sẽ liệt kê các tổ hợp chân khả dĩ bằng cách quét **IDCODE** và **BYPASS** , rồi báo cáo các kênh tương ứng với những tín hiệu JTAG được phát hiện.

Một cách xác định sơ đồ chân JTAG rẻ hơn nhưng chậm hơn nhiều là dùng [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) được nạp trên vi điều khiển tương thích với Arduino.

Với **JTAGenum**, trước tiên hãy xác định các chân của vi điều khiển dò tìm được dùng để liệt kê. Tham khảo sơ đồ chân, sau đó nối các chân đó với những điểm kiểm tra khả dĩ trên bo mạch đích.<sup>[[9]](#references)</sup>

**Một cách thứ ba** để xác định chân JTAG là **kiểm tra PCB** để tìm dấu chân linh kiện đã biết. Một số bo mạch có dấu chân **Tag-Connect** , dù Tag-Connect là hệ thống đầu nối có thể mang tín hiệu JTAG, SWD, UART hoặc giao diện khác—bản thân dấu chân này không chứng minh rằng các chân đó là JTAG. Sau đó, có thể dùng bảng dữ liệu linh kiện và phép đo thông mạch để xác định các tín hiệu thực tế.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** là công cụ có thể nạp lên MCU tương thích với Arduino hoặc, trong thử nghiệm, lên Raspberry Pi để dò vét cạn sơ đồ chân JTAG chưa biết và liệt kê các thanh ghi lệnh.<sup>[[3]](#references)</sup>

- Arduino: nối các chân số D2–D11 với tối đa 10 đệm/điểm kiểm tra JTAG khả nghi, và nối GND của Arduino với GND của thiết bị đích. Cấp nguồn riêng cho thiết bị đích trừ khi bạn biết chắc đường nguồn đó an toàn. Ưu tiên logic 3.3 V (ví dụ: Arduino Due) hoặc dùng bộ chuyển mức/điện trở nối tiếp khi dò các thiết bị đích 1.8–3.3 V.
- Raspberry Pi: bản dựng cho Pi có ít GPIO khả dụng hơn (nên quét chậm hơn); hãy kiểm tra kho mã nguồn để biết sơ đồ chân và các giới hạn hiện tại.

Sau khi nạp chương trình, mở trình giám sát nối tiếp ở tốc độ 115200 baud và gửi `h` để xem trợ giúp. Quy trình thường dùng:

- `l` tìm các vòng lặp nối trực tiếp để tránh kết quả dương tính giả
- `r` bật/tắt điện trở kéo lên bên trong nếu cần
- `s` quét tìm TCK/TMS/TDI/TDO (và đôi khi cả TRST/SRST)
- `y` dò vét cạn IR để tìm các mã lệnh chưa được tài liệu hóa
- `x` chụp trạng thái các chân bằng boundary-scan

![JTAG - JTAGenum: x chụp trạng thái các chân bằng boundary-scan](<../../images/image (939).png>)

![JTAG - JTAGenum: x chụp trạng thái các chân bằng boundary-scan](<../../images/image (578).png>)

![JTAG - JTAGenum: x chụp trạng thái các chân bằng boundary-scan](<../../images/image (774).png>)



Nếu tìm thấy TAP hợp lệ, bạn sẽ thấy các dòng bắt đầu bằng `FOUND!` cho biết các chân đã phát hiện.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Mẹo an toàn khi dùng JTAGenum

- Luôn nối chung mass và không bao giờ điều khiển các chân chưa xác định với điện áp cao hơn Vtref của mục tiêu. Nếu không chắc chắn, hãy mắc điện trở nối tiếp 100–470 Ω trên các chân cần kiểm tra.
- Nếu thiết bị dùng SWD/SWJ thay vì JTAG 4 dây, JTAGenum có thể không phát hiện được; hãy thử các công cụ SWD hoặc bộ chuyển đổi hỗ trợ SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Tìm chân GPIO bằng go-jtagenum

Trên mục tiêu đang được cấp nguồn, có mass chung đã xác minh và điện áp I/O tương thích, `go-jtagenum` có thể liệt kê các tín hiệu JTAG tiềm năng từ GPIO của Raspberry Pi. JSON `-pins` ánh xạ nhãn sang **số GPIO**, không phải vị trí chân trên đầu nối.<sup>[[5]](#references)</sup> Trong ví dụ SSD, lần quét IDCODE đầu tiên cũng báo một chuỗi dài bất thường gồm các giá trị thay đổi: chỉ riêng việc một đường TDO tiềm năng thay đổi không chứng minh đó là TAP hợp lệ. Kiểm tra lại kết quả có vẻ hợp lý bằng một lần quét BYPASS, lần quét này dịch một mẫu bit đã biết từ TDI qua thanh ghi bypass một bit đến TDO.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Với bo mạch đó, BYPASS xác nhận `TCK=10`, `TMS=14`, `TDI=9` và `TDO=15`; các chân bổ sung chỉ là những ứng viên nTRST **có thể** mà thôi. Nếu một ứng viên trả về toàn số 0 hoặc một mẫu không nhất quán, hãy kiểm tra tiếp xúc, nguồn điện của mục tiêu, các điện trở kéo lên, và độ trễ xung nhịp/reset trước khi gán tín hiệu cho chân đó.<sup>[[4]](#references)[[5]](#references)</sup> Công cụ cũng chấp nhận `-known-pins` cùng với `test_bypass` để kiểm tra lại ánh xạ đã khôi phục.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Khảo sát TAP chưa được tài liệu hóa bằng UrJTAG

Sơ đồ chân đã tìm được không xác định các mã lệnh của thanh ghi lệnh (IR) hoặc độ rộng thanh ghi dữ liệu (DR) cần thiết cho việc gỡ lỗi. Với bản dựng UrJTAG hỗ trợ cáp GPIO Raspberry Pi, hãy thiết lập ánh xạ đã khôi phục rồi chạy `idcode`, `detect`, sau đó là `discover`. Ví dụ SSD trả về một TAP, IR bốn bit và các độ rộng DR khác nhau tùy theo giá trị IR. Độ dài DR `-1` hoặc thông báo “TDO stuck at 0” không phải là định nghĩa thanh ghi có thể sử dụng; hãy kiểm tra thời gian, dây nối và lệnh đã chọn thay vì gán độ rộng cho nó.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Đây là hoạt động dò tìm TAP, không phải nhận dạng CPU tự động: hãy đối chiếu IDCODE thu được với tài liệu thiết bị và các mục tiêu OpenOCD được hỗ trợ. Cơ sở dữ liệu nhà sản xuất cục bộ của UrJTAG có thể đánh dấu một ID hợp lệ là không xác định.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Kết nối OpenOCD lần đầu (quét và IDCODE)

OpenOCD là OSS thực tế được dùng phổ biến cho JTAG/SWD. Với bộ chuyển đổi được hỗ trợ, bạn có thể quét chuỗi và đọc IDCODE:<sup>[[1]](#references)</sup>

- Ví dụ chung với J-Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- USB-JTAG tích hợp trên ESP32-S3 (không cần đầu dò ngoài):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Ghi chú

- Nếu IDCODE trả về "toàn bit 1/0", hãy kiểm tra dây nối, nguồn, Vtref và xem cổng có bị khóa bằng fuse/option byte hay không.
- Xem `irscan`/`drscan` cấp thấp của OpenOCD để tương tác TAP thủ công khi khởi tạo các chuỗi chưa biết.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Đưa một thiết bị đích chưa được tài liệu hóa vào OpenOCD

Khi đã biết ID TAP và độ dài IR, hãy xem các tập lệnh `cpu/`, `target/` và `board/` của OpenOCD để tìm **kiến trúc CPU phù hợp**, sau đó tạo cấu hình riêng cho bộ chuyển đổi và thiết bị đích.<sup>[[4]](#references)[[6]](#references)</sup> Ánh xạ GPIO của Pi và thiết bị đích ARCv2 dưới đây là ví dụ SSD đã được kiểm thử, không phải cấu hình JTAG dùng chung cho mọi trường hợp. Việc chọn thiết bị đích ARC và các thiết lập gỡ lỗi là những giả định đã hoạt động với thiết bị này; trên bo mạch khác, hãy thay bằng ID, độ dài IR, kiến trúc và số GPIO đo được của thiết bị đích.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Chạy `openocd -f raspberrypi-io.cfg -f target.cfg` và xác nhận việc kiểm tra TAP thành công trước khi đọc bộ nhớ. Ví dụ mở Telnet trên cổng `4444` và máy chủ GDB trên cổng `3333`; chỉ riêng IDCODE được nhận diện không chứng minh rằng thiết bị đích CPU đã chọn có thể được kiểm tra hoặc gỡ lỗi.<sup>[[4]](#references)</sup> Không nhất thiết phải dùng các GPIO của Raspberry Pi làm chân được ghi nhãn JTAG trên bo mạch breakout nếu bộ chuyển đổi cho phép ánh xạ lại bằng `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Dừng CPU và trích xuất bộ nhớ/flash

Khi TAP đã được nhận diện và đã chọn tập lệnh cho thiết bị đích, bạn có thể dừng lõi rồi trích xuất các vùng bộ nhớ hoặc flash nội bộ. Ví dụ (điều chỉnh thiết bị đích, địa chỉ cơ sở và kích thước):<sup>[[1]](#references)</sup>

- Thiết bị đích chung sau khi khởi tạo:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC RISC-V (ưu tiên SBA nếu có):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, nạp chương trình hoặc đọc thông qua trình trợ giúp OpenOCD:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Mẹo trích xuất bộ nhớ

- Dùng `mdw/mdh/mdb` để kiểm tra sơ bộ bộ nhớ trước khi trích xuất lượng dữ liệu lớn.
- Với chuỗi nhiều thiết bị, hãy đặt BYPASS cho các thiết bị không phải mục tiêu hoặc dùng tệp board định nghĩa tất cả TAP.

Với sơ đồ bộ nhớ chưa được tài liệu hóa, quá trình nghiên cứu SSD đã kiểm tra bản trích xuất 1 MiB để tìm các chuỗi dễ nhận biết của bộ điều khiển, sau đó dùng GDB hỗ trợ kiến trúc thông qua OpenOCD để kiểm tra `$pc`, mã hợp ngữ và các thanh ghi. Các địa chỉ trực tiếp đó giúp xác định vùng thứ hai để trích xuất; vùng này được đối chiếu với các lệnh tương ứng trong bản dựng Ghidra hỗ trợ ARC. Chỉ riêng các chuỗi chỉ là bước kiểm tra tính hợp lý, không chứng minh ảnh đã đầy đủ hay được ánh xạ chính xác.<sup>[[4]](#references)</sup> Xem [phân tích firmware](../firmware-analysis/) để biết thêm các bước phân tích tĩnh.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Thủ thuật boundary-scan (EXTEST/SAMPLE)

Ngay cả khi quyền truy cập gỡ lỗi CPU bị khóa, boundary-scan vẫn có thể được mở. Với UrJTAG/OpenOCD, bạn có thể:<sup>[[1]](#references)</sup>
- Dùng SAMPLE để chụp trạng thái chân khi hệ thống đang chạy (tìm hoạt động trên bus, xác nhận ánh xạ chân).
- Dùng EXTEST để điều khiển các chân (ví dụ: bit-bang các đường SPI flash ngoài thông qua MCU để đọc ngoại tuyến nếu cách đi dây trên bo mạch cho phép).

Quy trình UrJTAG tối giản với bộ chuyển đổi FT2232x:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Bạn cần BSDL của thiết bị để biết thứ tự bit của thanh ghi boundary. Lưu ý rằng một số nhà cung cấp khóa các cell boundary-scan khi sản xuất.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Các mục tiêu hiện đại và lưu ý

- ESP32-S3/C3 tích hợp cầu nối USB-JTAG; OpenOCD có thể giao tiếp trực tiếp qua USB mà không cần đầu dò bên ngoài. Rất tiện để phân loại sự cố và trích xuất dữ liệu.<sup>[[2]](#references)</sup>
- Gỡ lỗi RISC-V (v0.13+) được OpenOCD hỗ trợ rộng rãi; hãy ưu tiên SBA để truy cập bộ nhớ khi không thể tạm dừng lõi một cách an toàn.
- Nhiều MCU triển khai xác thực gỡ lỗi và các trạng thái vòng đời. Nếu JTAG có vẻ không hoạt động dù nguồn điện bình thường, thiết bị có thể đã được thổi cầu chì để chuyển sang trạng thái đóng hoặc cần đầu dò đã xác thực.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Biện pháp phòng vệ và tăng cường bảo mật (những gì có thể gặp trên thiết bị thực tế)

- Vô hiệu hóa vĩnh viễn hoặc khóa JTAG/SWD khi sản xuất (ví dụ: mức RDP 2 của STM32, eFuse của ESP vô hiệu hóa PAD JTAG, APPROTECT/DPAP của NXP/Nordic).
- Yêu cầu xác thực khi gỡ lỗi (ARMv8.2-A ADIv6 Debug Authentication, cơ chế challenge-response do OEM quản lý) nhưng vẫn duy trì quyền truy cập trong khâu sản xuất.
- Không bố trí các điểm kiểm tra dễ tiếp cận; giấu via kiểm tra, tháo/lắp điện trở để cách ly TAP, sử dụng đầu nối có rãnh định vị hoặc đồ gá chân lò xo.
- Khóa gỡ lỗi khi bật nguồn: đặt TAP sau cổng kiểm soát do ROM khởi động sớm thực thi, nhằm bảo đảm khởi động an toàn.

Để tìm hiểu các giao diện bo mạch khác và các tác vụ phân tích tín hiệu, hãy xem [tổng quan về Hardware Hacking](README.md).

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Hướng dẫn sử dụng OpenOCD – Lệnh và cấu hình JTAG](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Gỡ lỗi JTAG trên Espressif ESP32-S3 (USB-JTAG, cách dùng OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Công cụ quét sơ đồ chân JTAG dựa trên Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Hack JTAG bằng Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — Dò tìm JTAG qua GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Hướng dẫn sử dụng OpenOCD — Cấu hình bộ chuyển đổi gỡ lỗi](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Nhóm công tác IEEE 1149.1 — JTAG và boundary-scan](https://sagroups.ieee.org/1149/1/)
- [8] [Tài liệu JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Liệt kê chân JTAG bằng Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Giao diện gỡ lỗi ít chân cho hệ thống đa thiết bị](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Dấu chân cáp gỡ lỗi và lập trình](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
