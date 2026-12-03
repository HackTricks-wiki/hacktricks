# <span class="translation-source-anchor" id="side-channel-analysis-attacks"></span>Tấn công phân tích kênh kề

{{#include ../../banners/hacktricks-training.md}}

Tấn công kênh kề khôi phục bí mật bằng cách quan sát “rò rỉ” vật lý hoặc vi kiến trúc có *tương quan* với trạng thái nội bộ nhưng *không* thuộc giao diện logic của thiết bị.  Ví dụ có thể là đo dòng điện tức thời mà thẻ thông minh tiêu thụ, hoặc khai thác các hiệu ứng quản lý điện năng của CPU qua mạng.

Đối với mục tiêu có phần cứng gỡ lỗi ARM có thể truy cập, [theo dõi CoreSight ETM qua SWO](arm-coresight-instruction-tracing.md) có thể cung cấp tham chiếu đường dẫn thực thi bên cạnh các bản ghi công suất hoặc EM; đây là dấu vết gỡ lỗi, không phải kênh rò rỉ.<sup>[[17]](#references)</sup>

---

## <span class="translation-source-anchor" id="main-leakage-channels"></span>Các kênh rò rỉ chính

| Kênh | Mục tiêu điển hình | Thiết bị đo |
|---------|---------------|-----------------|
| Mức tiêu thụ điện năng | Thẻ thông minh, MCU IoT, FPGA | Máy hiện sóng cùng điện trở shunt hoặc đầu dò vi sai; CW503 là bộ cấp nguồn cho đầu dò/LNA, bản thân nó không phải đầu dò<sup>[[11]](#references)</sup> |
| Trường điện từ (EM) | CPU, RFID, bộ tăng tốc AES | Đầu dò trường H/trường gần cùng bộ khuếch đại nhiễu thấp và máy hiện sóng hoặc bộ thu SDR, chẳng hạn RTL-SDR<sup>[[13]](#references)</sup> |
| Thời gian thực thi / bộ nhớ đệm | CPU máy tính để bàn và điện toán đám mây | Bộ định thời độ chính xác cao (`rdtsc`/`rdtscp`) hoặc thời gian truyền một chiều từ xa |
| Âm thanh / cơ học | Bàn phím, máy in 3D, máy in, rơ-le và bộ điều chỉnh điện áp CPU | Micrô MEMS hoặc máy đo rung bằng laser<sup>[[6]](#references)[[9]](#references)[[14]](#references)[[15]](#references)</sup> |
| Quang học và nhiệt | Đèn LED trạng thái, màn hình, DRAM và các thiết bị ghép nhiệt | Điốt quang, camera tốc độ cao hoặc camera hồng ngoại<sup>[[7]](#references)[[16]](#references)</sup> |
| Tiêm lỗi | Mật mã ASIC/MCU | Gây lỗi xung nhịp/điện áp, EMFI hoặc tiêm laser |

---

## <span class="translation-source-anchor" id="power-analysis"></span>Phân tích công suất

### <span class="translation-source-anchor" id="simple-power-analysis-spa"></span>Phân tích công suất đơn giản (SPA)
Quan sát một vết đo *duy nhất* và liên hệ các đặc điểm nhìn thấy được với những thao tác như nhánh rẽ, phép nhân mô-đun hoặc các chuỗi lệnh khác nhau.<sup>[[1]](#references)</sup>

Cấu hình chính xác phụ thuộc vào mục tiêu. Ví dụ sau sử dụng API thu thập ChipWhisperer cấp cao hiện tại, sau khi đã kết nối và cấu hình thiết bị đo cùng mục tiêu:<sup>[[1]](#references)</sup>

```python
import chipwhisperer as cw

scope = cw.scope()
scope.default_setup()
target = cw.target(scope)
ktp = cw.ktp.Basic()
key, plaintext = ktp.next()
trace = cw.capture_trace(scope, target, plaintext, key)
if trace is not None:
    print(trace.wave)  # NumPy array of power samples
```

### <span class="translation-source-anchor" id="differentialcorrelation-power-analysis-dpacpa"></span>Phân tích công suất vi sai/tương quan (DPA/CPA)
Thu thập nhiều vết đo, giả định một byte khóa `k`, tính mô hình rò rỉ trọng số Hamming (HW) hoặc khoảng cách Hamming (HD), rồi tính tương quan với từng mẫu. Số lượng vết đo cần thiết phụ thuộc vào mục tiêu, nhiễu, độ căn chỉnh, biện pháp đối phó và mô hình rò rỉ; không có ngưỡng cố định.
```python
import numpy as np
corr = np.corrcoef(leakage_model(k), traces[:,sample])
```
CPA là phương pháp cơ sở tiêu chuẩn. Tấn công mẫu, phân tích thông tin tương hỗ và các phương pháp học máy có thể hữu ích khi rò rỉ phi tuyến hoặc các vết đo được căn chỉnh kém.

---

## <span class="translation-source-anchor" id="electromagnetic-analysis-ema"></span>Phân tích điện từ (EMA)
Phân tích điện từ trường gần có thể quan sát hoạt động phụ thuộc dữ liệu mà không cần mắc điện trở shunt trên đường cấp nguồn. Phương pháp này không nhất thiết thu được tín hiệu giống với vết đo công suất: vị trí và hướng đầu dò, băng thông, độ khuếch đại của mạch đầu vào, chất lượng kích hoạt và khoảng cách đều quan trọng.

---

## <span class="translation-source-anchor" id="timing--micro-architectural-attacks"></span>Tấn công định thời và vi kiến trúc
CPU hiện đại làm rò rỉ bí mật thông qua các tài nguyên dùng chung:
* **Hertzbleed (2022)** – Cơ chế điều chỉnh điện áp và tần số động phụ thuộc dữ liệu tạo ra một kênh định thời từ xa. Màn trình diễn khôi phục khóa đầu cuối ban đầu nhắm vào SIKE; các nghiên cứu tiếp theo bàn về những nguyên thủy khác.<sup>[[2]](#references)</sup>
* **Downfall / Lấy mẫu dữ liệu Gather (Intel, 2023)** – Thực thi tạm thời có thể làm lộ dữ liệu được các lệnh gather vector sử dụng qua ranh giới bảo mật.<sup>[[3]](#references)</sup>
* **Zenbleed (AMD, 2023)** – Xử lý sai trạng thái thanh ghi vector suy đoán có thể làm lộ dữ liệu từ cùng một lõi vật lý.<sup>[[4]](#references)</sup>
* **Inception (AMD, 2023)** – Một cuộc tấn công thực thi tạm thời kết hợp thực thi bóng ma với việc huấn luyện trong quá trình thực thi tạm thời để tạo ra các chuỗi lệnh dự đoán sai do kẻ tấn công kiểm soát.<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="acoustic--optical-attacks"></span>Tấn công âm học và quang học
Rò rỉ âm thanh đã được dùng để khôi phục khóa RSA từ tiếng ồn của máy tính xách tay trong một thí nghiệm có kiểm soát, kể cả bằng micrô điện thoại di động đặt gần đó.<sup>[[6]](#references)</sup> Một nghiên cứu bàn phím riêng biệt năm 2023 phân loại phím được nhấn với độ chính xác 95% khi huấn luyện bằng bản ghi từ điện thoại đặt gần đó và 93% khi huấn luyện bằng âm thanh Zoom; các con số này mô tả thí nghiệm trên thiết bị đã được huấn luyện trong bài báo đó, không đại diện cho bàn phím hay nạn nhân bất kỳ.<sup>[[9]](#references)</sup> Phát xạ quang học từ đèn LED trạng thái cũng có thể được tương quan với dữ liệu đã xử lý. Các kết quả này phụ thuộc vào mục tiêu và cấu hình; không nên khái quát phạm vi hay tỷ lệ thành công của chúng cho các thiết bị không liên quan.<sup>[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="fault-injection--differential-fault-analysis-dfa"></span>Chèn lỗi và phân tích lỗi vi sai (DFA)
Kết hợp việc gây lỗi có kiểm soát với các quan sát kênh kề có thể thu hẹp phạm vi tìm kiếm khóa đối với một số thuật toán và cách triển khai. Các nền tảng phòng thí nghiệm phổ biến bao gồm các tính năng gây lỗi điện áp/xung nhịp của ChipWhisperer và các công cụ chuyên dụng để tiêm lỗi điện từ, chẳng hạn như ChipSHOUTER hoặc PicoEMP. Không nên dùng mô tả “dưới 1 ns” trong bản thảo trước làm thông số kỹ thuật: tài liệu hướng dẫn đã công bố của ChipSHOUTER liệt kê độ rộng xung được chèn điển hình là **15–80 ns** với đầu dò 1 mm và **24–480 ns** với đầu dò 4 mm (mặc dù độ lệch thời gian của tín hiệu kích hoạt/xung được quy định theo picôgiây). Độ phân giải thời gian cần thiết, vị trí đặt đầu dò và số lượng đầu ra bị lỗi phụ thuộc vào mục tiêu và mô hình lỗi.<sup>[[1]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="unverified-research-leads-retained-from-the-earlier-draft"></span>Các hướng nghiên cứu chưa được xác minh, giữ lại từ bản thảo trước

Bản thảo trước cũng đưa ra các tuyên bố: một thiết lập điện từ **500 MHz–3 GHz** khôi phục khóa STM32 ở khoảng cách hơn **10 cm** bằng RTL-SDR; đèn LED báo hoạt động DDR4 tiết lộ khóa vòng AES trong chưa đầy một phút tại “Black Hat 2023”; và một nền tảng gây lỗi RISC-V mã nguồn mở năm 2025 có tên **GlitchKit-R5**. Trong quá trình kiểm tra này, không tìm thấy bài báo gốc, tài liệu hội nghị hoặc kho lưu trữ dự án nào khớp với các thông tin đó. Các chi tiết chính xác này được giữ lại làm đầu mối tìm kiếm/tái hiện, chứ không phải kết quả đã được xác lập hay khuyến nghị về công cụ.

---

## <span class="translation-source-anchor" id="typical-attack-workflow"></span>Quy trình tấn công điển hình
1. Xác định kênh rò rỉ và điểm tiếp cận (chân VCC, tụ tách nguồn, điểm đo trường gần).
2. Chèn tín hiệu kích hoạt (GPIO hoặc dựa trên mẫu).  
3. Thu thập đủ số vết cho phép kiểm định thống kê đã chọn, đồng thời ghi lại bản rõ/bản mã và siêu dữ liệu khác.
4. Tiền xử lý (căn chỉnh, loại bỏ giá trị trung bình, lọc thông thấp/thông cao, wavelet, PCA).
5. Khôi phục khóa bằng phương pháp thống kê hoặc học máy (CPA, MIA, DL-SCA).
6. Xác thực và lặp lại quy trình với các điểm ngoại lệ.

---

## <span class="translation-source-anchor" id="defences--hardening"></span>Biện pháp phòng vệ và gia cố
* Các cách triển khai **thời gian không đổi** và thuật toán cần nhiều bộ nhớ.
* **Che giấu/trộn thứ tự** – chia bí mật thành các phần ngẫu nhiên; khả năng chống tấn công bậc nhất được chứng nhận bằng TVLA.
* **Ẩn tín hiệu** – bộ điều chỉnh điện áp trên chip, xung nhịp ngẫu nhiên, logic hai thanh ray, lá chắn điện từ.
* **Phát hiện lỗi** – tính toán dư thừa, chữ ký ngưỡng.
* **Vận hành** – tắt DVFS/turbo trong các nhân xử lý mã hóa, cô lập SMT, cấm đặt chung trong các đám mây đa người thuê.

---

## <span class="translation-source-anchor" id="tools--frameworks"></span>Công cụ và khung phần mềm
* **ChipWhisperer-Husky** (2024) – máy hiện sóng 500 MS/s + tín hiệu kích hoạt Cortex-M; API Python như trên.<sup>[[1]](#references)</sup>
* **Inspector và các sản phẩm tiêm lỗi của Riscure** – công cụ phân tích thương mại và kiểm thử tự động.
* **scaaml** – công cụ và bộ dữ liệu SCA dựa trên TensorFlow.<sup>[[12]](#references)</sup>
* **pyecsca** – bộ công cụ mã nguồn mở để phân tích ngược các triển khai ECC dạng hộp đen thông qua kênh kề.<sup>[[8]](#references)</sup>

---

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tài liệu ChipWhisperer](https://chipwhisperer.readthedocs.io/en/latest/)
- [2] [Bài báo về tấn công Hertzbleed](https://www.hertzbleed.com/)
- [3] [Downfall: Khai thác việc thu thập dữ liệu suy đoán](https://downfall.page/)
- [4] [Zenbleed](https://lock.cmpxchg8b.com/zenbleed.html)
- [5] [Inception: Phơi bày các bề mặt tấn công mới bằng huấn luyện trong quá trình thực thi tạm thời](https://comsec.ethz.ch/research/microarch/inception/)
- [6] [Trích xuất khóa RSA bằng phân tích mật mã âm học băng thông thấp](https://eprint.iacr.org/2013/857.pdf)
- [7] [Rò rỉ thông tin từ phát xạ quang học](https://ora.ox.ac.uk/objects/uuid%3A4fe94cf8-052a-4025-a312-4a62f58fffac)
- [8] [Tài liệu tạo tác pyecsca](https://artifacts.iacr.org/tches/2024/a26/readme.html)
- [9] [Tấn công kênh kề âm học thực tiễn dựa trên học sâu nhắm vào bàn phím](https://arxiv.org/abs/2308.01074)
- [10] [NewAE - Sổ tay hướng dẫn sử dụng ChipSHOUTER](https://media.newae.com/manuals/ChipSHOUTER_PRESS_1.3.pdf)
- [11] [Tài liệu ChipWhisperer — bộ cấp nguồn cho đầu dò CW503](https://chipwhisperer.readthedocs.io/en/latest/Tools/CW503%20Probe%20Power%20Supply.html)
- [12] [Tài liệu Google SCAAML](https://google.github.io/scaaml/)
- [13] [FOSDEM — Thực hiện tấn công kênh kề điện từ chi phí thấp bằng RTL-SDR](https://archive.fosdem.org/2019/schedule/event/sdr_em_sidechannel_attacks/attachments/slides/2931/export/events/attachments/sdr_em_sidechannel_attacks/slides/2931/robyns2019fosdem.pdf)
- [14] [Giải mã tài sản trí tuệ: Tấn công kênh kề âm học và từ tính vào máy in 3D](https://arxiv.org/abs/2411.10887)
- [15] [USENIX Security — Tấn công kênh kề âm học vào máy in](https://www.usenix.org/conference/usenixsecurity10/acoustic-side-channel-attacks-printers)
- [16] [Giám sát nhiệt độ bằng DRAM](https://bearhw.ece.vt.edu/content/dam/bearhw_ece_vt_edu/publications/caslab/xiong2019spying.pdf)
- [17] [Lần theo các chỉ thị: Theo dõi ARM trực tiếp với ETM, ITM và TPIU](https://voidstarsec.com/blog/arm-tracing-etm-itm)

{{#include ../../banners/hacktricks-training.md}}
