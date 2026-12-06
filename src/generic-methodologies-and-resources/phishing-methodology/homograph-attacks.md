# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Tấn công đồng tự dạng / đồng hình dạng trong lừa đảo

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Tổng quan

Tấn công đồng tự dạng (còn gọi là tấn công đồng hình dạng) lợi dụng thực tế rằng nhiều **điểm mã Unicode thuộc các hệ chữ phi Latinh trông giống hệt hoặc cực kỳ giống các ký tự ASCII**. Bằng cách thay một hoặc nhiều ký tự Latinh bằng ký tự tương tự từ hệ chữ khác, kẻ tấn công có thể tạo ra:

* Tên hiển thị, dòng chủ đề hoặc nội dung thư trông hợp pháp với mắt người nhưng né tránh các cơ chế phát hiện dựa trên từ khóa.
* Tên miền, tên miền phụ hoặc đường dẫn URL đánh lừa nạn nhân, khiến họ tin rằng mình đang truy cập một trang đáng tin cậy.<sup>[[1]](#references)</sup>

Vì mỗi ký tự được nhận diện nội bộ bằng **điểm mã Unicode**, chỉ một ký tự bị thay thế cũng đủ đánh bại các phép so sánh chuỗi đơn giản (ví dụ: `"Παypal.com"` và `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Quy trình lừa đảo điển hình

1. **Soạn nội dung thông điệp** – Thay các chữ cái Latinh cụ thể trong thương hiệu / từ khóa bị giả mạo bằng những ký tự trông không thể phân biệt được thuộc hệ chữ khác (Hy Lạp, Kirin, Armenia, Cherokee, v.v.).
2. **Đăng ký hạ tầng hỗ trợ** – Tùy chọn đăng ký tên miền đồng hình dạng và lấy chứng chỉ TLS (hầu hết CA không kiểm tra độ tương đồng về hình thức).
3. **Gửi email / SMS** – Thông điệp chứa các ký tự đồng hình dạng ở một hoặc nhiều vị trí sau:
   * Tên hiển thị của người gửi (ví dụ: `Ηеlрdеѕk`)
   * Dòng chủ đề (`Urgеnt Аctіon Rеquіrеd`)
   * Văn bản siêu liên kết hoặc tên miền đủ điều kiện
4. **Chuỗi chuyển hướng** – Nạn nhân bị chuyển qua các trang web có vẻ vô hại hoặc dịch vụ rút gọn URL trước khi đến máy chủ độc hại dùng để đánh cắp thông tin đăng nhập / phát tán phần mềm độc hại.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Tên máy chủ trông giống dấu phân cách

Một dấu phân cách trực quan có thể khiến **tên miền phụ** do kẻ tấn công sở hữu trông giống như máy chủ đáng tin cậy theo sau là một đường dẫn. Trong một số phông chữ, chữ Hiragana `ん` (U+3093) trông giống `/n` hoặc `/~`. Không giống `/`, ký tự này vẫn là một phần của nhãn DNS. Điều này có thể khiến phần bên trái của tên máy chủ trông như một đường dẫn bên dưới tên miền đáng tin cậy, trong khi tên miền có thể đăng ký thực sự nằm bên phải.<sup>[[7]](#references)</sup>

Đối với thử nghiệm lừa đảo được ủy quyền, hãy đặt tên máy chủ đáng tin cậy và một đường dẫn có vẻ hợp lệ **trước** tên miền do bạn kiểm soát. Ví dụ `https://login.example.comんverify.attacker.invalid/` có thể trông như một đường dẫn bên dưới `login.example.com`, nhưng `attacker.invalid` là phần giữ chỗ cho tên miền có thể đăng ký. Cấu hình DNS và TLS cho toàn bộ tên máy chủ, sau đó kiểm tra liên kết trong ứng dụng thư và trình duyệt dự kiến sử dụng: quy tắc hiển thị IDN có thể hiện nhãn `xn--` đã mã hóa thay vì Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Đoạn `verify` có vẻ là đường dẫn **không** nằm trong `parts.path`; nó nằm bên trong tên máy chủ. Để xem cách thiết lập chiến dịch rộng hơn, hãy xem [Phương pháp luận lừa đảo](./); để biết cách giám sát tên miền giả mạo, hãy xem [Phát hiện lừa đảo](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Các dải Unicode thường bị lạm dụng

Các ví dụ sau đây là những khối Unicode chứa các ký tự thường được dùng để tạo ra những ký tự trông giống nhau giữa các hệ chữ.<sup>[[2]](#references)[[3]](#references)</sup>

| Hệ chữ viết | Phạm vi | Ký tự mẫu | Trông giống như |
|--------|-------|---------------|------------|
| Tiếng Hy Lạp  | U+0370-03FF | `Η` (U+0397) | Chữ Latin `H` |
| Tiếng Hy Lạp  | U+0370-03FF | `ρ` (U+03C1) | Chữ Latin `p` |
| Chữ Kirin | U+0400-04FF | `а` (U+0430) | Chữ Latin `a` |
| Chữ Kirin | U+0400-04FF | `е` (U+0435) | Chữ Latin `e` |
| Chữ Armenia | U+0530-058F | `օ` (U+0585) | Chữ Latin `o` |
| Chữ Cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Chữ Latin `T` |

> Mẹo: Dùng biểu đồ mã Unicode để tra cứu các khối và điểm mã.

## <span class="translation-source-anchor" id="detection-techniques"></span>Kỹ thuật phát hiện

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Kiểm tra tập lệnh hỗn hợp

Email lừa đảo nhắm vào một tổ chức nói tiếng Anh hiếm khi trộn ký tự từ nhiều hệ chữ. Một cách phỏng đoán đơn giản nhưng hiệu quả là:

1. Duyệt qua từng ký tự trong chuỗi được kiểm tra.
2. Ánh xạ điểm mã sang tên hệ chữ hoặc khối Unicode.
3. Cảnh báo nếu có nhiều hơn một hệ chữ **hoặc** nếu các hệ chữ không phải Latin xuất hiện ở những vị trí không mong đợi (tên hiển thị, miền, chủ đề, URL, v.v.).<sup>[[3]](#references)</sup>

Bằng chứng khái niệm bằng Python:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Chuẩn hóa Punycode (miền)

Tên miền quốc tế hóa (IDN) có dạng Unicode và dạng **Punycode** tương thích ASCII với tiền tố `xn--`. Chuyển tên máy chủ sang dạng IDNA/Punycode trước khi đưa vào danh sách cho phép hoặc so sánh, đồng thời giữ lại dạng Unicode để hiển thị.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Từ điển / thuật toán ký tự đồng dạng

Các công cụ như **dnstwist** (`--fuzzers homoglyph`) hoặc **urlcrazy** có thể liệt kê các biến thể tên miền trông giống nhau và hữu ích cho việc chủ động yêu cầu gỡ bỏ / giám sát.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Phòng ngừa & giảm thiểu

* Thực thi các chính sách DMARC/DKIM/SPF nghiêm ngặt – ngăn giả mạo từ các miền không được ủy quyền.
* Triển khai logic phát hiện nêu trên trong **cổng bảo mật email** và quy trình xử lý **SIEM/XSOAR** .
* Đánh dấu hoặc cách ly những thư có miền trong tên hiển thị ≠ miền người gửi.
* Hướng dẫn người dùng: dán văn bản đáng ngờ vào công cụ kiểm tra Unicode, di chuột qua liên kết và tuyệt đối không tin các dịch vụ rút gọn URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Ví dụ thực tế

* Tên hiển thị: `Сonfidеntiаl Ꭲiꮯkеt` (`С` Cyrillic, `е`, `а`; `Ꭲ` Cherokee; `ꮯ` chữ hoa nhỏ Latin).
* Chuỗi miền: `bestseoservices.com` ➜ thư mục municipal `/templates` ➜ `kig.skyvaulyt.ru` ➜ trang đăng nhập Microsoft giả mạo tại `mlcorsftpsswddprotcct.approaches.it.com`, được bảo vệ bằng CAPTCHA OTP tùy chỉnh.
* Giả mạo Spotify: người gửi `Sρօtifս` với liên kết ẩn sau `redirects.ca`.

Các mẫu này bắt nguồn từ nghiên cứu của Unit 42 (tháng 7 năm 2025), minh họa cách kết hợp lạm dụng ký tự đồng hình với chuyển hướng URL và né tránh CAPTCHA để vượt qua phân tích tự động.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ảo ảnh ký tự đồng hình: Không phải mọi thứ đều như vẻ ngoài](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Bảng mã ký tự Unicode](https://www.unicode.org/charts/)
- [3] [Tiêu chuẩn kỹ thuật Unicode số 39: Cơ chế bảo mật Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – công cụ tạo hoán vị tên miền](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – công cụ tạo lỗi chính tả và biến thể tên miền](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Tên miền quốc tế hóa cho ứng dụng (IDNA): Định nghĩa và khung tài liệu](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Xuống hang Hiragana: Khám phá làn sóng tên miền giả mạo mới](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Tên miền quốc tế hóa (IDN) trong Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
