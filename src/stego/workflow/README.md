# <span class="translation-source-anchor" id="stego-workflow"></span>Quy trình Stego

{{#include ../../banners/hacktricks-training.md}}

Hầu hết các bài toán stego được giải nhanh hơn bằng cách phân loại có hệ thống thay vì thử ngẫu nhiên các công cụ.

## <span class="translation-source-anchor" id="core-flow"></span>Quy trình cốt lõi

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Danh sách kiểm tra phân loại nhanh

Mục tiêu là trả lời hiệu quả hai câu hỏi:

1. Vùng chứa/định dạng thực sự là gì?
2. Payload nằm trong siêu dữ liệu, các byte được nối thêm, tệp nhúng hay stego ở cấp nội dung?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Xác định vùng chứa

```bash
file target
ls -lah target
```

Nếu `file` và phần mở rộng không khớp nhau, hãy kiểm tra chữ ký thay vì tin vào hậu tố. `file` cũng dùng phương pháp heuristic và có thể bị đánh lừa bởi đầu vào sai định dạng hoặc polyglot. Khi phù hợp, hãy xem các định dạng phổ biến là vùng chứa (ví dụ: tài liệu OOXML là các gói ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Tìm siêu dữ liệu và chuỗi dễ thấy

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Thử nhiều kiểu mã hóa:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Kiểm tra dữ liệu được nối thêm / tệp nhúng

```bash
binwalk target
binwalk -e target
```

Nếu trích xuất thất bại nhưng phát hiện được chữ ký, hãy tự cắt tại các offset bằng `dd`, rồi chạy lại `file` trên vùng đã cắt.

Nếu điểm xuất phát là ảnh đĩa chứ không phải tệp đã khôi phục, trước tiên hãy dùng [các công cụ pháp chứng để cắt và khôi phục tệp](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) nhằm khôi phục các tệp tiềm năng; sau đó tiếp tục quy trình này trên từng tệp.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Nếu là hình ảnh

- Kiểm tra điểm bất thường: `magick identify -verbose file`
- Nếu là PNG/BMP, liệt kê các bit-plane/LSB: `zsteg -a file.png`
- Xác thực cấu trúc PNG: `pngcheck -v file.png`
- Dùng các bộ lọc hình ảnh (Stegsolve / StegoVeritas) khi nội dung có thể được làm lộ qua các phép biến đổi kênh/plane.

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Nếu là âm thanh

- Trước tiên, xem spectrogram (Sonic Visualiser)
- Giải mã/kiểm tra luồng: `ffmpeg -v info -i file -f null -`
- Nếu âm thanh giống các âm điệu có cấu trúc, hãy thử giải mã DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Các công cụ cơ bản

Các công cụ này phát hiện những trường hợp phổ biến ở cấp container: tải trọng siêu dữ liệu, byte được nối thêm và tệp nhúng được ngụy trang bằng phần mở rộng.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Kho lưu trữ: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Kho mã nguồn dự án: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Container, dữ liệu nối thêm và thủ thuật đa định dạng

Nhiều thử thách steganography có thêm byte sau một tệp hợp lệ hoặc các kho lưu trữ nhúng được ngụy trang bằng phần mở rộng.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Tải trọng được nối thêm

Nhiều định dạng bỏ qua các byte ở cuối. Có thể nối ZIP/PDF/script vào một container hình ảnh/âm thanh.

Kiểm tra nhanh:

```bash
binwalk file
tail -c 200 file | xxd
```

Nếu biết độ lệch, hãy trích xuất bằng `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Byte ma thuật

Khi `file` bị nhầm lẫn, hãy tìm byte ma thuật bằng `xxd` rồi so sánh với các chữ ký đã biết:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP ngụy trang

Hãy thử `7z` và `unzip` ngay cả khi phần mở rộng không cho biết đó là tệp ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Những điểm bất thường gần với stego

Các liên kết nhanh về những dạng thường xuất hiện bên cạnh stego (QR từ dữ liệu nhị phân, chữ nổi Braille, v.v.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Mã QR từ dữ liệu nhị phân

Nếu độ dài của một khối dữ liệu là số chính phương, nó có thể là dữ liệu pixel thô của ảnh/mã QR.

```python
import math
math.isqrt(2500)  # 50
```

Công cụ chuyển dữ liệu nhị phân thành hình ảnh:

- Công cụ hỗ trợ ảnh nhị phân dCode.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Chữ nổi Braille

- Trình dịch chữ nổi Braille của Branah.<sup>[[6]](#references)</sup>

Để xem các bộ sưu tập rộng hơn về tiện ích steganography và tài nguyên dành riêng cho từng kỹ thuật, hãy tham khảo bộ công cụ stego-toolkit đi kèm và danh sách được 0xRick tuyển chọn.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [DominicBreuker/stego-toolkit - Ảnh Docker tích hợp các công cụ steganography phổ biến nhất](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston và cộng sự — Quy ước đóng gói mở ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Ảnh nhị phân](https://www.dcode.fr/binary-image)
- [6] [Branah — Trình dịch chữ nổi Braille](https://www.branah.com/braille-translator)
- [7] [0xRick - Tài nguyên về steganography](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
