# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Công cụ khôi phục và cắt trích tệp/dữ liệu

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Công cụ cắt trích và khôi phục

Luôn cắt trích từ một **bản sao đã xác minh**, không phải thiết bị gốc. Xem [Thu nhận ảnh đĩa và gắn kết](../image-acquisition-and-mount.md) để biết quy trình thu nhận chỉ đọc và băm.

Các công cụ khác tại [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### Autopsy

Công cụ phổ biến nhất được dùng trong pháp y để trích xuất tệp từ ảnh đĩa là [**Autopsy**](https://www.autopsy.com/download/). Tải xuống, cài đặt và cho công cụ nạp tệp để tìm các tệp "ẩn". Lưu ý rằng Autopsy được xây dựng để hỗ trợ ảnh đĩa và các loại ảnh khác, nhưng không hỗ trợ các tệp thông thường.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** là công cụ phân tích các tệp nhị phân để tìm nội dung được nhúng. **Binwalk v3** là phiên bản viết lại bằng Rust, hỗ trợ trích xuất tự động (`-e`), cắt trích thô các đối tượng đã biết và chưa biết (`-c`), quét đệ quy/Matryoshka (`-M`) và cấu hình số luồng xử lý. Dự án khuyến nghị dùng bản dựng Docker khi cần tất cả trình trích xuất bên ngoài; `cargo install binwalk` cài CLI Rust nhưng không cài các phần phụ thuộc bên ngoài đó.<sup>[[11]](#references)</sup>

**Các lệnh v3 hữu ích**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Cách dùng `--dd='.*'` trong v2 cũ **không phải** là lệnh tương đương với `-c` trong v3; trước tiên hãy kiểm tra `binwalk --version` khi làm theo các lệnh CTF/bài hướng dẫn cũ.<sup>[[11]](#references)</sup>

⚠️  **Lưu ý bảo mật** – Các phiên bản từ **2.1.2b đến 2.3.3** bị ảnh hưởng bởi lỗ hổng **Path Traversal** (CVE-2022-4510); thông báo bảo mật không liệt kê phiên bản pip nào đã được vá. Tránh trích xuất mẫu không đáng tin cậy bằng các bản phát hành bị ảnh hưởng, hoặc cô lập công cụ bằng container/tài khoản UID không có đặc quyền.<sup>[[4]](#references)</sup>

### Foremost

Một công cụ phổ biến khác để tìm tệp ẩn là **foremost**. Bạn có thể tìm tệp cấu hình của foremost tại `/etc/foremost.conf`. Nếu chỉ muốn tìm kiếm một số loại tệp cụ thể, hãy bỏ dấu chú thích trước chúng. Nếu không bỏ dấu chú thích dòng nào, foremost sẽ tìm kiếm các loại tệp được cấu hình mặc định.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** là một công cụ khác có thể dùng để tìm và trích xuất **các tệp được nhúng trong một tệp**. Trong trường hợp này, bạn cần bỏ dấu chú thích trong tệp cấu hình (_/etc/scalpel/scalpel.conf_) ở các loại tệp muốn trích xuất.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Cắt trích tệp phân mảnh bằng Scalpel3

Khi phương pháp khôi phục ưu tiên siêu dữ liệu và các công cụ cắt trích tệp liền khối không khôi phục đầy đủ các tệp bị chia tách, **Scalpel3** có thể ghép lại các định dạng được hỗ trợ bằng trình xác thực tệp/khối. Đây là một bộ mã nguồn khác với lệnh `scalpel` cũ ở trên. Trước tiên, hãy tạo bản đồ khối bắt buộc bằng cách dùng **cùng kích thước khối** như khi cắt trích; nếu đã biết, hãy dùng kích thước cụm của hệ thống tệp lấy từ `fsstat`, hoặc xác định một giá trị có cơ sở trước khi quét ảnh phân vùng. Chỉ chạy trên bản sao đã xác minh và ghi kết quả ra một ổ đĩa riêng.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Thay `4096` bằng kích thước khối đã chọn. `-w` giữ lại cả các ứng viên **PROMISING** lẫn các ứng viên đã được xác thực, còn `-b` ghi các vectơ khối để hỗ trợ kiểm tra bố cục được tái dựng. Tệp thuộc nhóm PROMISING hoặc có phần mở rộng quen thuộc không chứng minh rằng đã khôi phục hoàn chỉnh; hãy xác thực nội dung trước khi sử dụng.<sup>[[13]](#references)[[14]](#references)</sup> Để tìm các phân vùng đã xóa hoặc khoảng trống trước khi cắt trích, hãy xem [Tìm dữ liệu bên ngoài các phân vùng được liệt kê](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Công cụ này có sẵn trong Kali, nhưng bạn có thể tìm thấy tại đây: <https://github.com/simsong/bulk_extractor>

Bulk Extractor có thể quét ảnh chứng cứ và trích xuất **các mảnh pcap**, **các tạo tác mạng (URL, tên miền, IP, MAC, email)** cùng nhiều đối tượng khác **song song bằng nhiều trình quét**.

Bản phát hành v2.1.1 ghi lại cách xây dựng bằng Autotools và thiết lập `-S jpeg_carve_mode=2` để trích xuất tất cả JPEG liền kề.<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

Tập lệnh đi kèm `bulk_diff.py` so sánh hai lần chạy bulk_extractor, còn `bulk_extractor_reader.py` đọc các tệp báo cáo và tính năng.<sup>[[3]](#references)</sup>

### PhotoRec

Bạn có thể tìm thấy công cụ này tại <https://www.cgsecurity.org/wiki/TestDisk_Download>

Công cụ có cả phiên bản GUI và CLI. Bạn có thể chọn **các loại tệp** mà mình muốn PhotoRec tìm kiếm.

![Chạy mọi trình quét, trích xuất JPEG mạnh tay và tạo bodyfile - PhotoRec: Công cụ có cả phiên bản GUI và CLI. Bạn có thể chọn các loại tệp mà mình muốn PhotoRec tìm kiếm](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (ưu tiên siêu dữ liệu)

Trước khi trích xuất dữ liệu thô theo chữ ký, hãy thử khôi phục có xét đến hệ thống tệp khi siêu dữ liệu của phân vùng vẫn có thể phân tích được. Theo mặc định, `tsk_recover` chỉ xuất các tệp chưa được cấp phát; `-a` chọn các tệp đã được cấp phát và `-e` xuất cả hai loại. Đối với ảnh toàn bộ đĩa, truyền **sector bắt đầu** của phân vùng từ `mmls` vào `-o` (không chuyển đổi sang byte). Nếu đầu vào đã là ảnh phân vùng, hãy bỏ qua `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Bước này có thể giữ lại tên và đường dẫn bắt nguồn từ hệ thống tệp mà phương pháp trích xuất theo header/footer không thể giữ; sau đó chạy Foremost, Scalpel hoặc PhotoRec cho các mục bị thiếu hoặc có siêu dữ liệu không dùng được.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (tạo ảnh ổ đĩa bị lỗi)

Khi ổ đĩa vật lý không ổn định, cách làm tốt nhất là **tạo ảnh ổ đĩa trước** và chỉ chạy các công cụ trích xuất trên ảnh đó. `ddrescue` (dự án GNU) tập trung sao chép ổ đĩa bị lỗi một cách đáng tin cậy, đồng thời ghi nhật ký các sector không thể đọc.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Tùy chọn **`--cluster-size`** kiểm soát số sector được sao chép mỗi lần; giá trị nhỏ hơn có thể hữu ích với ổ đĩa chậm.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (khôi phục tệp đã xóa trên EXT 3/4)

Nếu hệ thống tệp nguồn dựa trên Linux EXT, bạn có thể khôi phục các tệp mới bị xóa **mà không cần trích xuất toàn bộ**; các công cụ dựa trên nhật ký này hoạt động trên hệ thống tệp đã được ngắt kết nối hoặc ảnh chỉ đọc.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Lưu ý về khả năng tương thích** – ext4magic đã bị ngừng phát triển; trang dự án cảnh báo rằng các hệ thống tệp hiện tại không còn tương thích với công cụ này.<sup>[[10]](#references)</sup>

> 🛈 Nếu hệ thống tệp được gắn kết sau khi xóa, các khối dữ liệu có thể đã được sử dụng lại – khi đó vẫn cần trích xuất dữ liệu đúng cách (Foremost/Scalpel).

### binvis

Xem [mã nguồn](https://code.google.com/archive/p/binvis/) và [công cụ trên trang web](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Các tính năng của BinVis

- Trực quan và tương tác **trình xem cấu trúc**
- Nhiều biểu đồ cho các điểm cần tập trung khác nhau
- Tập trung vào các phần của mẫu
- **Quan sát chuỗi và tài nguyên**, chẳng hạn trong tệp thực thi PE hoặc ELF
- Tìm **mẫu** để phân tích mật mã trên các tệp
- **Phát hiện** thuật toán đóng gói hoặc mã hóa
- **Nhận diện** kỹ thuật giấu tin qua các mẫu
- So sánh nhị phân **bằng hình ảnh**

BinVis là một **điểm khởi đầu tuyệt vời để làm quen với một mục tiêu chưa biết** trong tình huống phân tích hộp đen.

Sau khi khôi phục một tệp đáng ngờ, hãy làm theo [quy trình phân loại kỹ thuật giấu tin](../../../stego/workflow/README.md#quick-triage-checklist) để phân biệt các tệp được nhúng hoặc byte được nối thêm với nội dung bị ẩn ở cấp độ nội dung.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Các công cụ trích xuất dữ liệu chuyên dụng

### <span class="translation-source-anchor" id="findaes"></span>Tìm AES

Tìm khóa AES bằng cách tìm lịch khóa của chúng. Có thể tìm khóa 128, 192 và 256 bit, chẳng hạn như các khóa được TrueCrypt và BitLocker sử dụng.

Tải xuống [tại đây](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (phân loại sơ bộ các tạo tác đã trích xuất)

[YARA-X](https://github.com/VirusTotal/yara-x) là bản viết lại YARA bằng Rust, được giới thiệu vào năm 2024; VirusTotal cho biết một số quy tắc biểu thức chính quy và vòng lặp phức tạp có thể chạy nhanh hơn đáng kể.<sup>[[5]](#references)</sup> Giao diện dòng lệnh của nó có tên là `yr`, và lệnh `scan` hỗ trợ quét đệ quy, thiết lập số luồng và xuất siêu dữ liệu.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Các công cụ bổ trợ

Bạn có thể dùng [**viu** ](https://github.com/atanunq/viu)để xem hình ảnh từ terminal.  \
Bạn có thể dùng công cụ dòng lệnh Linux **pdftotext** để chuyển PDF thành văn bản và đọc.







## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ghi chú phát hành Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [Tệp README của bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [Tệp README của các công cụ Python bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Lỗ hổng path traversal trong binwalk (CVE-2022-4510) - Cơ sở dữ liệu khuyến cáo bảo mật GitHub](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA đã chết, YARA-X muôn năm - Blog VirusTotal](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [Lệnh CLI của YARA-X](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Tài liệu hướng dẫn GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Tài liệu hướng dẫn ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Tình trạng dự án ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [README của Binwalk v3](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: tài liệu hướng dẫn tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [README của Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Tài liệu hướng dẫn Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Quy trình kiểm thử Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
