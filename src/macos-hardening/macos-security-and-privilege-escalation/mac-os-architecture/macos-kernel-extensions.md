# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Phần mở rộng nhân macOS & kernelcache

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Phần mở rộng nhân (kext) là các **gói** có phần mở rộng **`.kext`** , được **nạp trực tiếp vào không gian nhân macOS**, cung cấp chức năng bổ sung cho hệ điều hành chính.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Trạng thái ngừng hỗ trợ & DriverKit / Phần mở rộng hệ thống  
Bắt đầu từ **macOS Catalina (10.15)** , Apple đánh dấu hầu hết KPI cũ là *không còn được khuyến nghị sử dụng* và giới thiệu các framework **System Extensions & DriverKit** chạy trong **không gian người dùng**. Kể từ **macOS Big Sur (11)** , hệ điều hành sẽ *từ chối nạp* các kext của bên thứ ba phụ thuộc vào KPI đã không còn được khuyến nghị sử dụng, trừ khi máy được khởi động ở chế độ **Bảo mật giảm** . Trên Apple Silicon, việc bật kext còn yêu cầu người dùng:

1. Khởi động lại vào **Chế độ khôi phục** → *Tiện ích bảo mật khởi động*.
2. Chọn **Bảo mật giảm** và đánh dấu **“Cho phép người dùng quản lý phần mở rộng nhân từ các nhà phát triển đã được xác định”**.
3. Khởi động lại và phê duyệt kext trong **Cài đặt hệ thống → Quyền riêng tư & Bảo mật**.

Trình điều khiển ở không gian người dùng được viết bằng DriverKit/Phần mở rộng hệ thống giúp **giảm đáng kể bề mặt tấn công** , vì sự cố hoặc lỗi hỏng bộ nhớ chỉ giới hạn trong một tiến trình được cô lập bằng sandbox thay vì không gian nhân.<sup>[[1]](#references)</sup>  

> 📝 Kể từ macOS Sequoia (15), Apple đã loại bỏ hoàn toàn một số KPI mạng và USB cũ – giải pháp duy nhất tương thích với các phiên bản tương lai dành cho nhà cung cấp là chuyển sang Phần mở rộng hệ thống.

### <span class="translation-source-anchor" id="requirements"></span>Yêu cầu

Rõ ràng, khả năng này mạnh đến mức **việc nạp phần mở rộng nhân khá phức tạp**. Đây là các **yêu cầu** mà phần mở rộng nhân phải đáp ứng để được nạp:

- Khi **vào chế độ khôi phục**, phải **cho phép nạp các phần mở rộng nhân** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Phần mở rộng nhân phải được **ký bằng chứng chỉ ký mã dành cho nhân**, chứng chỉ này chỉ có thể được **Apple cấp**. Apple sẽ xem xét kỹ công ty và lý do cần có phần mở rộng này.
- Phần mở rộng nhân cũng phải được **công chứng** để Apple có thể kiểm tra mã độc.
- Sau đó, người dùng **root** mới có thể **nạp phần mở rộng nhân** , và các tệp bên trong gói phải **thuộc sở hữu của root**.
- Trong quá trình tải lên, gói phải được chuẩn bị tại một **vị trí được bảo vệ, không thuộc quyền root**: `/Library/StagedExtensions` (yêu cầu quyền `com.apple.rootless.storage.KernelExtensionManagement`).
- Cuối cùng, khi cố gắng nạp phần mở rộng, người dùng sẽ [**nhận được yêu cầu xác nhận**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) và nếu chấp thuận, máy tính phải được **khởi động lại** để nạp phần mở rộng.

### <span class="translation-source-anchor" id="loading-process"></span>Quy trình nạp

Trong Catalina, quy trình diễn ra như sau: Điều đáng chú ý là quá trình **xác minh** diễn ra trong **không gian người dùng**. Tuy nhiên, chỉ các ứng dụng có quyền **`com.apple.private.security.kext-management`** mới có thể **yêu cầu nhân nạp một phần mở rộng**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. CLI **`kextutil`** **khởi chạy** quy trình **xác minh** để nạp phần mở rộng
   - Nó sẽ giao tiếp với **`kextd`** bằng cách gửi qua một **dịch vụ Mach**.
2. **`kextd`** sẽ kiểm tra một số thứ, chẳng hạn như **chữ ký**
   - Nó sẽ giao tiếp với **`syspolicyd`** để **kiểm tra** xem phần mở rộng có thể được **tải** hay không.
3. **`syspolicyd`** sẽ **nhắc** **người dùng** nếu phần mở rộng chưa từng được tải trước đó.
   - **`syspolicyd`** sẽ báo kết quả cho **`kextd`**
4. Cuối cùng, **`kextd`** sẽ có thể **yêu cầu nhân tải** phần mở rộng

Nếu **`kextd`** không khả dụng, **`kextutil`** có thể thực hiện các bước kiểm tra tương tự.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Liệt kê và quản lý (các kext đã tải)

`kextstat` từng là công cụ truyền thống nhưng đã **bị khai tử** trong các bản phát hành macOS gần đây. Giao diện hiện đại là **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Cú pháp cũ vẫn được cung cấp để tham khảo:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

Có thể dùng `kmutil inspect` để **xuất nội dung của một Kernel Collection (KC)** hoặc xác minh rằng một kext giải quyết được mọi phụ thuộc ký hiệu:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Bộ nhớ đệm kernel

> [!CAUTION]
> Mặc dù các phần mở rộng nhân được cho là nằm trong `/System/Library/Extensions/`, nếu bạn mở thư mục này thì **sẽ không tìm thấy tệp nhị phân nào**. Đó là do **kernelcache** ; để dịch ngược một `.kext`, bạn cần tìm cách lấy được nó.

**kernelcache** là **phiên bản nhân XNU đã được biên dịch và liên kết trước**, cùng với các **trình điều khiển** thiết bị thiết yếu và **phần mở rộng nhân**. Nó được lưu trữ ở định dạng **đã nén** và được giải nén vào bộ nhớ trong quá trình khởi động. Kernelcache giúp **rút ngắn thời gian khởi động** nhờ có sẵn phiên bản nhân và các trình điều khiển quan trọng sẵn sàng chạy, giảm thời gian và tài nguyên vốn sẽ phải dùng để tải và liên kết động các thành phần này khi khởi động.

Lợi ích chính của kernelcache là **tốc độ tải** và mọi mô-đun đều được liên kết trước (không bị cản trở bởi thời gian tải). Sau khi tất cả mô-đun được liên kết trước, KXLD có thể được gỡ khỏi bộ nhớ, vì vậy **XNU không thể tải KEXT mới.**

> [!TIP]
> Công cụ [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) giải mã các vùng chứa AEA (Apple Encrypted Archive / tài sản AEA) của Apple — định dạng vùng chứa mã hóa mà Apple sử dụng cho tài sản OTA và một số thành phần IPSW — và có thể tạo ra tệp lưu trữ .dmg/tài sản bên trong, sau đó bạn có thể giải nén bằng các công cụ aastuff được cung cấp.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Kernelcache cục bộ
  
Trên iOS, nó nằm ở **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; trên macOS, bạn có thể tìm bằng: **`find / -name "kernelcache" 2>/dev/null`** \
Trong trường hợp của tôi, trên macOS, tôi tìm thấy nó ở:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Bạn cũng có thể tìm thấy [**kernelcache của phiên bản 14 có ký hiệu**](https://x.com/tihmstar/status/1295814618242318337?lang=en) tại đây.

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Được nén bằng IMG4 / BVX2 (LZFSE)

Định dạng tệp IMG4 là định dạng vùng chứa được Apple sử dụng trên các thiết bị iOS và macOS để **lưu trữ và xác minh chương trình cơ sở** (chẳng hạn như **kernelcache**) một cách an toàn. Định dạng IMG4 bao gồm một phần đầu và một số thẻ đóng gói các phần dữ liệu khác nhau, bao gồm tải trọng thực tế (chẳng hạn như kernel hoặc bộ nạp khởi động), chữ ký và một tập hợp thuộc tính manifest. Định dạng này hỗ trợ xác minh mật mã, cho phép thiết bị xác nhận tính xác thực và tính toàn vẹn của thành phần chương trình cơ sở trước khi thực thi.

Thông thường, định dạng này gồm các thành phần sau:

- **Tải trọng (IM4P)**:
  - Thường được nén (LZFSE4, LZSS, …)
  - Có thể được mã hóa tùy chọn
- **Bản kê khai (IM4M)**:
  - Chứa chữ ký
  - Từ điển Khóa/Giá trị bổ sung
- **Thông tin khôi phục (IM4R)**:
  - Còn được gọi là APNonce
  - Ngăn phát lại một số bản cập nhật
  - TÙY CHỌN: Thông thường không có mục này

Giải nén Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Giải ký hiệu kernel bằng Disarm

**`Disarm`** cho phép giải ký hiệu các hàm từ kernelcache bằng cách sử dụng các bộ so khớp. Các bộ so khớp này chỉ là những quy tắc mẫu đơn giản (các dòng văn bản) cho Disarm biết cách nhận diện và tự động giải ký hiệu các hàm, đối số cũng như chuỗi panic/log bên trong tệp nhị phân.

Về cơ bản, bạn chỉ định chuỗi mà một hàm sử dụng, rồi Disarm sẽ tìm và **giải ký hiệu chuỗi đó**.

Bạn có thể tìm một số `xnu.matchers` trong [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) ở phần **`Matchers`** . Bạn cũng có thể tạo bộ so khớp của riêng mình.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Tải xuống

**IPSW (Phần mềm iPhone/iPad)** là định dạng gói chương trình cơ sở của Apple được dùng để khôi phục thiết bị, cập nhật và đóng gói toàn bộ chương trình cơ sở. Ngoài những thứ khác, định dạng này chứa **kernelcache**.

- [**GitHub của KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

Trong [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases), bạn có thể tìm thấy tất cả các bộ công cụ gỡ lỗi kernel. Bạn có thể tải xuống, gắn kết, mở bằng công cụ [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), truy cập thư mục **`.kext`** và **trích xuất** nó.

Kiểm tra các ký hiệu bằng:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Đôi khi Apple phát hành **kernelcache** kèm theo **symbol**. Bạn có thể tải xuống một số firmware có symbol bằng cách truy cập các liên kết trên những trang đó. Firmware sẽ chứa **kernelcache** cùng các tệp khác.

Để **trích xuất** kernel cache, bạn có thể làm như sau:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Một cách khác để **trích xuất** các tệp là đổi phần mở rộng từ `.ipsw` thành `.zip`, rồi **giải nén** tệp đó.

Sau khi trích xuất firmware, bạn sẽ nhận được một tệp như sau: **`kernelcache.release.iphone14`**. Tệp này ở định dạng **IMG4** ; bạn có thể trích xuất thông tin cần thiết bằng:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Kiểm tra kernelcache

Kiểm tra xem kernelcache có symbol hay không bằng lệnh

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Với cách này, giờ đây chúng ta có thể **trích xuất tất cả phần mở rộng** hoặc **phần mở rộng bạn quan tâm:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Các lỗ hổng và kỹ thuật khai thác gần đây

| Năm | CVE | Tóm tắt |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Lỗi logic trong **`storagekitd`** cho phép kẻ tấn công *root* đăng ký một gói hệ thống tệp độc hại, cuối cùng tải một **kext chưa được ký**, **vượt qua tính năng Bảo vệ toàn vẹn hệ thống (SIP)** và cho phép duy trì rootkit. Đã được vá trong macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Daemon cài đặt có entitlement `com.apple.rootless.install` có thể bị lợi dụng để thực thi các tập lệnh sau cài đặt tùy ý, vô hiệu hóa SIP và tải các kext tùy ý. <sup>[[3]](#references)</sup> |

**Bài học dành cho đội red team**

1. **Tìm các daemon có entitlement (`codesign -dvv /path/bin | grep entitlements`) tương tác với Disk Arbitration, Installer hoặc Kext Management.**  
2. **Việc lợi dụng các lỗ hổng vượt qua SIP hầu như luôn cho phép tải kext → thực thi mã trong kernel**.

**Mẹo phòng thủ**

*Luôn bật SIP*, theo dõi các lệnh gọi `kmutil load`/`kmutil create -n aux` xuất phát từ tệp nhị phân không phải của Apple và cảnh báo khi có bất kỳ thao tác ghi nào vào `/Library/Extensions`. Các sự kiện Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` cung cấp khả năng giám sát gần như theo thời gian thực.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Gỡ lỗi nhân macOS và kext

Quy trình được Apple khuyến nghị là tạo một **Kernel Debug Kit (KDK)** khớp với bản dựng đang chạy, sau đó kết nối **LLDB** qua phiên mạng **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Gỡ lỗi cục bộ một lần khi xảy ra kernel panic

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Gỡ lỗi trực tiếp từ xa bằng một máy Mac khác

1. Tải xuống và cài đặt phiên bản **KDK** chính xác dành cho máy đích.
2. Kết nối máy Mac đích với máy Mac chủ bằng **cáp USB-C hoặc Thunderbolt**.
3. Trên **máy đích**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Trên **máy chủ**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Kết nối LLDB với một kext đã tải cụ thể

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP chỉ cung cấp giao diện **chỉ đọc** . Để đo đạc động, bạn cần vá tệp nhị phân trên đĩa, tận dụng **kỹ thuật hook hàm nhân** (ví dụ: `mach_override`) hoặc chuyển trình điều khiển sang **trình ảo hóa** để có đầy đủ quyền đọc/ghi.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Bảo mật DriverKit cho macOS - Hướng dẫn bảo mật nền tảng Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Phân tích CVE-2024-44243, lỗ hổng vượt qua System Integrity Protection trên macOS thông qua tiện ích mở rộng nhân - Blog bảo mật Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft phát hiện lỗ hổng macOS mới, Shrootless, có thể vượt qua System Integrity Protection - Blog bảo mật Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
