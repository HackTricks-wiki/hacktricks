# <span class="translation-source-anchor" id="macos-sip"></span>SIP của macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Thông tin cơ bản**

**Bảo vệ toàn vẹn hệ thống (SIP)** trong macOS là cơ chế được thiết kế để ngăn cả những người dùng có đặc quyền cao nhất thực hiện các thay đổi trái phép đối với những thư mục hệ thống quan trọng. Tính năng này đóng vai trò thiết yếu trong việc duy trì tính toàn vẹn của hệ thống bằng cách hạn chế các thao tác như thêm, sửa đổi hoặc xóa tệp trong những khu vực được bảo vệ. Các thư mục chính được SIP bảo vệ bao gồm:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Các quy tắc chi phối hoạt động của SIP được xác định trong tệp cấu hình tại **`/System/Library/Sandbox/rootless.conf`**. Trong tệp này, các đường dẫn có tiền tố dấu hoa thị (\*) được đánh dấu là ngoại lệ so với những hạn chế nghiêm ngặt của SIP.

Hãy xem ví dụ dưới đây:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Đoạn này cho thấy mặc dù SIP thường bảo vệ thư mục **`/usr`** , nhưng vẫn có một số thư mục con cụ thể (`/usr/libexec/cups`, `/usr/local` và `/usr/share/man`) cho phép sửa đổi, như được biểu thị bằng dấu hoa thị (\*) đứng trước các đường dẫn này.

Để kiểm tra một thư mục hoặc tệp có được SIP bảo vệ hay không, bạn có thể dùng lệnh **`ls -lOd`** để kiểm tra xem có cờ **`restricted`** hoặc **`sunlnk`** hay không. Ví dụ:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

Trong trường hợp này, cờ **`sunlnk`** cho biết bản thân thư mục `/usr/libexec/cups` **không thể bị xóa**, dù các tệp bên trong có thể được tạo, sửa đổi hoặc xóa.

Mặt khác:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Ở đây, cờ **`restricted`** cho biết thư mục `/usr/libexec` được SIP bảo vệ. Trong thư mục được SIP bảo vệ, không thể tạo, sửa đổi hoặc xóa tệp.

Ngoài ra, nếu một tệp chứa **thuộc tính** mở rộng **`com.apple.rootless`** , tệp đó cũng sẽ được **SIP bảo vệ**.

> [!TIP]
> Lưu ý rằng hook **Sandbox** **`hook_vnode_check_setextattr`** ngăn mọi nỗ lực sửa đổi thuộc tính mở rộng **`com.apple.rootless`.**

**SIP cũng hạn chế các thao tác khác của root** , chẳng hạn như:

- Nạp các phần mở rộng kernel không đáng tin cậy
- Lấy cổng tác vụ của các tiến trình do Apple ký
- Sửa đổi các biến NVRAM
- Cho phép gỡ lỗi kernel

Các tùy chọn được lưu trong biến nvram dưới dạng cờ bit (`csr-active-config` trên Intel; còn `lp-sip0` được đọc từ Cây thiết bị đã khởi động trên ARM). Bạn có thể tìm các cờ trong mã nguồn XNU tại `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Trạng thái SIP

Bạn có thể kiểm tra xem SIP có được bật trên hệ thống của mình hay không bằng lệnh sau:

```bash
csrutil status
```

Nếu cần tắt SIP, bạn phải khởi động lại máy tính vào chế độ khôi phục (bằng cách nhấn Command+R khi khởi động), sau đó thực thi lệnh sau:

```bash
csrutil disable
```

Nếu muốn giữ SIP bật nhưng loại bỏ các biện pháp bảo vệ gỡ lỗi, bạn có thể thực hiện bằng cách:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Các hạn chế khác

- **Không cho phép tải các phần mở rộng kernel chưa được ký** (kext), đảm bảo chỉ các phần mở rộng đã xác minh mới tương tác với kernel hệ thống.
- **Ngăn chặn việc gỡ lỗi** các tiến trình hệ thống macOS, bảo vệ các thành phần cốt lõi của hệ thống khỏi việc truy cập và sửa đổi trái phép.
- **Ngăn các công cụ** như dtrace kiểm tra các tiến trình hệ thống, qua đó bảo vệ thêm tính toàn vẹn trong hoạt động của hệ thống.

[**Tìm hiểu thêm về SIP trong buổi nói chuyện này**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Các quyền liên quan đến SIP**

- `com.apple.rootless.xpc.bootstrap`: Kiểm soát launchd
- `com.apple.rootless.install[.heritable]`: Truy cập hệ thống tệp
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Quản lý UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: Khả năng thiết lập XPC
- `com.apple.rootless.xpc.effective-root`: Quyền root thông qua launchd XPC
- `com.apple.rootless.restricted-block-devices`: Truy cập thiết bị khối thô
- `com.apple.rootless.internal.installer-equivalent`: Toàn quyền truy cập hệ thống tệp
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Toàn quyền truy cập NVRAM
- `com.apple.rootless.storage.label`: Sửa đổi các tệp bị hạn chế bởi xattr com.apple.rootless với nhãn tương ứng
- `com.apple.rootless.volume.VM.label`: Duy trì bộ nhớ hoán đổi VM trên ổ đĩa

## <span class="translation-source-anchor" id="sip-bypasses"></span>Các cách vượt qua SIP

Vượt qua SIP cho phép kẻ tấn công:

- **Truy cập dữ liệu người dùng**: Đọc dữ liệu nhạy cảm của người dùng như thư, tin nhắn và lịch sử Safari từ tất cả các tài khoản người dùng.
- **Vượt qua TCC**: Thao túng trực tiếp cơ sở dữ liệu TCC (Tính minh bạch, Sự đồng thuận và Kiểm soát) để cấp quyền truy cập trái phép vào webcam, micrô và các tài nguyên khác.
- **Thiết lập khả năng tồn tại dai dẳng**: Đặt phần mềm độc hại vào các vị trí được SIP bảo vệ, khiến chúng khó bị loại bỏ, ngay cả khi có quyền root. Điều này cũng bao gồm khả năng can thiệp vào Công cụ loại bỏ phần mềm độc hại (MRT).
- **Nạp tiện ích mở rộng nhân**: Mặc dù có thêm các biện pháp bảo vệ, việc vô hiệu hóa SIP sẽ đơn giản hóa quá trình nạp các tiện ích mở rộng nhân chưa được ký.

### <span class="translation-source-anchor" id="installer-packages"></span>Gói cài đặt

**Các gói cài đặt được ký bằng chứng chỉ của Apple** có thể vượt qua các biện pháp bảo vệ của SIP. Điều này có nghĩa là ngay cả các gói được ký bởi nhà phát triển thông thường cũng sẽ bị chặn nếu chúng tìm cách sửa đổi các thư mục được SIP bảo vệ.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Tệp SIP không tồn tại

Một kẽ hở tiềm tàng là nếu một tệp được chỉ định trong **`rootless.conf` nhưng hiện không tồn tại**, thì tệp đó có thể được tạo. Phần mềm độc hại có thể khai thác điều này để **duy trì sự hiện diện** trên hệ thống. Ví dụ: một chương trình độc hại có thể tạo tệp .plist trong `/System/Library/LaunchDaemons` nếu tệp này được liệt kê trong `rootless.conf` nhưng chưa tồn tại.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Quyền **`com.apple.rootless.install.heritable`** cho phép vượt qua SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Người ta phát hiện có thể **thay gói cài đặt sau khi hệ thống xác minh chữ ký** mã của gói, sau đó hệ thống sẽ cài đặt gói độc hại thay vì gói ban đầu. Vì các thao tác này do **`system_installd`** thực hiện, chúng có thể giúp vượt qua SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Nếu một gói được cài đặt từ ảnh đĩa đã gắn kết hoặc ổ đĩa ngoài, **trình cài đặt** sẽ **thực thi** tệp nhị phân từ **hệ thống tệp đó** (thay vì từ một vị trí được SIP bảo vệ), khiến **`system_installd`** thực thi một tệp nhị phân tùy ý.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Các nhà nghiên cứu trong bài đăng trên blog này**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) đã phát hiện một lỗ hổng trong cơ chế Bảo vệ tính toàn vẹn hệ thống (SIP) của macOS, được đặt tên là lỗ hổng 'Shrootless'. Lỗ hổng này xoay quanh daemon **`system_installd`** , có quyền **`com.apple.rootless.install.heritable`**, cho phép mọi tiến trình con của nó vượt qua các hạn chế về hệ thống tệp của SIP.<sup>[[4]](#references)</sup>

Daemon **`system_installd`** sẽ cài đặt các gói được **Apple** ký.

Các nhà nghiên cứu phát hiện rằng trong quá trình cài đặt một gói được Apple ký (tệp .pkg), **`system_installd`** sẽ **chạy** mọi tập lệnh **sau cài đặt** có trong gói. Các tập lệnh này được thực thi bởi trình bao mặc định **`zsh`**, trình bao này tự động **chạy** các lệnh từ tệp **`/etc/zshenv`** nếu tệp đó tồn tại, ngay cả ở chế độ không tương tác. Kẻ tấn công có thể khai thác hành vi này: bằng cách tạo tệp `/etc/zshenv` độc hại và chờ **`system_installd` gọi `zsh`**, chúng có thể thực hiện các thao tác tùy ý trên thiết bị.<sup>[[4]](#references)</sup>

Ngoài ra, người ta phát hiện **có thể dùng `/etc/zshenv` như một kỹ thuật tấn công tổng quát**, không chỉ để vượt qua SIP. Mỗi hồ sơ người dùng đều có tệp `~/.zshenv`, hoạt động giống như `/etc/zshenv` nhưng không cần quyền root. Tệp này có thể được dùng làm cơ chế duy trì sự hiện diện, được kích hoạt mỗi khi `zsh` khởi động, hoặc làm cơ chế nâng cao đặc quyền. Nếu người dùng quản trị viên nâng quyền lên root bằng `sudo -s` hoặc `sudo <command>`, tệp `~/.zshenv` sẽ được kích hoạt, qua đó nâng quyền lên root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

Trong [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/), người ta phát hiện ra rằng tiến trình **`system_installd`** tương tự vẫn có thể bị lợi dụng vì nó đặt **tập lệnh sau cài đặt bên trong một thư mục có tên ngẫu nhiên được SIP bảo vệ, nằm trong `/tmp`**. Vấn đề là bản thân **`/tmp` không được SIP bảo vệ**, vì vậy có thể **gắn kết** một **ảnh đĩa ảo lên đó**; sau đó, **trình cài đặt** sẽ đặt **tập lệnh sau khi cài đặt** vào đó, **tháo kết nối** ảnh đĩa ảo, **tạo lại** tất cả **thư mục** và **thêm** tập lệnh **sau khi cài đặt** cùng với **mã tải trọng** để thực thi.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[tiện ích fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Một lỗ hổng được phát hiện trong đó **`fsck_cs`** bị đánh lừa khiến làm hỏng một tệp quan trọng, do khả năng đi theo **liên kết tượng trưng**. Cụ thể, kẻ tấn công tạo một liên kết từ _`/dev/diskX`_ đến tệp `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Việc chạy **`fsck_cs`** trên _`/dev/diskX`_ dẫn đến làm hỏng `Info.plist`. Tính toàn vẹn của tệp này rất quan trọng đối với SIP (Bảo vệ tính toàn vẹn hệ thống) của hệ điều hành, vốn kiểm soát việc tải các phần mở rộng kernel. Khi tệp bị hỏng, khả năng quản lý các ngoại lệ kernel của SIP bị suy giảm.<sup>[[6]](#references)</sup>

Các lệnh khai thác lỗ hổng này là:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Việc khai thác lỗ hổng này gây ra những hậu quả nghiêm trọng. Tệp `Info.plist`, vốn thường chịu trách nhiệm quản lý quyền cho các phần mở rộng kernel, trở nên vô hiệu. Điều này khiến không thể đưa một số phần mở rộng vào danh sách chặn, chẳng hạn như `AppleHWAccess.kext`. Do cơ chế kiểm soát của SIP bị vô hiệu hóa, phần mở rộng này có thể được tải, qua đó cấp quyền đọc và ghi trái phép vào RAM của hệ thống.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Gắn kết đè lên các thư mục được SIP bảo vệ](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Có thể gắn kết một hệ thống tệp mới đè lên **các thư mục được SIP bảo vệ để vượt qua cơ chế bảo vệ**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Vượt qua cơ chế nâng cấp (2016)](https://objective-see.org/blog/blog_0x14.html)

Hệ thống được thiết lập để khởi động từ ảnh đĩa trình cài đặt nhúng bên trong `Install macOS Sierra.app` nhằm nâng cấp hệ điều hành, sử dụng tiện ích `bless`. Lệnh được dùng như sau:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Tính bảo mật của quy trình này có thể bị xâm phạm nếu kẻ tấn công chỉnh sửa ảnh nâng cấp (`InstallESD.dmg`) trước khi khởi động. Chiến thuật này bao gồm việc thay thế trình nạp động (dyld) bằng một phiên bản độc hại (`libBaseIA.dylib`). Việc thay thế này khiến mã của kẻ tấn công được thực thi khi trình cài đặt khởi chạy.<sup>[[7]](#references)</sup>

Mã của kẻ tấn công giành quyền kiểm soát trong quá trình nâng cấp, khai thác sự tin cậy của hệ thống đối với trình cài đặt. Cuộc tấn công diễn ra bằng cách thay đổi ảnh `InstallESD.dmg` thông qua kỹ thuật swizzling phương thức, đặc biệt nhắm vào phương thức `extractBootBits`. Điều này cho phép chèn mã độc trước khi ảnh đĩa được sử dụng.<sup>[[7]](#references)</sup>

Ngoài ra, bên trong `InstallESD.dmg` còn có `BaseSystem.dmg`, đóng vai trò là hệ thống tệp gốc của mã nâng cấp. Việc chèn một thư viện động vào đây cho phép mã độc hoạt động trong một tiến trình có khả năng thay đổi các tệp ở cấp hệ điều hành, làm tăng đáng kể nguy cơ hệ thống bị xâm phạm.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

Trong bài nói chuyện này tại [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk), người ta trình bày cách **`systemmigrationd`** (có thể vượt qua SIP) thực thi một tập lệnh **bash** và một tập lệnh **perl** , có thể bị khai thác thông qua các biến môi trường **`BASH_ENV`** và **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Như [**được trình bày chi tiết trong bài đăng blog này**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), một tập lệnh `postinstall` trong các gói `InstallAssistant.pkg` được phép thực thi:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

và có thể tạo một liên kết tượng trưng trong `${SHARED_SUPPORT_PATH}/SharedSupport.dmg`, cho phép người dùng **bỏ giới hạn đối với bất kỳ tệp nào, qua mặt cơ chế bảo vệ SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Entitlement **`com.apple.rootless.install`** cho phép vượt qua SIP

Entitlement `com.apple.rootless.install` được biết đến là có thể vượt qua Cơ chế bảo vệ tính toàn vẹn hệ thống (SIP) trên macOS. Entitlement này từng được đề cập đáng chú ý liên quan đến [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

Trong trường hợp cụ thể này, dịch vụ XPC của hệ thống nằm tại `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` có entitlement này. Điều này cho phép tiến trình liên quan bỏ qua các ràng buộc của SIP. Ngoài ra, dịch vụ này đáng chú ý còn cung cấp một phương thức cho phép di chuyển tệp mà không áp dụng bất kỳ biện pháp bảo mật nào.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Ảnh chụp nhanh hệ thống được niêm phong

Ảnh chụp nhanh hệ thống được niêm phong là một tính năng Apple giới thiệu trong **macOS Big Sur (macOS 11)** , như một phần của cơ chế **Bảo vệ tính toàn vẹn hệ thống (SIP)** , nhằm cung cấp thêm một lớp bảo mật và duy trì tính ổn định của hệ thống. Về cơ bản, đây là các phiên bản chỉ đọc của ổ đĩa hệ thống.

Sau đây là phần giải thích chi tiết hơn:

1. **Hệ thống bất biến**: Ảnh chụp nhanh hệ thống được niêm phong giúp ổ đĩa hệ thống macOS trở nên “bất biến”, nghĩa là không thể sửa đổi. Điều này ngăn mọi thay đổi trái phép hoặc vô tình đối với hệ thống có thể làm tổn hại đến bảo mật hoặc tính ổn định của hệ thống.
2. **Cập nhật phần mềm hệ thống**: Khi bạn cài đặt bản cập nhật hoặc nâng cấp macOS, macOS sẽ tạo một ảnh chụp nhanh hệ thống mới. Sau đó, ổ đĩa khởi động macOS dùng **APFS (Hệ thống tệp Apple)** để chuyển sang ảnh chụp nhanh mới này. Toàn bộ quá trình áp dụng bản cập nhật trở nên an toàn và đáng tin cậy hơn, vì hệ thống luôn có thể quay lại ảnh chụp nhanh trước đó nếu xảy ra sự cố trong quá trình cập nhật.
3. **Tách biệt dữ liệu**: Cùng với khái niệm tách biệt ổ đĩa Dữ liệu và Hệ thống được giới thiệu trong macOS Catalina, tính năng Ảnh chụp nhanh hệ thống được niêm phong đảm bảo mọi dữ liệu và cài đặt của bạn được lưu trữ trên một ổ đĩa "**Dữ liệu**" riêng biệt. Việc tách biệt này giúp dữ liệu của bạn độc lập với hệ thống, qua đó đơn giản hóa quá trình cập nhật hệ thống và tăng cường bảo mật.

Xin lưu ý rằng macOS tự động quản lý các ảnh chụp nhanh này và chúng không chiếm thêm dung lượng trên ổ đĩa nhờ khả năng chia sẻ dung lượng của APFS. Cũng cần lưu ý rằng các ảnh chụp nhanh này khác với **ảnh chụp nhanh Time Machine**, vốn là các bản sao lưu toàn bộ hệ thống mà người dùng có thể truy cập.

### <span class="translation-source-anchor" id="check-snapshots"></span>Kiểm tra ảnh chụp nhanh

Lệnh **`diskutil apfs list`** liệt kê **chi tiết các ổ đĩa APFS** và bố cục của chúng:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

Trong kết quả trước đó, có thể thấy **các vị trí người dùng có thể truy cập** được gắn tại `/System/Volumes/Data`.

Ngoài ra, **ảnh chụp nhanh ổ đĩa Hệ thống của macOS** được gắn tại `/` và đã được **niêm phong** (được hệ điều hành ký bằng mật mã). Vì vậy, nếu SIP bị vượt qua và ảnh chụp nhanh này bị sửa đổi, **hệ điều hành sẽ không thể khởi động**.

Bạn cũng có thể **xác minh rằng tính năng niêm phong đã được bật** bằng cách chạy:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Ngoài ra, đĩa ảnh chụp nhanh cũng được gắn ở chế độ **chỉ đọc**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [SyScan360 - Stefan Esser - OS X El Capitan làm sụp đổ S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blog Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: "Unauthd" (ba) lỗi logic ftw! - Blog Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft phát hiện lỗ hổng macOS mới, Shrootless, có thể vượt qua System Integrity Protection](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Phân tích kỹ thuật: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Hệ thống bảo mật rootless vô dụng của Apple bị phá vỡ bởi đoạn mã đủ ngắn để đăng trong một tweet - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Vượt qua System Integrity Protection của Apple - Blog Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Gây đau đầu - Cách vượt SIP độc đáo trên MacOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple giảm thiểu lỗ hổng trong tập lệnh trình cài đặt - Blog Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: Bản POC để vượt SIP thậm chí còn đủ ngắn để đăng trên Twitter](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
