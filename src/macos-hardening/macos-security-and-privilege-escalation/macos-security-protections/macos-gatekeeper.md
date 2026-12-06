# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / Cách ly / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** là một tính năng bảo mật được phát triển cho hệ điều hành Mac, nhằm đảm bảo người dùng **chỉ chạy phần mềm đáng tin cậy** trên hệ thống của mình. Tính năng này hoạt động bằng cách **xác thực phần mềm** mà người dùng tải xuống và tìm cách mở từ **các nguồn bên ngoài App Store**, chẳng hạn như ứng dụng, trình bổ trợ hoặc gói cài đặt.

Cơ chế cốt lõi của Gatekeeper nằm ở quy trình **xác minh** . Tính năng này kiểm tra xem phần mềm đã tải xuống có được **nhà phát triển được công nhận ký tên** hay không, qua đó đảm bảo tính xác thực của phần mềm. Ngoài ra, tính năng này xác định xem phần mềm có được Apple **công chứng** hay không, nhằm xác nhận rằng phần mềm không chứa nội dung độc hại đã biết và không bị sửa đổi sau khi được công chứng.

Ngoài ra, Gatekeeper tăng cường quyền kiểm soát và bảo mật cho người dùng bằng cách **yêu cầu người dùng chấp thuận mở** phần mềm đã tải xuống trong lần đầu tiên. Biện pháp bảo vệ này giúp ngăn người dùng vô tình chạy mã thực thi có khả năng gây hại mà họ có thể nhầm là một tệp dữ liệu vô hại.

### <span class="translation-source-anchor" id="application-signatures"></span>Chữ ký ứng dụng

Chữ ký ứng dụng, còn gọi là chữ ký mã, là một thành phần quan trọng trong cơ sở hạ tầng bảo mật của Apple. Chúng được dùng để **xác minh danh tính của tác giả phần mềm** (nhà phát triển) và đảm bảo mã không bị sửa đổi kể từ lần ký gần nhất.

Cách thức hoạt động như sau:

1. **Ký ứng dụng:** Khi nhà phát triển sẵn sàng phân phối ứng dụng, họ sẽ **ký ứng dụng bằng khóa riêng**. Khóa riêng này gắn với một **chứng chỉ do Apple cấp cho nhà phát triển** khi họ đăng ký tham gia Chương trình Nhà phát triển Apple. Quy trình ký bao gồm việc tạo hàm băm mật mã từ tất cả các thành phần của ứng dụng rồi mã hóa hàm băm này bằng khóa riêng của nhà phát triển.
2. **Phân phối ứng dụng:** Sau đó, ứng dụng đã ký được phân phối cho người dùng cùng với chứng chỉ của nhà phát triển, trong đó có khóa công khai tương ứng.
3. **Xác minh ứng dụng:** Khi người dùng tải xuống và tìm cách chạy ứng dụng, hệ điều hành Mac sẽ dùng khóa công khai trong chứng chỉ của nhà phát triển để giải mã hàm băm. Sau đó, hệ điều hành tính lại hàm băm dựa trên trạng thái hiện tại của ứng dụng và so sánh với hàm băm đã giải mã. Nếu hai giá trị trùng khớp, điều đó có nghĩa là **ứng dụng chưa bị sửa đổi** kể từ khi nhà phát triển ký, và hệ thống cho phép ứng dụng chạy.

Chữ ký ứng dụng là một phần thiết yếu trong công nghệ Gatekeeper của Apple. Khi người dùng tìm cách **mở ứng dụng được tải xuống từ internet**, Gatekeeper sẽ xác minh chữ ký ứng dụng. Nếu ứng dụng được ký bằng chứng chỉ do Apple cấp cho một nhà phát triển đã biết và mã không bị sửa đổi, Gatekeeper sẽ cho phép ứng dụng chạy. Nếu không, tính năng này sẽ chặn ứng dụng và cảnh báo người dùng.

Kể từ macOS Catalina, **Gatekeeper cũng kiểm tra xem ứng dụng đã được Apple công chứng hay chưa** , bổ sung thêm một lớp bảo mật. Quy trình công chứng kiểm tra ứng dụng để tìm các vấn đề bảo mật đã biết và mã độc; nếu vượt qua các bước kiểm tra này, Apple sẽ thêm một phiếu vào ứng dụng để Gatekeeper xác minh.

#### <span class="translation-source-anchor" id="check-signatures"></span>Kiểm tra chữ ký

Khi kiểm tra một **mẫu phần mềm độc hại** , bạn luôn nên **kiểm tra chữ ký** của tệp nhị phân, vì **nhà phát triển** đã ký tệp đó có thể đã **có liên quan** đến **phần mềm độc hại.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Công chứng

Quy trình công chứng của Apple là một biện pháp bảo vệ bổ sung nhằm bảo vệ người dùng khỏi phần mềm có khả năng gây hại. Quy trình này bao gồm việc **nhà phát triển gửi ứng dụng để kiểm tra** bởi **Dịch vụ Công chứng của Apple**, không nên nhầm lẫn với App Review. Dịch vụ này là một **hệ thống tự động** kiểm tra kỹ phần mềm được gửi để phát hiện **nội dung độc hại** và mọi vấn đề tiềm ẩn về ký mã.

Nếu phần mềm **vượt qua** cuộc kiểm tra này mà không có vấn đề gì, Dịch vụ Công chứng sẽ tạo một vé công chứng. Sau đó, nhà phát triển phải **đính kèm vé này vào phần mềm**, một quy trình được gọi là “stapling”. Ngoài ra, vé công chứng cũng được công bố trực tuyến để Gatekeeper, công nghệ bảo mật của Apple, có thể truy cập.

Khi người dùng cài đặt hoặc chạy phần mềm lần đầu, sự hiện diện của vé công chứng—dù được đính kèm vào tệp thực thi hay được tìm thấy trực tuyến—**cho Gatekeeper biết rằng phần mềm đã được Apple công chứng**. Do đó, Gatekeeper hiển thị thông báo mô tả trong hộp thoại khởi chạy đầu tiên, cho biết Apple đã kiểm tra phần mềm để phát hiện nội dung độc hại. Nhờ vậy, quy trình này củng cố niềm tin của người dùng vào tính bảo mật của phần mềm họ cài đặt hoặc chạy trên hệ thống.

### spctl & syspolicyd

> [!CAUTION]
> Lưu ý rằng từ phiên bản Sequoia, **`spctl`** không còn cho phép sửa đổi cấu hình Gatekeeper.

**`spctl`** là công cụ CLI để liệt kê và tương tác với Gatekeeper (thông qua các thông điệp XPC với daemon `syspolicyd`). Ví dụ: có thể xem **trạng thái** của GateKeeper bằng lệnh:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Lưu ý rằng GateKeeper chỉ kiểm tra chữ ký đối với **các tệp có thuộc tính Quarantine**, không phải mọi tệp.

GateKeeper sẽ kiểm tra xem một tệp nhị phân có thể được thực thi hay không dựa trên **các tùy chọn và chữ ký** :

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** là daemon chính chịu trách nhiệm thực thi Gatekeeper. Nó duy trì cơ sở dữ liệu tại `/var/db/SystemPolicy` và bạn có thể tìm thấy mã hỗ trợ [cơ sở dữ liệu tại đây](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) và [mẫu SQL tại đây](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Lưu ý rằng cơ sở dữ liệu không bị SIP hạn chế và có thể được root ghi; cơ sở dữ liệu `/var/db/.SystemPolicy-default` được dùng làm bản sao lưu gốc trong trường hợp cơ sở dữ liệu kia bị hỏng.

Ngoài ra, các gói **`/var/db/gke.bundle`** và **`/var/db/gkopaque.bundle`** chứa các tệp có quy tắc được chèn vào cơ sở dữ liệu. Bạn có thể kiểm tra cơ sở dữ liệu này với quyền root bằng lệnh:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** cũng cung cấp một máy chủ XPC với nhiều thao tác khác nhau như `assess`, `update`, `record` và `cancel`, cũng có thể được gọi thông qua các API **`Security.framework`'s `SecAssessment*`** và **`spctl`** thực sự giao tiếp với **`syspolicyd`** qua XPC.

Lưu ý rằng quy tắc đầu tiên kết thúc bằng "**App Store**", còn quy tắc thứ hai kết thúc bằng "**Developer ID**", và trong ảnh trước đó, tùy chọn **cho phép thực thi ứng dụng từ App Store và từ các nhà phát triển đã xác định** đã được bật.\
Nếu bạn **sửa đổi** cài đặt đó thành App Store, các quy tắc "**Developer ID đã được công chứng" sẽ biến mất**.

Ngoài ra còn có hàng nghìn quy tắc thuộc **loại GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Đây là các mã băm có nguồn gốc từ:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Hoặc bạn có thể liệt kê thông tin trước đó bằng lệnh:

```bash
sudo spctl --list
```

Các tùy chọn **`--master-disable`** và **`--global-disable`** của **`spctl`** sẽ **tắt** hoàn toàn các bước kiểm tra chữ ký này:

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Khi được bật hoàn toàn, một tùy chọn mới sẽ xuất hiện:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Có thể **kiểm tra xem GateKeeper có cho phép ứng dụng chạy hay không** bằng lệnh:

```bash
spctl --assess -v /Applications/App.app
```

Trên macOS 14 trở lên, **`syspolicy_check`** là công cụ kiểm tra trước khi phân phối ở cấp cao hữu ích cho gói ứng dụng. Công cụ này đưa ra thông tin chẩn đoán hữu ích hơn về việc thực thi đáng tin cậy so với kết quả `spctl` đơn thuần, dù Apple vẫn khuyến nghị kiểm thử quy trình tải xuống/giải nén/khởi chạy lần đầu thực tế, vì quy trình đó cũng kiểm tra việc lan truyền thuộc tính cách ly.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Có thể thêm quy tắc mới vào GateKeeper để cho phép thực thi một số ứng dụng bằng lệnh:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Đối với **phần mở rộng kernel**, thư mục `/var/db/SystemPolicyConfiguration` chứa các tệp liệt kê những kext được phép tải. Ngoài ra, `spctl` có quyền `com.apple.private.iokit.nvram-csr` vì nó có khả năng thêm các phần mở rộng kernel được phê duyệt trước; các phần mở rộng này cũng cần được lưu trong NVRAM dưới khóa `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Quản lý Gatekeeper trên macOS 15 (Sequoia) trở lên

- Tính năng bỏ qua lâu nay của Finder bằng **Ctrl+Mở / nhấp chuột phải → Mở** đã bị loại bỏ; sau hộp thoại chặn đầu tiên, người dùng phải cho phép rõ ràng ứng dụng bị chặn tại **Cài đặt hệ thống → Quyền riêng tư & Bảo mật → Vẫn mở** .<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable` không còn được chấp nhận để thay đổi chính sách mà không cần giám sát. Các thao tác sửa đổi cơ sở dữ liệu quy tắc hoặc trạng thái đánh giá toàn cục đã bị loại bỏ dần, vì vậy hãy dùng `spctl` để đánh giá và cấu hình việc thực thi qua giao diện người dùng hoặc MDM.

Kể từ macOS 15 Sequoia, người dùng cuối không còn có thể bật hoặc tắt chính sách Gatekeeper bằng `spctl`. Việc quản lý được thực hiện qua Cài đặt hệ thống hoặc bằng cách triển khai hồ sơ cấu hình MDM có tải trọng `com.apple.systempolicy.control`. Ví dụ về đoạn hồ sơ cho phép App Store và các nhà phát triển đã xác định (nhưng không cho phép "Mọi nơi"):

<details>
<summary>Hồ sơ MDM cho phép App Store và các nhà phát triển đã xác định</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Tệp cách ly

Khi **tải xuống** một ứng dụng hoặc tệp, một số **ứng dụng** macOS như trình duyệt web hoặc ứng dụng email sẽ **đính kèm một thuộc tính tệp mở rộng**, thường được gọi là "**cờ cách ly**", vào tệp đã tải xuống. Thuộc tính này đóng vai trò như một biện pháp bảo mật để **đánh dấu tệp** là đến từ một nguồn không đáng tin cậy (Internet) và có thể tiềm ẩn rủi ro. Tuy nhiên, không phải ứng dụng nào cũng gắn thuộc tính này; chẳng hạn, các phần mềm BitTorrent phổ biến thường bỏ qua quy trình này.

**Sự hiện diện của cờ cách ly sẽ báo cho tính năng bảo mật Gatekeeper của macOS biết khi người dùng cố chạy tệp**.

Trong trường hợp **không có cờ cách ly** (như với các tệp được tải xuống bằng một số ứng dụng khách BitTorrent), **các bước kiểm tra của Gatekeeper có thể không được thực hiện**. Vì vậy, người dùng nên thận trọng khi mở các tệp được tải xuống từ những nguồn kém an toàn hoặc không xác định.

> [!NOTE] > **Việc kiểm tra** **tính hợp lệ** của chữ ký mã là một quy trình **đòi hỏi nhiều tài nguyên** , bao gồm tạo **giá trị băm** mật mã cho mã và mọi tài nguyên đi kèm. Ngoài ra, việc kiểm tra tính hợp lệ của chứng chỉ bao gồm **kiểm tra trực tuyến** với máy chủ của Apple để xem chứng chỉ có bị thu hồi sau khi được cấp hay không. Vì những lý do này, việc kiểm tra đầy đủ chữ ký mã và công chứng **không khả thi nếu thực hiện mỗi khi ứng dụng khởi chạy**.
>
> Do đó, các bước kiểm tra này **chỉ được thực hiện khi chạy ứng dụng có thuộc tính cách ly.**

> [!WARNING]
> Thuộc tính này phải được **ứng dụng tạo/tải xuống** tệp thiết lập.
>
> Tuy nhiên, các tệp được tạo trong môi trường hộp cát sẽ có thuộc tính này được thiết lập cho mọi tệp mà chúng tạo ra. Còn các ứng dụng không chạy trong hộp cát có thể tự thiết lập thuộc tính này hoặc chỉ định khóa [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) trong **Info.plist** , nhờ đó hệ thống sẽ thiết lập thuộc tính mở rộng `com.apple.quarantine` cho các tệp được tạo ra,

Ngoài ra, mọi tệp được tạo bởi một tiến trình gọi **`qtn_proc_apply_to_self`** đều bị cách ly. Hoặc API **`qtn_file_apply_to_path`** sẽ thêm thuộc tính cách ly vào đường dẫn tệp được chỉ định.

Có thể **kiểm tra trạng thái và bật/tắt** (cần quyền root) bằng lệnh:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Bạn cũng có thể **kiểm tra xem tệp có thuộc tính mở rộng cách ly hay không** bằng lệnh:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Kiểm tra **giá trị** của các **thuộc tính** **mở rộng** và tìm hiểu ứng dụng nào đã ghi thuộc tính cách ly bằng lệnh:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Thực ra, một tiến trình "có thể đặt cờ cách ly cho các tệp mà nó tạo ra" (tôi đã thử áp dụng cờ USER_APPROVED cho một tệp mới tạo nhưng không thành công):

<details>

<summary>Mã nguồn áp dụng cờ cách ly</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Và **xóa** thuộc tính đó bằng lệnh:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Và tìm tất cả các tệp bị cách ly bằng lệnh:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Thông tin cách ly cũng được lưu trong cơ sở dữ liệu tập trung do LaunchServices quản lý tại **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , cho phép giao diện đồ họa lấy thông tin về nguồn gốc của tệp. Ngoài ra, các ứng dụng có thể ghi đè thông tin này nếu muốn che giấu nguồn gốc của mình. Ngoài ra, việc này có thể được thực hiện thông qua các API của LaunchServices.

#### **libquarantine.dylib**

Thư viện này xuất một số hàm cho phép thao tác với các trường thuộc tính mở rộng.

Các API `qtn_file_*` xử lý chính sách cách ly tệp, còn các API `qtn_proc_*` áp dụng cho tiến trình (các tệp do tiến trình tạo ra). Các hàm chưa được xuất `__qtn_syscall_quarantine*` là những hàm áp dụng chính sách bằng cách gọi `mac_syscall` với "Quarantine" làm đối số đầu tiên, qua đó gửi các yêu cầu đến `Quarantine.kext`.

#### **Quarantine.kext**

Phần mở rộng kernel này chỉ có sẵn thông qua **bộ nhớ đệm kernel trên hệ thống**; tuy nhiên, bạn _có thể_ tải **Bộ công cụ gỡ lỗi kernel từ** [**https://developer.apple.com/**](https://developer.apple.com/), trong đó có phiên bản phần mở rộng đã được giải ký hiệu.

Kext này dùng MACF để chặn một số lệnh gọi nhằm bắt tất cả sự kiện vòng đời tệp: tạo, mở, đổi tên, tạo liên kết cứng... thậm chí cả `setxattr` để ngăn việc đặt thuộc tính mở rộng `com.apple.quarantine`.

Nó cũng sử dụng một vài MIB:

- `security.mac.qtn.sandbox_enforce`: Buộc thực thi cách ly cùng với Sandbox
- `security.mac.qtn.user_approved_exec`: Tiến trình bị cách ly chỉ có thể thực thi các tệp đã được phê duyệt

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Thuộc tính mở rộng provenance (Ventura trở lên)

macOS 13 Ventura giới thiệu một cơ chế provenance riêng, được điền dữ liệu lần đầu khi một ứng dụng bị cách ly được phép chạy.<sup>[[2]](#references)</sup> Hai hiện vật được tạo ra:

- Thuộc tính mở rộng `com.apple.provenance` trên thư mục gói `.app` (giá trị nhị phân có kích thước cố định, chứa khóa chính và các cờ).
- Một hàng trong bảng `provenance_tracking` bên trong cơ sở dữ liệu ExecPolicy tại `/var/db/SystemPolicyConfiguration/ExecPolicy/`, lưu cdhash và siêu dữ liệu của ứng dụng.

Cách sử dụng thực tế:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect là tính năng **chống phần mềm độc hại** được tích hợp sẵn trong macOS. XProtect **kiểm tra mọi ứng dụng khi ứng dụng được khởi chạy lần đầu hoặc bị sửa đổi, đối chiếu với cơ sở dữ liệu** về phần mềm độc hại và loại tệp không an toàn đã biết. Khi bạn tải tệp xuống bằng một số ứng dụng nhất định, chẳng hạn như Safari, Mail hoặc Messages, XProtect sẽ tự động quét tệp đó. Nếu tệp trùng khớp với phần mềm độc hại đã biết trong cơ sở dữ liệu, XProtect sẽ **ngăn không cho tệp chạy** và cảnh báo bạn về mối đe dọa.

Apple **thường xuyên cập nhật** cơ sở dữ liệu XProtect với các định nghĩa phần mềm độc hại mới; những bản cập nhật này được tự động tải xuống và cài đặt trên máy Mac của bạn. Nhờ vậy, XProtect luôn được cập nhật các mối đe dọa mới nhất đã biết.

Tuy nhiên, cần lưu ý rằng **XProtect không phải là giải pháp chống vi-rút đầy đủ tính năng**. Công cụ này chỉ kiểm tra một danh sách cụ thể các mối đe dọa đã biết và không quét khi truy cập như hầu hết phần mềm chống vi-rút.

Bạn có thể lấy thông tin về bản cập nhật XProtect mới nhất bằng cách chạy:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect nằm ở vị trí được SIP bảo vệ tại **/Library/Apple/System/Library/CoreServices/XProtect.bundle** ; bên trong gói, bạn có thể tìm thấy các thông tin mà XProtect sử dụng:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Cho phép mã có các cdhash đó sử dụng các quyền cũ.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Danh sách plugin và phần mở rộng không được phép tải, xác định bằng BundleID và TeamID, hoặc chỉ định phiên bản tối thiểu.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Các quy tắc Yara để phát hiện phần mềm độc hại.
- **`XProtect.bundle/Contents/Resources/gk.db`**: Cơ sở dữ liệu SQLite3 chứa hàm băm của các ứng dụng bị chặn và TeamID.

Lưu ý rằng còn có một ứng dụng khác liên quan đến XProtect tại **`/Library/Apple/System/Library/CoreServices/XProtect.app`** , nhưng ứng dụng này không tham gia vào quy trình Gatekeeper.

> XProtect Remediator: Trên các phiên bản macOS hiện đại, Apple cung cấp các trình quét theo yêu cầu (XProtect Remediator), chạy định kỳ thông qua launchd để phát hiện và xử lý các nhóm phần mềm độc hại. Bạn có thể theo dõi các lượt quét này trong nhật ký hợp nhất:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Không phải Gatekeeper

> [!CAUTION]
> Lưu ý rằng Gatekeeper **không được thực thi mỗi khi** bạn chạy một ứng dụng; chỉ _**AppleMobileFileIntegrity**_ (AMFI) mới **xác minh chữ ký mã thực thi** khi bạn chạy một ứng dụng đã được Gatekeeper chạy và xác minh trước đó.

Do đó, trước đây có thể chạy một ứng dụng để Gatekeeper lưu thông tin vào bộ nhớ đệm, rồi **sửa đổi các tệp không phải tệp thực thi của ứng dụng** (như tệp asar của Electron hoặc tệp NIB) và nếu không có biện pháp bảo vệ nào khác, ứng dụng sẽ được **thực thi** cùng với các phần bổ sung **độc hại** .

Tuy nhiên, hiện nay việc này không thể thực hiện được vì macOS **ngăn sửa đổi các tệp** bên trong gói ứng dụng. Vì vậy, nếu thử cuộc tấn công [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), bạn sẽ thấy không thể khai thác nó nữa, vì sau khi chạy ứng dụng để Gatekeeper lưu thông tin vào bộ nhớ đệm, bạn sẽ không thể sửa đổi gói ứng dụng. Và nếu bạn đổi tên thư mục Contents, chẳng hạn thành NotCon (như được chỉ ra trong khai thác), rồi chạy tệp nhị phân chính của ứng dụng để Gatekeeper lưu thông tin vào bộ nhớ đệm, thao tác đó sẽ gây ra lỗi và ứng dụng sẽ không chạy.

Để kiểm tra chiếm quyền dylib trên ứng dụng đã tải về, vốn phụ thuộc vào việc giữ nguyên các đường dẫn tương đối bên ngoài, hãy xem [tệp thực thi được liên kết tượng trưng và App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Các cách vượt qua Gatekeeper

Bất kỳ cách nào vượt qua Gatekeeper (khiến người dùng tải xuống một thứ gì đó rồi chạy nó trong khi Gatekeeper lẽ ra phải ngăn chặn) đều được xem là lỗ hổng trong macOS. Sau đây là một số CVE được gán cho các kỹ thuật từng cho phép vượt qua Gatekeeper:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Người ta phát hiện rằng nếu dùng **Archive Utility** để giải nén, các tệp có **đường dẫn dài hơn 886 ký tự** sẽ không được gắn thuộc tính mở rộng com.apple.quarantine. Tình huống này vô tình cho phép các tệp đó **qua mặt** các bước kiểm tra bảo mật của Gatekeeper.<sup>[[5]](#references)</sup>

Xem [**báo cáo gốc**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) để biết thêm thông tin.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Khi tạo một ứng dụng bằng **Automator**, thông tin về những gì ứng dụng cần thực thi nằm trong `application.app/Contents/document.wflow`, chứ không nằm trong tệp thực thi. Tệp thực thi chỉ là một tệp nhị phân Automator dùng chung có tên **Automator Application Stub**.

Do đó, bạn có thể khiến `application.app/Contents/MacOS/Automator\ Application\ Stub` **trỏ bằng liên kết tượng trưng đến một Automator Application Stub khác trong hệ thống** , và nó sẽ thực thi nội dung trong `document.wflow` (tập lệnh của bạn) **mà không kích hoạt Gatekeeper** vì tệp thực thi thực tế không có thuộc tính mở rộng quarantine.<sup>[[6]](#references)</sup>

Ví dụ về vị trí dự kiến: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Xem [**báo cáo gốc**](https://ronmasas.com/posts/bypass-macos-gatekeeper) để biết thêm thông tin.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Trong cách vượt qua này, một tệp zip được tạo bằng cách bắt đầu nén từ `application.app/Contents` thay vì `application.app`. Do đó, **thuộc tính quarantine** được áp dụng cho tất cả **các tệp trong `application.app/Contents`** nhưng **không áp dụng cho `application.app`**, là mục mà Gatekeeper kiểm tra, vì vậy Gatekeeper đã bị qua mặt: khi `application.app` được kích hoạt, nó **không có thuộc tính quarantine.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Xem [**báo cáo gốc**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/) để biết thêm thông tin.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Dù các thành phần khác nhau, cách khai thác lỗ hổng này rất giống với lỗ hổng trước đó. Trong trường hợp này, chúng ta sẽ tạo một Apple Archive từ **`application.app/Contents`** để **`application.app` không nhận thuộc tính cách ly** khi được giải nén bằng **Archive Utility**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Xem [**báo cáo gốc**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/) để biết thêm thông tin.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACL **`writeextattr`** có thể được dùng để ngăn bất kỳ ai ghi thuộc tính vào một tệp:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Để biết về cơ chế `com.apple.acl.text`/AppleDouble và cách tái tạo đầy đủ sidecar, hãy xem [Cách tái tạo lỗi vượt qua cách ly bằng ACL AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Biến thể ZIP của ứng dụng Gatekeeper sử dụng chuỗi thao tác sau:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Xem [**báo cáo gốc**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/) để biết thêm thông tin.<sup>[[9]](#references)</sup>

Lưu ý rằng lỗ hổng này cũng có thể bị khai thác bằng AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Phát hiện rằng **Google Chrome không đặt thuộc tính cách ly** cho các tệp đã tải xuống do một số vấn đề nội bộ của macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble lưu các thuộc tính của tệp trong một tệp riêng có tên bắt đầu bằng `._`; điều này giúp sao chép thuộc tính tệp **giữa các máy macOS**. Tuy nhiên, sau khi giải nén tệp AppleDouble, tệp bắt đầu bằng `._` **không được gán thuộc tính cách ly**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Có thể tạo một tệp mà không được đặt thuộc tính cách ly, điều này **có thể giúp vượt qua Gatekeeper.** Mẹo là **tạo một ứng dụng dạng tệp DMG** theo quy ước đặt tên AppleDouble (bắt đầu bằng `._`) và tạo một **tệp hiển thị dưới dạng liên kết tượng trưng đến tệp ẩn này** mà không có thuộc tính cách ly.\
Khi **tệp dmg được chạy**, vì không có thuộc tính cách ly nên nó sẽ **vượt qua Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple đã khắc phục lỗi logic của LaunchServices trong macOS Sonoma 14.0 bằng cách cải thiện các bước kiểm tra. Thông báo công khai chỉ nêu rằng một ứng dụng có thể vượt qua Gatekeeper, vì vậy không nên suy ra định dạng chứa hay chuỗi khai thác cụ thể chỉ từ mục CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Lỗi vượt qua Gatekeeper trong macOS 14.4 (phát hành tháng 3 năm 2024), bắt nguồn từ cách `libarchive` xử lý các tệp ZIP độc hại, cho phép ứng dụng né tránh quá trình đánh giá. Hãy cập nhật lên phiên bản 14.4 trở lên, nơi Apple đã khắc phục sự cố này.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Một **quy trình Quick Action của Automator** được nhúng trong ứng dụng đã tải xuống có thể được kích hoạt mà không qua đánh giá của Gatekeeper, vì các quy trình này được xem là dữ liệu và được trình trợ giúp Automator thực thi bên ngoài luồng nhắc thông thường về công chứng ứng dụng. Do đó, một tệp `.app` được tạo có chủ đích, chứa Quick Action chạy tập lệnh shell (ví dụ: bên trong `Contents/PlugIns/*.workflow/Contents/document.wflow`), có thể thực thi ngay khi khởi chạy. Apple đã bổ sung hộp thoại xác nhận bổ sung và sửa đường dẫn đánh giá trong Ventura **13.7**, Sonoma **14.7** và Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Lỗi truyền thuộc tính cách ly tại ranh giới giải nén và sao chép

Một nghiên cứu năm 2024 phát hiện các lỗ hổng trong việc truyền thuộc tính ở những phiên bản được thử nghiệm của iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) và 7z Utility (DMG/ZIP/7Z); nghiên cứu cũng ghi nhận thuộc tính này bị mất khi VMware Tools sao chép từ máy chủ sang máy khách. Sau đó, một số nhà cung cấp đã thông báo phát hành bản sửa lỗi, vì vậy hãy xem những tên này là đầu mối để **kiểm tra lại theo từng phiên bản**, chứ không phải danh sách phần mềm dễ bị tấn công vĩnh viễn. Vấn đề ranh giới tin cậy tương tự cũng áp dụng cho quy trình Unix nguyên bản: `curl`/`scp` không thêm thuộc tính cách ly, còn `tar`/`unzip` trên dòng lệnh không tự động kế thừa thuộc tính này từ kho lưu trữ chứa chúng.<sup>[[15]](#references)</sup>

Khi kiểm thử tấn công, hãy so sánh tệp chứa và ứng dụng cuối cùng sau **mọi** lần chuyển tiếp qua trình duyệt, ứng dụng thư, kho lưu trữ, ảnh đĩa, đồng bộ đám mây, thư mục dùng chung và sao chép máy ảo. Lệnh từ chối rõ ràng bằng `spctl` không khắc phục được việc thiếu xattr: nếu không có thuộc tính cách ly, quy trình Gatekeeper thông thường khi mở lần đầu có thể không bao giờ yêu cầu đánh giá đó.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (từ [bài nói chuyện này](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Tạo một thư mục chứa ứng dụng.
- Thêm uchg vào ứng dụng.
- Nén ứng dụng thành tệp tar.gz.
- Gửi tệp tar.gz cho nạn nhân.
- Nạn nhân mở tệp tar.gz và chạy ứng dụng.
- Gatekeeper không kiểm tra ứng dụng.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Ngăn thuộc tính xattr cách ly

Trong một gói ".app", nếu không thêm xattr cách ly vào đó thì khi chạy, **Gatekeeper sẽ không được kích hoạt**.

Xem [Mẹo về hệ thống tệp macOS](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) để biết các thủ thuật dựa trên hệ thống tệp, cờ, ACL và AppleDouble có thể ngăn hoặc loại bỏ thuộc tính mở rộng.





## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Bảo mật nền tảng Apple: Nội dung bảo mật của macOS Sonoma 14.4 (bao gồm CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Cách macOS hiện theo dõi nguồn gốc của ứng dụng](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: Nội dung bảo mật của macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia loại bỏ cách vượt qua Gatekeeper bằng thao tác Control‑nhấp “Mở”](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: Phát hiện CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990, Vượt qua Gatekeeper của macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs phát hiện lỗ hổng Safari cho phép vượt qua Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs phát hiện lỗ hổng trong Tiện ích Lưu trữ macOS cho phép vượt qua Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Gót chân Achilles của Gatekeeper: Phát hiện lỗ hổng macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: Phát hiện lỗ hổng vượt qua Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Phát hiện và báo cáo khai thác vượt qua Gatekeeper với sự trợ giúp của Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: Vượt qua các cơ chế bảo mật và quyền riêng tư của macOS — Từ Gatekeeper đến Bảo vệ toàn vẹn hệ thống (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: Giới thiệu về nội dung bảo mật của macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Diễn đàn nhà phát triển Apple: Kiểm thử sản phẩm đã được công chứng](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: Vượt qua Gatekeeper — Khám phá những điểm yếu trong cơ chế bảo mật của macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
