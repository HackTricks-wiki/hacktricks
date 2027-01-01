# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Các Entitlement nguy hiểm trên macOS & quyền TCC

{{#include ../../../banners/hacktricks-training.md}}

Entitlement khai báo các khả năng và ngoại lệ bảo mật mà hệ điều hành cấp cho mã đã ký. Các mục dưới đây tập trung vào những entitlement đặc biệt hữu ích trong quá trình đánh giá bảo mật chủ động.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` không phải là không gian tên chỉ dành riêng cho Apple.** Trên macOS, có thể khai báo các quyền App Sandbox và Hardened Runtime công khai, bao gồm `com.apple.security.get-task-allow`, mà không cần hồ sơ cấp phép. Các quyền bị hạn chế phải được cho phép trong danh sách quyền được phép của hồ sơ. Việc ký bằng chứng thư doanh nghiệp tự nó không cho phép sử dụng tùy ý các quyền bị hạn chế. Hãy phân biệt các quyền được khai báo trong chữ ký với những quyền được hồ sơ cấp phép cho phép.<sup>[[15]](#references)</sup>

Để kiểm tra hồ sơ, xem [Hồ sơ cấp phép AMFI](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Cao

### `com.apple.rootless.install.heritable`

Entitlement **`com.apple.rootless.install.heritable`** cho phép một tiến trình **vượt qua SIP**. Xem [thông tin thêm tại đây](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Entitlement **`com.apple.rootless.install`** cho phép một tiến trình **vượt qua SIP**. Xem [thông tin thêm tại đây](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (trước đây có tên là `task_for_pid-allow`)**

Entitlement này cho phép một tiến trình lấy được **cổng tác vụ của bất kỳ** tiến trình nào, ngoại trừ kernel. Xem [**thông tin thêm tại đây**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Đây là **tùy chọn cho phép gỡ lỗi ở phía tiến trình đích**. Tùy chọn này cho phép trình gỡ lỗi được ủy quyền lấy cổng tác vụ của tiến trình, ngay cả khi Hardened Runtime bình thường sẽ chặn việc đính kèm. Đính kèm thành công cho phép truy cập bộ nhớ và chèn mã trong ngữ cảnh bảo mật của tiến trình đích. Việc ủy quyền cho bên gọi và các hạn chế của sandbox vẫn có hiệu lực; quyền này không cấp quyền vô điều kiện cho mọi tiến trình.<sup>[[16]](#references)</sup>

Xem [khám phá tiến trình có thể gỡ lỗi và chèn mã qua cổng tác vụ](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) và [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Đây là **quyền ở phía trình gỡ lỗi**, không phải quyền gỡ lỗi mọi tiến trình. Quyền này cho phép gọi `task_for_pid()` với các mục tiêu đủ điều kiện, chẳng hạn như mã chưa ký và ứng dụng bên thứ ba có `get-task-allow`. Apple ghi nhận lời nhắc cấp quyền Developer Tools cho trình gỡ lỗi không chạy với quyền root và phiên cấp quyền kéo dài 10 giờ.<sup>[[3]](#references)</sup>

Nghiên cứu cũng chứng minh khả năng đính kèm vào các mục tiêu không bật Hardened Runtime và đính kèm không cần lời nhắc vào các mục tiêu có `get-task-allow` trong cấu hình được thử nghiệm. **Thiếu `get-task-allow` không đồng nghĩa với việc được SIP bảo vệ**: khi chẩn đoán lỗi, hãy phân biệt Hardened Runtime, SIP và quyền của trình gỡ lỗi.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Entitlement này cho phép ứng dụng **tải framework, plug-in hoặc thư viện mà không yêu cầu chúng phải được Apple ký hoặc có cùng Team ID** với tệp thực thi chính, vì vậy kẻ tấn công có thể lợi dụng việc tải thư viện tùy ý để tiêm mã. Xem [**thông tin thêm tại đây**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Entitlement này rất giống với **`com.apple.security.cs.disable-library-validation`** , nhưng **thay vì** **tắt trực tiếp** tính năng xác thực thư viện, nó cho phép tiến trình **gọi lời gọi hệ thống `csops` để tắt tính năng này** khi đang chạy.

Tên entitlement được mã hóa cứng trong XNU, bên cạnh thao tác `csops` sử dụng nó:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Trình xử lý kernel cho `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) cho thấy chính xác phạm vi rất hạn chế của khả năng này:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Vì vậy, thao tác này:

- **Chỉ dành cho macOS** (`ENOTSUP` trên mọi nền tảng khác).
- Chỉ hoạt động trên **chính tiến trình đó** (`forself == 1`) — bạn không thể dùng nó để gỡ bỏ tính năng xác thực thư viện khỏi tiến trình khác.
- Yêu cầu tiến trình thực sự **có entitlement này**, và từ chối nếu tiến trình được gắn cờ `CS_INSTALLER` hoặc đang chạy trong đường dẫn gốc của một hệ thống con.
- Xóa **`CS_REQUIRE_LV | CS_FORCED_LV`** khỏi các cờ ký mã của tiến trình.

Chú thích trong XNU giải thích trường hợp sử dụng dự kiến, đồng thời cho biết vì sao điều này đáng chú ý với kẻ tấn công:

> Tùy chọn này được dùng để gỡ bỏ việc xác thực thư viện khỏi một tiến trình đang chạy. Tùy chọn này được dùng trong các kiến trúc plug-in khi chương trình cần tải thư viện không đáng tin cậy. [...] Sau khi tiến trình đã tải thư viện không đáng tin cậy, việc dựa vào xác thực thư viện về sau sẽ không còn hiệu quả.

Nói cách khác, **bất kỳ tệp nhị phân nào mang quyền này đều là mục tiêu để chèn dylib**: chạy mã bên trong tệp đó (hoặc thuyết phục nó tải plug-in của bạn) sau khi nó đã bỏ `CS_REQUIRE_LV`, và bạn sẽ được hưởng mọi quyền mà tiến trình máy chủ được tin cậy để thực hiện.

### `com.apple.security.cs.allow-dyld-environment-variables`

Ngoại lệ Hardened Runtime này cho phép `dyld` đọc các biến môi trường `DYLD_*`. Ngoại lệ này **không vô hiệu hóa xác thực thư viện**: để chèn một thư viện không có danh tính ký dự kiến, cũng cần vô hiệu hóa xác thực thư viện. Hãy đánh giá tùy chọn này cùng với `com.apple.security.cs.disable-library-validation`, không dùng riêng lẻ như một cơ chế tùy ý để chèn thư viện.<sup>[[5]](#references)</sup>

Xem [quy trình chèn kết hợp các entitlement](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) và [các hạn chế về chèn DYLD](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` hoặc `com.apple.rootless.storage`.`TCC`

[**Theo bài blog này**](https://objective-see.org/blog/blog_0x4C.html) **và** [**bài blog này**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), các quyền này cho phép một tiến trình **sửa đổi** cơ sở dữ liệu **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Các quyền Authorization **`system.install.apple-software`** và **`system.install.apple-software.standard-user`**

Các quyền Authorization Services này chi phối việc cài đặt phần mềm do Apple cung cấp. Tiến trình được cấp quyền để nhận các quyền này có thể bỏ qua luồng ủy quyền thông thường, điều này có thể hữu ích cho việc **nâng cao đặc quyền**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Quyền cần thiết để yêu cầu **kernel tải một phần mở rộng kernel**.

### **`com.apple.private.icloud-account-access`**

Quyền **`com.apple.private.icloud-account-access`** cho phép giao tiếp với dịch vụ XPC **`com.apple.iCloudHelper`** , dịch vụ này sẽ **cung cấp mã thông báo iCloud**.

**iMovie** và **Garageband** có quyền này.

Để biết thêm **thông tin** về cách khai thác quyền này để **lấy mã thông báo iCloud** , hãy xem bài nói chuyện: [**#OBTS v5.0: "Điều gì xảy ra trên máy Mac của bạn sẽ ở lại trên iCloud của Apple?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Tôi không biết quyền này cho phép làm gì

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Báo cáo này**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) đề cập rằng quyền này có thể được dùng để cập nhật nội dung được SSV bảo vệ sau khi khởi động lại. Nếu bạn biết cách thực hiện, vui lòng gửi PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Báo cáo tương tự**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) đề cập rằng việc tạo ảnh chụp nhanh đã niêm phong có thể được dùng để cập nhật nội dung được SSV bảo vệ sau khi khởi động lại. Nếu bạn biết cách thực hiện, vui lòng gửi PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Danh sách quyền này **nhóm các keychain** mà ứng dụng có quyền truy cập:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Cấp quyền **Truy cập toàn bộ ổ đĩa** , một trong những quyền TCC cao nhất mà bạn có thể có.

### **`kTCCServiceAppleEvents`**

Cho phép ứng dụng gửi sự kiện đến các ứng dụng khác, thường được dùng để **tự động hóa tác vụ**. Bằng cách kiểm soát các ứng dụng khác, ứng dụng này có thể lạm dụng những quyền được cấp cho chúng.

Ví dụ như khiến chúng yêu cầu người dùng nhập mật khẩu:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Hoặc khiến chúng thực hiện **các hành động tùy ý**.

### **`kTCCServiceEndpointSecurityClient`**

Cho phép, cùng với các quyền khác, **ghi vào cơ sở dữ liệu TCC của người dùng**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Cho phép **thay đổi** thuộc tính **`NFSHomeDirectory`** của người dùng, làm thay đổi đường dẫn thư mục chính của họ và do đó cho phép **bỏ qua TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Cho phép sửa đổi tệp bên trong gói ứng dụng (bên trong app.app), điều vốn **bị cấm theo mặc định**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Có thể kiểm tra ứng dụng nào có quyền truy cập này trong _Cài đặt hệ thống_ > _Quyền riêng tư & Bảo mật_ > _Quản lý ứng dụng._

### `kTCCServiceAccessibility`

Quy trình này có thể **lạm dụng các tính năng trợ năng của macOS**, nghĩa là, chẳng hạn, nó có thể nhấn các phím. Vì vậy, nó có thể yêu cầu quyền kiểm soát một ứng dụng như Finder rồi chấp thuận hộp thoại cấp quyền này.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Các quyền entitlement liên quan đến Trustcache/CDhash

Một số quyền entitlement có thể được dùng để vượt qua các cơ chế bảo vệ Trustcache/CDhash, vốn ngăn việc thực thi các phiên bản cũ hơn của tệp nhị phân Apple.

## <span class="translation-source-anchor" id="medium"></span>Trung bình

### `com.apple.security.cs.allow-jit`

Quyền entitlement này cho phép một quy trình **tạo vùng nhớ vừa có thể ghi vừa có thể thực thi** bằng cách truyền cờ `MAP_JIT` cho hàm hệ thống `mmap()`. Xem [**tại đây để biết thêm thông tin**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Quyền entitlement này cho phép **ghi đè hoặc vá mã C**, sử dụng **`NSCreateObjectFileImageFromMemory`** đã lỗi thời từ lâu (vốn không an toàn về bản chất), hoặc sử dụng framework **DVDPlayback** . Xem [**tại đây để biết thêm thông tin**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Việc đưa quyền entitlement này vào khiến ứng dụng của bạn dễ gặp các lỗ hổng phổ biến trong những ngôn ngữ lập trình không an toàn về bộ nhớ. Hãy cân nhắc kỹ xem ứng dụng có cần ngoại lệ này hay không.

### `com.apple.security.cs.disable-executable-page-protection`

Quyền này vô hiệu hóa các cơ chế bảo vệ ký mã đối với bộ nhớ thực thi, cho phép thay đổi các tệp thực thi của ứng dụng trên đĩa **mà không bị buộc chấm dứt như thông thường**. Quyền này cũng bao gồm `allow-unsigned-executable-memory`, nhưng **không vô hiệu hóa việc xác thực thư viện**. Hãy xem việc sửa đổi mã thực thi và tải dylib bên ngoài là hai bước kiểm tra riêng biệt.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Quyền entitlement Tắt bảo vệ bộ nhớ thực thi là một quyền entitlement cực đoan, loại bỏ một lớp bảo vệ bảo mật căn bản khỏi ứng dụng của bạn, khiến kẻ tấn công có thể viết lại mã thực thi của ứng dụng mà không bị phát hiện. Nếu có thể, hãy ưu tiên các quyền entitlement có phạm vi hẹp hơn.

### `com.apple.security.cs.allow-relative-library-loads`

CẦN LÀM

### `com.apple.private.nullfs_allow`

Quyền entitlement này cho phép gắn kết hệ thống tệp nullfs (theo mặc định bị cấm). Công cụ: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Theo bài viết trên blog này, quyền TCC này thường xuất hiện dưới dạng:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Cho phép quy trình **yêu cầu tất cả các quyền TCC**.

### **`kTCCServicePostEvent`**

Cho phép **tiêm các sự kiện bàn phím và chuột giả lập** trên toàn hệ thống thông qua `CGEventPost()`. Quy trình có quyền này có thể mô phỏng thao tác nhấn phím, nhấp chuột và cuộn trong bất kỳ ứng dụng nào — thực chất là **điều khiển từ xa** máy tính để bàn.

Điều này đặc biệt nguy hiểm khi kết hợp với `kTCCServiceAccessibility` hoặc `kTCCServiceListenEvent`, vì cho phép vừa đọc VỪA tiêm dữ liệu đầu vào.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Cho phép **chặn mọi sự kiện bàn phím và chuột** trên toàn hệ thống (theo dõi đầu vào / ghi lại phím bấm). Quy trình có thể đăng ký một `CGEventTap` để thu lại mọi phím được nhấn trong bất kỳ ứng dụng nào, bao gồm mật khẩu, số thẻ tín dụng và tin nhắn riêng tư.

Để biết các kỹ thuật khai thác chi tiết, hãy xem:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Cho phép **đọc bộ đệm hiển thị** — chụp ảnh màn hình và quay video màn hình của bất kỳ ứng dụng nào, kể cả các trường nhập văn bản bảo mật. Khi kết hợp với OCR, tính năng này có thể tự động trích xuất mật khẩu và dữ liệu nhạy cảm trên màn hình.

> [!WARNING]
> Kể từ macOS Sonoma, tính năng chụp màn hình hiển thị chỉ báo cố định trên thanh menu. Trên các phiên bản cũ hơn, việc quay màn hình có thể diễn ra hoàn toàn âm thầm.

### **`kTCCServiceCamera`**

Cho phép **chụp ảnh và quay video** bằng camera tích hợp hoặc camera USB được kết nối. Tiêm mã vào tệp nhị phân có quyền truy cập camera có thể cho phép giám sát hình ảnh âm thầm.

### **`kTCCServiceMicrophone`**

Cho phép **ghi âm** từ mọi thiết bị đầu vào. Các tiến trình nền có quyền truy cập micrô có thể giám sát âm thanh xung quanh liên tục mà không hiển thị cửa sổ ứng dụng.

### **`kTCCServiceLocation`**

Cho phép truy vấn **vị trí thực** của thiết bị thông qua định vị tam giác Wi-Fi hoặc các đèn hiệu Bluetooth. Việc theo dõi liên tục có thể tiết lộ địa chỉ nhà riêng/nơi làm việc, lịch trình di chuyển và thói quen hằng ngày.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Quyền truy cập vào **Danh bạ** (tên, email, số điện thoại — hữu ích cho các cuộc tấn công spear-phishing), **Lịch** (lịch họp, danh sách người tham dự) và **Ảnh** (ảnh cá nhân, ảnh chụp màn hình có thể chứa thông tin xác thực, siêu dữ liệu vị trí).

Để xem các kỹ thuật khai thác đánh cắp thông tin xác thực đầy đủ thông qua quyền TCC, hãy xem:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Quyền Entitlement của Sandbox và Ký mã

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Các ngoại lệ tạm thời của sandbox** làm suy yếu App Sandbox bằng cách cho phép giao tiếp với các dịch vụ Mach/XPC trên toàn hệ thống vốn thường bị sandbox chặn. Đây là **cơ chế chính để thoát sandbox** — một ứng dụng bị xâm phạm trong sandbox có thể dùng các ngoại lệ mach-lookup để tiếp cận daemon đặc quyền và khai thác giao diện XPC của chúng.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Để xem chuỗi khai thác chi tiết: ứng dụng trong sandbox → ngoại lệ mach-lookup → daemon có lỗ hổng → thoát sandbox, hãy xem:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Quyền được Apple phê duyệt này cho phép tiện ích mở rộng **chạy dưới dạng trình điều khiển trong không gian người dùng**; đây không phải là quyền truy cập toàn diện vào kernel hoặc phần cứng.<sup>[[17]](#references)</sup>

Hãy kiểm tra riêng các quyền USB và PCI cùng các từ điển khớp thiết bị của chúng trước khi suy luận về quyền truy cập vào phần cứng cụ thể.<sup>[[18]](#references)[[19]](#references)</sup>

Khi rà soát bề mặt tấn công, hãy phân biệt **trình điều khiển** với **ứng dụng khách**. `com.apple.developer.driverkit.userclient-access` liệt kê các trình điều khiển mà ứng dụng khách có thể kết nối. Trình điều khiển có `com.apple.developer.driverkit.allow-any-userclient-access` cho phép mọi ứng dụng kết nối với tư cách ứng dụng khách người dùng. Chỉ có thể tiếp cận không đồng nghĩa với khai thác được: hãy kiểm tra các selector được cung cấp và việc xác thực số lượng scalar, kích thước cấu trúc cũng như callback trong phần triển khai user-client của trình điều khiển. `IOConnectCallMethod` có thể tiếp cận một trình điều khiển DriverKit chạy trong không gian người dùng, vì vậy việc xuất hiện của nó không chứng minh rằng một lời gọi nhắm đến mã kernel.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Để xem chi tiết về khai thác IOKit/DriverKit, hãy xem:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [XNU — `bsd/sys/codesign.h` (các thao tác `CS_OPS_*` và `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (trình xử lý `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Quyền entitlement Công cụ gỡ lỗi (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Quyền entitlement Tắt xác thực thư viện](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Quyền entitlement Cho phép biến môi trường DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: Vượt qua TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Phát nhạc và vượt qua TCC, hay còn gọi là CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "Điều gì xảy ra trên máy Mac của bạn sẽ ở lại trên iCloud của Apple?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Cơn ác mộng về bản cập nhật OTA của Apple: Vượt qua xác minh chữ ký và chiếm quyền kernel](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Quyền entitlement Cho phép thực thi mã biên dịch JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Quyền entitlement Cho phép bộ nhớ thực thi không có chữ ký](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Quyền entitlement Tắt tính năng bảo vệ bộ nhớ thực thi](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Nhà phát triển Apple — Quyền](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Lưu trữ Nhà phát triển Apple — Hướng dẫn lập trình Dịch vụ ủy quyền](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Bên trong việc ký mã: Hồ sơ cấp phép](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Có nên cho phép get-task-allow hay không: Phân tích bảo mật macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — Quyền DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — Quyền truyền tải USB của DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — Quyền truyền tải PCI của DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — Giao tiếp giữa tiện ích mở rộng DriverKit và ứng dụng máy khách](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
