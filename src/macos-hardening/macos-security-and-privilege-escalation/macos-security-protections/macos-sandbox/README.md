# <span class="translation-source-anchor" id="macos-sandbox"></span>Sandbox của macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Sandbox của macOS (ban đầu có tên là Seatbelt) **giới hạn các ứng dụng** chạy bên trong sandbox ở **những hành động được cho phép và chỉ định trong hồ sơ Sandbox** mà ứng dụng đang sử dụng. Điều này giúp đảm bảo rằng **ứng dụng chỉ truy cập các tài nguyên dự kiến**.

Mọi ứng dụng có **quyền entitlement** **`com.apple.security.app-sandbox`** sẽ được thực thi bên trong sandbox. **Các tệp nhị phân của Apple** thường được thực thi bên trong Sandbox, và mọi ứng dụng từ **App Store đều có entitlement đó**. Vì vậy, một số ứng dụng sẽ được thực thi bên trong sandbox.<sup>[[4]](#references)</sup>

Để kiểm soát những gì một tiến trình có thể hoặc không thể làm, **Sandbox có các hook** trong hầu hết mọi thao tác mà tiến trình có thể thử (bao gồm phần lớn syscall) bằng cách sử dụng **MACF**. Tuy nhiên, **tùy thuộc** vào **entitlement** của ứng dụng, Sandbox có thể cho phép tiến trình nhiều quyền hơn.

Một số thành phần quan trọng của Sandbox là:

- **Phần mở rộng kernel** `/System/Library/Extensions/Sandbox.kext`
- **Framework riêng tư** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Một **daemon** chạy ở userland `/usr/libexec/sandboxd`
- Các **container** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Container

Mỗi ứng dụng được sandbox hóa sẽ có container riêng tại `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

Trong mỗi thư mục bundle ID, bạn có thể tìm thấy **plist** và **thư mục Data** của ứng dụng, với cấu trúc mô phỏng thư mục Home:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Lưu ý rằng dù có các liên kết tượng trưng để «thoát» khỏi Sandbox và truy cập các thư mục khác, ứng dụng vẫn cần **có quyền** để truy cập chúng. Các quyền này được khai báo trong **`.plist`** tại `RedirectablePaths`.

**`SandboxProfileData`** là CFData của hồ sơ sandbox đã biên dịch, được mã hóa sang B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Mọi thứ được tạo hoặc sửa đổi bởi ứng dụng được sandbox hóa đều nhận **thuộc tính cách ly**. Điều này có thể ngăn việc thoát khỏi sandbox bằng cách kích hoạt Gatekeeper nếu ứng dụng được sandbox hóa cố thực thi thứ gì đó bằng **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Hồ sơ Sandbox

Hồ sơ Sandbox là các tệp cấu hình cho biết những gì sẽ được **cho phép/bị cấm** trong **Sandbox** đó. Ngôn ngữ được sử dụng là **Ngôn ngữ hồ sơ Sandbox (SBPL)**, dựa trên ngôn ngữ lập trình [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Dưới đây là một ví dụ:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Xem [**nghiên cứu**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) này để **tìm hiểu thêm về các hành động có thể được cho phép hoặc từ chối.**<sup>[[5]](#references)</sup>
>
> Lưu ý rằng trong phiên bản đã biên dịch của hồ sơ, tên các thao tác được thay bằng các mục tương ứng trong một mảng mà dylib và kext đều biết, khiến phiên bản đã biên dịch ngắn hơn và khó đọc hơn.

Các **dịch vụ hệ thống** quan trọng cũng chạy bên trong **môi trường sandbox** tùy chỉnh riêng, chẳng hạn như dịch vụ `mdnsresponder`. Bạn có thể xem các **hồ sơ sandbox** tùy chỉnh này tại:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Có thể kiểm tra các hồ sơ sandbox khác trong [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- Trong iOS, hồ sơ nền tảng nằm bên trong `.kext` của sandbox, trong `_platform_profile_data` bên trong tệp nhị phân.

Các ứng dụng **App Store** sử dụng **hồ sơ** **`/System/Library/Sandbox/Profiles/application.sb`**. Bạn có thể kiểm tra trong hồ sơ này cách các quyền như **`com.apple.security.network.server`** cho phép một tiến trình sử dụng mạng.

Sau đó, một số **dịch vụ daemon của Apple** sử dụng các hồ sơ khác nhau nằm trong `/System/Library/Sandbox/Profiles/*.sb` hoặc `/usr/share/sandbox/*.sb`. Các sandbox này được áp dụng trong hàm chính khi gọi API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** là một hồ sơ sandbox có tên platform_profile trong `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Ví dụ về hồ sơ Sandbox

Để khởi chạy một ứng dụng với **hồ sơ sandbox cụ thể** , bạn có thể dùng:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Lưu ý rằng **phần mềm** **do Apple phát triển** chạy trên **Windows** **không có các biện pháp bảo mật bổ sung**, chẳng hạn như sandbox hóa ứng dụng.

Ví dụ về cách vượt qua:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (chúng có thể ghi tệp bên ngoài sandbox với tên bắt đầu bằng `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Theo dõi Sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Thông qua hồ sơ

Có thể theo dõi tất cả các lần kiểm tra mà sandbox thực hiện mỗi khi một hành động được kiểm tra. Để làm vậy, chỉ cần tạo hồ sơ sau:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Sau đó, chỉ cần thực thi một thứ gì đó bằng hồ sơ đó:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

Trong `/tmp/trace.out`, bạn sẽ thấy từng lần kiểm tra sandbox được thực hiện mỗi khi được gọi (do đó sẽ có rất nhiều mục trùng lặp).

Cũng có thể theo dõi sandbox bằng tham số **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Thông qua API

Hàm `sandbox_set_trace_path` do `libsystem_sandbox.dylib` cung cấp cho phép chỉ định tên tệp trace để ghi các lần kiểm tra sandbox.\
Cũng có thể thực hiện việc tương tự bằng cách gọi `sandbox_vtrace_enable()`, rồi lấy thông báo lỗi từ bộ đệm bằng cách gọi `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Kiểm tra Sandbox

`libsandbox.dylib` cung cấp hàm có tên sandbox_inspect_pid, trả về danh sách trạng thái sandbox của một tiến trình (bao gồm cả các phần mở rộng). Tuy nhiên, chỉ các tệp nhị phân nền tảng mới có thể sử dụng hàm này.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Hồ sơ Sandbox trên macOS và iOS

macOS lưu trữ các hồ sơ sandbox của hệ thống ở hai vị trí: **/usr/share/sandbox/** và **/System/Library/Sandbox/Profiles**.

Và nếu một ứng dụng bên thứ ba có quyền _**com.apple.security.app-sandbox**_ , hệ thống sẽ áp dụng hồ sơ **/System/Library/Sandbox/Profiles/application.sb** cho tiến trình đó.

Trong iOS, hồ sơ mặc định có tên là **container** và chúng ta không có biểu diễn văn bản SBPL. Trong bộ nhớ, sandbox này được biểu diễn dưới dạng cây nhị phân Cho phép/Từ chối cho từng quyền của sandbox.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>SBPL tùy chỉnh trong ứng dụng App Store

Các công ty có thể cho ứng dụng của mình chạy **với hồ sơ Sandbox tùy chỉnh** (thay vì dùng hồ sơ mặc định). Họ cần sử dụng entitlement **`com.apple.security.temporary-exception.sbpl`** , và entitlement này phải được Apple cấp phép.

Có thể kiểm tra định nghĩa của entitlement này trong **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Thao tác này sẽ **đánh giá chuỗi sau entitlement này** dưới dạng một hồ sơ Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Biên dịch và dịch ngược hồ sơ Sandbox

Công cụ **`sandbox-exec`** sử dụng các hàm `sandbox_compile_*` từ `libsandbox.dylib`. Các hàm chính được xuất ra gồm: `sandbox_compile_file` (nhận đường dẫn tệp, tham số `-f`), `sandbox_compile_string` (nhận chuỗi, tham số `-p`), `sandbox_compile_name` (nhận tên container, tham số `-n`), `sandbox_compile_entitlements` (nhận plist entitlements).

Phiên bản đảo ngược và [**mã nguồn mở của công cụ sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) này cho phép **`sandbox-exec`** ghi hồ sơ sandbox đã biên dịch vào một tệp.

Ngoài ra, để giới hạn một tiến trình trong container, tiến trình đó có thể gọi `sandbox_spawnattrs_set[container/profilename]` và truyền vào một container hoặc hồ sơ có sẵn.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Gỡ lỗi và vượt qua Sandbox

Trên macOS, không giống iOS nơi các tiến trình bị kernel đặt vào sandbox ngay từ đầu, **các tiến trình phải tự chọn tham gia sandbox**. Điều này có nghĩa là trên macOS, một tiến trình không bị sandbox hạn chế cho đến khi chủ động chọn vào sandbox, dù các ứng dụng App Store luôn nằm trong sandbox.

Các tiến trình tự động được đưa vào Sandbox từ userland khi khởi chạy nếu chúng có entitlement: `com.apple.security.app-sandbox`. Để biết giải thích chi tiết về quy trình này, hãy xem:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Tiện ích mở rộng Sandbox**

Các tiện ích mở rộng cho phép cấp thêm đặc quyền cho một đối tượng và được cấp bằng cách gọi một trong các hàm sau:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Các tiện ích mở rộng được lưu trong khe nhãn MACF thứ hai, có thể truy cập từ thông tin xác thực của tiến trình. Công cụ **`sbtool`** sau đây có thể truy cập thông tin này.

Lưu ý rằng các tiện ích mở rộng thường được cấp bởi các tiến trình được cho phép. Ví dụ: `tccd` sẽ cấp token tiện ích mở rộng `com.apple.tcc.kTCCServicePhotos` khi một tiến trình được phép truy cập ảnh thông qua thông điệp XPC. Sau đó, tiến trình cần tiêu thụ token tiện ích mở rộng để token được thêm vào tiến trình đó.\
Lưu ý rằng các token tiện ích mở rộng là các giá trị thập lục phân dài, mã hóa những quyền đã được cấp. Tuy nhiên, chúng không mã hóa cứng PID được cho phép, nghĩa là token có thể được **nhiều tiến trình tiêu thụ** nếu các tiến trình đó có quyền truy cập.

Cũng cần lưu ý rằng các tiện ích mở rộng có liên hệ mật thiết với entitlement, vì vậy việc có một số entitlement nhất định có thể tự động cấp một số tiện ích mở rộng nhất định.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Kiểm tra quyền PID**

[**Theo thông tin này**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), các hàm **`sandbox_check`** (đây là một `__mac_syscall`) có thể kiểm tra **liệu sandbox có cho phép một thao tác hay không** đối với một PID cụ thể, token kiểm tra hoặc ID duy nhất.<sup>[[8]](#references)</sup>

[**Công cụ sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (có thể tìm thấy [phiên bản đã biên dịch tại đây](https://newosxbook.com/articles/hitsb.html)) có thể kiểm tra xem một PID có thể thực hiện một số hành động nhất định hay không:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[bỏ]tạm ngưng

Cũng có thể tạm ngưng và bỏ tạm ngưng sandbox bằng các hàm `sandbox_suspend` và `sandbox_unsuspend` từ `libsystem_sandbox.dylib`.

Lưu ý rằng để gọi hàm tạm ngưng, một số entitlement sẽ được kiểm tra nhằm xác thực người gọi có quyền gọi hàm này, chẳng hạn như:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Lệnh gọi hệ thống này (#381) nhận một chuỗi làm đối số thứ nhất để chỉ định mô-đun cần chạy, sau đó nhận một mã làm đối số thứ hai để chỉ định hàm cần chạy. Đối số thứ ba sẽ phụ thuộc vào hàm được thực thi.<sup>[[2]](#references)</sup>

Hàm gọi `___sandbox_ms` bao bọc `mac_syscall`, truyền `"Sandbox"` làm đối số thứ nhất, tương tự như cách `___sandbox_msp` bao bọc `mac_set_proc` (#387). Sau đây là một số mã được `___sandbox_ms` hỗ trợ:

- **set_profile (#0)**: Áp dụng một hồ sơ đã biên dịch hoặc được đặt tên cho một tiến trình.
- **platform_policy (#1)**: Thực thi các bước kiểm tra chính sách dành riêng cho nền tảng (khác nhau giữa macOS và iOS).
- **check_sandbox (#2)**: Kiểm tra thủ công một thao tác sandbox cụ thể.
- **note (#3)**: Thêm chú thích vào sandbox.
- **container (#4)**: Gắn chú thích vào sandbox, thường dùng để gỡ lỗi hoặc nhận dạng.
- **extension_issue (#5)**: Tạo một tiện ích mở rộng mới cho tiến trình.
- **extension_consume (#6)**: Sử dụng một tiện ích mở rộng đã cho.
- **extension_release (#7)**: Giải phóng bộ nhớ gắn với tiện ích mở rộng đã sử dụng.
- **extension_update_file (#8)**: Sửa đổi các tham số của một tiện ích mở rộng tệp hiện có trong sandbox.
- **extension_twiddle (#9)**: Điều chỉnh hoặc sửa đổi tiện ích mở rộng tệp hiện có (ví dụ: TextEdit, rtf, rtfd).
- **suspend (#10)**: Tạm thời tạm ngưng mọi bước kiểm tra sandbox (cần có entitlement phù hợp).
- **unsuspend (#11)**: Tiếp tục tất cả các bước kiểm tra sandbox đã bị tạm ngưng trước đó.
- **passthrough_access (#12)**: Cho phép truy cập chuyển tiếp trực tiếp đến tài nguyên, bỏ qua các bước kiểm tra sandbox.
- **set_container_path (#13)**: (Chỉ iOS) Đặt đường dẫn container cho nhóm ứng dụng hoặc ID ký.
- **container_map (#14)**: (Chỉ iOS) Truy xuất đường dẫn container từ `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10 trở lên) Đặt siêu dữ liệu chế độ người dùng trong sandbox.
- **inspect (#16)**: Cung cấp thông tin gỡ lỗi về một tiến trình chạy trong sandbox.
- **dump (#18)**: (macOS 11) Xuất hồ sơ hiện tại của sandbox để phân tích.
- **vtrace (#19)**: Theo dõi các thao tác sandbox để giám sát hoặc gỡ lỗi.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Vô hiệu hóa các hồ sơ được đặt tên (ví dụ: `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Thực hiện nhiều thao tác `sandbox_check` trong một lần gọi.
- **reference_retain_by_audit_token (#28)**: Tạo tham chiếu cho một mã thông báo kiểm tra để sử dụng trong các lần kiểm tra sandbox.
- **reference_release (#29)**: Giải phóng tham chiếu mã thông báo kiểm tra đã được giữ lại trước đó.
- **rootless_allows_task_for_pid (#30)**: Xác minh liệu `task_for_pid` có được phép hay không (tương tự các lần kiểm tra `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Áp dụng tệp kê khai System Integrity Protection (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Kiểm tra tệp kê khai SIP trước khi thực thi.
- **rootless_protected_volume (#33)**: (macOS) Áp dụng các biện pháp bảo vệ SIP cho đĩa hoặc phân vùng.
- **rootless_mkdir_protected (#34)**: Áp dụng cơ chế bảo vệ SIP/DataVault cho quá trình tạo thư mục.

## Sandbox.kext

Lưu ý rằng trong iOS, phần mở rộng kernel chứa **tất cả các hồ sơ được mã hóa cứng** bên trong phân đoạn `__TEXT.__const` để tránh chúng bị sửa đổi. Sau đây là một số hàm đáng chú ý trong phần mở rộng kernel:

- **`hook_policy_init`**: Hàm này móc vào `mpo_policy_init` và được gọi sau `mac_policy_register`. Nó thực hiện hầu hết các bước khởi tạo Sandbox. Nó cũng khởi tạo SIP.
- **`hook_policy_initbsd`**: Hàm này thiết lập giao diện sysctl bằng cách đăng ký `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` và `security.mac.sandbox.debug_mode` (nếu khởi động với `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Hàm này được `mac_syscall` gọi với "Sandbox" làm đối số thứ nhất và mã biểu thị thao tác làm đối số thứ hai. Một câu lệnh switch được dùng để tìm đoạn mã cần chạy tương ứng với mã được yêu cầu.

### <span class="translation-source-anchor" id="macf-hooks"></span>Các hook MACF

**`Sandbox.kext`** sử dụng hơn một trăm hook thông qua MACF. Hầu hết các hook chỉ kiểm tra một số trường hợp đơn giản để cho phép thực hiện hành động nếu không chúng sẽ gọi **`cred_sb_evalutate`** với **thông tin xác thực** từ MACF, một số tương ứng với **thao tác** cần thực hiện và một **bộ đệm** cho đầu ra.<sup>[[1]](#references)</sup>

Một ví dụ điển hình là hàm **`_mpo_file_check_mmap`** , hàm móc vào **`mmap`** và bắt đầu kiểm tra xem vùng nhớ mới có thể ghi được hay không (nếu không thì cho phép thực thi), sau đó nó kiểm tra xem vùng nhớ đó có được dùng cho bộ nhớ đệm dùng chung dyld hay không; nếu có thì cho phép thực thi, và cuối cùng gọi **`sb_evaluate_internal`** (hoặc một trong các hàm bao của nó) để thực hiện các bước kiểm tra quyền cho phép bổ sung.

Ngoài hàng trăm hook mà Sandbox sử dụng, có 3 hook đặc biệt đáng chú ý:

- `mpo_proc_check_for`: Áp dụng hồ sơ nếu cần và nếu hồ sơ chưa được áp dụng trước đó
- `mpo_vnode_check_exec`: Được gọi khi một tiến trình tải tệp nhị phân tương ứng; sau đó sẽ kiểm tra hồ sơ và kiểm tra việc thực thi SUID/SGID bị cấm.
- `mpo_cred_label_update_execve`: Hàm này được gọi khi nhãn được gán. Đây là hàm dài nhất vì được gọi khi tệp nhị phân đã tải hoàn tất nhưng vẫn chưa được thực thi. Hàm thực hiện các thao tác như tạo đối tượng sandbox, gắn cấu trúc sandbox vào thông tin xác thực kauth, thu hồi quyền truy cập vào các cổng mach...

Lưu ý rằng **`_cred_sb_evalutate`** là một lớp bao bên ngoài **`sb_evaluate_internal`** ; hàm này nhận thông tin xác thực được truyền vào rồi thực hiện đánh giá bằng hàm **`eval`** , hàm này thường đánh giá **hồ sơ nền tảng** , vốn được áp dụng mặc định cho tất cả các tiến trình, rồi đến **hồ sơ của tiến trình cụ thể**. Lưu ý rằng hồ sơ nền tảng là một trong những thành phần chính của **SIP** trong macOS.

## Sandboxd

Sandbox cũng có một daemon người dùng đang chạy, cung cấp dịch vụ Mach XPC `com.apple.sandboxd` và liên kết cổng đặc biệt 14 (`HOST_SEATBELT_PORT`), được phần mở rộng kernel sử dụng để giao tiếp với nó. Nó cung cấp một số hàm bằng MIG.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [XNU — `security/mac_policy.h` (các hook MACF mà kext Sandbox đăng ký)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, điểm vào phía sau `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [Trang man `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Hộp cát ứng dụng](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Hướng dẫn Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Thoát khỏi sandbox trên Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Thoát khỏi sandbox trên MacOS của Office365](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Hộp cát của Apple: Đi sâu hơn vào vũng lầy - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
