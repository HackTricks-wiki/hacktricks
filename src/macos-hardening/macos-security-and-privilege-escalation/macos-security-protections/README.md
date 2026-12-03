# <span class="translation-source-anchor" id="macos-security-protections"></span>Các biện pháp bảo vệ an ninh của macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper thường được dùng để chỉ sự kết hợp của **Quarantine + Gatekeeper + XProtect**, 3 mô-đun bảo mật của macOS sẽ cố gắng **ngăn người dùng thực thi phần mềm có khả năng độc hại đã tải xuống**.

Thông tin thêm:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Giới hạn quy trình

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Bảo vệ tính toàn vẹn hệ thống


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Hộp cát

Hộp cát của macOS **giới hạn các ứng dụng** chạy bên trong hộp cát ở mức **các hành động được phép nêu trong hồ sơ hộp cát** mà ứng dụng đang sử dụng. Điều này giúp đảm bảo rằng **ứng dụng chỉ truy cập các tài nguyên dự kiến**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Tính minh bạch, Sự đồng ý và Quyền kiểm soát**

**TCC (Tính minh bạch, Sự đồng ý và Quyền kiểm soát)** là một khung bảo mật. Khung này được thiết kế để **quản lý quyền** của ứng dụng, cụ thể là điều chỉnh quyền truy cập của chúng vào các tính năng nhạy cảm. Các tính năng này bao gồm **dịch vụ định vị, danh bạ, ảnh, micrô, camera, trợ năng và quyền truy cập toàn bộ ổ đĩa**. TCC đảm bảo rằng ứng dụng chỉ có thể truy cập các tính năng này sau khi được người dùng đồng ý rõ ràng, qua đó tăng cường quyền riêng tư và khả năng kiểm soát dữ liệu cá nhân.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Các ràng buộc khởi chạy/môi trường và bộ nhớ đệm tin cậy

Các ràng buộc khởi chạy trong macOS là một tính năng bảo mật nhằm **điều chỉnh việc khởi chạy tiến trình** bằng cách xác định **ai có thể khởi chạy** tiến trình, **bằng cách nào** và **từ đâu**. Được giới thiệu trong macOS Ventura, tính năng này phân loại các tệp nhị phân hệ thống vào các nhóm ràng buộc trong **bộ nhớ đệm tin cậy**. Mỗi tệp nhị phân thực thi đều có các **quy tắc** về **việc khởi chạy**, bao gồm các ràng buộc **tự thân**, **tiến trình cha** và **chịu trách nhiệm** . Được mở rộng cho các ứng dụng bên thứ ba dưới dạng ràng buộc **môi trường** trong macOS Sonoma, các tính năng này giúp giảm thiểu nguy cơ khai thác hệ thống bằng cách kiểm soát các điều kiện khởi chạy tiến trình.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Công cụ loại bỏ phần mềm độc hại

Công cụ loại bỏ phần mềm độc hại (MRT) là một phần khác trong cơ sở hạ tầng bảo mật của macOS. Đúng như tên gọi, chức năng chính của MRT là **loại bỏ phần mềm độc hại đã biết khỏi các hệ thống bị nhiễm**.

Khi phát hiện phần mềm độc hại trên máy Mac (bằng XProtect hoặc bằng cách khác), MRT có thể được dùng để tự động **loại bỏ phần mềm độc hại**. MRT hoạt động âm thầm trong nền và thường chạy mỗi khi hệ thống được cập nhật hoặc khi tải xuống định nghĩa phần mềm độc hại mới (có vẻ như các quy tắc MRT dùng để phát hiện phần mềm độc hại nằm bên trong tệp nhị phân).

Mặc dù XProtect và MRT đều là một phần trong các biện pháp bảo mật của macOS, chúng thực hiện những chức năng khác nhau:

- **XProtect** là một công cụ phòng ngừa. Công cụ này **kiểm tra các tệp khi chúng được tải xuống** (thông qua một số ứng dụng nhất định); nếu phát hiện bất kỳ loại phần mềm độc hại nào đã biết, công cụ sẽ **ngăn không cho mở tệp**, qua đó ngăn phần mềm độc hại lây nhiễm vào hệ thống ngay từ đầu.
- Mặt khác, **MRT** là một **công cụ phản ứng**. Công cụ này hoạt động sau khi phần mềm độc hại được phát hiện trên hệ thống, với mục tiêu xóa phần mềm gây hại để làm sạch hệ thống.

Ứng dụng MRT nằm tại **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Quản lý tác vụ nền

**macOS** giờ đây **cảnh báo** mỗi khi một công cụ sử dụng **kỹ thuật duy trì thực thi mã** phổ biến (chẳng hạn như Mục đăng nhập, Daemon...), để người dùng nắm rõ hơn **phần mềm nào đang duy trì hoạt động**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Việc này chạy bằng một **daemon** nằm tại `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` và **tác tử** nằm tại `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** nhận biết một mục được cài đặt trong thư mục duy trì hoạt động bằng cách **nhận FSEvents** và tạo một số **bộ xử lý** cho các sự kiện đó.<sup>[[1]](#references)</sup>

Ngoài ra, có một tệp plist chứa **các ứng dụng phổ biến** thường duy trì hoạt động, do Apple quản lý và nằm tại: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Liệt kê

Có thể **liệt kê tất cả** các mục nền đã cấu hình bằng công cụ CLI của Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Ngoài ra, cũng có thể liệt kê thông tin này bằng [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Thông tin này được lưu trong **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** và Terminal cần có FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Can thiệp vào BTM

Khi phát hiện một mục duy trì hoạt động mới, một sự kiện có loại **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** sẽ được tạo. Vì vậy, bất kỳ cách nào để **ngăn** **sự kiện** này được gửi đi hoặc **ngăn tác tử cảnh báo** người dùng đều sẽ giúp một kẻ tấn công kẻ tấn công _**vượt qua**_ BTM.<sup>[[1]](#references)</sup>

- **Đặt lại cơ sở dữ liệu**: Chạy lệnh sau sẽ đặt lại cơ sở dữ liệu (và hệ thống sẽ xây dựng lại từ đầu). Tuy nhiên, sau khi thực hiện việc này, **sẽ không có cảnh báo duy trì hoạt động mới nào xuất hiện cho đến khi hệ thống được khởi động lại**.<sup>[[1]](#references)</sup>
  - Cần có quyền **root** .

```bash
# Reset the database
sfltool resettbtm
```

- **Dừng tác tử**: Có thể gửi tín hiệu dừng đến tác tử để **tác tử không cảnh báo người dùng** khi phát hiện mục mới.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Lỗi**: Nếu **tiến trình tạo mục duy trì hoạt động thoát ngay sau đó**, daemon sẽ cố **lấy thông tin** về tiến trình đó nhưng **thất bại**, và **không thể gửi sự kiện** báo rằng một mục mới đang duy trì hoạt động.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [OBTS v6.0: “Giải mã (và vượt qua) tính năng Quản lý tác vụ nền của macOS” - Patrick Wardle & Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Công cụ mới dành cho nhà phát triển: “DumpBTM” - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Quản lý mục đăng nhập và tác vụ nền trên máy Mac - Triển khai nền tảng Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
