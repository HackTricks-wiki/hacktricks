# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Các khóa Registry Windows đáng chú ý

{{#include ../../../banners/hacktricks-training.md}}

Các hive Registry của Windows là một trong những cách nhanh nhất để chuyển từ _đã xảy ra chuyện gì?_ sang _người dùng nào, vào lúc nào và từ đâu?_. Khi phân tích trực tiếp, hãy ưu tiên `CurrentControlSet`; khi phân tích hive ngoại tuyến, trước tiên hãy xác định `ControlSet00x` nào đang hoạt động thay vì cố định cứng `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Phiên bản Windows và thông tin chủ sở hữu

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: phiên bản/phiên bản dựng Windows, thời gian cài đặt, chủ sở hữu đã đăng ký, tên sản phẩm và siêu dữ liệu bản dựng khác.
- `SYSTEM\Select`: ánh xạ `Current`, `Default` và `LastKnownGood` đến các giá trị `ControlSet00x` thực tế được hệ thống sử dụng.

### <span class="translation-source-anchor" id="computer-name"></span>Tên máy tính

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: tên máy chủ hiện tại.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Cài đặt múi giờ

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: múi giờ được cấu hình và các giá trị liên quan đến DST.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Theo dõi thời gian truy cập

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` cho biết dấu thời gian truy cập gần nhất của NTFS có đang được cập nhật hay không.
- Để bật tính năng này, hãy dùng: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Chi tiết tắt máy

- `SYSTEM\CurrentControlSet\Control\Windows`: thời điểm tắt máy gần nhất.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: các hệ thống cũ cũng có thể lưu bộ đếm số lần tắt máy.

### <span class="translation-source-anchor" id="network-configuration"></span>Cấu hình mạng

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP của giao diện mạng, hợp đồng thuê DHCP, dữ liệu cổng kết nối và DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: tên hồ sơ mạng/SSID cùng thời điểm kết nối lần đầu và lần cuối.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` và `...\Unmanaged\{GUID}`: dữ liệu đối chiếu hồ sơ như địa chỉ MAC của cổng kết nối và hậu tố DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: các thư mục chia sẻ cục bộ được máy chủ công bố.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Lịch sử truy cập từ xa và chia sẻ mạng

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: danh sách MRU RDP đi ra (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: lịch sử RDP đi ra theo từng máy chủ. Các khóa con thường lưu `UsernameHint`, và thời gian `LastWrite` của khóa là một điểm truy vết hữu ích.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: ổ đĩa mạng được ánh xạ, thư mục chia sẻ UNC và điểm gắn phương tiện lưu trữ tháo rời được liên kết với một người dùng cụ thể.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Các chương trình tự khởi động và cơ chế duy trì theo lịch

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` và `...\Tasks\{GUID}`: siêu dữ liệu tác vụ đã lên lịch. Nếu có tác vụ ở đây nhưng thiếu giá trị `SD` trong `Tree\<TaskName>`, hãy nghi ngờ hành vi giả mạo tác vụ kiểu Tarrask bị ẩn và đối chiếu với `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Tìm kiếm, đường dẫn đã nhập và MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: cụm từ tìm kiếm trong File Explorer.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: các đường dẫn được nhập thủ công trong Explorer.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: 26 lệnh `Win + R` gần nhất. `MRUList` lưu thứ tự của chúng.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: tài liệu và thư mục được mở gần đây.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: các tệp gần đây trong Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Theo dõi hoạt động người dùng

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: lịch sử thực thi qua giao diện đồ họa. Tên giá trị được mã hóa ROT13, còn dữ liệu nhị phân bao gồm bộ đếm số lần chạy và thời điểm chạy gần nhất.<sup>[[1]](#references)</sup>
- Hãy xem `UserAssist` là bằng chứng hỗ trợ có giá trị cao, chứ không phải kết luận độc lập: mục này chủ yếu theo dõi ứng dụng hoặc tệp `.lnk` được khởi chạy qua Explorer và có thể bỏ sót việc thực thi bằng dòng lệnh hoặc dịch vụ. Trên Windows 10 trở lên, một số mục không nhất thiết có nghĩa là tiến trình đã chạy hoàn toàn.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` và `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: dấu vết thực thi trên Windows 10/11 hiện đại, có thông tin SID và thời điểm thực thi gần nhất. Các mục này đặc biệt hữu ích với tệp nhị phân được thực thi cục bộ, nhưng các mục cũ có thể nhanh chóng bị loại bỏ; dấu vết thực thi từ thư mục chia sẻ mạng hoặc phương tiện di động cũng kém tin cậy hơn.
- Để xem các dấu vết thực thi rộng hơn như Prefetch, Amcache, ShimCache và SRUM, hãy tham khảo [tổng quan về pháp chứng Windows](./#programs-executed) chính.

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

- Shellbag được lưu trong cả `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` và `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Các mục `NTUSER.DAT` đặc biệt hữu ích khi truy cập UNC/mạng, trong khi `UsrClass.dat` là nơi Windows Vista trở lên thường lưu shellbag của thư mục cục bộ/di động.
- Chúng có thể cho biết thư mục từng tồn tại, được duyệt qua và có các tùy chọn hiển thị thư mục nào, ngay cả sau khi thư mục bị xóa. Việc truy cập tệp lưu trữ bằng các thao tác tương tự Explorer cũng có thể để lại dấu vết shellbag.<sup>[[1]](#references)</sup>
- Không phải shellbag nào cũng chứng minh rằng thư mục đã được truy cập thành công, vì vậy hãy đối chiếu với LNK, Jump List, dấu thời gian hoặc ánh xạ ổ đĩa.
- Dùng **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** hoặc **SBECmd** để phân tích chúng.

### <span class="translation-source-anchor" id="usb-information"></span>Thông tin USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: danh mục chính về thiết bị lưu trữ USB (nhà cung cấp, sản phẩm, phiên bản, số sê-ri/phiên bản thiết bị).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: danh mục USB rộng hơn, bao gồm cả thiết bị không lưu trữ.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: trên các bản dựng Windows 10/11 gần đây, đây là vị trí có giá trị cao để tìm dấu thời gian vòng đời của từng thiết bị, chẳng hạn như thời điểm cài đặt, cài đặt lần đầu, kết nối gần nhất và tháo kết nối gần nhất.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: ánh xạ ổ đĩa và mã định danh thiết bị với ký tự ổ đĩa / GUID ổ đĩa. Chỉ ánh xạ cuối cùng cho một ký tự ổ đĩa nhất định mới có thể còn tồn tại.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: điểm tra cứu hữu ích cho số sê-ri ổ đĩa và siêu dữ liệu về phương tiện lưu trữ trước đây.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: lịch sử tương tác với ký tự ổ đĩa và thư mục chia sẻ của từng người dùng.<sup>[[2]](#references)</sup>
- Điện thoại và máy tính bảng đời mới kết nối qua MTP/PTP có thể **không** xuất hiện trong `USBSTOR`. Ngoài ra, hãy kiểm tra `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` và `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Để liên kết thiết bị với người dùng, hãy truy vết từ mã định danh thiết bị hoặc ổ đĩa đến các tạo tác theo từng người dùng như shellbag, LNK, Jump List, `RecentDocs` và `MountPoints2`.<sup>[[2]](#references)</sup>

Để đối chiếu với các bản ghi nhật ký đặc thù của nhà cung cấp, xem [sự kiện theo dõi thiết bị USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Bảng tóm tắt điều tra pháp chứng Windows Registry 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Điều tra pháp chứng thiết bị USB trên Windows 10 và 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
