# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Phân tích Nhật ký Sự kiện Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Vị trí nhật ký và trình xem

Tùy thuộc vào nhà cung cấp, sự kiện Windows có thể chứa:

- Điều gì đã xảy ra
- Dấu thời gian `TimeCreated` cần được diễn giải theo lược đồ sự kiện và bối cảnh thời gian của máy chủ
- Người dùng liên quan
- Máy chủ liên quan (tên máy chủ, IP)
- Tài nguyên đã được truy cập (tệp, thư mục, máy in hoặc dịch vụ).<sup>[[6]](#references)</sup>

Trước Windows Vista, nhật ký sự kiện thường dùng định dạng nhị phân cũ trong `C:\Windows\System32\config`; từ Vista trở đi sử dụng định dạng Windows Event Log, thường nằm trong `C:\Windows\System32\winevt\Logs`, với các tệp `.evtx` chứa dữ liệu sự kiện được hiển thị dưới dạng XML.<sup>[[3]](#references)[[4]](#references)</sup>

Registry SYSTEM lưu cấu hình kênh trong **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, bao gồm đường dẫn tệp đã cấu hình và các thiết lập lưu giữ.<sup>[[4]](#references)</sup>

Có thể xem chúng bằng Windows Event Viewer (**`eventvwr.msc`**) hoặc các công cụ như [**Event Log Explorer**](https://eventlogxp.com) và [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Tìm hiểu về ghi nhật ký sự kiện bảo mật của Windows

Trên Vista trở lên, kênh Security thường được lưu tại `C:\Windows\System32\winevt\Logs\Security.evtx`. Có thể cấu hình kích thước tối đa và chính sách lưu giữ; với chế độ ghi nhật ký vòng tròn, các bản ghi cũ có thể bị ghi đè khi tệp đạt đến giới hạn. Kênh này có thể ghi lại các sự kiện xác thực, đăng xuất, đặc quyền, chính sách kiểm tra và truy cập đối tượng khi bật chức năng kiểm tra tương ứng.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Các ID sự kiện quan trọng về xác thực người dùng:

- **Mã sự kiện 4624**: Đăng nhập tài khoản thành công.<sup>[[7]](#references)</sup>
- **Mã sự kiện 4625**: Đăng nhập tài khoản thất bại.<sup>[[8]](#references)</sup>
- **Mã sự kiện 4634**: Phiên đăng nhập đã kết thúc.<sup>[[9]](#references)</sup>
- **Mã sự kiện 4647**: Người dùng chủ động đăng xuất.<sup>[[10]](#references)</sup>
- **Mã sự kiện 4672**: Các đặc quyền đặc biệt được gán cho một lần đăng nhập mới; điều này thường xảy ra với tài khoản hệ thống và quản trị viên, vì vậy bản thân sự kiện này không chứng minh có hoạt động độc hại.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Các loại đăng nhập thường được ghi lại trong 4624, 4625, 4634 và 4647:

- **Tương tác (2)**: Đăng nhập tương tác cục bộ.
- **Mạng (3)**: Truy cập tài nguyên dùng chung.
- **Hàng loạt (4)**: Đăng nhập của quy trình xử lý hàng loạt.
- **Dịch vụ (5)**: Đăng nhập dịch vụ.
- **Mở khóa (7)**: Mở khóa máy trạm.
- **Văn bản thuần qua mạng (8)**: Đăng nhập qua mạng, gửi thông tin xác thực ở dạng văn bản thuần cho gói xác thực.
- **Thông tin xác thực mới (9)**: Đăng nhập bằng thông tin xác thực thay thế được cung cấp để kết nối ra ngoài.
- **Tương tác từ xa (10)**: Đăng nhập qua Remote Desktop hoặc Terminal Services.
- **Tương tác được lưu đệm (11)**: Đăng nhập tương tác bằng thông tin xác thực miền được lưu đệm.
- **Tương tác từ xa được lưu đệm (12)**: Đăng nhập tương tác từ xa bằng thông tin xác thực được lưu đệm.
- **CachedUnlock (13)**: Mở khóa bằng thông tin xác thực được lưu trong bộ nhớ đệm.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Mã trạng thái và trạng thái phụ cho EventID 4625:

- **0xC0000064**: Không có người dùng như vậy.
- **0xC000006A**: Tên người dùng chính xác nhưng mật khẩu sai.
- **0xC0000234**: Tài khoản bị khóa.
- **0xC0000072**: Tài khoản bị vô hiệu hóa.
- **0xC000006F**: Đăng nhập ngoài khung giờ được phép.
- **0xC0000070**: Vi phạm giới hạn máy trạm.
- **0xC0000193**: Tài khoản đã hết hạn.
- **0xC0000071**: Mật khẩu đã hết hạn.
- **0xC0000133**: Chênh lệch thời gian giữa máy khách và máy chủ quá lớn.
- **0xC0000224**: Tài khoản phải đổi mật khẩu.
- **0xC0000225**: `STATUS_NOT_FOUND`; riêng mã này không xác định được lỗi hệ thống hay hành vi tấn công.
- **0xC000015B**: Loại đăng nhập được yêu cầu không được cấp cho tài khoản.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Mã sự kiện 4616:

- **Thay đổi thời gian**: Thời gian hệ thống đã thay đổi. Nhiều sự kiện phản ánh việc dịch vụ thời gian điều chỉnh theo định kỳ, vì vậy hãy đối chiếu tác nhân và nguồn thời gian trước khi xem đây là hành vi giả mạo.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Mã sự kiện 12, 13, 1074, 6005, 6006, 6008 và 6009:

- **Ngữ cảnh nguồn và dịch vụ**: Sự kiện 12 ghi nhận thời điểm hệ điều hành khởi động, 13 ghi nhận thời điểm hệ điều hành tắt, 1074 ghi nhận việc tắt hoặc khởi động lại theo kế hoạch, 6008 cho biết hệ thống tắt bất ngờ và 6009 ghi nhận phiên bản Windows khi khởi động. Các sự kiện 6005 và 6006 lần lượt cho biết dịch vụ Nhật ký sự kiện đã khởi động và dừng; bản thân chúng không phải bằng chứng về việc hệ điều hành khởi động và tắt máy.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Mã sự kiện 1102:

- **Xóa nhật ký**: Sự kiện 1102 ghi nhận nhật ký kiểm tra Bảo mật đã bị xóa; hãy điều tra tác nhân và các sự kiện xung quanh thay vì chỉ dựa vào sự kiện này để suy đoán ý định.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>EventIDs cho việc theo dõi thiết bị USB:

- **20001 / 20003**: Các sự kiện cài đặt thiết bị `UserPnp` có thể giúp xác định lần sử dụng đầu tiên hoặc hoạt động cài đặt.
- **10000 / 10100**: Các sự kiện `DriverFrameworks-UserMode` có thể đi kèm hoạt động của thiết bị.
- **Event ID 112**: Hoạt động `DeviceSetupManager/Admin` có thể cung cấp dấu thời gian liên quan đến việc cắm thiết bị.
- Ngữ nghĩa của nhà cung cấp, kênh và sự kiện khác nhau tùy phiên bản Windows; hãy kiểm tra tên nhà cung cấp và dữ liệu tải của sự kiện trước khi xác định ý nghĩa.<sup>[[16]](#references)</sup>

Để xem các ví dụ thực tế về loại đăng nhập và thông tin xác thực liên quan, hãy tham khảo [hướng dẫn chi tiết của Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Chi tiết sự kiện, bao gồm loại đăng nhập, trạng thái, trạng thái phụ, địa chỉ nguồn và các trường quy trình, cung cấp ngữ cảnh cho Mã sự kiện 4625; mã trạng thái hoặc kiểu thất bại lặp lại là manh mối để điều tra, không phải kết luận.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Khôi phục sự kiện Windows

Vì nhật ký sự kiện thường được ghi đè theo vòng lặp, các bản ghi bị trình ghi nhật ký ghi đè có thể không khôi phục được. Hãy bảo toàn ảnh pháp chứng hoặc bản sao để làm việc trước khi tương tác với hệ thống đang chạy; chỉ sử dụng trình phân tích cú pháp hoặc công cụ khôi phục dữ liệu đã được xác thực, chẳng hạn như **Bulk_extractor** , sau khi xác nhận phiên bản công cụ hỗ trợ dữ liệu `.evtx` đích, và đừng rút nguồn điện của hệ thống đang chạy chỉ để thử khôi phục sự kiện.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Nhận diện các cuộc tấn công phổ biến qua sự kiện Windows

Để tham khảo thực tế về ID sự kiện, hãy xem liên kết [Red Team Recipe](https://redteamrecipe.com/event-codes/) hiện có và đối chiếu các ví dụ trong đó với tài liệu của nhà cung cấp ở trên.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Tấn công vét cạn

Hãy đối chiếu các lần thất bại lặp lại của Mã sự kiện 4625 với lần đăng nhập thành công 4624 sau đó, loại đăng nhập, trạng thái, nguồn và ngữ cảnh tài khoản; chuỗi này là dấu hiệu cần điều tra, không phải bằng chứng về một cuộc tấn công.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Thay đổi thời gian

Mã sự kiện 4616 ghi nhận các thay đổi thời gian hệ thống, điều này có thể gây khó khăn cho việc phân tích dòng thời gian; hãy đối chiếu với bằng chứng về dịch vụ thời gian và máy chủ.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Theo dõi thiết bị USB

ID sự kiện USB phụ thuộc vào nhà cung cấp; đối chiếu `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 và `DeviceSetupManager/Admin` 112 với [SetupAPI](README.md#setupapi) và [các dấu vết trong sổ đăng ký](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Sự kiện nguồn điện hệ thống

Dùng 12/13/1074/6008/6009 để xác định ngữ cảnh khởi động, tắt máy, khởi động lại và mất điện bất ngờ của hệ điều hành; 6005/6006 đánh dấu thời điểm dịch vụ Nhật ký sự kiện khởi động/dừng.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Xóa nhật ký

ID sự kiện Bảo mật 1102 ghi nhận rằng nhật ký kiểm tra Bảo mật đã bị xóa; cần đối chiếu sự kiện này với tài khoản và tiến trình chịu trách nhiệm.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Các dấu vết Windows liên quan

Để tìm bằng chứng về hệ thống tệp, ứng dụng và sổ đăng ký, hãy dùng [danh mục dấu vết Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các công cụ pháp chứng Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Các mục nhật ký cài đặt thiết bị SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Định dạng tệp Nhật ký sự kiện](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Khóa sổ đăng ký Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Thuộc tính sự kiện TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Sự kiện 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Sự kiện 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Sự kiện 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Sự kiện 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Sự kiện 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: Các giá trị NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Sự kiện 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Khắc phục sự cố khởi động lại bất ngờ bằng nhật ký sự kiện hệ thống](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Khắc phục sự cố quá trình tắt máy](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Pháp chứng thiết bị lưu trữ USB trên Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Các loại đăng nhập Windows tuyệt vời](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Trình khám phá nhật ký sự kiện](https://eventlogxp.com)
- [19] [Sự kiện 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
