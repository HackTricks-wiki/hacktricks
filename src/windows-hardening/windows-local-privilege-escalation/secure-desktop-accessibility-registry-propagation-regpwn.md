# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Khai thác leo thang đặc quyền cục bộ (LPE) qua truyền bá Registry của Secure Desktop (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Tổng quan

Trang này mô tả **hành vi trước khi được khắc phục**: MDSec cho biết RegPwn đã được khắc phục trong **các bản cập nhật Patch Tuesday tháng 3 năm 2026**.<sup>[[1]](#references)</sup>

Các tính năng Trợ năng của Windows lưu cấu hình người dùng trong HKCU và truyền cấu hình đó đến các vị trí HKLM theo từng phiên. Trong quá trình chuyển sang **Secure Desktop** (màn hình khóa hoặc lời nhắc UAC), các thành phần **SYSTEM** sao chép lại các giá trị này. Nếu **khóa HKLM theo từng phiên cho phép người dùng ghi**, khóa này trở thành điểm ghi đặc quyền có thể bị chuyển hướng bằng **liên kết tượng trưng trong Registry**, cho phép **ghi tùy ý vào Registry với quyền SYSTEM**.<sup>[[1]](#references)</sup>

Kỹ thuật RegPwn lợi dụng chuỗi truyền bá này bằng một khoảng đua ngắn, được ổn định thông qua **khóa cơ hội (oplock)** trên một tệp mà `osk.exe` sử dụng.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Chuỗi truyền bá Registry (Trợ năng -> Secure Desktop)

Tính năng ví dụ: **Bàn phím ảo** (`osk`). Các vị trí liên quan gồm:

- **Danh sách tính năng toàn hệ thống**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Cấu hình theo người dùng (người dùng có quyền ghi)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Cấu hình HKLM theo từng phiên (do `winlogon.exe` tạo, người dùng có quyền ghi)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Hive hồ sơ LocalSystem (ngữ cảnh SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` là **hive hồ sơ LocalSystem**, không phải mẫu hồ sơ mặc định dùng để tạo hồ sơ người dùng mới (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Quá trình truyền bá khi chuyển sang Secure Desktop (đơn giản hóa):

1. **Người dùng `atbroker.exe`** sao chép `HKCU\...\ATConfig\osk` đến `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** sao chép `HKLM\...\Session<session id>\ATConfig\osk` đến `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** sao chép `HKU\.DEFAULT\...\ATConfig\osk` trở lại `HKLM\...\Session<session id>\ATConfig\osk`.

Nếu nhánh con HKLM của phiên cho phép người dùng ghi, bước 2/3 tạo ra khả năng ghi với quyền SYSTEM thông qua một vị trí mà người dùng có thể thay thế.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Nguyên thủy khai thác: Ghi tùy ý vào Registry với quyền SYSTEM qua liên kết Registry

Thay khóa theo từng phiên mà người dùng có quyền ghi bằng một **liên kết tượng trưng trong Registry** trỏ đến đích do kẻ tấn công chọn. Khi thao tác sao chép bằng quyền SYSTEM diễn ra, liên kết sẽ được theo và các giá trị do kẻ tấn công kiểm soát sẽ được ghi vào khóa đích tùy ý.

Ý tưởng chính:

- Đích ghi của nạn nhân (người dùng có quyền ghi):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Kẻ tấn công thay khóa đó bằng một **liên kết Registry** đến bất kỳ khóa nào khác.
- SYSTEM thực hiện sao chép và ghi vào khóa do kẻ tấn công chọn với quyền SYSTEM.

Điều này tạo ra một primitive **ghi tùy ý vào registry với quyền SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Chiếm lấy khoảng thời gian đua bằng oplock

Có một khoảng thời gian ngắn giữa lúc **SYSTEM `osk.exe`** khởi chạy và ghi khóa theo phiên. Để quá trình này đáng tin cậy, exploit đặt một **oplock** trên:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Khi oplock được kích hoạt, kẻ tấn công thay khóa HKLM theo phiên bằng một registry link, để thao tác ghi của SYSTEM hoàn tất, rồi xóa link.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Quy trình khai thác mẫu (tổng quan)

1. Lấy **ID phiên** hiện tại từ access token.
2. Khởi chạy một phiên bản `osk.exe` ẩn và chờ một lúc (đảm bảo oplock sẽ được kích hoạt).
3. Ghi các giá trị do kẻ tấn công kiểm soát vào:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Đặt một **oplock** trên `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Kích hoạt **Secure Desktop** (`LockWorkstation()`), khiến SYSTEM khởi chạy `atbroker.exe` / `osk.exe`.
6. Khi oplock được kích hoạt, thay `HKLM\...\Session<session id>\ATConfig\osk` bằng một **registry link** trỏ đến mục tiêu tùy ý.
7. Chờ một lúc để thao tác sao chép của SYSTEM hoàn tất, rồi xóa link.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Chuyển primitive thành thực thi với quyền SYSTEM

Một chuỗi khai thác đơn giản là ghi đè giá trị **cấu hình dịch vụ** (ví dụ: `ImagePath`), rồi khởi động dịch vụ. PoC RegPwn ghi đè `ImagePath` của **`msiserver`** và kích hoạt dịch vụ bằng cách khởi tạo **đối tượng COM MSI**, qua đó thực thi mã với quyền **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Liên quan

Để tìm hiểu các chính sách kiểm soát lời nhắc nâng quyền UAC, xem [UAC - User Account Control](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Để tìm hiểu các hành vi khác của Secure Desktop / UIAccess, xem:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Người dùng .Default không phải là người dùng mặc định - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Tùy chỉnh hồ sơ người dùng mặc định bằng CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
