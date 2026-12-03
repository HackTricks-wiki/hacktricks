# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Leo thang đặc quyền bằng Autoruns

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** có thể được dùng để chạy chương trình khi **khởi động**. Dùng lệnh sau để xem những tệp nhị phân nào được thiết lập chạy khi khởi động:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>Tác vụ đã lên lịch

Có thể lên lịch cho **tác vụ** chạy với **tần suất cụ thể**. Dùng các lệnh sau để xem những tệp nhị phân nào được lên lịch chạy:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

Tác vụ được tạo bằng `/sc ONLOGON /rl HIGHEST` yêu cầu mức chạy cao nhất **mà tài khoản chính được đăng ký cho phép**; riêng tùy chọn này không thay đổi tài khoản chính đó cũng không vượt qua UAC. Một tiến trình có ít quyền không thể đăng ký tác vụ ở mức chạy cao nhất hoặc chọn SYSTEM làm danh tính của tác vụ. Hãy xem ví dụ trên là thao tác dành cho một tiến trình gọi đã được nâng quyền, chứ không phải con đường từ người dùng thông thường lên SYSTEM.<sup>[[8]](#references)</sup>

Cần xem xét tác vụ đang bật chạy dưới quyền SYSTEM, ngay cả khi định nghĩa tác vụ và tệp hành động được bảo vệ. [Bộ lập lịch tác vụ yêu cầu quyền thực thi đối với tác vụ để chạy tác vụ theo yêu cầu](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). Nếu người dùng có ít quyền có quyền đó, hãy kiểm tra chính xác hành động được thực hiện, đặc biệt là các tập lệnh PowerShell sửa ACL của Active Directory hoặc đặt lại các cài đặt bảo vệ tài khoản. Kiểm tra cài đặt `AllowDemandStart` của tác vụ và xác minh dữ liệu đầu vào cùng tác động của tập lệnh; chỉ riêng quyền khởi chạy một tác vụ cố định không đồng nghĩa với khả năng thực thi mã tùy ý.

## <span class="translation-source-anchor" id="folders"></span>Thư mục

Tất cả tệp nhị phân nằm trong **thư mục Startup sẽ được thực thi khi khởi động**. Các thư mục Startup phổ biến là những thư mục được liệt kê ở phần tiếp theo, nhưng thư mục Startup được chỉ định trong sổ đăng ký. [Đọc phần này để biết vị trí.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

Mục Startup của người dùng có đặc quyền cao hơn có thể khởi chạy một tập lệnh được bảo vệ nhưng liên tục mở các tệp từ thư mục mà người dùng khác có quyền ghi. Trước khi xem thư mục đó là con đường leo thang đặc quyền, hãy kiểm tra **danh tính đăng nhập thực tế** của mục này, thư mục đầu vào và ACL của tập lệnh, cùng hành động chính xác được thực hiện. Cụ thể, [`hh.exe` mở các tệp HTML Help đã biên dịch (`.chm`)](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program); tập lệnh chuyển các tệp do người gọi cung cấp cho chương trình này sẽ vượt qua ranh giới tin cậy nội dung, ngay cả khi nó kiểm tra tên tệp hoặc các byte đầu tiên. [Các chính sách HTML Help có thể hạn chế lối tắt thực thi](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands), vì vậy hãy xác nhận chính sách đang được cài đặt và hành vi của nội dung có thể truy cập. Chỉ phần mở rộng `.chm` hoặc các byte đặc trưng của định dạng không đủ để chứng minh mã được thực thi với đặc quyền cao hơn. Khi liệt kê, hãy kiểm tra mục tự chạy, dòng lệnh của tiến trình và quyền đối với đường dẫn mà không mở tệp không đáng tin cậy.

Ranh giới nội dung tương tự cũng tồn tại khi người có đặc quyền cao hơn **mở thủ công** tệp `.chm` trong thư mục tài liệu mà người dùng khác có thể thay thế. Hãy xác nhận chính xác quyền ghi đối với tệp và thư mục cha, danh tính thực tế của trình xem và sự kiện mở tệp, cùng chính sách HTML Help đang có hiệu lực. Thư mục có thể ghi hoặc yêu cầu xem xét tài liệu không chứng minh rằng người dùng có danh tính đặc quyền cao hơn đã mở nội dung do kẻ tấn công kiểm soát.

> **Thông tin**: Các lỗ hổng *path traversal* khi giải nén tệp lưu trữ (chẳng hạn lỗ hổng từng bị khai thác trong WinRAR trước phiên bản 7.13 – CVE-2025-8088) có thể bị lợi dụng để **đặt trực tiếp tải trọng vào các thư mục Startup này trong quá trình giải nén**, dẫn đến thực thi mã trong lần đăng nhập tiếp theo của người dùng. Để tìm hiểu kỹ hơn về kỹ thuật này, hãy xem:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>Sổ đăng ký

> [!TIP]
> [Lưu ý từ đây](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): Mục đăng ký **Wow6432Node** cho biết bạn đang chạy phiên bản Windows 64 bit. Hệ điều hành sử dụng khóa này để hiển thị một chế độ xem riêng của HKEY_LOCAL_MACHINE\SOFTWARE dành cho các ứng dụng 32 bit chạy trên phiên bản Windows 64 bit.

### <span class="translation-source-anchor" id="runs"></span>Chạy

**Thường được biết đến** với tên AutoRun trong Registry:

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

Các khóa Registry có tên **Run** và **RunOnce** được thiết kế để tự động chạy chương trình mỗi khi người dùng đăng nhập vào hệ thống. Dòng lệnh được gán làm giá trị dữ liệu của khóa bị giới hạn tối đa 260 ký tự.<sup>[[2]](#references)</sup>

**Chạy dịch vụ** (có thể điều khiển việc tự động khởi động dịch vụ trong quá trình khởi động máy):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

Trên Windows Vista và các phiên bản mới hơn, các khóa Registry **Run** và **RunOnce** không được tự động tạo. Các mục trong những khóa này có thể khởi chạy chương trình trực tiếp hoặc chỉ định chương trình đó làm phần phụ thuộc. Ví dụ, để tải tệp DLL khi đăng nhập, có thể sử dụng khóa Registry **RunOnceEx** cùng với khóa "Depend". Điều này được minh họa bằng cách thêm một mục Registry để thực thi "C:\temp\evil.dll" khi hệ thống khởi động:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **Khai thác 1**: Nếu có thể ghi vào bất kỳ khóa Registry nào đã nêu trong **HKLM** , bạn có thể leo thang đặc quyền khi người dùng khác đăng nhập.

> [!TIP]
> **Khai thác 2**: Nếu có thể ghi đè bất kỳ tệp nhị phân nào được chỉ định trong các khóa Registry thuộc **HKLM** , bạn có thể sửa đổi tệp nhị phân đó bằng một cửa hậu để leo thang đặc quyền khi người dùng khác đăng nhập.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>Đường dẫn khởi động

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

Các lối tắt được đặt trong thư mục **Startup** sẽ tự động kích hoạt dịch vụ hoặc ứng dụng khởi chạy khi người dùng đăng nhập hoặc hệ thống khởi động lại. Vị trí thư mục **Startup** được xác định trong Registry cho cả phạm vi **Local Machine** và **Current User** . Điều này có nghĩa là mọi lối tắt được thêm vào các vị trí **Startup** đã chỉ định sẽ đảm bảo dịch vụ hoặc chương trình được liên kết khởi động sau khi đăng nhập hoặc khởi động lại, khiến đây trở thành một cách đơn giản để lên lịch cho các chương trình tự động chạy.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> Nếu bạn có thể ghi đè bất kỳ mục \[User] Shell Folder nào trong **HKLM**, bạn có thể trỏ mục đó đến một thư mục do bạn kiểm soát rồi đặt vào đó một cửa hậu sẽ được thực thi mỗi khi người dùng đăng nhập hệ thống, qua đó leo thang đặc quyền.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

Giá trị Registry dành riêng cho từng người dùng này có thể trỏ đến một tập lệnh hoặc lệnh được thực thi khi người dùng đó đăng nhập. Đây chủ yếu là một nguyên thủy **duy trì quyền truy cập** , vì nó chỉ chạy trong ngữ cảnh của người dùng bị ảnh hưởng, nhưng vẫn đáng kiểm tra khi rà soát sau khai thác và các chương trình tự chạy.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> Nếu bạn có thể ghi giá trị này cho người dùng hiện tại, bạn có thể kích hoạt lại việc thực thi vào lần đăng nhập tương tác tiếp theo mà không cần quyền quản trị. Nếu có thể ghi giá trị này vào tổ khóa của người dùng khác, bạn có thể thực thi mã khi người dùng đó đăng nhập.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- Ưu tiên dùng đường dẫn đầy đủ đến `.bat`, `.cmd`, `.ps1` hoặc các tệp khởi chạy khác mà người dùng mục tiêu đã có quyền đọc.
- Thiết lập này vẫn tồn tại sau khi đăng xuất hoặc khởi động lại cho đến khi giá trị bị xóa.
- Không giống `HKLM\...\Run`, mục này **không** tự cấp quyền nâng cao; đây là cơ chế duy trì quyền truy cập ở phạm vi người dùng.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Các khóa Winlogon

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

Thông thường, khóa **Userinit** được đặt thành **userinit.exe**. Tuy nhiên, nếu khóa này bị sửa đổi, tệp thực thi được chỉ định cũng sẽ được **Winlogon** khởi chạy khi người dùng đăng nhập. Tương tự, khóa **Shell** được thiết kế để trỏ đến **explorer.exe**, là trình bao mặc định của Windows.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> Nếu bạn có thể ghi đè giá trị trong sổ đăng ký hoặc tệp nhị phân, bạn sẽ có thể nâng cấp đặc quyền.

### <span class="translation-source-anchor" id="policy-settings"></span>Cài đặt chính sách

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

Kiểm tra khóa **Run** .

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### AlternateShell

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>Thay đổi Dấu nhắc Lệnh trong Chế độ An toàn

Trong Sổ đăng ký Windows, tại `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`, có một giá trị **`AlternateShell`** mặc định được đặt thành `cmd.exe`. Điều này có nghĩa là khi bạn chọn "Chế độ An toàn với Dấu nhắc Lệnh" lúc khởi động (bằng cách nhấn F8), `cmd.exe` sẽ được sử dụng. Tuy nhiên, bạn có thể cấu hình máy tính để tự động khởi động ở chế độ này mà không cần nhấn F8 và chọn thủ công.

Các bước tạo tùy chọn khởi động để tự động vào "Chế độ An toàn với Dấu nhắc Lệnh":<sup>[[5]](#references)</sup>

1. Thay đổi thuộc tính của tệp `boot.ini` để bỏ các cờ chỉ đọc, hệ thống và ẩn: `attrib c:\boot.ini -r -s -h`
2. Mở `boot.ini` để chỉnh sửa.
3. Chèn một dòng như sau: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. Lưu các thay đổi vào `boot.ini`.
5. Khôi phục các thuộc tính ban đầu của tệp: `attrib c:\boot.ini +r +s +h`

- **Khai thác 1:** Thay đổi khóa sổ đăng ký **AlternateShell** cho phép thiết lập trình bao lệnh tùy chỉnh, có khả năng được dùng để truy cập trái phép.
- **Khai thác 2 (Quyền ghi PATH):** Có quyền ghi vào bất kỳ phần nào của biến **PATH** hệ thống, đặc biệt là trước `C:\Windows\system32`, cho phép bạn thực thi một `cmd.exe` tùy chỉnh, có thể đóng vai trò như một cửa hậu nếu hệ thống được khởi động ở Chế độ An toàn.
- **Khai thác 3 (Quyền ghi PATH và boot.ini):** Quyền ghi vào `boot.ini` cho phép tự động khởi động ở Chế độ An toàn, tạo điều kiện truy cập trái phép trong lần khởi động lại tiếp theo.

Để kiểm tra thiết đặt **AlternateShell** hiện tại, hãy dùng các lệnh sau:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>Thành phần đã cài đặt

Active Setup là một tính năng của Windows **khởi chạy trước khi môi trường màn hình nền được tải hoàn toàn**. Tính năng này ưu tiên thực thi một số lệnh nhất định, vốn phải hoàn tất trước khi quá trình đăng nhập của người dùng tiếp tục. Quá trình này diễn ra trước cả khi các mục khởi động khác, chẳng hạn như những mục trong các khóa đăng ký Run hoặc RunOnce, được kích hoạt.

Active Setup được quản lý thông qua các khóa đăng ký sau:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

Trong các khóa này có nhiều khóa con, mỗi khóa tương ứng với một thành phần cụ thể. Các giá trị khóa đáng chú ý bao gồm:

- **Đã cài đặt:**
  - `0` cho biết lệnh của thành phần sẽ không được thực thi.
  - `1` có nghĩa là lệnh sẽ được thực thi một lần cho mỗi người dùng; đây là hành vi mặc định nếu thiếu giá trị `IsInstalled`.
- **StubPath:** Xác định lệnh mà Active Setup sẽ thực thi. Đây có thể là bất kỳ dòng lệnh hợp lệ nào, chẳng hạn như khởi chạy `notepad`.

**Thông tin bảo mật:**

- Việc sửa đổi hoặc ghi vào khóa có **`IsInstalled`** được đặt thành `"1"` cùng với **`StubPath`** cụ thể có thể dẫn đến việc thực thi lệnh trái phép, có khả năng nhằm leo thang đặc quyền.
- Việc thay đổi tệp nhị phân được tham chiếu trong bất kỳ giá trị **`StubPath`** nào cũng có thể giúp leo thang đặc quyền nếu có đủ quyền.

Có thể dùng các lệnh sau để kiểm tra cấu hình **`StubPath`** trên các thành phần Active Setup:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>Đối tượng trợ giúp trình duyệt

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>Tổng quan về Đối tượng trợ giúp trình duyệt (BHO)

Đối tượng trợ giúp trình duyệt (BHO) là các mô-đun DLL bổ sung tính năng cho Internet Explorer của Microsoft. Chúng được tải vào Internet Explorer và Windows Explorer mỗi khi khởi động. Tuy nhiên, có thể chặn chúng thực thi bằng cách đặt khóa **NoExplorer** thành 1, ngăn chúng tải cùng các phiên bản Windows Explorer.<sup>[[1]](#references)</sup>

BHO tương thích với Windows 10 thông qua Internet Explorer 11 nhưng không được hỗ trợ trong Microsoft Edge, trình duyệt mặc định ở các phiên bản Windows mới hơn.

Để tìm hiểu các BHO đã đăng ký trên hệ thống, bạn có thể kiểm tra các khóa đăng ký sau:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

Mỗi BHO được biểu diễn bằng **CLSID** trong registry, đóng vai trò là mã định danh duy nhất. Bạn có thể tìm thông tin chi tiết về từng CLSID tại `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`.

Có thể sử dụng các lệnh sau để truy vấn BHO trong registry:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Tiện ích mở rộng của Internet Explorer

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

Lưu ý rằng registry sẽ có thêm một mục đăng ký cho mỗi DLL và mục này được biểu diễn bằng **CLSID**. Bạn có thể tìm thông tin CLSID tại `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`

### <span class="translation-source-anchor" id="font-drivers"></span>Trình điều khiển phông chữ

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>Lệnh mở

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>Trình xử lý COM của menu ngữ cảnh

Các trình xử lý menu ngữ cảnh của Explorer là tiện ích mở rộng shell được đăng ký dưới các khóa như `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` và `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`. Giá trị mặc định của trình xử lý, hoặc đôi khi là tên khóa của nó, chính là một CLSID. Tra CLSID đó đến `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`; giá trị mặc định tại đây cho biết tên DLL được tải khi gọi trình xử lý.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

Kiểm tra cả chế độ xem registry 32 bit và 64 bit. `HKCR` hợp nhất các đăng ký lớp theo người dùng và trên toàn máy, vì vậy hãy xác minh khóa nền tảng nào sẽ được tiến trình phân giải. Một danh tính có đặc quyền thấp nhưng có thể thay đổi giá trị `InprocServer32` trên toàn máy có thể chuyển hướng một tiến trình có đặc quyền cao hơn sang DLL khác, nhưng việc nâng quyền chỉ xảy ra khi tiến trình đó gọi trình xử lý. Đường dẫn DLL có thể ghi cũng gây ra rủi ro tương tự, ngay cả khi bản thân giá trị registry được bảo vệ.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>Tùy chọn thực thi tệp hình ảnh

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

Lưu ý rằng tất cả các vị trí có thể chứa mục tự khởi chạy đều đã được **tìm kiếm bởi**[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe). Tuy nhiên, để có **danh sách đầy đủ hơn về các tệp tự động thực thi** , bạn có thể dùng [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)của Sysinternals:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>Thêm

**Tìm thêm các mục Autoruns như registry tại** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các cơ chế duy trì hoạt động phổ biến của phần mềm độc hại](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – Thực thi tự động khi khởi động hoặc đăng nhập: Khóa Run trong Registry / Thư mục Startup](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – Tập lệnh khởi tạo khi khởi động hoặc đăng nhập: Tập lệnh đăng nhập (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – Các danh mục tự khởi chạy (Khắc phục sự cố bằng công cụ Windows Sysinternals, Ấn bản thứ 2)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [Làm cách nào để thêm tùy chọn khởi động để chạy một shell thay thế?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Tổng kết Metasploit 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [PR #21032 của Metasploit – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – Ngữ cảnh bảo mật cho tác vụ](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
