# WinRM

{{#include ../../banners/hacktricks-training.md}}

WinRM là một trong những phương tiện **di chuyển ngang** thuận tiện nhất trong môi trường Windows vì cho phép bạn mở shell từ xa qua **WS-Man/HTTP(S)** mà không cần đến các thủ thuật tạo dịch vụ SMB. Nếu mục tiêu mở **5985/5986** và tài khoản của bạn được phép sử dụng truy cập từ xa, bạn thường có thể nhanh chóng chuyển từ “thông tin xác thực hợp lệ” sang “shell tương tác”.

Để tìm hiểu về **liệt kê giao thức/dịch vụ**, trình lắng nghe, cách bật WinRM, `Invoke-Command` và cách sử dụng ứng dụng khách nói chung, hãy xem:

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Vì sao người vận hành ưa chuộng WinRM

- Sử dụng **HTTP/HTTPS** thay vì SMB/RPC, nên thường hoạt động được ở những nơi chặn kiểu thực thi PsExec.
- Với **Kerberos**, không cần gửi thông tin xác thực có thể tái sử dụng đến mục tiêu.
- Hoạt động trơn tru với các công cụ trên **Windows**, **Linux** và **Python** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- Cách truy cập PowerShell từ xa tương tác sẽ khởi chạy **`wsmprovhost.exe`** trên mục tiêu trong ngữ cảnh người dùng đã xác thực; về mặt vận hành, cách này khác với thực thi dựa trên dịch vụ.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Mô hình truy cập và điều kiện tiên quyết

Trên thực tế, việc di chuyển ngang thành công qua WinRM phụ thuộc vào **ba** yếu tố:

1. Mục tiêu có **trình lắng nghe WinRM** (`5985`/`5986`) và các quy tắc tường lửa cho phép truy cập.
2. Tài khoản có thể **xác thực** với điểm cuối.
3. Tài khoản được phép **mở phiên truy cập từ xa**.

Các cách phổ biến để có quyền truy cập đó:

- **Quản trị viên cục bộ** trên mục tiêu.
- Là thành viên của nhóm **Remote Management Users** trên các hệ thống mới hơn hoặc **WinRMRemoteWMIUsers__** trên các hệ thống/thành phần vẫn áp dụng nhóm đó.
- Quyền truy cập từ xa được ủy quyền rõ ràng thông qua bộ mô tả bảo mật cục bộ / các thay đổi ACL cho truy cập PowerShell từ xa.

Nếu bạn đã kiểm soát một máy với quyền quản trị, hãy nhớ rằng bạn cũng có thể **ủy quyền truy cập WinRM mà không cần là thành viên đầy đủ của nhóm quản trị** bằng các kỹ thuật được mô tả tại đây:

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Những điểm cần lưu ý về xác thực khi di chuyển ngang

- **Kerberos yêu cầu tên máy chủ/FQDN**. Nếu kết nối bằng địa chỉ IP, ứng dụng khách thường chuyển sang **NTLM/Negotiate**.
- Trong các trường hợp **workgroup** hoặc biên giới tin cậy chéo, NTLM thường yêu cầu dùng **HTTPS** hoặc thêm mục tiêu vào **TrustedHosts** trên ứng dụng khách.
- Khi dùng **tài khoản cục bộ** qua Negotiate trong workgroup, các hạn chế truy cập từ xa của UAC có thể ngăn truy cập, trừ khi sử dụng tài khoản Administrator tích hợp sẵn hoặc đặt `LocalAccountTokenFilterPolicy=1`.
- Truy cập PowerShell từ xa mặc định dùng **`HTTP/<host>` SPN**. Trong các môi trường mà `HTTP/<host>` đã được đăng ký cho một tài khoản dịch vụ khác, Kerberos của WinRM có thể gặp lỗi `0x80090322`; hãy dùng SPN có chỉ định cổng hoặc chuyển sang **`WSMAN/<host>`** nếu SPN đó tồn tại.<sup>[[3]](#references)</sup>

Nếu bạn tìm được thông tin xác thực hợp lệ khi thử phun mật khẩu, xác thực chúng qua WinRM thường là cách nhanh nhất để kiểm tra xem chúng có thể mở được một shell hay không:

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Di chuyển ngang từ Linux sang Windows

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec để xác thực và thực thi một lần

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM để mở shell tương tác

`evil-winrm` vẫn là lựa chọn tương tác tiện lợi nhất từ Linux vì hỗ trợ **mật khẩu**, **hash NT**, **vé Kerberos**, **chứng chỉ máy khách**, truyền tệp và nạp PowerShell/.NET vào bộ nhớ.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Trường hợp đặc biệt với SPN Kerberos: `HTTP` so với `WSMAN`

Khi SPN **`HTTP/<host>`** mặc định gây lỗi Kerberos, hãy thử yêu cầu/sử dụng vé **`WSMAN/<host>`** thay thế. Tình huống này thường gặp trong các môi trường doanh nghiệp được bảo mật tăng cường hoặc cấu hình bất thường, nơi `HTTP/<host>` đã được gắn với một tài khoản dịch vụ khác.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Điều này cũng hữu ích sau khi khai thác **RBCD / S4U** , khi bạn chủ động giả mạo hoặc yêu cầu vé dịch vụ **WSMAN** thay vì vé `HTTP` chung.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Xác thực bằng chứng chỉ

WinRM cũng hỗ trợ **xác thực bằng chứng chỉ máy khách**, nhưng chứng chỉ phải được ánh xạ trên máy đích tới một **tài khoản cục bộ**. Từ góc độ tấn công, điều này quan trọng khi:

- bạn đã đánh cắp/xuất một chứng chỉ máy khách hợp lệ cùng khóa riêng đã được ánh xạ cho WinRM;
- bạn đã khai thác **AD CS / Pass-the-Certificate** để lấy chứng chỉ cho một principal, rồi chuyển sang một phương thức xác thực khác;
- bạn đang hoạt động trong các môi trường cố ý tránh truy cập từ xa dựa trên mật khẩu.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

WinRM bằng chứng chỉ máy khách ít phổ biến hơn nhiều so với xác thực bằng mật khẩu/hash/Kerberos, nhưng khi có thể sử dụng, nó tạo ra một đường **di chuyển ngang không cần mật khẩu** vẫn hoạt động sau khi mật khẩu được luân chuyển.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python / tự động hóa với `pypsrp`

Nếu cần tự động hóa thay vì shell dành cho người vận hành, `pypsrp` cung cấp WinRM/PSRP từ Python, hỗ trợ **NTLM**, **xác thực bằng chứng chỉ**, **Kerberos** và **CredSSP** .<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


Nếu cần kiểm soát chi tiết hơn so với trình bao bọc `Client` cấp cao, các API `WSMan` + `RunspacePool` cấp thấp hơn hữu ích cho hai vấn đề thường gặp của người vận hành:

- ép dùng **`WSMAN`** làm dịch vụ/SPN Kerberos thay vì mặc định chờ `HTTP` như nhiều ứng dụng khách PowerShell;
- kết nối tới **điểm cuối PSRP không mặc định** , chẳng hạn như cấu hình phiên **JEA** / tùy chỉnh, thay vì `Microsoft.PowerShell`.

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Các điểm cuối PSRP tùy chỉnh và JEA quan trọng trong quá trình di chuyển ngang

Xác thực WinRM thành công **không** phải lúc nào cũng đưa bạn vào điểm cuối `Microsoft.PowerShell` mặc định, không hạn chế. Các môi trường trưởng thành có thể cung cấp **cấu hình phiên tùy chỉnh** hoặc điểm cuối **JEA** với ACL và cách chạy dưới danh tính riêng.<sup>[[1]](#references)</sup>

Nếu bạn đã có khả năng thực thi mã trên máy chủ Windows và muốn tìm hiểu những bề mặt truy cập từ xa nào hiện có, hãy liệt kê các điểm cuối đã đăng ký:

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Khi có điểm cuối hữu ích, hãy chỉ định rõ điểm đó thay vì dùng shell mặc định:

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Các hệ quả thực tế đối với hoạt động tấn công:

- Một endpoint **bị giới hạn** vẫn có thể đủ để di chuyển ngang nếu nó chỉ cung cấp đúng các cmdlet/hàm cần thiết để kiểm soát dịch vụ, truy cập tệp, tạo tiến trình hoặc thực thi lệnh .NET / lệnh bên ngoài tùy ý.
- Một vai trò **JEA cấu hình sai** đặc biệt có giá trị khi nó cung cấp các lệnh nguy hiểm như `Start-Process`, ký tự đại diện phạm vi rộng, provider có quyền ghi hoặc các hàm proxy tùy chỉnh cho phép bạn thoát khỏi những giới hạn dự kiến.
- Các endpoint dựa trên **tài khoản ảo RunAs** hoặc **gMSA** làm thay đổi ngữ cảnh bảo mật hiệu lực của các lệnh bạn chạy. Đặc biệt, endpoint dựa trên gMSA có thể cung cấp **danh tính mạng ở bước nhảy thứ hai** , ngay cả khi một phiên WinRM thông thường gặp phải vấn đề ủy quyền kinh điển.

Với endpoint tùy chỉnh bị giới hạn, hãy kiểm tra riêng các quyền hiệu lực đối với lệnh và tập lệnh: chỉ riêng danh sách `Get-Command` ngắn không chứng minh rằng một tệp `.ps1` hiện có không thể chạy. [Khả năng của vai trò JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) kiểm soát rõ ràng những đường dẫn tập lệnh nào có thể được gọi; các endpoint tùy chỉnh khác có thể áp dụng những quy tắc phiên khác. Nếu một tập lệnh được phép dùng `SecureString` đã lưu để tạo thông tin xác thực cho một máy chủ khác, thì blob được tạo mà không có khóa tường minh sẽ dùng [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) và thường cần ngữ cảnh người dùng cùng máy tính đã bảo vệ nó để giải mã. Hãy xem xét ACL của tập lệnh, quyền gọi được phép, danh tính chạy dưới quyền nào và quyền của thông tin xác thực ở hệ thống tiếp theo trước khi coi mã nguồn có thể ghi hoặc blob được sao chép là con đường leo thang đặc quyền giữa các máy chủ. Không in giá trị được bảo vệ trong quá trình liệt kê thụ động.

Đối với một hàm tùy chỉnh JEA chấp nhận đường dẫn tệp, hãy xem xét đồng thời ACL của endpoint đã đăng ký, khả năng vai trò được ánh xạ và danh tính chạy hiệu lực. Người gọi có thể ở chế độ `NoLanguage` trong khi phần thân hàm chạy ở chế độ ngôn ngữ mặc định của hệ thống; tài khoản ảo cũng có thể có quyền quản trị viên cục bộ. Nếu hàm kiểm tra thư mục được phép bằng tiền tố chuỗi thô rồi đọc đường dẫn được cung cấp, các thành phần `..` có thể khiến đường dẫn phân giải ra ngoài thư mục đó. Ranh giới cần xét là đường dẫn đã phân giải trong danh tính của hàm, chứ không phải chế độ ngôn ngữ của người gọi hay tiền tố bề ngoài. Hãy xác nhận hàm có thể được gọi tới và việc xác thực đường dẫn cuối cùng trước khi coi tệp `.psrc` hoặc `.pssc` có thể đọc được là một phát hiện về việc đọc tệp có đặc quyền. Tham khảo hướng dẫn của Microsoft về [khả năng của vai trò JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) và [các lưu ý bảo mật](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Di chuyển ngang bằng WinRM nguyên bản của Windows

### `winrs.exe`

`winrs.exe` được tích hợp sẵn và hữu ích khi bạn muốn **thực thi lệnh WinRM nguyên bản** mà không mở một phiên từ xa PowerShell tương tác:

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

Có hai cờ dễ bị quên nhưng rất quan trọng trong thực tế:

- `/noprofile` thường cần thiết khi principal từ xa **không phải** là quản trị viên cục bộ.
- `/allowdelegate` cho phép shell từ xa dùng thông tin xác thực của bạn để truy cập **máy chủ thứ ba** (ví dụ: khi lệnh cần đến `\\fileserver\share`).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

Về mặt vận hành, `winrs.exe` thường tạo ra một chuỗi tiến trình từ xa tương tự như sau:

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Điều này đáng ghi nhớ vì nó khác với cách thực thi dựa trên dịch vụ và các phiên PSRP tương tác.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / WS-Man COM thay cho PowerShell remoting

Bạn cũng có thể thực thi qua **giao vận WinRM** mà không cần `Enter-PSSession` bằng cách gọi các lớp WMI qua WS-Man. Cách này vẫn dùng WinRM làm giao vận, còn cơ chế thực thi từ xa trở thành **WMI `Win32_Process.Create`**:

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

Cách tiếp cận này hữu ích khi:

- Hoạt động ghi nhật ký PowerShell bị giám sát chặt chẽ.
- Bạn muốn dùng **giao vận WinRM** nhưng không muốn theo quy trình làm việc remoting PowerShell truyền thống.
- Bạn đang xây dựng hoặc sử dụng công cụ tùy chỉnh dựa trên đối tượng COM **`WSMan.Automation`** .

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>Chuyển tiếp NTLM đến WinRM (WS-Man)

Khi chuyển tiếp SMB bị chặn do yêu cầu ký và chuyển tiếp LDAP bị hạn chế, **WS-Man/WinRM** vẫn có thể là mục tiêu chuyển tiếp hấp dẫn. Các phiên bản `ntlmrelayx.py` hiện đại có **máy chủ chuyển tiếp WinRM** và có thể chuyển tiếp đến mục tiêu **`wsman://`** hoặc **`winrms://`** .

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Hai lưu ý thực tế:

- Chuyển tiếp hữu ích nhất khi mục tiêu chấp nhận **NTLM** và tài khoản bị chuyển tiếp được phép sử dụng WinRM.
- Mã Impacket gần đây xử lý riêng các yêu cầu **`WSMANIDENTIFY: unauthenticated`** để các thăm dò kiểu `Test-WSMan` không làm gián đoạn luồng chuyển tiếp.

Để biết các hạn chế khi chuyển tiếp nhiều bước sau khi thiết lập phiên WinRM đầu tiên, hãy xem:

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>Lưu ý về OPSEC và phát hiện

- **Remoting PowerShell tương tác** thường tạo tiến trình **`wsmprovhost.exe`** trên mục tiêu.
- **`winrs.exe`** thường tạo **`winrshost.exe`** , sau đó là tiến trình con được yêu cầu.
- Các điểm cuối **JEA** tùy chỉnh có thể thực thi hành động bằng tài khoản ảo **`WinRM_VA_*`** hoặc bằng tài khoản **gMSA** đã cấu hình; điều này làm thay đổi cả dữ liệu đo từ xa lẫn cách hoạt động ở bước nhảy thứ hai so với shell chạy trong ngữ cảnh người dùng thông thường.<sup>[[1]](#references)</sup>
- Nếu dùng PSRP thay vì `cmd.exe` thuần, hãy dự kiến sẽ có dữ liệu đo từ xa về **đăng nhập mạng** , sự kiện dịch vụ WinRM và ghi nhật ký hoạt động/khối lệnh của PowerShell.
- Nếu chỉ cần chạy một lệnh duy nhất, `winrs.exe` hoặc thực thi WinRM một lần có thể ít gây chú ý hơn một phiên remoting tương tác kéo dài.
- Nếu có Kerberos, hãy ưu tiên **FQDN + Kerberos** thay vì IP + NTLM để giảm cả vấn đề tin cậy lẫn việc phải thay đổi `TrustedHosts` vụng về ở phía máy khách.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Microsoft: Các lưu ý bảo mật về JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [Tệp README của pypsrp](https://github.com/jborean93/pypsrp)
- [3] [Microsoft: Lỗi `0x80090322` khi kết nối PowerShell với máy chủ từ xa qua WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
