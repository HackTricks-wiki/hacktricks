# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Danh sách kiểm tra - Leo thang đặc quyền cục bộ trên Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Công cụ tốt nhất để tìm các phương thức leo thang đặc quyền cục bộ trên Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Thông tin hệ thống](windows-local-privilege-escalation/index.html#system-info)

- [ ] Thu thập [**thông tin hệ thống**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Tìm **lỗ hổng khai thác** [**nhân hệ điều hành bằng các tập lệnh**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Dùng **Google để tìm kiếm** các **lỗ hổng khai thác** nhân hệ điều hành
- [ ] Dùng **searchsploit để tìm kiếm** các **lỗ hổng khai thác** nhân hệ điều hành
- [ ] Có thông tin đáng chú ý nào trong [**biến môi trường**](windows-local-privilege-escalation/index.html#environment) không?
- [ ] Có mật khẩu trong [**lịch sử PowerShell**](windows-local-privilege-escalation/index.html#powershell-history) không?
- [ ] Có thông tin đáng chú ý nào trong [**cài đặt Internet**](windows-local-privilege-escalation/index.html#internet-settings) không?
- [ ] [**Ổ đĩa**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**Khai thác WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Cơ chế tự cập nhật của tác nhân bên thứ ba / lạm dụng IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Thu thập thông tin nhật ký/phần mềm diệt vi-rút](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Kiểm tra cài đặt [**kiểm tra** ](windows-local-privilege-escalation/index.html#audit-settings)và [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Kiểm tra [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Kiểm tra xem [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)có đang hoạt động không
- [ ] [**Bảo vệ LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Bảo vệ thông tin xác thực**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Thông tin xác thực đã lưu trong bộ nhớ đệm**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Kiểm tra xem có [**phần mềm diệt vi-rút**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md) nào không
- [ ] [**Chính sách AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Bảo vệ quản trị viên / nâng quyền im lặng UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Truyền bá registry trợ năng Secure Desktop (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Đặc quyền người dùng**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Kiểm tra [**đặc quyền** của người dùng **hiện tại**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Bạn có phải là [**thành viên của nhóm đặc quyền nào không**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Kiểm tra xem các [đặc quyền này có trong token hiện tại](windows-local-privilege-escalation/access-tokens.md) hay không, ngay cả khi được hiển thị là **Đã tắt**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Một đặc quyền đã tắt chỉ có thể được bật nếu nó đã có trong token.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Kiểm tra [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) — quyền bảo trì ổ đĩa. Chỉ riêng quyền này không cho phép đọc dữ liệu thô trên ổ đĩa; việc mở đĩa hoặc ổ đĩa cũng cần các quyền truy cập riêng.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Các phiên người dùng**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Kiểm tra[ **thư mục chính của người dùng**](windows-local-privilege-escalation/index.html#home-folders) (quyền truy cập?)
- [ ] Kiểm tra [**Chính sách mật khẩu**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Có gì[ **bên trong Clipboard**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Mạng](windows-local-privilege-escalation/index.html#network)

- [ ] Kiểm tra **thông tin** [**mạng** **hiện tại**](windows-local-privilege-escalation/index.html#network)
- [ ] Kiểm tra **các dịch vụ cục bộ ẩn** bị hạn chế truy cập từ bên ngoài

### <span class="translation-source-anchor" id="running-processes"></span>[Các tiến trình đang chạy](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Quyền truy cập [**tệp và thư mục**](windows-local-privilege-escalation/index.html#file-and-folder-permissions) của tệp nhị phân tiến trình
- [ ] [**Khai thác mật khẩu trong bộ nhớ**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Ứng dụng GUI không an toàn**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Đánh cắp thông tin xác thực từ **các tiến trình đáng chú ý** bằng `ProcDump.exe`? (firefox, chrome, v.v.)

### <span class="translation-source-anchor" id="services"></span>[Dịch vụ](windows-local-privilege-escalation/index.html#services)

- [ ] [Bạn có thể **sửa đổi dịch vụ nào không**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Bạn có thể **sửa đổi** **tệp nhị phân** được bất kỳ **dịch vụ** nào **thực thi** không?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Bạn có thể **sửa đổi** **registry** của bất kỳ **dịch vụ** nào không?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Bạn có thể khai thác đường dẫn tệp nhị phân của bất kỳ **dịch vụ không được đặt trong dấu ngoặc kép** nào có **đường dẫn** không?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Trình kích hoạt dịch vụ: liệt kê và kích hoạt các dịch vụ đặc quyền](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Ứng dụng**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Quyền ghi** [**trên các ứng dụng đã cài đặt**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Ứng dụng khởi động**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Trình điều khiển** [**dễ bị tấn công**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Chiếm quyền DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Bạn có thể **ghi vào bất kỳ thư mục nào trong PATH** không?
- [ ] Có tệp nhị phân dịch vụ nào đã biết **cố tải một DLL không tồn tại** không?
- [ ] Bạn có thể **ghi** vào bất kỳ **thư mục chứa tệp nhị phân** nào không?

### <span class="translation-source-anchor" id="network-1"></span>[Mạng](windows-local-privilege-escalation/index.html#network)

- [ ] Liệt kê mạng (các chia sẻ, giao diện, tuyến đường, máy lân cận, ...)
- [ ] Đặc biệt chú ý đến các dịch vụ mạng đang lắng nghe trên localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Thông tin xác thực Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)thông tin xác thực
- [ ] Thông tin xác thực [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) nào bạn có thể sử dụng?
- [ ] Có [**thông tin xác thực DPAPI**](windows-local-privilege-escalation/index.html#dpapi) nào đáng chú ý không?
- [ ] Mật khẩu của các [**mạng Wi-Fi**](windows-local-privilege-escalation/index.html#wifi) đã lưu?
- [ ] Thông tin nào đáng chú ý trong [**các kết nối RDP đã lưu**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Mật khẩu trong [**các lệnh đã chạy gần đây**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Mật khẩu trong [**Trình quản lý thông tin xác thực Máy tính từ xa**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] Có [**AppCmd.exe** không](windows-local-privilege-escalation/index.html#appcmd-exe)? Thông tin xác thực?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Nạp DLL bên cạnh?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Tệp và Registry (Thông tin xác thực)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Thông tin xác thực**](windows-local-privilege-escalation/index.html#putty-creds) **và** [**Khóa máy chủ SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Khóa SSH trong registry**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Mật khẩu trong [**tệp cài đặt tự động**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Có bản sao lưu [**SAM & SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups) nào không?
- [ ] Nếu quyền truy cập vào handle volume thô có thể đọc được được cấp phép độc lập, hãy đánh giá khả năng lộ `SAM`, `SYSTEM`, dữ liệu DPAPI và `MachineKeys`; không suy luận rằng có quyền truy cập này chỉ dựa vào **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Thông tin xác thực trên đám mây**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Tệp [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Mật khẩu GPP đã lưu trong bộ nhớ đệm**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Mật khẩu trong [**tệp cấu hình web IIS**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Có thông tin đáng chú ý trong [**nhật ký** **web**](windows-local-privilege-escalation/index.html#logs) không?
- [ ] Bạn có muốn [**yêu cầu người dùng cung cấp thông tin xác thực**](windows-local-privilege-escalation/index.html#ask-for-credentials) không?
- [ ] Có [**tệp đáng chú ý trong Thùng rác**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin) không?
- [ ] Các mục [**registry khác chứa thông tin xác thực**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] Trong [**dữ liệu trình duyệt**](windows-local-privilege-escalation/index.html#browsers-history) (cơ sở dữ liệu, lịch sử, dấu trang, ...)?
- [ ] [**Tìm kiếm mật khẩu chung**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) trong tệp và registry
- [ ] [**Công cụ**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) tự động tìm kiếm mật khẩu

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Handle bị lộ](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Bạn có quyền truy cập vào handle của tiến trình nào do quản trị viên chạy không?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Giả mạo danh tính máy khách Pipe](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Kiểm tra xem bạn có thể khai thác nó không



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Project Zero - Vượt qua cơ chế bảo vệ của quản trị viên bằng cách lạm dụng quyền truy cập giao diện người dùng](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Các đặc quyền](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Thay đổi đặc quyền trong mã thông báo](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile cho đĩa vật lý và ổ đĩa](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Quản lý đặc quyền trong hệ thống tệp](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
