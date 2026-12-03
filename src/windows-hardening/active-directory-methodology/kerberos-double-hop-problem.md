# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Sự cố Kerberos Double Hop

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>Giới thiệu

Sự cố Kerberos “Double Hop” xảy ra khi kẻ tấn công cố gắng sử dụng **xác thực Kerberos qua hai** **bước nhảy**, chẳng hạn như dùng **PowerShell**/**WinRM**.

Khi **xác thực** diễn ra qua **Kerberos**, **thông tin xác thực** **không** được lưu vào bộ **nhớ.** Vì vậy, nếu chạy mimikatz, bạn **sẽ không tìm thấy thông tin xác thực** của người dùng trên máy, ngay cả khi người đó đang chạy các tiến trình.

Điều này là do khi kết nối bằng Kerberos, các bước diễn ra như sau:<sup>[[1]](#references)</sup>

1. User1 cung cấp thông tin xác thực và **bộ điều khiển miền** trả về một **TGT** Kerberos cho User1.
2. User1 dùng **TGT** để yêu cầu một **vé dịch vụ** để **kết nối** với Server1.
3. User1 **kết nối** với **Server1** và cung cấp **vé dịch vụ**.
4. **Server1** **không** lưu **thông tin xác thực** của User1 trong bộ nhớ đệm, cũng không có **TGT** của User1. Do đó, khi User1 từ Server1 cố đăng nhập vào máy chủ thứ hai, người này **không thể xác thực**.

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Ủy quyền không giới hạn

Nếu bật **ủy quyền không giới hạn** trên PC, sự cố này sẽ không xảy ra vì **máy chủ** sẽ **nhận được** **TGT** của từng người dùng truy cập vào đó. Hơn nữa, nếu sử dụng ủy quyền không giới hạn, có thể bạn sẽ **xâm nhập được Bộ điều khiển miền** từ đó.\
[**Tìm hiểu thêm trên trang về ủy quyền không giới hạn**](unconstrained-delegation.md).

### CredSSP

Một cách khác để tránh sự cố này, nhưng [**đặc biệt không an toàn**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7), là sử dụng **Credential Security Support Provider**. Theo Microsoft:

> Xác thực CredSSP ủy quyền thông tin xác thực của người dùng từ máy tính cục bộ sang máy tính từ xa. Cách làm này làm tăng rủi ro bảo mật của thao tác từ xa. Nếu máy tính từ xa bị xâm nhập, khi thông tin xác thực được chuyển đến máy tính đó, chúng có thể bị dùng để kiểm soát phiên mạng.

Vì các vấn đề bảo mật, chúng tôi đặc biệt khuyến nghị tắt **CredSSP** trên các hệ thống sản xuất, mạng nhạy cảm và những môi trường tương tự. Có thể chạy lệnh `Get-WSManCredSSP` để xác định **CredSSP** có được bật hay không. Lệnh này cho phép **kiểm tra trạng thái CredSSP** và thậm chí có thể được thực thi từ xa, miễn là **WinRM** được bật.

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>Bảo vệ thông tin xác thực từ xa (RCG)

**Remote Credential Guard** giữ TGT của người dùng trên máy trạm ban đầu, đồng thời vẫn cho phép phiên RDP yêu cầu vé dịch vụ Kerberos mới ở bước nhảy tiếp theo. Bật **Cấu hình máy tính > Mẫu quản trị > Hệ thống > Ủy quyền thông tin xác thực > Hạn chế ủy quyền thông tin xác thực cho máy chủ từ xa** và chọn **Yêu cầu Remote Credential Guard**, sau đó kết nối bằng `mstsc.exe /remoteGuard /v:server1` thay vì chuyển sang CredSSP.

Microsoft đã làm hỏng RCG khi truy cập nhiều chặng trên Windows 11 22H2 trở lên cho đến khi có **bản cập nhật tích lũy tháng 4 năm 2024** (KB5036896/KB5036899/KB5036894). Hãy vá máy khách và máy chủ trung gian, nếu không chặng thứ hai vẫn sẽ thất bại.<sup>[[5]](#references)</sup> Kiểm tra nhanh bản sửa lỗi:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

Sau khi cài các bản dựng đó, kết nối RDP có thể đáp ứng các yêu cầu Kerberos ở máy chủ phía sau mà không để lộ thông tin bí mật có thể tái sử dụng trên máy chủ đầu tiên.

## <span class="translation-source-anchor" id="workarounds"></span>Cách khắc phục tạm thời

### <span class="translation-source-anchor" id="invoke-command"></span>Gọi lệnh

Để xử lý vấn đề double hop, có một phương pháp sử dụng lệnh `Invoke-Command` lồng nhau. Phương pháp này không trực tiếp giải quyết vấn đề nhưng đưa ra cách khắc phục tạm thời mà không cần cấu hình đặc biệt. Cách tiếp cận này cho phép thực thi một lệnh (`hostname`) trên máy chủ thứ hai thông qua lệnh PowerShell chạy từ máy tấn công ban đầu hoặc thông qua PS-Session đã thiết lập trước đó với máy chủ đầu tiên. Cách thực hiện như sau:<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

Ngoài ra, có thể thiết lập PS-Session với máy chủ đầu tiên rồi chạy `Invoke-Command` bằng `$cred` để tập trung các tác vụ.

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>Đăng ký cấu hình PSSession

Một cách khắc phục vấn đề double hop là dùng `Register-PSSessionConfiguration` với `Enter-PSSession`. Phương pháp này cần cách tiếp cận khác với `evil-winrm` và cho phép tạo phiên không bị giới hạn double hop.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>Chuyển tiếp cổng

Đối với quản trị viên cục bộ trên máy đích trung gian, chuyển tiếp cổng cho phép gửi yêu cầu đến máy chủ cuối cùng. Có thể dùng `netsh` để thêm quy tắc chuyển tiếp cổng, đồng thời thêm quy tắc Tường lửa Windows để cho phép cổng được chuyển tiếp.<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

Có thể dùng `winrs.exe` để chuyển tiếp các yêu cầu WinRM; đây có thể là lựa chọn khó bị phát hiện hơn nếu việc giám sát PowerShell là vấn đề đáng quan ngại.<sup>[[2]](#references)</sup> Lệnh dưới đây minh họa cách sử dụng:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

Cài đặt OpenSSH trên máy chủ đầu tiên giúp khắc phục vấn đề double hop, đặc biệt hữu ích trong các tình huống dùng máy chủ trung gian. Phương pháp này yêu cầu cài đặt và thiết lập OpenSSH cho Windows bằng CLI. Khi được cấu hình để xác thực bằng mật khẩu, phương pháp này cho phép máy chủ trung gian lấy TGT thay mặt người dùng.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>Các bước cài đặt OpenSSH

1. Tải xuống bản phát hành OpenSSH mới nhất dưới dạng tệp zip rồi chuyển đến máy chủ đích.
2. Giải nén và chạy tập lệnh `Install-sshd.ps1`.
3. Thêm quy tắc tường lửa để mở cổng 22 và xác minh các dịch vụ SSH đang chạy.

Để khắc phục lỗi `Connection reset`, có thể cần cập nhật quyền để cấp cho mọi người quyền đọc và thực thi trên thư mục OpenSSH.

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon (Nâng cao)

**LSA Whisperer** (2024) phơi bày lệnh gọi gói `msv1_0!CacheLogon`, cho phép bạn nạp một mã băm NT đã biết vào *lần đăng nhập mạng* hiện có thay vì tạo phiên mới bằng `LogonUser`. Bằng cách chèn mã băm vào phiên đăng nhập mà WinRM/PowerShell đã mở ở chặng #1, máy chủ đó có thể xác thực với chặng #2 mà không cần lưu thông tin xác thực tường minh hoặc tạo thêm các sự kiện 4624.<sup>[[6]](#references)</sup>

1. Thực thi mã bên trong LSASS (bằng cách vô hiệu hóa/lạm dụng PPL hoặc chạy trên máy ảo phòng thí nghiệm do bạn kiểm soát).
2. Liệt kê các phiên đăng nhập (ví dụ: `lsa.exe sessions`) và lấy LUID tương ứng với ngữ cảnh truy cập từ xa của bạn.
3. Tính trước mã băm NT rồi đưa mã này vào `CacheLogon`; sau đó xóa mã khi hoàn tất.

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

Sau khi nạp mã băm vào bộ nhớ đệm, chạy lại `Invoke-Command`/`New-PSSession` từ chặng #1: LSASS sẽ dùng lại mã băm đã chèn để đáp ứng các thách thức Kerberos/NTLM cho chặng thứ hai, qua đó dễ dàng vượt qua giới hạn double hop. Đánh đổi là lượng dữ liệu đo từ xa lớn hơn (thực thi mã trong LSASS), vì vậy chỉ nên dùng trong những môi trường có nhiều hạn chế, nơi CredSSP/RCG không được phép.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tìm hiểu về Kerberos Double Hop - Trung tâm Cộng đồng Microsoft](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Các giải pháp thay thế cho Kerberos Double-Hop](https://posts.slayerlabs.com/double-hop/)
- [3] [Một giải pháp khác cho tính năng truy cập từ xa PowerShell qua nhiều chặng](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [Giải quyết vấn đề PowerShell nhiều chặng mà không dùng CredSSP](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [Ngày 9 tháng 4 năm 2024—KB5036896 (Bản dựng HĐH 17763.5696)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA Whisperer](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
