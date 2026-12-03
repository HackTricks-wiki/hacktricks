# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Bảo vệ thông tin xác thực Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Giao thức [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), được giới thiệu cùng Windows XP, được thiết kế để xác thực qua giao thức HTTP và **được bật theo mặc định trên Windows XP đến Windows 8.0 và Windows Server 2003 đến Windows Server 2012**. Thiết đặt mặc định này dẫn đến việc **lưu trữ mật khẩu ở dạng văn bản thuần trong LSASS** (Dịch vụ hệ thống con Cơ quan bảo mật cục bộ). Kẻ tấn công có thể dùng Mimikatz để **trích xuất các thông tin xác thực này** bằng cách thực thi:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Để **bật hoặc tắt tính năng này**, các khóa đăng ký _**UseLogonCredential**_ và _**Negotiate**_ trong _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ phải được đặt thành "1". Nếu các khóa này **không tồn tại hoặc được đặt thành "0"**, WDigest sẽ **bị tắt**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Bảo vệ LSA (các tiến trình được bảo vệ bằng PP và PPL)

**Tiến trình được bảo vệ (PP)** và **Tiến trình được bảo vệ nhẹ (PPL)** là **các cơ chế bảo vệ cấp nhân Windows** được thiết kế để ngăn truy cập trái phép vào các tiến trình nhạy cảm như **LSASS**. Được giới thiệu trong **Windows Vista**, **mô hình PP** ban đầu được tạo ra để thực thi **DRM** và chỉ cho phép các tệp nhị phân được ký bằng **chứng chỉ phương tiện đặc biệt** được bảo vệ. Một tiến trình được đánh dấu là **PP** chỉ có thể được truy cập bởi các tiến trình khác **cũng là PP** và có **mức bảo vệ bằng hoặc cao hơn**; ngay cả khi đó, **quyền truy cập cũng chỉ ở mức hạn chế** , trừ khi được cho phép cụ thể.

**PPL**, được giới thiệu trong **Windows 8.1**, là phiên bản linh hoạt hơn của PP. Cơ chế này cho phép **nhiều trường hợp sử dụng hơn** (ví dụ: LSASS, Defender) bằng cách đưa ra **"các cấp độ bảo vệ"** dựa trên trường **EKU (Enhanced Key Usage) của chữ ký số** . Cấp độ bảo vệ được lưu trong trường `EPROCESS.Protection`, là cấu trúc `PS_PROTECTION` gồm:
- **Loại** (`Protected` hoặc `ProtectedLight`)
- **Bên ký** (ví dụ: `WinTcb`, `Lsa`, `Antimalware`, v.v.)

Cấu trúc này được đóng gói trong một byte duy nhất và xác định **tiến trình nào có thể truy cập tiến trình nào**:
- **Giá trị bên ký cao hơn có thể truy cập các giá trị thấp hơn**
- **PPL không thể truy cập PP**
- **Các tiến trình không được bảo vệ không thể truy cập bất kỳ PPL/PP nào**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Những điều cần biết từ góc độ tấn công

- Khi **LSASS chạy dưới dạng PPL**, các lần thử mở tiến trình này bằng `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` từ ngữ cảnh quản trị viên thông thường sẽ **thất bại với `0x5 (Access Denied)`**, ngay cả khi `SeDebugPrivilege` được bật.
- Bạn có thể **kiểm tra mức bảo vệ LSASS** bằng các công cụ như Process Hacker hoặc bằng lập trình thông qua việc đọc giá trị `EPROCESS.Protection`.
- LSASS thường có `PsProtectedSignerLsa-Light` (`0x41`), chỉ có thể được truy cập **bởi các tiến trình được ký bằng cấp ký cao hơn**, chẳng hạn như `WinTcb` (`0x61` hoặc `0x62`).
- PPL là một **biện pháp hạn chế chỉ ở userland**; **mã ở cấp kernel có thể hoàn toàn vượt qua biện pháp này**.
- Việc LSASS được bảo vệ bằng PPL **không ngăn được việc trích xuất thông tin xác thực nếu bạn có thể thực thi shellcode trong kernel** hoặc **tận dụng một tiến trình có đặc quyền cao và quyền truy cập phù hợp**.
- **Thiết lập hoặc gỡ bỏ PPL** đòi hỏi phải khởi động lại hoặc thay đổi **cài đặt Secure Boot/UEFI**; các cài đặt này có thể duy trì trạng thái PPL ngay cả sau khi các thay đổi trong registry bị hoàn tác.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Tạo tiến trình PPL khi khởi chạy (API được tài liệu hóa)

Windows cung cấp một cách đã được tài liệu hóa để yêu cầu cấp độ Protected Process Light cho tiến trình con trong lúc tạo, thông qua danh sách thuộc tính khởi chạy mở rộng. Cách này không vượt qua các yêu cầu về chữ ký — ảnh đích phải được ký cho lớp signer được yêu cầu.

Luồng tối thiểu trong C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Ghi chú và các ràng buộc:
- Dùng `STARTUPINFOEX` cùng với `InitializeProcThreadAttributeList` và `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, sau đó truyền `EXTENDED_STARTUPINFO_PRESENT` cho `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Có thể đặt `DWORD` bảo vệ thành các hằng số như `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` hoặc `PROTECTION_LEVEL_LSA_LIGHT`.
- Tiến trình con chỉ khởi chạy dưới dạng PPL nếu ảnh của nó được ký cho lớp signer đó; nếu không, việc tạo tiến trình sẽ thất bại, thường với lỗi `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Đây không phải là cách vượt qua bảo vệ — đây là API được hỗ trợ, dành cho các ảnh được ký phù hợp. API này hữu ích để tăng cường bảo mật cho công cụ hoặc xác thực các cấu hình được PPL bảo vệ.

Ví dụ CLI dùng bộ nạp tối giản:<sup>[[1]](#references)</sup>
- Signer chống mã độc: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Signer LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Các tùy chọn vượt qua biện pháp bảo vệ PPL:**

Nếu muốn trích xuất LSASS bất chấp PPL, bạn có 3 lựa chọn chính:
1. **Dùng trình điều khiển kernel đã ký (ví dụ: Mimikatz + mimidrv.sys)** để **gỡ bỏ cờ bảo vệ của LSASS**:

![Đầu ra của trình điều khiển Mimikatz mimidrv cho thấy tương tác với cơ chế bảo vệ thông tin xác thực](../../images/mimidrv.png)

2. **Mang theo trình điều khiển dễ bị tấn công của riêng bạn (BYOVD)** để chạy mã kernel tùy chỉnh và vô hiệu hóa cơ chế bảo vệ. Các công cụ như **PPLKiller**, **gdrv-loader** hoặc **kdmapper** giúp thực hiện việc này.
3. **Đánh cắp một handle LSASS hiện có** từ một tiến trình khác đang mở handle đó (ví dụ: tiến trình chống vi-rút), rồi **nhân bản handle** vào tiến trình của bạn. Đây là cơ sở của kỹ thuật `pypykatz live lsa --method handledup`.
4. **Lạm dụng một tiến trình có đặc quyền** cho phép bạn tải mã tùy ý vào không gian địa chỉ của nó hoặc bên trong một tiến trình có đặc quyền khác, qua đó thực chất vượt qua các hạn chế của PPL. Bạn có thể xem ví dụ về cách này tại [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) hoặc [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Kiểm tra trạng thái hiện tại của tính năng bảo vệ LSA (PPL/PP) cho LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Khi chạy **`mimikatz privilege::debug sekurlsa::logonpasswords`**, có thể sẽ gặp lỗi với mã lỗi `0x00000005` do tính năng bảo vệ này.

- Để biết thêm thông tin về bước kiểm tra này, hãy xem [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, một tính năng chỉ có trên **Windows 10 (phiên bản Enterprise và Education)**, tăng cường bảo mật thông tin xác thực của máy tính bằng **Chế độ Bảo mật Ảo (VSM)** và **Bảo mật dựa trên Ảo hóa (VBS)**. Tính năng này tận dụng các phần mở rộng ảo hóa của CPU để cô lập những quy trình quan trọng trong một vùng bộ nhớ được bảo vệ, tách biệt khỏi hệ điều hành chính. Việc cô lập này đảm bảo rằng ngay cả nhân hệ điều hành cũng không thể truy cập bộ nhớ trong VSM, qua đó bảo vệ hiệu quả thông tin xác thực khỏi các cuộc tấn công như **pass-the-hash**. **Cơ quan Bảo mật Cục bộ (LSA)** hoạt động trong môi trường bảo mật này dưới dạng một trustlet, trong khi tiến trình **LSASS** trên hệ điều hành chính chỉ đóng vai trò giao tiếp với LSA của VSM.

Theo mặc định, **Credential Guard** không hoạt động và cần được kích hoạt thủ công trong tổ chức. Tính năng này rất quan trọng để tăng cường bảo mật trước các công cụ như **Mimikatz**, vốn bị hạn chế khả năng trích xuất thông tin xác thực. Tuy nhiên, kẻ tấn công vẫn có thể khai thác lỗ hổng bằng cách thêm các **Nhà cung cấp Hỗ trợ Bảo mật (SSP)** tùy chỉnh để thu thập thông tin xác thực ở dạng văn bản thuần trong quá trình đăng nhập.

Để xác minh trạng thái kích hoạt của **Credential Guard**, có thể kiểm tra khóa đăng ký _**LsaCfgFlags**_ trong _**HKLM\System\CurrentControlSet\Control\LSA**_ . Giá trị "**1**" cho biết tính năng đã được kích hoạt cùng với **khóa UEFI**, "**2**" là đã kích hoạt nhưng không khóa, còn "**0**" cho biết tính năng chưa được bật. Việc kiểm tra khóa đăng ký này là một chỉ dấu đáng tin cậy, nhưng không phải là bước duy nhất để bật Credential Guard. Hướng dẫn chi tiết và tập lệnh PowerShell để bật tính năng này có trên mạng.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Để tìm hiểu toàn diện và xem hướng dẫn bật **Credential Guard** trong Windows 10 cũng như cách tính năng này tự động kích hoạt trên các hệ thống tương thích chạy **Windows 11 Enterprise và Education (phiên bản 22H2)**, hãy xem [tài liệu của Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Thông tin chi tiết hơn về việc triển khai SSP tùy chỉnh để thu thập thông tin xác thực được cung cấp trong [hướng dẫn này](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Chế độ RDP RestrictedAdmin

**Windows 8.1 và Windows Server 2012 R2** đã giới thiệu một số tính năng bảo mật mới, trong đó có _**chế độ Restricted Admin cho RDP**_. Chế độ này được thiết kế để tăng cường bảo mật bằng cách giảm thiểu rủi ro liên quan đến các cuộc tấn công [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Thông thường, khi kết nối với máy tính từ xa qua RDP, thông tin xác thực của bạn được lưu trên máy đích. Điều này gây ra rủi ro bảo mật đáng kể, đặc biệt khi sử dụng tài khoản có quyền nâng cao. Tuy nhiên, với sự ra đời của _**chế độ Restricted Admin**_, rủi ro này được giảm đáng kể.

Khi bắt đầu kết nối RDP bằng lệnh **mstsc.exe /RestrictedAdmin**, quá trình xác thực với máy tính từ xa được thực hiện mà không lưu thông tin xác thực của bạn trên máy đó. Cách tiếp cận này đảm bảo rằng trong trường hợp bị nhiễm phần mềm độc hại hoặc người dùng có ý đồ xấu giành được quyền truy cập vào máy chủ từ xa, thông tin xác thực của bạn sẽ không bị xâm phạm vì chúng không được lưu trữ trên máy chủ.

Cần lưu ý rằng trong **chế độ Quản trị viên bị hạn chế**, các lần thử truy cập tài nguyên mạng từ phiên RDP sẽ không sử dụng thông tin xác thực cá nhân của bạn; thay vào đó, hệ thống sẽ sử dụng **danh tính của máy** .

Tính năng này đánh dấu một bước tiến đáng kể trong việc bảo mật các kết nối máy tính từ xa và bảo vệ thông tin nhạy cảm khỏi bị lộ trong trường hợp xảy ra sự cố bảo mật.

![Sơ đồ bộ nhớ RAM Windows trong ngữ cảnh trích xuất thông tin xác thực](../../images/RAM.png)

Để biết thông tin chi tiết hơn, hãy truy cập [tài nguyên này](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Thông tin xác thực được lưu trong bộ nhớ đệm

Windows bảo vệ **thông tin xác thực miền** thông qua **Local Security Authority (LSA)**, hỗ trợ các quy trình đăng nhập bằng những giao thức bảo mật như **Kerberos** và **NTLM**. Một tính năng quan trọng của Windows là khả năng lưu vào bộ nhớ đệm **mười lần đăng nhập miền gần nhất** , để đảm bảo người dùng vẫn có thể truy cập máy tính ngay cả khi **bộ điều khiển miền ngoại tuyến**—đây là lợi ích cho người dùng máy tính xách tay thường xuyên ở ngoài mạng công ty.

Có thể điều chỉnh số lần đăng nhập được lưu vào bộ nhớ đệm thông qua một **khóa registry hoặc chính sách nhóm** cụ thể. Để xem hoặc thay đổi cài đặt này, hãy sử dụng lệnh sau:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Quyền truy cập vào các thông tin xác thực được lưu trong bộ nhớ đệm này được kiểm soát chặt chẽ; chỉ tài khoản **SYSTEM** mới có đủ quyền để xem chúng. Quản trị viên cần truy cập thông tin này phải thực hiện bằng đặc quyền của người dùng SYSTEM. Thông tin xác thực được lưu tại: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Có thể dùng **Mimikatz** để trích xuất các thông tin xác thực được lưu trong bộ nhớ đệm này bằng lệnh `lsadump::cache`.

Để biết thêm chi tiết, [nguồn](http://juggernaut.wikidot.com/cached-credentials) ban đầu cung cấp thông tin toàn diện.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Người dùng được bảo vệ

Việc trở thành thành viên của **nhóm Người dùng được bảo vệ** mang lại một số cải tiến bảo mật cho người dùng, đảm bảo mức độ bảo vệ cao hơn trước hành vi đánh cắp và lạm dụng thông tin xác thực:

- **Ủy quyền thông tin xác thực (CredSSP)**: Ngay cả khi cài đặt Chính sách nhóm **Cho phép ủy quyền thông tin xác thực mặc định** được bật, thông tin xác thực dạng văn bản thuần của Người dùng được bảo vệ cũng sẽ không được lưu vào bộ nhớ đệm.
- **Windows Digest**: Kể từ **Windows 8.1 và Windows Server 2012 R2**, hệ thống sẽ không lưu vào bộ nhớ đệm thông tin xác thực dạng văn bản thuần của Người dùng được bảo vệ, bất kể trạng thái Windows Digest.
- **NTLM**: Hệ thống sẽ không lưu vào bộ nhớ đệm thông tin xác thực dạng văn bản thuần hoặc hàm một chiều NT (NTOWF) của Người dùng được bảo vệ.
- **Kerberos**: Đối với Người dùng được bảo vệ, xác thực Kerberos sẽ không tạo khóa **DES** hoặc **RC4**, cũng không lưu vào bộ nhớ đệm thông tin xác thực dạng văn bản thuần hoặc khóa dài hạn ngoài lần nhận Ticket-Granting Ticket (TGT) ban đầu.
- **Đăng nhập ngoại tuyến**: Khi Người dùng được bảo vệ đăng nhập hoặc mở khóa, hệ thống sẽ không tạo trình xác minh được lưu trong bộ nhớ đệm; điều này có nghĩa là các tài khoản này không hỗ trợ đăng nhập ngoại tuyến.

Các biện pháp bảo vệ này được kích hoạt ngay khi người dùng là thành viên của **nhóm Người dùng được bảo vệ** đăng nhập vào thiết bị. Điều này đảm bảo các biện pháp bảo mật quan trọng được áp dụng để ngăn chặn nhiều phương thức xâm phạm thông tin xác thực.

Để biết thông tin chi tiết hơn, hãy tham khảo [tài liệu chính thức](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Bảng từ** [**tài liệu**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, bản phát hành chính thức | Windows Server 2003 SP1 trở lên | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Người vận hành tài khoản       | Người vận hành tài khoản        | Người vận hành tài khoản                                                             | Người vận hành tài khoản            |
| Quản trị viên           | Quản trị viên            | Quản trị viên                                                                 | Quản trị viên                |
| Quản trị viên          | Quản trị viên           | Quản trị viên                                                                | Quản trị viên               |
| Người vận hành sao lưu        | Người vận hành sao lưu         | Người vận hành sao lưu                                                              | Người vận hành sao lưu             |
| Nhà phát hành chứng chỉ         |                          |                                                                               |                              |
| Quản trị viên miền           | Quản trị viên miền            | Quản trị viên miền                                                                 | Quản trị viên miền                |
| Bộ điều khiển miền      | Bộ điều khiển miền       | Bộ điều khiển miền                                                            | Bộ điều khiển miền           |
| Quản trị viên doanh nghiệp       | Quản trị viên doanh nghiệp        | Quản trị viên doanh nghiệp                                                             | Quản trị viên doanh nghiệp            |
|                         |                          |                                                                               | Quản trị viên khóa doanh nghiệp        |
|                         |                          |                                                                               | Quản trị viên khóa                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Điều hành viên máy in         | Điều hành viên máy in          | Điều hành viên máy in                                                               | Điều hành viên máy in              |
|                         |                          | Bộ điều khiển miền chỉ đọc                                                  | Bộ điều khiển miền chỉ đọc |
| Trình sao chép              | Trình sao chép               | Trình sao chép                                                                    | Trình sao chép                   |
| Quản trị viên lược đồ           | Quản trị viên lược đồ            | Quản trị viên lược đồ                                                                 | Quản trị viên lược đồ                |
| Người vận hành máy chủ        | Người vận hành máy chủ         | Người vận hành máy chủ                                                              | Người vận hành máy chủ             |

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [CreateProcessAsPPL – trình khởi chạy tiến trình PPL tối giản](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Cấu trúc STARTUPINFOEX (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – bối cảnh và nội bộ](https://itm4n.github.io/lsass-runasppl/)
- [6] [Chế độ Quản trị bị hạn chế cho RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Thông tin xác thực được lưu vào bộ nhớ đệm - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Xác thực WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Quản lý Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Nhóm bảo mật Người dùng được bảo vệ (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Phụ lục C: Tài khoản và nhóm được bảo vệ trong Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
