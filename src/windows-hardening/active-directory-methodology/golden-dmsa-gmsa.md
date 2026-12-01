# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Tấn công Golden gMSA/dMSA (Dẫn xuất ngoại tuyến mật khẩu tài khoản dịch vụ được quản lý)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Tổng quan

Tài khoản dịch vụ được quản lý của Windows là các principal trong domain được thiết kế để chạy dịch vụ mà không cần quản trị viên xử lý mật khẩu có thời hạn sử dụng dài:

1. **gMSA** (tài khoản dịch vụ được quản lý theo nhóm) có thể được sử dụng bởi các máy tính được cấp quyền thông qua `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (tài khoản dịch vụ được quản lý ủy quyền) được giới thiệu trong **Windows Server 2025**. Tài khoản này ràng buộc quy trình xác thực thông thường với danh tính máy được cấp quyền và có thể thay thế tài khoản dịch vụ cũ thông qua quy trình di chuyển.

Đừng nhầm lẫn **Golden dMSA** với **BadSuccessor**. Golden dMSA yêu cầu xâm phạm vật liệu khóa gốc KDS và dẫn xuất khóa của tài khoản được quản lý; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) thay vào đó khai thác quyền kiểm soát đối tượng dMSA và các thuộc tính di chuyển của đối tượng.

DC không lưu trữ mật khẩu dạng văn bản thuần được tạo độc lập cho từng gMSA. DC dẫn xuất mật khẩu tài khoản từ một **khóa gốc KDS**, một khóa Giao thức Phân phối Khóa Nhóm (GKDI) được lập chỉ mục theo thời gian và SID của tài khoản. Các đối tượng khóa gốc là các đối tượng `msKds-ProvRootKey` nằm dưới `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; giá trị nhạy cảm là `msKds-RootKeyData`. `msDS-ManagedPasswordId` **không phải là GUID**: đây là mã định danh khóa dạng nhị phân chứa GUID của khóa gốc KDS, các chỉ mục GKDI `L0`/`L1`/`L2` và siêu dữ liệu domain/forest. DC áp dụng KDF với nhãn `GMSA PASSWORD` và SID dạng nhị phân làm ngữ cảnh, sau đó chỉ cung cấp `MSDS-MANAGEDPASSWORD_BLOB` cho các principal được cấp quyền truy xuất mật khẩu gMSA.<sup>[[2]](#references)</sup>

Về mặt vận hành, dMSA thường khác biệt: bí mật của nó được thiết kế để lưu trên DC và KDC cấp thông tin xác thực cho máy được cấp quyền. Tuy nhiên, dMSA sử dụng lại quy trình dẫn xuất mật khẩu KDS/GKDI bên dưới. Golden dMSA tái tạo trực tiếp bí mật đó, do vậy bỏ qua luồng được ràng buộc với máy theo thiết kế và Credential Guard trên máy chủ dịch vụ.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Tấn công Golden gMSA / Golden dMSA

Sau khi trích xuất khóa gốc KDS, kẻ tấn công có thể dẫn xuất mật khẩu cho các tài khoản gắn với khóa đó mà không cần đọc `msDS-ManagedPassword`. Cách này bỏ qua ACL truy xuất mật khẩu theo từng tài khoản và vẫn có hiệu lực qua các lần xoay vòng mật khẩu được quản lý thông thường, miễn là khóa gốc bị xâm phạm vẫn đang được sử dụng. Với gMSA, `msDS-ManagedPasswordId` có thể đọc được thường cung cấp mã định danh khóa chính xác. Với dMSA bị giới hạn ACL, Golden dMSA giảm số mã định danh còn thiếu xuống chỉ còn **1.024 ứng viên**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Điều kiện tiên quyết

* Đối tượng khóa gốc KDS liên quan, thường được lấy bằng quyền Enterprise Admin / Domain Admin của forest root, quyền `SYSTEM` trên DC có thể ghi, hoặc từ cơ sở dữ liệu hay bản sao lưu của DC có thể ghi bị lộ.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* SID, domain DNS, tên forest và `sAMAccountName` của tài khoản mục tiêu.<sup>[[1]](#references)[[2]](#references)</sup>
* Để tính trực tiếp cho gMSA, cần `msDS-ManagedPasswordId` được mã hóa base64; với Golden dMSA, thay vào đó có thể đoán giá trị này.<sup>[[1]](#references)[[2]](#references)</sup>
* Máy chủ Windows x64 có .NET Framework 4.7.2 để chạy [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Giai đoạn 1 - Trích xuất khóa gốc KDS

`GoldenDMSA` và [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) xuất các trường đối tượng khóa gốc dưới dạng blob base64. Nếu không có đối số domain, các công cụ truy vấn forest root và yêu cầu quyền truy cập thư mục đặc quyền phù hợp.<sup>[[1]](#references)[[2]](#references)</sup> Khi có đối số domain/forest, `SYSTEM` trên DC có thể ghi có thể truy vấn bản sao cục bộ của DC đó thuộc naming context Configuration.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Ghi lại cả GUID khóa gốc và blob khóa gốc dạng base64. Bản xuất hive registry `SECURITY`/`SYSTEM` tự nó không phải là khóa gốc KDS: dữ liệu có thẩm quyền nằm trong phân vùng Cấu hình AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Giai đoạn 2 - Liệt kê các đối tượng gMSA / dMSA

Đối với gMSA, lấy `sAMAccountName`, `objectSid` và `msDS-ManagedPasswordId` dạng nhị phân. Thông tin sau thường vẫn đọc được ngay cả khi caller không được phép truy xuất `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

ACL mặc định của dMSA có thể ngăn việc liệt kê LDAP với quyền thấp. `GoldenDMSA info` có thể truy vấn LDAP hoặc liệt kê các RID ứng viên và phân giải SID thông qua `LsaLookupSids` qua `\PIPE\lsarpc`, sau đó phân biệt dMSA với tài khoản máy tính và gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Giai đoạn 3 - Tái tạo hoặc đoán `msDS-ManagedPasswordId`

Mã định danh khóa bao gồm `L0Index`, `L1Index` và `L2Index`, chứ không phải dấu thời gian tạo tài khoản theo sau là các bit ngẫu nhiên. Semperis phát hiện rằng quy trình tạo mật khẩu không sử dụng `L0Index` ứng viên, trong khi `L1Index` và `L2Index` mỗi chỉ nhận các giá trị từ `0..31`. Do đó, kẻ tấn công biết GUID của khóa gốc, domain, forest và SID có thể tạo toàn bộ `32 * 32 = 1,024` mã định danh ứng viên.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Các phép suy diễn được thực hiện ngoại tuyến, nhưng việc xác định ứng viên đang hoạt động thường đòi hỏi các lần thử xác thực. Điều này có thể tạo ra một loạt lỗi xác thực trước Kerberos hoặc xác thực NTLM trước khi tìm được khóa hợp lệ. Đối với khóa Kerberos AES, salt của tài khoản được quản lý mà công cụ sử dụng là `UPPERCASE.DNS.DOMAIN` + `host` + UPN tài khoản viết thường, không có ký tự `$` ở cuối (ví dụ: `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Giai đoạn 4 - Tính toán và sử dụng mật khẩu

Nếu biết chính xác identifier, hãy tính toán bộ đệm mật khẩu 256 byte và chuyển đổi thành dữ liệu NTLM/AES. Giá trị base64 do các công cụ này in ra là bộ đệm mật khẩu đã được mã hóa, **không phải** chính `MSDS-MANAGEDPASSWORD_BLOB` của LDAP.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Kết quả NTLM có thể được dùng ở những nơi chấp nhận NTLM; khóa AES có thể được dùng cho overpass-the-hash / yêu cầu TGT khi tài khoản được quản lý chỉ dùng AES. Điều này mang lại các quyền hạn, SPN, cấu hình delegation và quyền truy cập tài nguyên của tài khoản dịch vụ được quản lý đã bị xâm phạm mà không cần thêm máy của kẻ tấn công vào `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Dẫn xuất ngoại tuyến từ bản sao lưu cơ sở dữ liệu DC

Để biết cách thu thập cơ sở dữ liệu, xem [đánh cắp thông tin đăng nhập Windows](../stealing-credentials/).

Nếu bạn đã có bản sao `ntds.dit` từ một DC **có thể ghi**, DSInternals `Get-ADDBServiceAccount` sẽ đọc các đối tượng gMSA/dMSA và khóa gốc KDS từ bản sao đó, rồi dẫn xuất NT hash và khóa Kerberos của các tài khoản được quản lý mà không cần truy vấn LDAP hoặc vòng lặp xác thực ứng viên dMSA trực tuyến.<sup>[[6]](#references)[[7]](#references)</sup> Công cụ này không cần hive `SYSTEM` hoặc BootKey vì các dữ liệu đầu vào này không được mã hóa trong cơ sở dữ liệu.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` chọn chu kỳ khóa cần suy ra, vì vậy ngay cả một bản sao lưu cũ hơn cũng có thể tạo ra khóa hiện tại hoặc trong tương lai **nếu** nó chứa tài khoản và khóa gốc KDS vẫn đang được sử dụng.<sup>[[6]](#references)[[7]](#references)</sup> Đây không phải là con đường thông qua bản sao lưu RODC: `msKds-RootKeyData` nằm trong tập thuộc tính được lọc của RODC, và cmdlet này không hỗ trợ cơ sở dữ liệu RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Lạm dụng phân vùng Configuration xuyên miền

Các đối tượng khóa gốc KDS nằm trong ngữ cảnh đặt tên Configuration của forest.<sup>[[5]](#references)</sup> Vật liệu khóa của chúng được truyền đến các DC có thể ghi trong miền con, nhưng `msKds-RootKeyData` bị lọc khỏi RODC.<sup>[[5]](#references)[[6]](#references)</sup> Do đó, `SYSTEM` trên một DC có thể ghi thuộc miền con có thể đọc vật liệu KDS của miền gốc forest từ bản sao cục bộ, mặc dù Domain Admin của miền con không thể đọc trực tiếp đối tượng này từ DC của miền gốc forest.<sup>[[5]](#references)</sup> Nếu kẻ tấn công cũng có thể đọc `msDS-ManagedPasswordId` của một gMSA thuộc miền cha, GoldenGMSA có thể tính toán mật khẩu của tài khoản miền cha đó; SID filtering không ngăn được cuộc tấn công mật mã này.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Phát hiện, ngăn chặn và khôi phục

* Cấu hình SACL trên vùng chứa **Master Root Keys**, kế thừa bởi các đối tượng `msKds-ProvRootKey`, để ghi nhận các lần đọc thành công `msKds-RootKeyData`. Khi bật kiểm tra Directory Service Access, việc trích xuất trực tuyến sẽ tạo sự kiện Security **4662**; điều tra các đối tượng thực hiện không phải là DC dự kiến hoặc người vận hành Tier-0. Đồng thời kiểm tra các thay đổi đối với những SACL này và ACL của đối tượng khóa gốc.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Tấn công từ miền con lên miền cha đọc đối tượng KDS từ bản sao cục bộ của DC miền con bị xâm phạm, vì vậy miền gốc của forest có thể không quan sát được lần đọc đó. Trong miền cha, kiểm tra các lần đọc thành công `msDS-ManagedPasswordId` (GUID schema `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) trên các đối tượng `msDS-GroupManagedServiceAccount` và điều tra các lần đọc do principal từ miền khác thực hiện.<sup>[[5]](#references)</sup>
* Đối chiếu quyền truy cập đối tượng KDS với các lần đăng nhập bất thường bằng tài khoản được quản lý và các đợt tăng đột biến lỗi Kerberos/NTLM đối với tài khoản dịch vụ có hậu tố `$`. Việc tính toán ngoại tuyến sau khi cơ sở dữ liệu/bản sao lưu đã bị đánh cắp trước đó sẽ không hiển thị trên DC đang hoạt động.<sup>[[1]](#references)[[3]](#references)</sup>
* Chỉ xoay vòng mật khẩu thông thường là không đủ sau khi khóa gốc bị lộ. Quy trình khôi phục hiện hành của Microsoft tạo khóa gốc KDS mới, khởi động lại KDS trên tất cả DC liên quan và chuyển các tài khoản bị ảnh hưởng sang khóa đó. Nếu không xác định được phạm vi/thời điểm lộ lọt và không thể chấp nhận việc chờ quy trình xoay vòng an toàn, hãy thay thế mọi gMSA đã sử dụng khóa bị xâm phạm; nếu xác định được phạm vi, Microsoft có tài liệu về quy trình khôi phục có thẩm quyền để buộc xoay vòng an toàn. Xác thực GUID khóa mới trong `msDS-ManagedPasswordId` trước khi xóa khóa cũ.<sup>[[4]](#references)</sup>
* Xem quyền truy cập cơ sở dữ liệu và bản sao lưu của DC, việc sao chép phân vùng Configuration và quản trị khóa gốc KDS là các hoạt động Tier-0. Giảm `ManagedPasswordIntervalInDays` sẽ rút ngắn một số khoảng thời gian khôi phục, nhưng không thu hồi khóa gốc đã bị xâm phạm.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Công cụ

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - suy ra khóa tài khoản được quản lý ngoại tuyến từ bản sao lưu cơ sở dữ liệu của DC có thể ghi.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - liệt kê dMSA/gMSA, tạo mã định danh, xác thực 1.024 ứng viên, tính toán mật khẩu và chuyển đổi NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - liệt kê gMSA/KDS và tính toán mật khẩu trực tuyến, ngoại tuyến và xuyên miền.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) và [`Impacket`](https://github.com/fortra/impacket) - sử dụng hoặc xác thực các khóa NTLM/AES suy ra được trong quá trình kiểm thử được ủy quyền.



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Golden dMSA - bỏ qua xác thực đối với Managed Service Account được ủy quyền](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Các cuộc tấn công Active Directory nhắm vào gMSA](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Kho lưu trữ GitHub Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Cách khôi phục sau cuộc tấn công Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [SID filter có phải là ranh giới bảo mật giữa các miền? Phần 5 - Tấn công trust Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Vắt kiệt các tệp ntds.dit đến giọt cuối cùng](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - tài liệu Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
