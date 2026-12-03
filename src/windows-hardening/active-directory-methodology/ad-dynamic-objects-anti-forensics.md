# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Đối tượng động AD (dynamicObject) – Chống pháp chứng

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Cơ chế và kiến thức cơ bản về phát hiện

- Mọi đối tượng được tạo bằng lớp phụ trợ **`dynamicObject`** đều có **`entryTTL`** (đếm ngược tính bằng giây) và **`msDS-Entry-Time-To-Die`** (thời điểm hết hạn tuyệt đối). Khi `entryTTL` về 0 **và đối tượng không có đối tượng con**, Bộ thu gom rác sẽ xóa đối tượng mà không tạo tombstone/thùng rác, xóa sạch thông tin người tạo/dấu thời gian và khiến việc khôi phục không thể thực hiện.<sup>[[4]](#references)</sup>
- **`entryTTL` là thuộc tính vận hành/được tạo dựng**: hãy yêu cầu thuộc tính này một cách tường minh trong các truy vấn LDAP. Có thể làm mới TTL bằng cách cập nhật `entryTTL` trước khi hết hạn hoặc thông qua OID làm mới TTL của LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- TTL tối thiểu/mặc định là các AVA áp dụng trên toàn forest trong **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` và `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft ghi nhận **86400 giây** là TTL mặc định và **900 giây** là TTL tối thiểu hợp lệ mặc định; phạm vi lược đồ của `entryTTL` là **1–31557600 giây** (từ một giây đến một năm).<sup>[[3]](#references)</sup> Đối tượng động **không được hỗ trợ trong các phân vùng Configuration/Schema**.
- **Không thể chuyển đổi tĩnh→động** và không có giai đoạn tombstone sau khi hết hạn. Các nhóm ứng phó sự cố không thể dựa vào các biện pháp kiểm soát đối tượng đã xóa hoặc Thùng rác; họ phải thu thập đối tượng/siêu dữ liệu khi còn hoạt động trước khi GC xóa nó.
- Việc làm mới **phụ thuộc vào bản sao**: nếu TTL được gia hạn quá sát thời điểm hết hạn, một bản sao có thể ghi khác hoặc GC vẫn có thể xóa đối tượng cục bộ trước khi thao tác làm mới được sao chép. Vì vậy, TTL rất ngắn phát huy hiệu quả nhất khi kẻ tấn công biết DC nào sẽ xử lý hành vi lạm dụng; trong khi đó, người phòng thủ nên truy vấn **tất cả ngữ cảnh đặt tên/bản sao** trong quá trình phân loại sự cố.
- Việc xóa có thể chậm vài phút trên các DC có thời gian hoạt động ngắn (<24 giờ), tạo ra một khoảng thời gian phản ứng hẹp để truy vấn/sao lưu thuộc tính. Phát hiện bằng cách **phát cảnh báo khi có đối tượng mới mang `entryTTL`/`msDS-Entry-Time-To-Die`** và đối chiếu với SID mồ côi/liên kết hỏng.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Đồ thị hết hạn và các trường hợp biên khi dọn dẹp tham chiếu

- Mọi đối tượng con bên dưới một đối tượng động cũng phải là đối tượng động. Một đối tượng cha động đã hết hạn chỉ được thu gom rác sau khi trở thành nút lá; nếu một đối tượng con có `msDS-Entry-Time-To-Die` muộn hơn, DC sẽ đẩy thời điểm hết hạn của đối tượng cha ra sau thời điểm hết hạn muộn nhất của đối tượng con. Do đó, một cây con động có thể ghi được có khả năng **ghim/gia hạn một đối tượng cha tưởng như sắp biến mất**: hãy liệt kê toàn bộ cây con của nó và đừng dùng `entryTTL` quan sát được của đối tượng cha làm hạn chót dọn dẹp.<sup>[[4]](#references)</sup>
- Việc dọn dẹp khi hết hạn **nhận biết các liên kết lược đồ**. Các bản sao xóa những giá trị thuộc tính có liên kết tham chiếu đến đối tượng động đã bị xóa, nhưng giữ lại các giá trị không có liên kết. Dự kiến các thành viên liên kết xuôi/ngược thông thường sẽ được dọn sạch, trong khi các tham chiếu dạng số nguyên/SID/chuỗi như `primaryGroupID`, SID nhúng trong `nTSecurityDescriptor` hoặc văn bản `gPLink` có thể còn sót lại làm dấu vết pháp chứng.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Liệt kê nhanh / Phân loại trực tiếp

- Truy vấn **tất cả `namingContexts` từ RootDSE**, không chỉ NC của miền. Hành vi lạm dụng đối tượng động có thể diễn ra trong **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) hoặc trong các phân vùng ứng dụng.
- Khi đối tượng vẫn còn hoạt động, hãy lập tức kết xuất **siêu dữ liệu sao chép** cùng mọi thuộc tính/liên kết ACL. Sau khi hết hạn, những gì còn lại có thể chỉ là **giá trị `gPLink` bị hỏng, SID mồ côi hoặc câu trả lời DNS đã lưu trong bộ nhớ đệm**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Lách MAQ bằng máy tính tự xóa

- Giá trị mặc định **`ms-DS-MachineAccountQuota` = 10** cho phép mọi người dùng đã xác thực tạo máy tính. Thêm `dynamicObject` khi tạo để máy tính tự xóa và **giải phóng một suất hạn ngạch** đồng thời xóa sạch bằng chứng.
- Điều chỉnh Powermad bên trong `New-MachineAccount` (danh sách objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Nếu TTL được yêu cầu **thấp hơn `DynamicObjectMinTTL`**, hãy dự kiến máy chủ sẽ điều chỉnh hoặc từ chối tùy theo cách tạo; trong nhiều miền, ngưỡng sàn hiệu lực là **900 giây** và giá trị dự phòng/mặc định vẫn là **86400 giây**. ADUC có thể ẩn `entryTTL`, nhưng truy vấn LDP/LDAP sẽ hiển thị thuộc tính này.
- Khi đối tượng còn tồn tại, người phòng thủ vẫn có thể xác định người tạo không có đặc quyền từ **`msDS-CreatorSID`** trên đối tượng máy tính. Khi máy tính động hết hạn, thông tin quy kết đó biến mất cùng với đối tượng.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Thành viên nhóm chính ẩn mình

- Tạo một **nhóm bảo mật động**, sau đó đặt **`primaryGroupID`** của người dùng thành RID của nhóm đó để có tư cách thành viên hiệu lực mà **không hiển thị trong `memberOf`** nhưng vẫn được Kerberos/các mã thông báo truy cập công nhận.<sup>[[1]](#references)</sup>
- Khi TTL hết hạn, **nhóm sẽ bị xóa bất chấp cơ chế bảo vệ xóa nhóm chính**, khiến người dùng có `primaryGroupID` bị lỗi, trỏ đến một RID không tồn tại và không có đối tượng tombstone để điều tra cách đặc quyền được cấp.
- Việc báo cáo phụ thuộc vào công cụ: **`Get-ADGroupMember` / `net group`** thường truy vấn được tư cách thành viên bắt nguồn từ nhóm chính, còn **`memberOf`** và **`Get-ADGroup -Properties member`** thì không. Để tìm hiểu rộng hơn về thủ thuật `primaryGroupID`, xem [trang khác này về lạm dụng DCShadow và PGID](dcshadow.md).
- Với các mục tiêu **không được AdminSDHolder bảo vệ** , kẻ tấn công có thể kết hợp thủ thuật nhóm động với **quy tắc DACL từ chối quyền đọc `primaryGroupID`** (hoặc thuộc tính `member` của nhóm) để ẩn mối liên kết khỏi nhiều quy trình LDAP/PowerShell ngay cả trước khi nhóm hết hạn.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Làm nhiễm SID mồ côi trong AdminSDHolder

- Thêm ACE cho một **người dùng/nhóm động tồn tại trong thời gian ngắn** vào **`CN=AdminSDHolder,CN=System,...`**. Sau khi TTL hết hạn, SID trở thành **không thể phân giải (“SID không xác định”)** trong ACL mẫu, và **SDProp (khoảng 60 phút)** phát tán SID mồ côi đó tới tất cả đối tượng Tier-0 được bảo vệ.
- Điều tra pháp chứng mất khả năng quy kết vì principal đã biến mất (không có DN của đối tượng đã xóa). Hãy giám sát **principal động mới + SID mồ côi đột ngột xuất hiện trên AdminSDHolder/ACL đặc quyền**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Thực thi GPO động với bằng chứng tự hủy

- Tạo một đối tượng **`groupPolicyContainer` động** với **`gPCFileSysPath`** độc hại (ví dụ: chia sẻ SMB theo kiểu GPODDITY) rồi **liên kết đối tượng đó qua `gPLink`** với một OU mục tiêu.
- Máy khách xử lý chính sách và tải nội dung từ SMB của kẻ tấn công. Khi TTL hết hạn, đối tượng GPO (và `gPCFileSysPath`) biến mất; chỉ còn GUID của **`gPLink` bị hỏng** , xóa bằng chứng LDAP về tải trọng đã được thực thi.
- Việc này gọn gàng hơn về mặt vận hành so với dọn dẹp kiểu **GPODDITY** cổ điển: thay vì tự khôi phục `gPCFileSysPath` ban đầu, AD tự động xóa GPC độc hại khi bộ hẹn giờ hết hạn.<sup>[[1]](#references)</sup> Xem [lạm dụng tính bền vững của ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) để biết chi tiết về giao thức và công cụ, thay vì lặp lại nội dung đó ở đây.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Chuyển hướng DNS tích hợp AD tạm thời

- Bản ghi DNS của AD là các đối tượng **`dnsNode`** trong **DomainDnsZones/ForestDnsZones**. Tạo chúng dưới dạng **đối tượng động** cho phép chuyển hướng máy chủ tạm thời (thu thập thông tin xác thực/MITM). Máy khách lưu vào bộ nhớ đệm phản hồi A/AAAA độc hại; sau đó bản ghi tự xóa để vùng DNS trông sạch (có thể cần tải lại vùng trong DNS Manager để làm mới giao diện).
- Phát hiện: cảnh báo về **bất kỳ bản ghi DNS nào có `dynamicObject`/`entryTTL`** thông qua nhật ký sao chép/sự kiện; bản ghi tồn tại nhất thời hiếm khi xuất hiện trong nhật ký DNS tiêu chuẩn.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Khoảng trống trong đồng bộ delta Entra ID lai (Lưu ý)

- Đồng bộ delta của Entra Connect dựa vào **tombstone** để phát hiện thao tác xóa. Một **người dùng tại chỗ động** có thể được đồng bộ lên Entra ID, hết hạn và bị xóa mà không có tombstone—đồng bộ delta sẽ không xóa tài khoản trên đám mây, khiến một **người dùng Entra đang hoạt động nhưng bị mồ côi** tồn tại cho đến khi buộc chạy **đồng bộ ban đầu/đầy đủ** hoặc dọn dẹp thủ công trên đám mây.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các đối tượng động trong Active Directory: Mối đe dọa âm thầm](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Những khám phá về hành vi nhóm chính, báo cáo và khai thác](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Cấu hình giới hạn TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: Yêu cầu về DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
