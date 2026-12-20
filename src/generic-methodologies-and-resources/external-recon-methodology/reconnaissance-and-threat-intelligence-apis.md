# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API Trinh sát và Tình báo về Mối đe dọa

{{#include ../../banners/hacktricks-training.md}}

Các dịch vụ này hỗ trợ quy trình trinh sát, đánh giá uy tín, kiểm tra rò rỉ dữ liệu hoặc bổ sung thông tin. API, hạn mức, giá cả và mục đích sử dụng được phép của các dịch vụ này thường xuyên thay đổi; hãy xác minh tài liệu hiện hành của nhà cung cấp và quyền được phép trong phạm vi công việc trước khi gửi thông tin định danh của khách hàng hoặc dữ liệu nhạy cảm. Để xem trình tự khám phá tài sản, hãy tham khảo [Phương pháp Trinh sát Bên ngoài](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Dự án Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Tra cứu xem một địa chỉ IP có liên quan đến hoạt động đáng ngờ hoặc độc hại hay không. Có thể cần có tài khoản hoặc khóa API để truy cập.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Kiểm tra xem một địa chỉ IP, tên người dùng hoặc địa chỉ email có liên quan đến việc đăng ký tài khoản tự động hoặc hoạt động bot khác được báo cáo hay không.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Tìm và xác minh địa chỉ email công việc cùng các kiểu liên hệ liên quan đến tên miền. Kiểm tra gói hiện tại để biết giới hạn yêu cầu và mục đích sử dụng được phép.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Tìm kiếm các chỉ dấu tình báo về mối đe dọa và hoạt động liên quan đến địa chỉ IP và tên miền.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Bổ sung dữ liệu doanh nghiệp/hồ sơ hiện có cho địa chỉ email, tên miền hoặc công ty. Phạm vi dữ liệu, quyền truy cập và các hạn chế về quyền riêng tư tùy thuộc vào sản phẩm và gói hiện tại.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Xác định các công nghệ được ghi nhận trên trang web và lấy dữ liệu lịch sử hoặc dữ liệu về mối quan hệ nếu gói đã chọn cho phép.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Kiểm tra xem một địa chỉ IP có liên quan đến hoạt động đáng ngờ hoặc độc hại hay không. Xác minh các gói API và hạn mức hiện tại.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Tra cứu phân loại và thông tin tình báo về mối đe dọa của FortiGuard đối với tên miền, URL hoặc địa chỉ IP. Tính khả dụng khác nhau tùy dịch vụ.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Kiểm tra xem một địa chỉ IP có bị liệt kê do hoạt động gửi thư rác được báo cáo hay không.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Lấy thông tin về uy tín của tên miền dựa trên cộng đồng của dịch vụ và các tín hiệu khác.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Tra cứu vị trí địa lý, ASN, tổ chức và siêu dữ liệu liên quan của một địa chỉ IP. Kiểm tra gói hiện tại để biết hạn mức.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Nền tảng này cung cấp thông tin tình báo về DNS và cơ sở hạ tầng, chẳng hạn như các kết quả phân giải trong quá khứ, tên miền liên kết với IP hoặc máy chủ tên miền và các bản ghi liên quan. Dữ liệu DNS lịch sử có thể giúp phát hiện địa chỉ nguồn trước đây, nhưng không thể vượt qua CDN một cách đáng tin cậy và cần được xác minh.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Bổ sung các thuộc tính danh tính và doanh nghiệp hiện có vào địa chỉ email, tên miền hoặc tên công ty. Xử lý dữ liệu cá nhân theo các yêu cầu về quyền hạn và quyền riêng tư.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (chuyển đổi từ phiên bản cũ) <sup>[[14]](#references)</sup>

Các chức năng PassiveTotal của RiskIQ đã được chuyển sang Microsoft Defender Threat Intelligence. Quyền truy cập sản phẩm, API và các chức năng được duy trì đã thay đổi, vì vậy hãy tham khảo tài liệu hiện hành của Microsoft thay vì dựa vào các giả định về PassiveTotal phiên bản cũ.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Tìm kiếm tên miền, địa chỉ IP, địa chỉ email và dữ liệu lịch sử hoặc bị rò rỉ đã được lập chỉ mục, tuân theo các biện pháp kiểm soát truy cập của dịch vụ.

## [IBM X-Force Exchange](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Tìm kiếm địa chỉ IP và các chỉ dấu khác để tra cứu dữ liệu tình báo mối đe dọa và uy tín.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Tìm kiếm địa chỉ IP hoặc dải IP để xem các quan sát về hoạt động quét Internet và hoạt động dịch vụ phổ biến. Kiểm tra các điều khoản hiện hành về dùng thử và quyền truy cập cộng đồng.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Truy xuất thông tin quét Internet và dịch vụ cho một địa chỉ IP, máy chủ hoặc truy vấn tìm kiếm. Quyền truy cập API tùy thuộc vào gói tài khoản.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Tìm kiếm các tập dữ liệu về máy chủ, chứng chỉ, tên miền và dịch vụ Internet; mô hình dữ liệu và phạm vi bao phủ của dịch vụ này khác với Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Tìm kiếm bucket của GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Tìm kiếm theo từ khóa trong chỉ mục của nhà cung cấp về các đối tượng và bucket lưu trữ đám mây được ghi nhận công khai.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Tìm kiếm dữ liệu vi phạm đã lập chỉ mục theo địa chỉ email, tên người dùng, tên miền và các bản ghi liên quan. Chỉ sử dụng khi được cấp quyền và tránh để lộ dữ liệu vi phạm không cần thiết.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Tìm kiếm nội dung paste đã lập chỉ mục để tìm các trường hợp xuất hiện của địa chỉ email hoặc cụm từ khác. Xác minh rằng dịch vụ vẫn hoạt động trước khi tích hợp.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Truy xuất uy tín và các tín hiệu rủi ro của một địa chỉ email.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (lịch sử) <sup>[[24]](#references)</sup>

Trước đây, dịch vụ này quảng cáo khả năng tìm kiếm dữ liệu email/mật khẩu bị rò rỉ. Hãy xem đây là dịch vụ bên thứ ba có rủi ro cao trong việc xử lý dữ liệu và xác minh tính khả dụng, tính hợp pháp cũng như quyền được phép sử dụng trước khi dùng.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (đã ngừng hoạt động) <sup>[[25]](#references)</sup>

Từng cung cấp dữ liệu quét internet, dữ liệu về mức độ lộ lọt và thông tin tình báo về mối đe dọa cho địa chỉ IP cùng các tài sản liên quan. Hiện trang web chuyển hướng đến thông báo chuyển đổi của Coalition và API từ chối yêu cầu, vì vậy hãy xem dịch vụ này là không khả dụng.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Tôi đã bị lộ chưa](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Kiểm tra xem địa chỉ email hoặc miền đã xác minh có xuất hiện trong các vụ rò rỉ dữ liệu đã biết hay không. Dịch vụ Pwned Passwords riêng biệt kiểm tra hàm băm mật khẩu theo tiền tố; dịch vụ này **không** tiết lộ mật khẩu dạng văn bản thuần.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Tôi đã bị tống tiền chưa?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Kiểm tra xem địa chỉ email, số điện thoại, tên người dùng hoặc miền có xuất hiện trong dữ liệu rò rỉ do mã độc tống tiền, nhật ký đánh cắp dữ liệu hoặc các vụ rò rỉ dữ liệu hay không. API yêu cầu mã thông báo cá nhân đi kèm gói trả phí, được gửi dưới dạng `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Tìm kiếm các bài đăng về mã độc tống tiền và rò rỉ dữ liệu được thu thập từ các trang rò rỉ, kèm nguồn và ngày phát hiện của từng bài đăng. Quyền truy cập API đi kèm gói Professional; mã thông báo được đặt trong `Authorization: Bearer <token>` hoặc trong tiêu đề `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Truy xuất thông tin định vị địa lý IP, trung tâm dữ liệu, ASN, proxy/VPN và các trường bổ sung liên quan. Hạn mức tùy thuộc vào gói hiện hành.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Thông tin định vị địa lý IP và dữ liệu bổ sung hướng đến OSINT với một số điểm dữ liệu được chọn. Hãy kiểm tra điều khoản hiện hành về việc sử dụng cho mục đích thương mại.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Tra cứu miền (nhà đăng ký, ngày đăng ký và hết hạn, máy chủ tên miền, IP lưu trữ và quốc gia) hoặc địa chỉ IP (các miền khác được lưu trữ trên đó), đồng thời kiểm tra xem miền hoặc IP có nằm trong các danh sách bị xâm nhập miễn phí của dịch vụ hay không: các miền lừa đảo và chứa mã độc bị chuyển hướng về hố đen, cùng các địa chỉ đã tấn công cảm biến honeypot của dịch vụ trong 48 giờ qua. Không cần tài khoản để tra cứu trên web và dùng API kiểm tra xâm nhập; quyền truy cập API để tra cứu yêu cầu gói trả phí.


[DNSDumpster](https://dnsdumpster.com/) cung cấp kết quả trinh sát DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) cung cấp thông tin tình báo về trang web, dịch vụ lưu trữ và hạ tầng internet.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) cung cấp giao diện trực tuyến để khám phá tên miền phụ.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Project Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX API](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Mạng lưới tin cậy](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Tình báo mối đe dọa của Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force Exchange](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Nghiên cứu của Cornell — Các giao thức kiểm tra thông tin xác thực bị xâm phạm (bao gồm GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Công cụ tìm tên miền phụ NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Tài liệu API NetAPI](https://netapi.com/help/api/)
- [33] [API Have I Been Ransomed?](https://haveibeenransom.com/howapi)
- [34] [Tài liệu API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
