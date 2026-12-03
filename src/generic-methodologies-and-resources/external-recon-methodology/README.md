# <span class="translation-source-anchor" id="external-recon-methodology"></span>Phương pháp trinh sát bên ngoài

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Khám phá tài sản

Để xem danh sách được phân loại các dự án OSINT và khám phá web khác, hãy xem [Công cụ và tài nguyên của bên thứ ba](../third-party-tools-and-resources.md#osint).

> Bạn được cho biết rằng mọi thứ thuộc về một công ty đều nằm trong phạm vi, và bạn muốn tìm hiểu công ty này thực sự sở hữu những gì.

Mục tiêu của giai đoạn này là tìm ra tất cả **các công ty thuộc sở hữu của công ty chính** , sau đó là tất cả **tài sản** của các công ty đó. Để làm việc này, chúng ta sẽ:<sup>[[1]](#references)</sup>

1. Tìm các thương vụ mua lại của công ty chính; qua đó xác định các công ty nằm trong phạm vi.
2. Tìm ASN (nếu có) của từng công ty; qua đó xác định các dải IP thuộc sở hữu của mỗi công ty
3. Dùng tra cứu WHOIS ngược để tìm các mục khác (tên tổ chức, tên miền...) có liên quan đến mục đầu tiên (có thể thực hiện lặp lại)
4. Dùng các kỹ thuật khác như bộ lọc `org` và `ssl` của Shodan để tìm các tài sản khác (có thể áp dụng thủ thuật `ssl` theo cách đệ quy).

Để biết quy trình bàn giao theo từng giai đoạn từ các tên miền phụ đã phân giải sang thu thập dữ liệu HTTP và dò tìm cổng, hãy xem [Phương pháp kiểm thử xâm nhập](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Các thương vụ mua lại**

Trước tiên, chúng ta cần biết **những công ty nào khác thuộc sở hữu của công ty chính**.\
Một cách là truy cập [https://www.crunchbase.com/](https://www.crunchbase.com), **tìm kiếm** **công ty chính** và **nhấp** vào mục “**acquisitions**”. Tại đó, bạn sẽ thấy những công ty khác được công ty chính mua lại.\
Một cách khác là truy cập trang **Wikipedia** của công ty chính và tìm mục **các thương vụ mua lại**.\
Đối với các công ty đại chúng, hãy kiểm tra **hồ sơ SEC/EDGAR**, trang **quan hệ nhà đầu tư** hoặc cơ sở dữ liệu đăng ký doanh nghiệp tại địa phương (ví dụ: **Companies House** ở Anh).\
Để tìm hiểu sơ đồ sở hữu doanh nghiệp và các công ty con trên toàn cầu, hãy thử **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) và cơ sở dữ liệu **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Được rồi, đến đây hẳn bạn đã biết tất cả các công ty nằm trong phạm vi. Hãy tìm hiểu cách tìm tài sản của họ.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

Số hệ thống tự trị (**ASN**) là một **số duy nhất** được **Cơ quan cấp số Internet (IANA)** gán cho một **hệ thống tự trị** (AS).\
Một **AS** bao gồm các **khối** **địa chỉ IP** có chính sách truy cập mạng bên ngoài được xác định rõ ràng và do một tổ chức duy nhất quản lý, nhưng có thể gồm nhiều nhà khai thác.

Việc xác định **công ty có được cấp ASN nào hay không** rất hữu ích để tìm ra **các dải IP** của công ty. Tiếp đó, nên thực hiện **kiểm tra lỗ hổng** đối với tất cả **máy chủ** trong phạm vi **phạm vi** và **tìm các tên miền** trong những IP này.\
Bạn có thể tìm kiếm theo tên công ty, IP hoặc tên miền trong [https://bgp.he.net/](https://bgp.he.net) hoặc [https://ipinfo.io/](https://ipinfo.io/).\
**Tùy theo khu vực của công ty, các liên kết này có thể hữu ích để thu thập thêm dữ liệu:** [**AFRINIC**](https://www.afrinic.net) **(Châu Phi),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Bắc Mỹ),** [**APNIC**](https://www.apnic.net) **(Châu Á),** [**LACNIC**](https://www.lacnic.net) **(Mỹ Latinh),** [**RIPE NCC**](https://www.ripe.net) **(Châu Âu). Dù vậy, có lẽ tất cả** thông tin hữu ích **(các dải IP và Whois)** đã có trong liên kết đầu tiên.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Ngoài ra, [**BBOT**](https://github.com/blacklanternsecurity/bbot)**'s** 
 quá trình liệt kê sẽ tự động tổng hợp và tóm tắt các ASN khi kết thúc quá trình quét.

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

Bạn cũng có thể tìm dải IP của một tổ chức bằng [ASNLookup](https://asnlookup.com/), công cụ này có gói API miễn phí với giới hạn.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Tìm kiếm lỗ hổng**

Đến thời điểm này, chúng ta đã biết **toàn bộ tài sản trong phạm vi**, vì vậy nếu được phép, bạn có thể chạy một số **trình quét lỗ hổng** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) trên tất cả các máy chủ.\
Ngoài ra, bạn có thể thực hiện một số [**lượt quét cổng**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **hoặc sử dụng các dịch vụ như** Shodan, Censys, hoặc ZoomEye **để tìm** các cổng đang mở; **tùy vào những gì tìm được, bạn nên** tham khảo cuốn sách này để biết cách kiểm thử xâm nhập các dịch vụ có thể đang chạy.\
**Ngoài ra, cũng nên đề cập rằng bạn có thể chuẩn bị một số danh sách tên người dùng** mặc định **và** mật khẩu **rồi thử** dò vét cạn các dịch vụ bằng [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Tên miền

> Chúng ta đã biết tất cả các công ty trong phạm vi và tài sản của họ; đã đến lúc tìm các tên miền thuộc phạm vi.

_Lưu ý rằng các kỹ thuật được đề xuất dưới đây cũng có thể giúp tìm ra tên miền phụ và không nên xem nhẹ thông tin đó._

Trước tiên, bạn nên tìm **tên miền chính** của từng công ty. Ví dụ, tên miền của _Tesla Inc._ sẽ là _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**DNS ngược**

Sau khi tìm được các dải IP của tên miền, bạn có thể thực hiện **tra cứu DNS ngược** trên các IP đó để tìm thêm các tên miền thuộc phạm vi. Hãy dùng máy chủ DNS của mục tiêu hoặc một máy chủ DNS phổ biến (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Để cách này hoạt động, quản trị viên phải bật PTR theo cách thủ công.\
Bạn cũng có thể dùng [SecurityTrails](https://securitytrails.com/) để lấy thông tin này, tuy nhiên dữ liệu DNS lịch sử yêu cầu gói trả phí.\
Với các dải lớn, những công cụ như [**massdns**](https://github.com/blechschmidt/massdns) và [**dnsx**](https://github.com/projectdiscovery/dnsx) rất hữu ích để tự động hóa việc tra cứu ngược và bổ sung thông tin.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Whois ngược (vòng lặp)**

Trong một bản ghi **whois** , bạn có thể tìm thấy nhiều **thông tin** thú vị như **tên tổ chức**, **địa chỉ**, **email**, số điện thoại... Nhưng điều thú vị hơn nữa là bạn có thể tìm thấy **nhiều tài sản liên quan đến công ty hơn** nếu thực hiện **tra cứu WHOIS ngược bằng bất kỳ trường nào trong số đó** (ví dụ: các cơ sở dữ liệu WHOIS khác có cùng địa chỉ email).\
Bạn có thể dùng các công cụ trực tuyến như:

- [https://ip.thc.org/](https://ip.thc.org/) - **Miễn phí** (Web và API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Miễn phí**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Miễn phí**
- [https://www.whoxy.com/](https://www.whoxy.com) - Giao diện web **miễn phí** ; API trả phí.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Trả phí
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Không miễn phí (chỉ có **100 lượt tìm kiếm miễn phí** )
- [https://www.domainiq.com/](https://www.domainiq.com) - Không miễn phí
- [https://securitytrails.com/](https://securitytrails.com/) - Quyền truy cập API miễn phí có giới hạn cho DNS/tên miền phụ hiện tại; tra cứu lịch sử và ngược yêu cầu gói trả phí.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - Có 500 lượt tín dụng API miễn phí khi đăng ký; sau đó tính phí.

Bạn có thể tự động hóa tác vụ này bằng [**DomLink** ](https://github.com/vysecurity/DomLink)(cần có khóa API whoxy).\
Bạn cũng có thể thực hiện một số khám phá WHOIS ngược tự động bằng [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Lưu ý rằng bạn có thể dùng kỹ thuật này để khám phá thêm tên miền mỗi khi tìm thấy một tên miền mới.**

### <span class="translation-source-anchor" id="trackers"></span>**Công cụ theo dõi**

Nếu tìm thấy **cùng ID của cùng một công cụ theo dõi** trên 2 trang khác nhau, bạn có thể cho rằng **cả hai trang** đều **do cùng một nhóm quản lý**.\
Ví dụ: nếu bạn thấy cùng một **ID Google Analytics** hoặc cùng một **ID Adsense** trên nhiều trang.

Có một số trang và công cụ cho phép bạn tìm kiếm theo các công cụ theo dõi này và nhiều thông tin khác:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - Dịch vụ web và API **trả phí** ([bảng giá](https://www.stackscan.com/pricing)); hiện không có gói miễn phí được công bố. Hãy truy tìm từ bất kỳ tài sản nào được phân phối, không chỉ ID công cụ theo dõi: đường dẫn tập lệnh, tên gói tự lưu trữ hoặc máy chủ cung cấp tài sản đó; công cụ trả về mọi trang web có chứa tài sản này

API trả về bộ công nghệ của một tên miền, hữu ích để xác nhận một tài sản tiềm năng thuộc cùng hệ thống:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Trả về từng công nghệ được phát hiện cùng với danh mục tương ứng. Hiện chỉ có thể truy tìm tài sản trên web; API hỗ trợ tra cứu theo từng tên miền.

### <span class="translation-source-anchor" id="favicon"></span>**Biểu tượng trang web**

Bạn có biết rằng ta có thể tìm các tên miền và tên miền phụ liên quan đến mục tiêu bằng cách tìm các miền có cùng mã băm biểu tượng favicon không? Đó chính là việc công cụ [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) do [@m4ll0k2](https://twitter.com/m4ll0k2) tạo ra thực hiện. Đây là cách sử dụng:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Kết quả Favihash dùng để phát hiện các tên miền có chung mã băm favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Nói đơn giản, favihash cho phép ta phát hiện các tên miền có cùng mã băm biểu tượng favicon với mục tiêu.

![Kết quả favihash dùng để phát hiện các tên miền có cùng mã băm favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Dùng mã băm favicon đã biết làm điểm pivot trong Shodan hoặc FOFA để tìm các phiên bản khác của cùng công nghệ đang bị lộ.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Sau đây là cách bạn có thể **tính mã băm favicon** của một trang web (MMH3 trên các byte favicon được **mã hóa base64** ):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

Bạn cũng có thể lấy mã băm favicon trên quy mô lớn bằng [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`), rồi pivot trong Shodan/Censys.

Hãy xem dấu vân tay favicon là manh mối và xác minh chúng bằng các tín hiệu liên quan.<sup>[[3]](#references)[[4]](#references)</sup>

- **Xem mã băm là dấu hiệu, không phải bằng chứng**: MMH3 có độ dài gọn; có thể xảy ra va chạm, dùng lại biểu tượng và giả mạo có chủ đích.
- **Thăm dò nhiều nơi hơn** `/favicon.ico`: kiểm tra các đường dẫn framework/bản dựng, tệp manifest, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, URL dữ liệu nội tuyến và các thẻ HTML `<link rel="icon">`.
- **Tài nguyên tĩnh có thể vẫn truy cập được dù bị kiểm soát bởi WAF/SSO/IdP**: yêu cầu trực tiếp biểu tượng và kiểm tra `ETag`, `Last-Modified`, chuyển hướng cùng các header bộ nhớ đệm.
- **Xác minh kết quả trùng khớp bằng các tín hiệu liên quan**: so sánh tiêu đề, mã băm HTML/nội dung, header, chủ thể/SAN của chứng chỉ TLS, thành phần sản phẩm và các cổng đang mở.
- **Phân cụm theo mã băm HTML/nội dung**: mẫu giao diện nhất quán giúp củng cố dấu vân tay; các mẫu giao diện pha trộn cho thấy biểu tượng có thể mang tính chung chung hoặc được dùng chung.
- **Xem mã băm xuất hiện trên các chữ ký, cổng và sản phẩm không liên quan là dấu hiệu tiềm ẩn của honeypot hoặc biểu tượng giữ chỗ.**
- **Với mục tiêu chưa rõ ràng, hãy so sánh một trang thật với một đường dẫn không tồn tại** , chẳng hạn `/_favicon_probe_<8-hex>`; các phản hồi lưu trữ hoặc trang đỗ tên miền giống nhau có thể giải thích vì sao chúng dùng chung biểu tượng.
- **Khởi động quá trình phân loại bằng các quy tắc phát hiện của Nuclei hoặc bộ dữ liệu công khai** ánh xạ mã băm favicon với sản phẩm và CPE.
- **Hãy nhớ khoảng trống về phạm vi bao phủ tập trung vào IP**: các bề mặt dùng CDN, định tuyến theo SNI, anycast và chỉ có tên miền có thể không xuất hiện trong các bộ dữ liệu kiểu Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Bản quyền / Chuỗi duy nhất**

Tìm trong các trang web những **chuỗi có thể được dùng chung giữa các trang web thuộc cùng một tổ chức**. **Chuỗi bản quyền** có thể là một ví dụ hay. Sau đó tìm chuỗi đó trên **Google**, trong các **trình duyệt** khác hoặc thậm chí trên **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Thời điểm CRT**

Việc có một tác vụ cron như sau là khá phổ biến

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

để gia hạn đồng thời tất cả chứng chỉ trên một máy chủ. Đối chiếu dấu thời gian chứng chỉ hoặc vị trí trong nhật ký Certificate Transparency có thể giúp phát hiện các tên miền liên quan.<sup>[[6]](#references)</sup>

Ngoài ra, hãy dùng trực tiếp nhật ký **Certificate Transparency** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Thông tin DMARC của thư

Bạn có thể sử dụng một trang web như [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) hoặc một công cụ như [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) để tìm **các miền và miền con dùng chung thông tin DMARC**.\
Một dịch vụ hữu ích khác là [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Chiếm quyền thụ động**

Một bản ghi A bị bỏ quên có thể truy cập được khi nhà cung cấp đám mây cấp phát lại một địa chỉ IP. Nghiên cứu được dẫn chiếu trình bày quy trình tận dụng cơ hội, trong đó tạo một phiên bản và đối chiếu địa chỉ của phiên bản đó với dữ liệu DNS thụ động; chỉ kiểm tra các tình huống chiếm quyền trong phạm vi được cho phép.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Các cách khác**

Lặp lại các bước khám phá phù hợp mỗi khi bạn tìm thấy một miền mới: mỗi kết quả có thể làm lộ thêm tên chứng chỉ, mối liên hệ DNS thụ động, kết quả trùng khớp favicon và mã định danh tổ chức mà bạn không thể thấy từ miền ban đầu.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Vì bạn đã biết tên tổ chức sở hữu dải IP, bạn có thể tìm kiếm dữ liệu đó trên Shodan bằng: `org:"Tesla, Inc."` Kiểm tra các máy chủ tìm được để tìm những miền mới, bất ngờ trong chứng chỉ TLS.

Bạn có thể truy cập **chứng chỉ TLS** của trang web chính, lấy **tên tổ chức** , rồi tìm tên đó trong **các chứng chỉ TLS** của tất cả các trang web mà **Shodan** biết đến bằng bộ lọc: `ssl:"Tesla Motors"` hoặc dùng một công cụ như [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)là một công cụ tìm **các miền liên quan** đến một miền chính và **các miền con** của chúng, khá ấn tượng.

**DNS thụ động / DNS lịch sử**

Dữ liệu DNS thụ động rất hữu ích để tìm **các bản ghi cũ và bị lãng quên** vẫn phân giải được hoặc có thể bị chiếm quyền. Hãy xem:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Tìm kiếm lỗ hổng**

Kiểm tra xem có [chiếm quyền miền](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover) nào không. Có thể một công ty **đang sử dụng một miền** nhưng đã **mất quyền sở hữu**. Hãy đăng ký miền đó (nếu giá đủ rẻ) và thông báo cho công ty.

Nếu bạn tìm thấy bất kỳ **miền nào có địa chỉ IP khác** với những địa chỉ đã tìm thấy trong quá trình khám phá tài sản, bạn nên thực hiện **quét lỗ hổng cơ bản** (bằng Nessus hoặc OpenVAS) và [**quét cổng**](../pentesting-network/index.html#discovering-hosts-from-the-outside) bằng **nmap/masscan/shodan**. Tùy thuộc vào các dịch vụ đang chạy, bạn có thể tìm thấy trong **cuốn sách này một số thủ thuật để "tấn công" chúng**.\
_Lưu ý rằng đôi khi miền được lưu trữ trên một địa chỉ IP không do khách hàng kiểm soát, nên nó không nằm trong phạm vi được phép; hãy thận trọng._

## <span class="translation-source-anchor" id="subdomains"></span>Miền con

> Chúng ta đã biết tất cả các công ty trong phạm vi, mọi tài sản của từng công ty và tất cả các miền liên quan đến các công ty đó.

Đã đến lúc tìm tất cả các tên miền con có thể có của từng tên miền đã tìm thấy.

> [!TIP]
> Lưu ý rằng một số công cụ và kỹ thuật tìm tên miền cũng có thể giúp tìm tên miền con

### **DNS**

Hãy thử tìm **tên miền con** từ các bản ghi **DNS** . Chúng ta cũng nên thử **Chuyển vùng** (Nếu có lỗ hổng, bạn nên báo cáo).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Để tìm hiểu về các API và nền tảng cung cấp thông tin về hạ tầng, danh tiếng, dữ liệu rò rỉ và bổ sung dữ liệu ngoài việc khám phá tên miền con, hãy xem [Danh mục API trinh sát và tình báo mối đe dọa](reconnaissance-and-threat-intelligence-apis.md).

Cách nhanh nhất để thu thập nhiều tên miền con là tìm kiếm trong các nguồn bên ngoài. Các **công cụ** được sử dụng nhiều nhất gồm (để có kết quả tốt hơn, hãy cấu hình khóa API):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

Ngoài ra còn có **các công cụ/API thú vị khác** , dù không chuyên trực tiếp về tìm tên miền con nhưng vẫn có thể hữu ích, chẳng hạn như:

- [**IP.THC.ORG**](https://ip.thc.org) API miễn phí

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB API miễn phí**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) API miễn phí

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau)**:** lấy các URL đã biết từ Open Threat Exchange của AlienVault, Wayback Machine và Common Crawl cho bất kỳ tên miền nào.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Chúng quét web để tìm các tệp JS rồi trích xuất tên miền con từ đó.

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Công cụ tìm tên miền con của Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) cung cấp quyền truy cập API miễn phí có giới hạn cho dữ liệu DNS và tên miền phụ hiện tại; dữ liệu DNS/IP lịch sử cần gói trả phí.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Dự án này cung cấp **miễn phí tất cả các tên miền phụ liên quan đến các chương trình săn tiền thưởng lỗi**. Bạn cũng có thể truy cập dữ liệu này bằng [chaospy](https://github.com/Moaaz-0x/chaospy), hoặc truy cập phạm vi được dự án này sử dụng [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Bạn có thể xem **bản so sánh** nhiều công cụ này tại đây: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Dò DNS bằng vét cạn**

Hãy thử tìm các **tên miền phụ** mới bằng cách vét cạn các máy chủ DNS với những tên miền phụ có thể có.

Để thực hiện việc này, bạn sẽ cần một số **danh sách từ các tên miền phụ phổ biến như**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Ngoài ra, bạn cũng cần địa chỉ IP của các bộ phân giải DNS tốt. Để tạo danh sách các bộ phân giải DNS đáng tin cậy, bạn có thể tải xuống danh sách bộ phân giải tại [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) và dùng [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) để lọc chúng. Hoặc bạn có thể dùng: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Các công cụ được khuyên dùng nhất để vét cạn DNS là:

- [**massdns**](https://github.com/blechschmidt/massdns): Đây là công cụ đầu tiên thực hiện việc vét cạn DNS hiệu quả. Công cụ này rất nhanh, nhưng dễ đưa ra kết quả dương tính giả.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Theo tôi, công cụ này chỉ dùng một bộ phân giải.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) là một trình bao bọc cho `massdns`, được viết bằng Go, cho phép bạn liệt kê các tên miền phụ hợp lệ bằng cách vét cạn chủ động, cũng như phân giải tên miền phụ với khả năng xử lý wildcard và hỗ trợ đầu vào-đầu ra dễ dàng.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Công cụ này cũng sử dụng `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) sử dụng asyncio để vét cạn tên miền một cách bất đồng bộ.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Vòng vét cạn DNS thứ hai

Sau khi tìm thấy các tên miền phụ bằng nguồn mở và vét cạn, bạn có thể tạo các biến thể từ những tên miền phụ đã tìm được để thử tìm thêm. Một số công cụ hữu ích cho mục đích này:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** Tạo các hoán vị từ những tên miền và tên miền phụ đã cho.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Tạo các hoán vị từ những tên miền và tên miền phụ đã cho.
  - Bạn có thể tải **danh sách từ** các hoán vị của goaltdns [**tại đây**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Tạo các hoán vị dựa trên những tên miền và tên miền con đã cho. Nếu không chỉ định tệp hoán vị, gotator sẽ sử dụng tệp mặc định của nó.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Ngoài việc tạo các hoán vị tên miền con, công cụ này còn có thể thử phân giải chúng (nhưng tốt hơn nên dùng các công cụ đã đề cập trước đó).
  - Bạn có thể tải **wordlist** hoán vị của altdns [**tại đây**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Một công cụ khác để tạo hoán vị, biến đổi và thay đổi tên miền con. Công cụ này sẽ brute-force kết quả (không hỗ trợ DNS wildcard).
  - Bạn có thể tải wordlist hoán vị của dmut [**tại đây**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** Dựa trên một tên miền, công cụ này **tạo các tên miền con tiềm năng mới** theo những mẫu được chỉ định để tìm thêm tên miền con.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Tạo hoán vị thông minh

- [**regulator**](https://github.com/cramppet/regulator): Học các mẫu tương tự biểu thức chính quy từ những tên miền con đã phát hiện và tạo các tên ứng viên để phân giải.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ là công cụ fuzzing brute-force tên miền con, kết hợp với một thuật toán đơn giản nhưng hiệu quả, được dẫn hướng bằng phản hồi DNS. Công cụ sử dụng một tập dữ liệu đầu vào được cung cấp, chẳng hạn như wordlist được tùy chỉnh hoặc bản ghi DNS/TLS lịch sử, để tổng hợp chính xác thêm các tên miền tương ứng và tiếp tục mở rộng chúng theo vòng lặp dựa trên thông tin thu thập được trong quá trình quét DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Quy trình tìm kiếm tên miền con**

Các ví dụ quy trình của Trickest kết hợp OSINT, brute-force DNS và các giai đoạn tạo hoán vị để liệt kê tên miền con một cách nhất quán.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / Máy chủ ảo**

Nếu tìm thấy một địa chỉ IP chứa **một hoặc nhiều trang web** thuộc về các tên miền con, bạn có thể thử **tìm các tên miền con khác có website trên IP đó** bằng cách tra cứu **các nguồn OSINT** để tìm tên miền trên một IP hoặc **brute-force tên miền VHost trên IP đó**.

#### OSINT

Bạn có thể tìm một số **VHost trên các IP bằng** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **hoặc các API khác**.

**Brute-force**

Nếu nghi ngờ một tên miền con nào đó bị ẩn trên máy chủ web, bạn có thể thử brute-force tên miền đó:

Đối với vhost dựa trên tên miền, hãy fuzz header `Host` và dùng tính năng tự hiệu chỉnh của ffuf để lọc phản hồi mặc định.<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> Với kỹ thuật này, bạn thậm chí có thể truy cập các điểm cuối nội bộ/ẩn.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Brute-force CORS**

Đôi khi bạn sẽ tìm thấy các trang chỉ trả về header _**Access-Control-Allow-Origin**_ khi đặt một tên miền/tên miền con hợp lệ trong header _**Origin**_ . Trong những trường hợp này, bạn có thể lợi dụng hành vi này để **phát hiện** các **tên miền con** mới.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Brute-force bucket**

Khi tìm kiếm **tên miền phụ** , hãy chú ý xem chúng có **trỏ** đến loại **bucket** nào không, và nếu có, hãy [**kiểm tra quyền**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Ngoài ra, vì đến lúc này bạn đã biết tất cả các tên miền trong phạm vi, hãy thử [**dò tìm vét cạn tên bucket có thể có và kiểm tra quyền**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Giám sát**

Bạn có thể **giám sát** việc tạo **tên miền phụ mới** của một tên miền bằng cách theo dõi Nhật ký **Certificate Transparency** do [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)thực hiện.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Tìm kiếm lỗ hổng**

Kiểm tra khả năng [**chiếm quyền tên miền phụ**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Nếu **tên miền phụ** trỏ đến **bucket S3**, hãy [**kiểm tra quyền**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Nếu bạn tìm thấy **tên miền phụ có địa chỉ IP khác** với những địa chỉ đã phát hiện trong quá trình khám phá tài sản, bạn nên thực hiện **quét lỗ hổng cơ bản** (bằng Nessus hoặc OpenVAS) và [**quét cổng**](../pentesting-network/index.html#discovering-hosts-from-the-outside) bằng **nmap/masscan/shodan**. Tùy thuộc vào các dịch vụ đang chạy, bạn có thể tìm thấy trong **cuốn sách này một số thủ thuật để "tấn công" chúng**.\
_Lưu ý rằng đôi khi tên miền phụ được lưu trữ trên một địa chỉ IP không do khách hàng kiểm soát, nên địa chỉ đó nằm ngoài phạm vi; hãy thận trọng._

## <span class="translation-source-anchor" id="ips"></span>Địa chỉ IP

Trong các bước đầu, có thể bạn đã **tìm thấy một số dải IP, tên miền và tên miền phụ**.\
Đã đến lúc **thu thập tất cả địa chỉ IP từ các dải đó** và các địa chỉ IP của **tên miền/tên miền phụ (truy vấn DNS).**

Bằng cách sử dụng các dịch vụ như dưới đây, bạn cũng có thể tìm thấy **các địa chỉ IP trước đây từng được tên miền và tên miền phụ sử dụng**. Các địa chỉ IP này có thể vẫn thuộc sở hữu của khách hàng (và có thể giúp bạn tìm ra cách [**bỏ qua CloudFlare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (dữ liệu DNS/IP lịch sử cần gói trả phí)

Bạn cũng có thể kiểm tra các tên miền trỏ đến một địa chỉ IP cụ thể bằng công cụ [**hakip2host**](https://github.com/hakluke/hakip2host) hoặc dịch vụ tra cứu IP ngược trực tuyến như [**NetAPI**](https://netapi.com/lookup-ip/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Tìm kiếm lỗ hổng**

**Quét cổng tất cả các địa chỉ IP không thuộc CDN** (vì nhiều khả năng bạn sẽ không tìm thấy gì đáng quan tâm ở đó). Trong số các dịch vụ đang chạy được phát hiện, bạn có thể **tìm thấy lỗ hổng**.

**Tìm một** [**hướng dẫn**](../pentesting-network/index.html) **về cách quét máy chủ.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Săn tìm máy chủ web

> Chúng ta đã tìm thấy tất cả các công ty và tài sản của họ, đồng thời biết các dải IP, tên miền và tên miền phụ trong phạm vi. Đã đến lúc tìm kiếm máy chủ web.

Trong các bước trước, có lẽ bạn đã **trinh sát các địa chỉ IP và tên miền được phát hiện**, nên có thể bạn đã **tìm thấy tất cả máy chủ web có thể có**. Tuy nhiên, nếu chưa, giờ chúng ta sẽ xem một số **mẹo nhanh để tìm máy chủ web** trong phạm vi.

Xin lưu ý rằng việc này sẽ được **định hướng để khám phá các ứng dụng web**, vì vậy bạn cũng nên **thực hiện kiểm tra lỗ hổng** và **quét cổng** (**nếu phạm vi cho phép** ).

Một **phương pháp nhanh** để tìm các **cổng đang mở** liên quan đến máy chủ **web** bằng [**masscan** có thể được tìm thấy tại đây](../pentesting-network/index.html#http-port-discovery).\
Một công cụ tiện dụng khác để tìm máy chủ web là [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) và [**httpx**](https://github.com/projectdiscovery/httpx). Bạn chỉ cần truyền vào danh sách tên miền, công cụ sẽ thử kết nối đến cổng 80 (http) và 443 (https). Ngoài ra, bạn có thể chỉ định thử các cổng khác:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Ảnh chụp màn hình**

Giờ đây, khi đã tìm ra **tất cả máy chủ web** trong phạm vi (bao gồm các **IP** của công ty cùng tất cả **tên miền** và **tên miền phụ**), có lẽ bạn **chưa biết bắt đầu từ đâu**. Vậy hãy đơn giản hóa mọi thứ và bắt đầu bằng cách chụp ảnh màn hình của tất cả chúng. Chỉ cần **xem qua** **trang chính** , bạn có thể tìm thấy các điểm cuối **kỳ lạ** có **khả năng** **chứa lỗ hổng** cao hơn.

Để thực hiện ý tưởng này, bạn có thể dùng [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) hoặc [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Ngoài ra, bạn có thể dùng [**eyeballer**](https://github.com/BishopFox/eyeballer) để phân tích tất cả **ảnh chụp màn hình** , giúp xác định nội dung nào **có khả năng chứa lỗ hổng** và nội dung nào không.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Tài sản trên đám mây công khai

Để tìm các tài sản đám mây tiềm năng thuộc về một công ty, bạn nên **bắt đầu bằng danh sách từ khóa nhận diện công ty đó**. Ví dụ, với một công ty tiền mã hóa, bạn có thể dùng những từ như: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Bạn cũng cần các danh sách từ **phổ biến thường dùng trong tên bucket**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Sau đó, dùng những từ này để tạo ra các **hoán vị** (xem [**Brute-force DNS vòng hai**](#second-dns-bruteforce-round) để biết thêm thông tin).

Với các danh sách từ thu được, bạn có thể dùng những công cụ như [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **hoặc** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Hãy nhớ rằng khi tìm kiếm tài sản trên đám mây, bạn nên t**ìm kiếm nhiều hơn là chỉ các bucket trên AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Tìm kiếm lỗ hổng**

Nếu bạn tìm thấy những thứ như **bucket mở hoặc hàm đám mây bị lộ** , bạn nên **truy cập chúng** và thử xem chúng cung cấp gì cũng như liệu bạn có thể khai thác chúng hay không.

## <span class="translation-source-anchor" id="emails"></span>Email

Với **các tên miền** và **tên miền phụ** nằm trong phạm vi, về cơ bản bạn đã có tất cả những gì **cần để bắt đầu tìm kiếm email**. Đây là những **API** và **công cụ** hoạt động hiệu quả nhất với tôi để tìm email của một công ty:

- [**theHarvester**](https://github.com/laramies/theHarvester) - với các API
- API của [**https://hunter.io/**](https://hunter.io/) (phiên bản miễn phí)
- API của [**https://app.snov.io/**](https://app.snov.io/) (phiên bản miễn phí)
- API của [**https://minelead.io/**](https://minelead.io/) (phiên bản miễn phí)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Tìm kiếm lỗ hổng**

Email sẽ hữu ích về sau để **dò vét thông tin đăng nhập web và các dịch vụ xác thực** (chẳng hạn như SSH). Chúng cũng cần thiết cho việc **lừa đảo qua email**. Hơn nữa, các API này sẽ cung cấp thêm **thông tin về người đứng sau email** , hữu ích cho chiến dịch lừa đảo.

## <span class="translation-source-anchor" id="credential-leaks"></span>Rò rỉ thông tin đăng nhập

Với **các tên miền,** **tên miền phụ** và **email** , bạn có thể bắt đầu tìm kiếm thông tin đăng nhập bị rò rỉ trước đây có liên quan đến những email đó:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Tìm kiếm lỗ hổng**

Nếu bạn tìm thấy thông tin đăng nhập **bị rò rỉ và còn hiệu lực** , đây là một thành công rất dễ đạt được.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Rò rỉ bí mật

Rò rỉ thông tin đăng nhập liên quan đến các vụ tấn công công ty, trong đó **thông tin nhạy cảm bị rò rỉ và đem bán**. Tuy nhiên, các công ty có thể bị ảnh hưởng bởi **những vụ rò rỉ khác** mà thông tin không có trong các cơ sở dữ liệu đó:

### <span class="translation-source-anchor" id="github-leaks"></span>Rò rỉ trên GitHub

Thông tin đăng nhập và API có thể bị rò rỉ trong **các kho lưu trữ công khai** của **công ty** hoặc của **người dùng** làm việc tại công ty đó trên GitHub.\
Bạn có thể dùng **công cụ** [**Leakos**](https://github.com/carlospolop/Leakos) để **tải xuống** tất cả **kho lưu trữ công khai** của một **tổ chức** và các **nhà phát triển** của tổ chức đó rồi chạy [**gitleaks**](https://github.com/gitleaks/gitleaks) trên chúng một cách tự động.

**Leakos** cũng có thể được dùng để chạy **gitleaks** trên tất cả các **văn bản** được cung cấp qua các **URL truyền vào** , vì đôi khi **các trang web cũng chứa bí mật**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Dork trên GitHub

Xem [trang về GitHub dork và rò rỉ](github-leaked-secrets.md) để tìm các **GitHub dork** tiềm năng trong tổ chức.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Rò rỉ trên Paste

Đôi khi kẻ tấn công hoặc chính nhân viên sẽ **đăng nội dung của công ty lên một trang paste**. Thông tin đó có thể chứa hoặc không chứa **thông tin nhạy cảm**, nhưng tìm kiếm những nội dung này rất đáng giá.\
Bạn có thể dùng công cụ [**Pastos**](https://github.com/carlospolop/Pastos) để tìm kiếm đồng thời trên hơn 80 trang paste.

### <span class="translation-source-anchor" id="google-dorks"></span>Toán tử tìm kiếm Google

Các Google Dork tuy cũ nhưng vẫn hữu ích để tìm **thông tin bị lộ không nên xuất hiện ở đó**. Vấn đề duy nhất là [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) chứa đến **hàng nghìn** truy vấn khả thi mà bạn không thể chạy thủ công. Vì vậy, bạn có thể chọn 10 truy vấn yêu thích hoặc dùng một **công cụ như** [**Gorks**](https://github.com/carlospolop/Gorks) **để chạy tất cả**.

_Lưu ý rằng các công cụ cố chạy toàn bộ cơ sở dữ liệu bằng trình duyệt Google thông thường sẽ không bao giờ chạy xong, vì Google sẽ chặn bạn rất nhanh._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Tìm kiếm lỗ hổng**

Nếu bạn tìm thấy thông tin xác thực hoặc mã thông báo API **bị rò rỉ và còn hiệu lực** , thì đây là một thắng lợi rất dễ dàng.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Lỗ hổng trong mã nguồn công khai

Nếu phát hiện công ty có **mã nguồn mở** , bạn có thể **phân tích** mã nguồn và tìm kiếm **lỗ hổng** trong đó.

**Tùy thuộc vào ngôn ngữ** , bạn có thể sử dụng các **công cụ** khác nhau; xem danh sách [công cụ rà soát mã nguồn](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Ngoài ra còn có các dịch vụ miễn phí cho phép bạn **quét các kho lưu trữ công khai**, chẳng hạn như:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Phương pháp kiểm thử xâm nhập web**](../../network-services-pentesting/pentesting-web/index.html)

**Phần lớn các lỗ hổng** do những người săn lỗi tìm thấy nằm trong **ứng dụng web**, vì vậy đến đây tôi muốn nói về **phương pháp kiểm thử ứng dụng web**, và bạn có thể [**tìm thông tin này tại đây**](../../network-services-pentesting/pentesting-web/index.html).

Tôi cũng muốn đặc biệt nhắc đến mục [**Các công cụ mã nguồn mở quét web tự động**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), bởi dù bạn không nên kỳ vọng chúng tìm ra những lỗ hổng nghiêm trọng, chúng rất hữu ích khi đưa vào **quy trình làm việc để thu thập một số thông tin ban đầu về web.**

## <span class="translation-source-anchor" id="recapitulation"></span>Tóm tắt

> Xin chúc mừng! Đến đây, bạn đã thực hiện **toàn bộ các bước trinh sát cơ bản**. Đúng vậy, đây mới chỉ là cơ bản vì còn có thể thực hiện nhiều bước trinh sát hơn nữa (chúng ta sẽ xem thêm các mẹo sau).

Vậy là bạn đã:

1. Tìm thấy tất cả **các công ty** trong phạm vi
2. Tìm thấy tất cả **tài sản** thuộc về các công ty (và quét lỗ hổng nếu nằm trong phạm vi)
3. Tìm thấy tất cả **tên miền** thuộc về các công ty
4. Tìm thấy tất cả **tên miền phụ** của các tên miền (có tên miền phụ nào bị chiếm quyền không?)
5. Tìm thấy tất cả **địa chỉ IP** (từ CDN và **không từ CDN**) trong phạm vi.
6. Tìm thấy tất cả **máy chủ web** và chụp **ảnh màn hình** của chúng (có gì bất thường đáng để xem xét kỹ hơn không?)
7. Tìm thấy tất cả **tài sản đám mây công cộng tiềm năng** thuộc về công ty.
8. **Email**, **thông tin xác thực bị rò rỉ** và **bí mật bị rò rỉ** có thể giúp bạn **đạt được thành công lớn một cách rất dễ dàng**.
9. **Kiểm thử xâm nhập tất cả các trang web bạn tìm thấy**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Công cụ tự động trinh sát toàn diện**

Có một số công cụ có thể thực hiện một phần các thao tác được đề xuất trên một phạm vi nhất định.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Hơi cũ và không được cập nhật



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Jason Haddix – Phương pháp của thợ săn lỗi bảo mật v4.0: Phiên bản trinh sát](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Người bảo vệ](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Về favicon: Từ biểu tượng trình duyệt đến thông tin tình báo về bề mặt tấn công](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Biến favicon.ico thành vũ khí cho BugBounties, OSINT và nhiều mục đích khác](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Khám phá tên miền bằng tấn công tương quan thời gian trên Certificate Transparency](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Chiếm quyền thụ động: Phát hiện (và mô phỏng) một chiến dịch chiếm quyền tên miền phụ tốn kém](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: Phương pháp liệt kê tên miền phụ độc đáo](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Quy trình khám phá tên miền phụ toàn diện, Phần 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Khám phá toàn diện tên miền phụ bằng brute force với quy trình tự động của Trickest, Phần 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – ảnh chụp màn hình đầu ra favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
