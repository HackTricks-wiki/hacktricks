# <span class="translation-source-anchor" id="pcap-inspection"></span>Kiểm tra Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** và **PCAPNG** là hai định dạng bắt gói riêng biệt; **PCAPNG là định dạng kế nhiệm PCAP linh hoạt, có thể mở rộng**, nhưng mức độ hỗ trợ khác nhau tùy công cụ. Nếu một công cụ không thể đọc PCAPNG, hãy chuyển đổi sang PCAP bằng Wireshark hoặc một công cụ tương thích khác.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Các công cụ trực tuyến cho tệp pcap

- Nếu phần đầu của tệp pcap bị **hỏng** thì bạn nên thử **sửa** bằng: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Trích xuất **thông tin** và tìm kiếm **phần mềm độc hại** bên trong tệp pcap trên [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Tìm kiếm **hoạt động độc hại** bằng [**www.virustotal.com**](https://www.virustotal.com) và [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Phân tích toàn diện tệp pcap ngay trên trình duyệt bằng** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Phân tích pcap/PCAPNG đầy đủ ngay trên trình duyệt bằng cách phân tích cục bộ** trong [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Trích xuất thông tin

Các công cụ sau đây hữu ích để trích xuất số liệu thống kê, tệp, v.v.

### Wireshark

> [!TIP]
> **Nếu bạn định phân tích PCAP, về cơ bản bạn phải biết cách sử dụng Wireshark**

Bạn có thể tìm thấy một số mẹo sử dụng Wireshark tại:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Phân tích pcap trên trình duyệt.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Bộ khung Xplico

[**Xplico**](https://github.com/xplico/xplico) là một công cụ pháp chứng mạng trên hệ điều hành kiểu Unix, có thể giải mã tệp PCAP và trích xuất email qua POP/IMAP/SMTP, nội dung HTTP, cuộc gọi SIP VoIP, dữ liệu FTP và dữ liệu TFTP.<sup>[[6]](#references)</sup>

**Cài đặt**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Chạy**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Truy cập _**127.0.0.1:9876**_ bằng thông tin đăng nhập _**xplico:xplico**_

Sau đó tạo **trường hợp mới**, tạo **phiên mới** bên trong trường hợp đó và **tải lên tệp pcap** .

### NetworkMiner

Tương tự Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) phân tích lưu lượng PCAP để trích xuất các thành phần như tệp, hình ảnh, email và mật khẩu, đồng thời tổng hợp thông tin về máy chủ; phiên bản miễn phí chủ yếu dành cho Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Bạn có thể tải [**NetWitness Investigator từ đây**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Hoạt động trên Windows)**.\
Nhà cung cấp mô tả phần mềm miễn phí này là công cụ phân tích phiên mạng tương tác để phân loại hoạt động độc hại và hiện cung cấp quyền truy cập thông qua biểu mẫu liên hệ.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Các mô-đun được BruteShark ghi nhận có thể phân tích thông tin xác thực từ HTTP, FTP, Telnet, IMAP và SMTP; xuất các hàm băm xác thực Kerberos, NTLM, CRAM-MD5 và HTTP-Digest để dùng với Hashcat; lập bản đồ các nút mạng và người dùng; trích xuất truy vấn DNS; dựng lại các phiên TCP/UDP; và trích xuất tệp.<sup>[[9]](#references)</sup>

### Capinfos

Theo mặc định, `capinfos` của Wireshark in báo cáo dài về một tệp capture.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` tìm kiếm trong tải trọng gói tin bằng biểu thức chính quy và chấp nhận bộ lọc BPF; `-I` đọc tệp capture tương thích với pcap.<sup>[[11]](#references)</sup> Ví dụ kết hợp các tính năng đó để tìm một yêu cầu HTTP trong lưu lượng đã chọn.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Trích xuất dữ liệu

Có thể hữu ích khi dùng các kỹ thuật trích xuất dữ liệu phổ biến để lấy tệp và thông tin từ pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Bắt thông tin đăng nhập

Bạn có thể dùng [PCredz](https://github.com/lgandx/PCredz) để phân tích thông tin xác thực từ tệp PCAP đã lưu hoặc từ giao diện trực tiếp.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Kiểm tra khai thác/lưu lượng độc hại

### Suricata

**Cài đặt và thiết lập**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Kiểm tra pcap**

Tùy chọn `-r` của Suricata phát lại PCAP ở chế độ ngoại tuyến; trong ví dụ này, `-k none` tắt kiểm tra tổng kiểm, `-v` tăng mức ghi nhật ký và `-l` chọn thư mục nhật ký.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Để thiết lập giao diện trực tiếp, cấu hình IPS nội tuyến và cú pháp chữ ký, hãy xem [Cài đặt Suricata và quy tắc](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Quy trình PCAP ngoại tuyến ở trên vẫn được giữ tại đây.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) xử lý các luồng HTTP từ tệp PCAP, tùy chọn giải nén luồng gzip, quét các tệp đã trích xuất bằng YARA, ghi `report.txt` và có thể lưu các tệp khớp vào một thư mục.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Phân tích phần mềm độc hại

Hãy kiểm tra xem bạn có tìm thấy dấu hiệu nhận dạng nào của phần mềm độc hại đã biết không:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Đối với nhật ký có cấu trúc thay vì PCAP, hãy dùng [Zeek và RITA để phân tích kết nối](../network-log-analysis.md#connection-durations-counts-and-beacons) và [phân tích nhật ký DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Các mẹo phân tích pcap khác

Để xem bản ghi có chứa **hoạt động đánh cắp dữ liệu qua DNSCat không mã hóa**, hãy xem [Giải mã truy vấn DNSCat và khôi phục luồng dữ liệu](dnscat-exfiltration.md). Việc thiết lập đường hầm DNSCat là một tác vụ riêng.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Hướng dẫn sử dụng Wireshark: Mở tệp bản ghi](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - dịch vụ sửa chữa pcap / pcapng trực tuyến](https://f00l.de/hacking/pcapfix.php)
- [3] [Tổng quan về VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Phân tích lai](https://www.hybrid-analysis.com/)
- [5] [Trình phân tích PCAP A-Packets](https://apackets.com/)
- [6] [Xplico - Giới thiệu](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Phần mềm miễn phí NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Kho lưu trữ BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Tài liệu hướng dẫn `capinfos` của Wireshark](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Tài liệu nggrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Kho lưu trữ PCredz](https://github.com/lgandx/PCredz)
- [13] [Tùy chọn dòng lệnh Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Kho lưu trữ YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Tài liệu Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Thông báo về API tải lên PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
