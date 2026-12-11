# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Phân tích PCAP của DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Nếu bạn có một tệp PCAP chứa dữ liệu được **DNSCat đánh cắp** (không dùng mã hóa), bạn có thể khôi phục nội dung đã bị đánh cắp.

Để tìm hiểu riêng về cách thiết lập đường hầm điều khiển và ra lệnh bằng DNSCat2, xem [Đường hầm DNS với DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Phần giải mã bên dưới áp dụng cho lưu lượng đã thu thập, không được mã hóa.

Đối với bản ghi lưu lượng BSidesSF 2017 được tham chiếu bên dưới, bài viết phân tích suy luận rằng mỗi truy vấn đã giải mã bắt đầu bằng 9 byte dữ liệu dành riêng cho dnscat trước nội dung được truyền tải. Vì dnscat2 định nghĩa các loại gói và bố cục tiêu đề khác nhau, hãy xác minh cấu trúc đóng khung tương ứng trước khi áp dụng độ lệch đó cho lưu lượng khác.<sup>[[1]](#references)[[2]](#references)</sup>

```python
from scapy.all import rdpcap, DNSQR, DNSRR
import struct

f = ""
last = ""
for p in rdpcap('ch21.pcap'):
	if p.haslayer(DNSQR) and not p.haslayer(DNSRR):

		qry = p[DNSQR].qname.replace(".jz-n-bs.local.","").strip().split(".")
		qry = ''.join(_.decode('hex') for _ in qry)[9:]
		if last != qry:
			print(qry)
			f += qry
		last = qry

#print(f)
```

Để biết thêm thông tin, xem [bài viết phân tích BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) và [tài liệu giao thức dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Kho lưu trữ [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) cung cấp một trình giải mã Python 3 trích xuất các luồng từ PCAP bằng cách lọc các truy vấn DNS theo miền được chỉ định.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tài liệu giao thức dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Bài viết phân tích pháp chứng PCAP DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
