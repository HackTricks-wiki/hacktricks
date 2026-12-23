# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Phân tích PCAP của DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Nếu bạn có một tệp PCAP chứa dữ liệu được **DNSCat đánh cắp** (không dùng mã hóa), bạn có thể khôi phục nội dung đã bị đánh cắp.

Để tìm hiểu riêng về cách thiết lập đường hầm điều khiển và ra lệnh bằng DNSCat2, xem [Đường hầm DNS với DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Phần giải mã bên dưới áp dụng cho lưu lượng đã thu thập, không được mã hóa.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Giải mã các truy vấn client không mã hóa

[Bài viết BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) đã khôi phục một tệp PNG bằng cách giải mã các nhãn truy vấn, bỏ qua siêu dữ liệu giao thức và loại bỏ các lần truyền lại. Phép so sánh tải trọng liền kề của bài viết là một cách tắt chỉ phù hợp với bản ghi này, không phải phương pháp lắp ráp lại luồng tổng quát.<sup>[[2]](#references)</sup>

Đối với gói **`MSG` không mã hóa (`message_type = 0x01`)**, 9 byte được giải mã đầu tiên là `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) và `ack` (2); tất cả các trường nhiều byte đều dùng thứ tự byte mạng. Chỉ các byte sau tiêu đề này mới là dữ liệu luồng. Không áp dụng bố cục này cho `SYN`, `FIN` hoặc phần thân đã mã hóa.<sup>[[1]](#references)[[4]](#references)</sup>

Trước tiên, cô lập lưu lượng của một client bằng [quy trình lọc của Wireshark](wireshark-tricks.md#filters), sau đó đặt đường dẫn bản ghi và tên miền tunnel bên dưới. Ví dụ Python 3 xuất ra **bảng kê các khối dữ liệu** phân tách bằng tab, giữ tải trọng nhị phân ở dạng hex và chọn truy vấn bằng `DNS.qr == 0` thay vì suy đoán hướng truyền từ việc không có bản ghi trả lời.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: kiểm tra các khối MSG không mã hóa mà không loại bỏ các lần truyền lại</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

Ví dụ này giả định các thông điệp DNS hoàn chỉnh và dạng truy vấn `<encoded-data>.<domain>`. Thay vào đó, truy vấn ở chế độ trực tiếp có thể dùng `dnscat.<encoded-data>`. Việc chỉ trích xuất truy vấn không khôi phục được dữ liệu từ máy chủ đến client trong các câu trả lời DNS; cách đóng khung dữ liệu phụ thuộc vào loại bản ghi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Lắp ráp lại trước khi trích xuất dữ liệu

Các tải trọng giống hệt nhau có thể hợp lệ tại những độ lệch luồng khác nhau, vì vậy khử trùng lặp chỉ dựa trên nội dung có thể làm hỏng tệp được khôi phục.<sup>[[6]](#references)</sup> Hãy dùng các trường phiên và số thứ tự của giao thức:<sup>[[1]](#references)[[8]](#references)</sup>

- Tách riêng từng cặp endpoint/tên miền, vòng đời phiên và hướng truyền. Dùng quá trình trao đổi `SYN` để xác định số thứ tự ban đầu và các tùy chọn phiên.
- Đặt các byte tải trọng tại độ lệch số thứ tự tương ứng. Tăng số thứ tự dự kiến thêm độ dài tải trọng theo modulo 65536. Xử lý hiện tượng quay vòng thay vì sắp xếp số học tất cả các giá trị 16 bit, và đánh dấu các khoảng bị thiếu thay vì nối qua chỗ khuyết.
- So sánh các vùng byte chồng lấp để nhận diện các lần truyền lại. Giữ nguyên nội dung trùng lặp tại các độ lệch khác nhau. `packet_id` ngẫu nhiên dùng để tránh bộ nhớ đệm DNS, không dùng để sắp xếp luồng hoặc khử trùng lặp.
- Dùng `ack` ở hướng ngược lại để kiểm tra những byte nào đã được xác nhận. Phân biệt các khoảng trống trong bản ghi với những byte đã được xác nhận là đã truyền đến nơi.

Khi `SYN` của client có `OPT_COMMAND` (`0x20`), dữ liệu luồng đã lắp ráp lại chứa các gói lệnh: độ dài 4 byte theo thứ tự big-endian (không bao gồm trường độ dài), `packed_id` 2 byte, `command_id` 2 byte, rồi đến các trường riêng của lệnh. Một lệnh có thể trải qua nhiều gói `MSG`. Phản hồi `COMMAND_DOWNLOAD` (`0x0003`) chứa các byte tệp sau tiêu đề lệnh này, vì vậy hãy phân tích độ dài lệnh sau khi lắp ráp lại luồng thay vì loại bỏ thêm một tiêu đề cố định khỏi từng gói DNS.<sup>[[7]](#references)</sup>

Đối với luồng console thô hoặc các hiện vật nhúng khác, chỉ áp dụng [trích xuất tệp](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) sau khi tái dựng luồng. Mẫu BSidesSF có chữ ký PNG sau siêu dữ liệu ứng dụng bổ sung, chứ không nằm ngay sau mọi tiêu đề DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Bộ giải mã hướng văn bản

Kho lưu trữ [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) cung cấp một công cụ hỗ trợ Python 3 để trích xuất văn bản có thể đọc được từ tên truy vấn DNS cho một tên miền được chỉ định. Nó bỏ qua các khối không giải mã được theo UTF-8, lọc các ký tự không in được và loại bỏ các mục trùng lặp theo nội dung văn bản, vì vậy **đây không phải là bộ giải mã luồng có thể bảo toàn dữ liệu nhị phân hoặc nhận biết chuỗi**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tài liệu giao thức dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Bài viết phân tích pháp chứng PCAP DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Bộ phân tích và tuần tự hóa gói dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Tài liệu tham khảo về lớp DNS của Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [Hướng dẫn giải CTF DNSCap tại BSidesSF](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Giao thức lệnh dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Xử lý phiên dnscat2 và hiện tượng quay vòng số thứ tự](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
