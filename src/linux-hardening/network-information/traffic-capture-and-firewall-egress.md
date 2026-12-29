# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Phân tích lưu lượng, tường lửa và lưu lượng đi ra

{{#include ../../banners/hacktricks-training.md}}

Sau khi xác định [các cổng lắng nghe cục bộ và socket Unix](local-network-and-socket-triage.md), hãy kiểm tra những giao diện nào truyền lưu lượng của chúng và quy tắc tường lửa hoặc proxy nào ảnh hưởng đến khả năng truy cập. Một dịch vụ chỉ lắng nghe trên loopback vẫn có thể truyền các tiêu đề HTTP nhạy cảm dù không thể truy cập từ máy chủ khác.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Kiểm tra quyền bắt gói và chọn giao diện

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` có thể được cấp quyền bắt gói ngay cả khi người dùng hiện tại không có quyền sudo. Kiểm tra các quyền thực tế của tệp thực thi và quyền nhóm. Chỉ bắt trên giao diện, trong khoảng thời gian và với bộ lọc tối thiểu cần thiết; dữ liệu bắt được có thể chứa thông tin xác thực hoặc dữ liệu cá nhân.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` tái dựng các luồng TCP dạng văn bản thuần; `tshark` có thể lọc và trích xuất trường từ dữ liệu bắt gói. Đối với lưu lượng TLS, muốn giải mã cần có khóa của điểm cuối hoặc một ứng dụng khách được hỗ trợ đã cấu hình `SSLKEYLOGFILE` trước khi kết nối. [Trang phân tích mạng cục bộ](local-network-and-socket-triage.md#tls-key-logging) trình bày quy trình đó. Đừng coi dữ liệu bắt được đã mã hóa là văn bản thuần có thể đọc được.

Các hiện vật sự cố được lưu trữ có thể làm thay đổi nhận định đó. [Ảnh kết xuất lõi Linux là ảnh chụp bộ nhớ của tiến trình](https://man7.org/linux/man-pages/man5/core.5.html), có thể lưu giữ khóa phiên; nếu ảnh kết xuất có thể đọc được và dữ liệu bắt gói đến từ cùng một tiến trình và phiên, nhà phân tích có thể giải mã lưu lượng đó. Trước tiên, hãy kiểm kê đường dẫn và quyền của các hiện vật, sau đó xác minh riêng danh tính tiến trình, thời điểm bắt gói, giao thức và định dạng khóa. Lưu lượng đã giải mã hoặc kho lưu trữ được khôi phục là manh mối về việc lộ dữ liệu, chứ không phải bằng chứng cho thấy tài khoản khác đã truy cập: mọi phần vật liệu khóa SSH còn thiếu vẫn cần được tái dựng, đối chiếu với khóa công khai tương ứng và được chính sách SSH của tài khoản đó chấp nhận. Tránh đưa nội dung ảnh kết xuất lõi hoặc dữ liệu tải trọng bắt được vào đầu ra liệt kê rộng rãi.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Xác định các lớp tường lửa

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` và `iptables` có thể được cung cấp thông qua các lớp bao bọc của bản phân phối như UFW hoặc firewalld. Đọc các quy tắc đang hoạt động và cấu hình được lưu của lớp bao bọc; quy tắc hiển thị ở một dạng biểu diễn có thể đã được tạo bởi công cụ khác. Trước khi quy kết việc một dịch vụ bị chặn cho một quy tắc cụ thể, hãy kiểm tra giao diện, chiều lưu lượng, nguồn, đích, giao thức, cổng và trạng thái kết nối. Xem [rà soát quy tắc nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) để biết ví dụ cụ thể.

Để tham khảo quy tắc, xem [các chuỗi, bộ lọc và tính duy trì của iptables](iptables-and-suricata.md#iptables). Để biết cách cài đặt IDS/IPS, cấu hình chế độ inline và chữ ký, xem [thiết lập và quy tắc Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Kiểm tra lưu lượng đi ra và cách proxy hoạt động

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Hãy phân biệt lỗi DNS với lỗi TCP, TLS hoặc proxy. Kiểm tra đích và giao thức cụ thể liên quan đến đánh giá; có thể truy cập bằng ICMP không có nghĩa là TCP hoặc UDP được cho phép. Nếu đã cấu hình proxy, hãy so sánh yêu cầu được gửi qua proxy theo dự kiến với yêu cầu tới cùng đích nhưng áp dụng các quy tắc `no_proxy` tương ứng. Chuyển tiếp cổng cục bộ cũng có thể khiến một dịch vụ loopback khả dụng ở nơi khác, vì vậy hãy rà soát các cổng lắng nghe đang hoạt động và đường hầm SSH khi thông tin từ tường lửa không khớp với mức độ lộ diện quan sát được.
{{#include ../../banners/hacktricks-training.md}}
