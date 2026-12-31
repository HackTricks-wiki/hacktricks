# <span class="translation-source-anchor" id="network-information"></span>Thông tin mạng

{{#include ../../banners/hacktricks-training.md}}

Các dịch vụ đang lắng nghe cục bộ, socket Unix và phần mềm kết nối mạng có thể để lộ những đường dẫn mà quét từ bên ngoài không phát hiện được. Hãy bắt đầu với các dịch vụ đang lắng nghe trên máy chủ và tiến trình sở hữu từng điểm cuối.

- [Phân tích sự cố thu thập lưu lượng, tường lửa và lưu lượng đi ra](traffic-capture-and-firewall-egress.md) đề cập đến việc thu thập gói tin, lọc, proxy và kiểm tra kết nối.
- [Tường lửa Iptables và IDS/IPS Suricata](iptables-and-suricata.md) đề cập đến các ví dụ về quy tắc, tính bền vững, chữ ký và kiểm tra trực tiếp.
- [Phân tích sự cố mạng cục bộ và socket](local-network-and-socket-triage.md) đề cập đến các dịch vụ loopback, socket Unix và mạng container.
- [Chèn lệnh qua socket](socket-command-injection.md) đề cập đến các lệnh được chấp nhận thông qua socket cục bộ bị lộ.
- Với các điểm xâm nhập vào thiết bị Cisco SD-WAN Manager, xem [leo thang đặc quyền cục bộ trong vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); CLI ConfD, API REST và các đường dẫn nhập do root sở hữu của thiết bị này khác với hoạt động phân loại sự cố socket nói chung.

Ngoài ra, hãy lập bản đồ các [dịch vụ được kích hoạt bằng socket](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): một daemon không hoạt động vẫn có thể truy cập được thông qua trình nghe do systemd giữ.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [systemd.socket — Cấu hình đơn vị socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
