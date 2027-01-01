# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Phương pháp pháp chứng cơ bản

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Chọn theo loại chứng cứ

Sử dụng mục **Điều tra số** trong điều hướng sách hoặc chọn điểm bắt đầu phù hợp với chứng cứ bạn đã có. Các mục bên dưới cũng liên kết đến hiện vật dành riêng cho từng nền tảng và phân tích phần mềm độc hại.

| Chứng cứ hoặc tác vụ | Bắt đầu tại đây |
| --- | --- |
| Thiết bị hoặc ảnh đĩa cần thu thập | [Thu thập và xác minh ảnh](image-acquisition-and-mount.md#acquisition) |
| Ảnh cần gắn để kiểm tra | [Gắn ảnh và xử lý hệ thống tệp không đáng tin cậy](image-acquisition-and-mount.md#mount) |
| Thu thập bộ nhớ hệ thống đang chạy | [Các điểm bắt đầu thu thập bộ nhớ theo nền tảng](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Ảnh bộ nhớ | [Phân tích bản kết xuất bộ nhớ và Volatility](memory-dump-analysis/README.md#volatility) |
| Bản kết xuất sự cố nhỏ | [Kiểm tra báo cáo sự cố Minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Bản ghi lưu lượng mạng | [Kiểm tra PCAP và trích xuất thông tin](pcap-inspection/README.md#extract-information) |
| Nhật ký Zeek | [Phân tích nhật ký kết nối và DNS của Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Bằng chứng về hệ thống tệp, ứng dụng hoặc sổ đăng ký Windows | [Danh mục hiện vật Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Nhật ký sự kiện Windows (EVTX) | [Vị trí nhật ký, trình xem và phân tích sự kiện](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Nhật ký và lịch sử hệ thống/xác thực Linux | [Tệp nhật ký Linux và dấu vết lịch sử](linux-log-analysis.md#system-and-authentication-log-files) |
| Nhật ký systemd hoặc bản ghi kiểm tra của Linux | [Bảo toàn nhật ký, kiểm tra ngoại tuyến và lọc](linux-log-analysis.md#systemd-journal-triage-journalctl); [truy nguyên bằng auditd và tìm kiếm theo khóa](linux-log-analysis.md#audit-framework-triage-auditd) |
| Thay đổi tệp hoặc sai lệch so với đường cơ sở | [Giám sát tính toàn vẹn tệp (FIM) và so sánh với đường cơ sở](file-integrity-monitoring.md#baseline) |
| Ứng dụng hoặc hiện vật định dạng tệp được khôi phục | [Kiểm tra theo phần mềm và loại tệp](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Tạo và gắn kết ảnh đĩa


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Phân tích phần mềm độc hại

Điều này **không nhất thiết phải là bước đầu tiên cần thực hiện sau khi bạn có ảnh**. Tuy nhiên, bạn có thể sử dụng độc lập các kỹ thuật phân tích phần mềm độc hại này nếu có một tệp, ảnh hệ thống tệp, ảnh bộ nhớ, pcap... vì vậy, hãy **ghi nhớ những thao tác này**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Kiểm tra ảnh

nếu được cung cấp **ảnh pháp chứng** của một thiết bị, bạn có thể bắt đầu **phân tích các phân vùng và hệ thống tệp** được sử dụng cũng như **khôi phục** các **tệp đáng chú ý** tiềm năng (kể cả những tệp đã bị xóa). Tìm hiểu cách thực hiện tại:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Tùy thuộc vào hệ điều hành được sử dụng và thậm chí cả nền tảng, cần tìm kiếm các hiện vật đáng chú ý khác nhau:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Để tìm hiểu về thiết bị Android bị khóa, các phương thức thu thập dữ liệu và tạo ảnh bộ nhớ, hãy xem [pháp chứng Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Kiểm tra chuyên sâu các loại tệp và phần mềm cụ thể

Nếu bạn có một **tệp** **đáng ngờ**, thì **tùy thuộc vào loại tệp và phần mềm** đã tạo ra nó, một số **mẹo** có thể hữu ích.\
Đọc trang sau để tìm hiểu một số mẹo hữu ích:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Đối với hình ảnh, âm thanh, tài liệu hoặc tệp khôi phục khác có thể chứa dữ liệu ẩn, hãy sử dụng [quy trình phân loại steganography](../../stego/workflow/README.md#quick-triage-checklist) trước khi trích xuất theo định dạng cụ thể.

Tôi muốn đặc biệt nhắc đến trang:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Kiểm tra bản kết xuất bộ nhớ


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Kiểm tra Pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Kỹ thuật chống pháp chứng**

Hãy ghi nhớ khả năng các kỹ thuật chống pháp chứng được sử dụng:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Giám sát tính toàn vẹn tệp và đường cơ sở


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

{{#include ../../banners/hacktricks-training.md}}
