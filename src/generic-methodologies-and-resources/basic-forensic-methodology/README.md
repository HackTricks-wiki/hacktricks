# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Phương pháp pháp chứng cơ bản

{{#include ../../banners/hacktricks-training.md}}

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

## <span class="translation-source-anchor" id="threat-hunting"></span>Truy tìm mối đe dọa


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

{{#include ../../banners/hacktricks-training.md}}
