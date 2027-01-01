# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Phân tích bản dump bộ nhớ

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Chọn theo bằng chứng hoặc tác vụ

Chọn hướng phân tích cho bằng chứng bạn đã có, hoặc truy cập các liên kết thu thập dữ liệu dành riêng cho từng nền tảng. Điều kiện tiên quyết và hạn chế trong quá trình thu thập được nêu trong từng quy trình.

| Chứng cứ hoặc tác vụ | Bắt đầu tại đây |
| --- | --- |
| Ảnh bộ nhớ hệ thống đã thu thập | [Tổng quan về Volatility](#volatility) và [Ký hiệu và hồ sơ hệ điều hành](volatility-cheatsheet.md#os-profiles) |
| Bản kết xuất sự cố nhỏ | [Kiểm tra báo cáo sự cố Minidump](#mini-dump-crash-report) |
| Thu thập bộ nhớ từ hệ thống Linux đang chạy | [Thu thập bằng LiME, tiêu đề kernel tương ứng và định dạng đầu ra](../linux-forensics.md#memory-dump) |
| Thu thập bộ nhớ vật lý của Android | [Thu thập bằng LiME và các yêu cầu tiên quyết về thiết bị/kernel](../android-forensics.md#memory) |
| Thu thập bộ nhớ vật lý từ máy Mac Intel đời cũ được hỗ trợ | [Quy trình osxpmem và các hạn chế trên macOS hiện đại](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Ghi lại core của tiến trình macOS | [Xuất dữ liệu tiến trình bằng LLDB và các yêu cầu tiên quyết để gắn vào tiến trình](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Ghi lại hoặc kiểm tra ảnh chụp nhanh heap/VM của macOS | [Thu thập `.memgraph`, kiểm tra ngoại tuyến và phân loại ưu tiên khác biệt](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility là một framework mã nguồn mở để phân tích bản dump bộ nhớ**. Công cụ Python này phân tích các bản dump từ nguồn bên ngoài hoặc máy ảo VMware, xác định những dữ liệu như tiến trình và mật khẩu dựa trên hồ sơ hệ điều hành của bản dump. Công cụ có thể mở rộng bằng plugin, nhờ đó rất linh hoạt trong các cuộc điều tra pháp chứng.<sup>[[1]](#references)[[2]](#references)</sup>

[**Tìm bảng hướng dẫn nhanh tại đây**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Báo cáo sự cố mini dump

Khi tệp dump có kích thước nhỏ (chỉ vài KB, có thể vài MB), đó có thể là báo cáo sự cố mini dump chứ không phải bản dump bộ nhớ đầy đủ.<sup>[[3]](#references)</sup>

![Volatility - Báo cáo sự cố mini dump: Một tệp dump nhỏ được xác định là báo cáo sự cố Mini DuMP](<../../../images/image (532).png>)

Nếu đã cài Visual Studio, bạn có thể mở tệp này để xem thông tin cơ bản như tên tiến trình, kiến trúc, chi tiết ngoại lệ và các mô-đun đã tải:<sup>[[4]](#references)</sup>

![Volatility - Báo cáo sự cố mini dump: Nếu đã cài Visual Studio, bạn có thể mở tệp này để xem một số thông tin cơ bản như tên tiến trình, kiến trúc, thông tin ngoại lệ và...](<../../../images/image (263).png>)

Bạn cũng có thể kiểm tra ngoại lệ và xem mã hợp ngữ của mô-đun.<sup>[[4]](#references)</sup>

![Bảng Tác vụ minidump của Visual Studio với các tùy chọn gỡ lỗi gốc và đặt đường dẫn ký hiệu](<../../../images/image (142).png>)

![Mã hợp ngữ của các lệnh từ ngoại lệ minidump trong Visual Studio](<../../../images/image (610).png>)

Dù vậy, Visual Studio không phải là công cụ tốt nhất để phân tích chuyên sâu tệp dump.

Bạn nên **mở** tệp bằng **IDA** hoặc **Radare** để kiểm tra **chuyên sâu**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Bằng chứng PCAP liên quan

Hãy bắt đầu **tìm kiếm** **phần mềm độc hại** bên trong tệp pcap. Sử dụng các **công cụ** được đề cập trong [**Phân tích phần mềm độc hại**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Khung Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Cách sử dụng Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Tệp Minidump](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Sử dụng tệp dump trong trình gỡ lỗi Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
