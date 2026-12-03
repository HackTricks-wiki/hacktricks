# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Phản chiếu NTLM cục bộ qua cổng SMB tùy ý

{{#include ../../banners/hacktricks-training.md}}

Các bản dựng Windows gần đây đã bổ sung **hỗ trợ cổng TCP thay thế cho máy khách SMB**. Tính năng này có thể bị lợi dụng để biến **xác thực NTLM cục bộ** thành **leo thang đặc quyền cục bộ lên SYSTEM** khi kẻ tấn công có thể:<sup>[[1]](#references)</sup>

1. Mở kết nối SMB đến trình lắng nghe do kẻ tấn công kiểm soát trên **cổng không phải 445**
2. Giữ kết nối TCP đó hoạt động
3. Ép **máy khách cục bộ có đặc quyền** truy cập vào **cùng đường dẫn chia sẻ SMB**
4. Chuyển tiếp **xác thực NTLM cục bộ** thu được trở lại dịch vụ SMB thực của máy

Đây là nguyên lý nền tảng của **CVE-2026-24294**, được vá vào **tháng 3 năm 2026**.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Vì sao cách này có hiệu quả

Thủ thuật phản chiếu CMTI / SPN tuần tự hóa cũ hơn được trình bày tại đây:

{{#ref}}
../ntlm/README.md
{{#endref}}

Biến thể mới này **không** cần tên máy chủ được sắp xếp theo định dạng marshalled. Thay vào đó, nó lợi dụng hai hành vi của máy khách SMB:<sup>[[1]](#references)</sup>

- **Hỗ trợ cổng thay thế** trên **Windows 11 24H2** và **Windows Server 2025**, cho phép người dùng sử dụng qua `net use \\host\share /tcpport:<port>`
- **Tái sử dụng / ghép kênh kết nối SMB**, cho phép nhiều phiên đã xác thực dùng chung một kết nối TCP

Điều đó có nghĩa là người dùng có ít đặc quyền trước tiên có thể tạo kết nối TCP từ máy khách SMB đến máy chủ SMB của kẻ tấn công trên một cổng cao, sau đó ép một dịch vụ có đặc quyền truy cập vào **chính xác cùng đường dẫn UNC**. Nếu Windows quyết định tái sử dụng kết nối TCP hiện có, trao đổi NTLM có đặc quyền sẽ được gửi qua phương tiện truyền tải do kẻ tấn công kiểm soát và có thể được chuyển tiếp đến máy chủ SMB cục bộ.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Điều kiện tiên quyết

- Mục tiêu hỗ trợ cổng SMB thay thế:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** trở lên
  - **Windows Server 2025** trở lên
- Kẻ tấn công có thể chạy máy chủ SMB cục bộ hoặc từ xa trên một cổng cao tùy chọn
- Kẻ tấn công có thể ép một dịch vụ có đặc quyền truy cập vào đường dẫn UNC
- Xác thực có đặc quyền phải là **xác thực NTLM cục bộ**
- Mục tiêu phải có thể bị chuyển tiếp:<sup>[[1]](#references)</sup>
  - Synacktiv báo cáo rằng thủ thuật này hoạt động theo mặc định trên **Windows Server 2025**
  - Chuỗi tấn công của họ **không** hoạt động trên **Windows 11 24H2** vì tính năng ký SMB gửi đi được áp dụng theo mặc định trên phiên bản này

## <span class="translation-source-anchor" id="userland-and-internals"></span>Phần userland và nội bộ

Từ dòng lệnh, tính năng này có vẻ đơn giản:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Về mặt lập trình, máy khách sử dụng `WNetAddConnection4W` với dữ liệu `lpUseOptions` chưa được tài liệu hóa. Tùy chọn liên quan là `TraP` (tham số truyền tải), cuối cùng được chuyển tới máy khách SMB trong nhân thông qua một FSCTL và được `mrxsmb` phân tích.<sup>[[1]](#references)[[3]](#references)</sup>

Các lưu ý thực tế quan trọng:<sup>[[1]](#references)</sup>

- **Cú pháp UNC vẫn không có trường cổng**
- **`net use` áp dụng theo phiên đăng nhập**
- Thủ thuật vượt qua vẫn hoạt động vì **kết nối TCP và phiên SMB là hai đối tượng riêng biệt**
- Bắt buộc phải dùng lại **cùng một đường dẫn chia sẻ** nếu khai thác phụ thuộc vào việc máy khách SMB tái sử dụng kết nối TCP đã tạo trước đó

## <span class="translation-source-anchor" id="exploitation-flow"></span>Quy trình khai thác

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Tạo phương tiện truyền tải SMB do kẻ tấn công kiểm soát

Chạy máy chủ SMB trên một cổng cao và khiến Windows kết nối tới máy chủ đó:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Máy chủ có thể chấp nhận bất kỳ cặp thông tin xác thực nào do bạn kiểm soát, chẳng hạn `user:user`. Mục tiêu của bước này chưa phải là nâng cao đặc quyền, mà chỉ là khiến máy khách SMB của Windows mở và duy trì một kết nối TCP có thể tái sử dụng tới trình nghe của bạn.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Buộc một dịch vụ có đặc quyền truy cập cùng đường dẫn UNC

Dùng một phương thức cưỡng ép như **PetitPotam** nhắm vào đường dẫn `\\192.168.56.3\share` **tương tự** . Nếu máy khách bị cưỡng ép có đặc quyền và tên đích là tên cục bộ (`localhost` hoặc IP/tên máy chủ cục bộ), Windows sẽ thực hiện **xác thực NTLM cục bộ**.

Vì kết nối TCP được tái sử dụng, quá trình trao đổi NTLM có đặc quyền đó sẽ được gửi tới dịch vụ SMB của kẻ tấn công thay vì trực tiếp tới máy chủ SMB cục bộ thực sự.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Chuyển tiếp xác thực có đặc quyền trở lại SMB cục bộ

Dịch vụ SMB do kẻ tấn công kiểm soát chuyển tiếp quá trình trao đổi NTLM có đặc quyền tới `ntlmrelayx.py`, công cụ này chuyển tiếp nó tới trình nghe SMB thực sự của máy và nhận được một phiên dưới danh nghĩa `NT AUTHORITY\SYSTEM`.<sup>[[1]](#references)</sup>

Các công cụ thường dùng trong bài viết công khai:<sup>[[1]](#references)</sup>

- Dùng `smbserver.py` trên một cổng tùy chỉnh để nhận thông tin xác thực có đặc quyền qua kết nối TCP được tái sử dụng
- Dùng `ntlmrelayx.py` để chuyển tiếp NTLM đã thu thập được tới SMB cục bộ
- Dùng `PetitPotam.exe` hoặc một phương thức cưỡng ép khác để buộc tiến hành xác thực có đặc quyền

## <span class="translation-source-anchor" id="operator-notes"></span>Lưu ý dành cho người vận hành

- Đây là kỹ thuật **nâng cao đặc quyền cục bộ** , không phải thủ thuật chuyển tiếp từ xa dùng chung<sup>[[1]](#references)</sup>
- Dịch vụ SMB do kẻ tấn công kiểm soát phải xử lý xác thực có đặc quyền trên **chính kết nối TCP** đã được dùng ban đầu để gắn kết thư mục chia sẻ<sup>[[1]](#references)</sup>
- Nếu quyền truy cập bị ép buộc nhắm đến một **đường dẫn chia sẻ khác**, Windows có thể thiết lập một kết nối khác và chuỗi tấn công bị đứt<sup>[[1]](#references)</sup>
- Yêu cầu ký SMB có thể làm thất bại cuộc chuyển tiếp, ngay cả khi bước dùng cổng tùy ý hoạt động<sup>[[1]](#references)</sup>
- Nếu bạn chỉ có thông tin xác thực Kerberos hoặc không thể buộc NTLM cục bộ, biến thể cụ thể này là chưa đủ<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Phát hiện và tăng cường bảo mật

- Cài bản vá **CVE-2026-24294** từ **Ngày thứ Ba phát hành bản vá tháng 3 năm 2026**<sup>[[4]](#references)</sup>
- Theo dõi việc dùng `net use` hoặc `New-SmbMapping` với **các cổng SMB không mặc định**<sup>[[1]](#references)</sup>
- Cảnh báo khi có lưu lượng SMB đi ra bất thường từ máy trạm hoặc máy chủ đến **các cổng TCP cao**<sup>[[1]](#references)</sup>
- Rà soát các cơ hội ép buộc xác thực, chẳng hạn như các cơ chế kích hoạt kiểu **EFSRPC / PetitPotam** <sup>[[1]](#references)</sup>
- Bật tính năng ký SMB khi có thể; Synacktiv đặc biệt lưu ý rằng tính năng này đã chặn cuộc chuyển tiếp của họ trên Windows 11 24H2<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Synacktiv - Vượt qua các biện pháp giảm thiểu phản chiếu xác thực Windows để tạo shell SYSTEM - Phần 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Cấu hình các cổng SMB thay thế cho Windows Server 2025](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Tìm hiểu Microsoft - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
