# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Gỡ lỗi kernel Windows với KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt là trình gỡ lỗi Windows x64 dành cho các phòng thí nghiệm dịch ngược có kiểm soát. Giao diện WPF trên máy chủ hoặc `KfConsole.exe` gửi lệnh đến `KfRelay.exe` trong máy ảo Windows có bật ký thử nghiệm. Relay chuyển chúng thành các yêu cầu `DeviceIoControl` gửi đến `KernelFlirt.sys`, thành phần cung cấp các thao tác về bộ nhớ, thanh ghi, điểm dừng, điều khiển thực thi và mô-đun kernel. Trình điều khiển cũng sửa đổi đường dẫn gỡ lỗi kernel bằng một hook inline `KdpStub`/`KdTrap`, vì vậy chỉ sử dụng nó trong máy ảo có thể hủy bỏ.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

Relay là ranh giới gỡ lỗi có đặc quyền, không phải dịch vụ từ xa thông thường. Giữ TCP `31337` trong mạng chỉ dành cho máy chủ được cô lập và tuyệt đối không để lộ trình điều khiển ký thử nghiệm hoặc relay ra mạng không đáng tin cậy.<sup>[[1]](#references)</sup>

Chọn một tác vụ nghiên cứu trình điều khiển trong [chỉ mục nghiên cứu kernel Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Các kỹ thuật khai thác Windows liên quan:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Thiết lập phòng thí nghiệm và điểm dừng đầu tiên

Để biên dịch, cần Windows 10/11 x64, Visual Studio 2022 có C++, WDK 10.0.26100.0 trở lên và .NET 9. Nạp trình điều khiển và relay bên trong máy ảo, sau đó kết nối từ máy chủ. Giao diện có thể mở EXE hoặc SYS từ xa; chế độ xem **Mô-đun Kernel** có thể đặt điểm dừng trong các trình điều khiển đã được nạp.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Dùng `KfLoader.exe unload` khi kết thúc phòng thí nghiệm. Bảng điều khiển hỗ trợ REPL không kết nối, truy cập thiết bị cục bộ trực tiếp và truy cập qua relay; chỉ chế độ relay triển khai quy trình `open` xác định được mô tả bên dưới.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Quy trình tối giản trên bảng điều khiển như sau:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Địa chỉ là các biểu thức. Số trần được hiểu là hệ thập lục phân; biểu thức có thể dùng thanh ghi, phép toán, tham chiếu gián tiếp như `[rsp]` và ký hiệu như `ntdll!NtCreateFile`. Chỉ nên thêm điểm dừng theo ký hiệu sau khi `open` hoặc `attach` đã liệt kê các mô-đun và nạp PDB của chúng.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Chặn tại điểm vào theo cách xác định bằng `EB FE`

Lệnh `open` phía relay tạo tiến trình đích ở trạng thái tạm dừng, lưu các byte đầu tiên tại điểm vào, ghi `EB FE`, tiếp tục luồng vào và thăm dò cho đến khi con trỏ lệnh của nó tới địa chỉ đó. `EB FE` là lệnh nhảy ngắn hai byte quay lại chính nó, nên nó chặn quá trình thực thi mà không phụ thuộc vào việc ngoại lệ gỡ lỗi ở chế độ người dùng có được chuyển đến hay không. Sau đó, relay khôi phục các byte ban đầu và giữ tiến trình đích dừng tại điểm vào.<sup>[[2]](#references)</sup>

Mẫu này cũng hữu ích khi cần quan sát đường dẫn nạp sớm trước khi hoàn tất thiết lập trình gỡ lỗi thông thường.<sup>[[2]](#references)</sup>

1. Tạo tiến trình ở trạng thái tạm dừng và xác định điểm vào thực tế sau khi ánh xạ ảnh.
2. Lưu các byte ban đầu tại điểm vào và thay chúng bằng vòng lặp tự quay lại gồm hai byte.
3. Tiếp tục luồng vào và thăm dò con trỏ lệnh cho đến khi nó tới địa chỉ đã được vá.
4. Tạm dừng tiến trình đích và khôi phục chính xác các byte ban đầu trước khi tiếp tục phân tích.

Kỹ thuật này cố ý can thiệp sâu. Nếu trình gỡ lỗi hoặc relay thoát trước khi khôi phục, tiến trình đích có thể tiếp tục quay vòng. Chế độ cục bộ của KernelFlirt không hỗ trợ vá điểm vào phía relay; hãy khởi chạy tiến trình thủ công rồi dùng `attach <pid>` thay thế.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Chọn cơ chế điểm dừng

KernelFlirt cung cấp một số cơ chế điểm dừng với các tác dụng phụ khác nhau. Các lệnh sau cho phép nhà phân tích chuyển đổi cơ chế khi mã đã đóng gói tự viết lại, trang thực thi ở chế độ chỉ đọc hoặc các byte điểm dừng phần mềm bị kiểm tra tính toàn vẹn.<sup>[[1]](#references)[[2]](#references)</sup>

| Nguyên thủy khai thác | Lệnh | Cơ chế và cách sử dụng |
| --- | --- | --- |
| Phần mềm | `bp <expr>` | Dựa trên MDL `INT3`; có thể cài công cụ vào các trang RX `.text` |
| Phần mềm có điều kiện | `bp <expr> if <condition>` | Đánh giá ở mỗi lần trúng và tiếp tục âm thầm khi điều kiện sai |
| Thực thi bằng phần cứng | `ba e1 <expr>` | Sử dụng một trong các thanh ghi DR0-DR3 mà không thay đổi byte mã |
| Dữ liệu phần cứng | `ba w4 <expr>` / `ba r8 <expr>` | Theo dõi thao tác ghi hoặc đọc/ghi 1, 2, 4 hoặc 8 byte |
| Trang bảo vệ | `bm <expr> [size]` | Sử dụng `PAGE_GUARD` cho điểm ngắt trên một phạm vi bộ nhớ |
| Tạm thời | `g <expr>`, `p` hoặc `o` | Điểm ngắt trợ giúp chạy đến địa chỉ, bước qua và bước ra |

Dùng `bl` để phân biệt các mục phần mềm, phần cứng, bộ nhớ và tạm thời, cùng `bc <address|handle|all>` để xóa chúng. Số khe phần cứng có hạn và được áp dụng thông qua trạng thái thanh ghi gỡ lỗi, trong khi trang bảo vệ bao phủ phạm vi lớn hơn nhưng kích hoạt bởi các truy cập không liên quan trên cùng trang.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Bước lệnh trên x64 gốc và WoW64

Bước đơn trên x64 gốc đặt cờ bẫy của bộ xử lý thông qua `IOCTL_KF_SINGLE_STEP`. Bước qua giải mã lệnh hiện tại và đặt các điểm ngắt tạm thời tại những địa chỉ tiếp theo có thể xảy ra. Bước ra đọc địa chỉ trả về từ đầu ngăn xếp hiện tại. Tại phần mở đầu hàm, giả định về ngăn xếp đó có thể không chính xác, vì vậy hãy ưu tiên một điểm ngắt nội bộ đã biết.<sup>[[2]](#references)</sup>

Hook `KdTrap` không bắt các ngoại lệ 32 bit theo cùng cách. Với mục tiêu WoW64, trình gỡ lỗi giải mã lệnh bằng Iced, ghi `EB FE` tại `EIP` tiếp theo đã tính toán, rồi thăm dò con trỏ lệnh của luồng. Do đó, `g <address>` không khả dụng với WoW64, và lệnh `g` thông thường sẽ chặn console cho đến khi chạm breakpoint. Trước tiên, hãy đặt một breakpoint có thể chạm tới và tránh chạy vô thời hạn, vì `Ctrl+C` sẽ kết thúc console thay vì hủy thao tác thăm dò.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Phân tích bộ nhớ, thanh ghi và có hỗ trợ ký hiệu

Console có thể kết hợp điểm dừng theo ký hiệu với việc kiểm tra bộ nhớ và áp dụng bản vá có kiểm soát. Các lệnh tìm kiếm chấp nhận ký tự đại diện cho byte, ASCII hoặc UTF-16; giới hạn tìm kiếm là 4 MB và tối đa 256 kết quả được báo cáo. Các lệnh cấp phát và bảo vệ tương ứng với những IOCTL cấp phát, giải phóng và bảo vệ của trình điều khiển.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

Việc tải PDB đọc thư mục gỡ lỗi PE của từng mô-đun từ xa, trích xuất mã định danh RSDS, tìm PDB khớp thông qua DbgHelp/SymSrv và xác minh rằng tệp được tải là PDB. Hãy đặt PDB riêng tư cạnh mục tiêu trên máy chuyển tiếp hoặc thêm thư mục chứa chúng vào `_NT_SYMBOL_PATH` trên máy chủ.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Thay đổi trạng thái chống gỡ lỗi được hỗ trợ bởi nhân

Quyền truy cập nhân cho phép trình gỡ lỗi loại bỏ các dấu hiệu mà trình gỡ lỗi chế độ người dùng không thể che giấu một cách đáng tin cậy. Hãy áp dụng từng thay đổi một, xác nhận kiểm tra của mục tiêu và khôi phục hook tương ứng trước khi kết thúc phiên.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` xóa `EPROCESS.DebugPort`.
- `clr_thread_hide` xóa `HideFromDebugger` khỏi các luồng của mục tiêu.
- `ntqsi on` giả mạo lớp `0x23` (`SystemKernelDebuggerInformation`) của `NtQuerySystemInformation`.
- `spoof on` khiến các lần đọc từ chế độ người dùng đối với `KUSER_SHARED_DATA.KdDebuggerEnabled` nhận giá trị false, đồng thời giữ nguyên trạng thái nhân cần thiết cho cơ chế bẫy.
- `stats` kiểm tra bộ đếm hook và trạng thái đã ghi nhận của `KiDebugRoutine`, `KdpStub` và `KdTrap`.

Các thao tác này làm thay đổi trạng thái tiến trình và nhân. Sự cố, hook nội tuyến cũ, độ lệch cấu trúc không chính xác hoặc việc chưa khôi phục xong bản vá có thể làm VM mất ổn định; vì vậy, bắt buộc phải có ảnh chụp nhanh và môi trường kiểm thử ký riêng biệt.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Kho lưu trữ KernelFlirt và tài liệu chính](https://github.com/AkaTorich/KernelFlirt)
- [2] [Tài liệu tham khảo về console KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
