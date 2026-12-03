# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Tiêm tiến trình Windows thông qua tên luồng và các luồng đang chờ

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) chuyển byte vào một tiến trình đang chạy mà không cần `WriteProcessMemory`; Waiting Thread Hijacking (WTH) chạy chúng trên một luồng có sẵn mà không cần `SetThreadContext` hoặc tạo luồng từ xa.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Đây là các **cơ chế nguyên thủy để tiêm mã vào tiến trình, không phải lỗ hổng leo thang đặc quyền**: tiến trình tiêm mã vẫn cần quyền truy cập vào tiến trình và luồng đích. Các API mô tả luồng yêu cầu Windows 10 phiên bản 1607 trở lên.<sup>[[1]](#references)[[3]](#references)</sup> Xem [Lách phần mềm diệt vi-rút (AV)](av-bypass.md) để biết các cách tiêm mã và né tránh khác.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: sao chép tải trọng ở phía đích

`NtSetInformationThread(ThreadNameInformation)` sao chép một `UNICODE_STRING` được cung cấp vào vùng lưu trữ tên luồng. Sau đó, gọi `GetThreadDescription` **bên trong tiến trình đích** sẽ tạo một bản sao trên heap ở chế độ người dùng của tên đó. Cách này tách việc truyền tải trọng khỏi lần sao chép bộ nhớ cuối cùng: tiến trình tiêm mã có thể đọc **con trỏ** heap được trả về, trong khi một APC chạy `RtlMoveMemory` bên trong tiến trình đích sao chép các byte đến vị trí đích của chúng.<sup>[[1]](#references)</sup> Kỹ thuật ban đầu cũng hỗ trợ APC người dùng đặc biệt; còn bản triển khai WhisperHijack dùng `NtQueueApcThread` thông thường trên một luồng đang chờ.<sup>[[1]](#references)[[3]](#references)</sup>

Với mỗi khối có kích thước tối đa `0xFFFE` byte, PoC thực hiện theo thứ tự sau. Một sự kiện tự đặt lại được nhân bản chỉ báo hoàn tất sau khi tiến trình đích đã điền vào ô nhớ tạm; tiến trình tiêm mã chờ tín hiệu đó rồi mới đọc con trỏ. Sự kiện xác nhận APC con trỏ heap, chứ không phải APC sao chép tiếp theo. PoC đánh thức cùng luồng đó sau khi xếp hàng lệnh sao chép và dựa vào thứ tự APC thay vì tín hiệu hoàn tất thứ hai.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

Địa chỉ vùng nhớ tạm phải có thể ghi trong tiến trình đích và được tiến trình tiêm mã biết mà không cần ghi vào đó trước. PoC ban đầu dùng `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack cũng cung cấp tùy chọn `PEB.PostProcessInitRoutine` và mặc định dùng `TEB.TlsSlots[63]` (được xác định bằng `NtQueryInformationThread(ThreadBasicInformation)`). Không đảm bảo ô TLS **chưa được sử dụng** trong mọi tiến trình đích; ghi đè một ô đang hoạt động có thể làm hỏng luồng đó. Chỉ bật một tùy chọn trong `Main.c`. Các bước kiểm tra lúc biên dịch sẽ từ chối khi thiếu hoặc chọn xung đột giữa PEB/TEB.<sup>[[4]](#references)</sup>

Một lệnh gọi `RtlInitUnicodeString` thông thường sẽ dừng tại ký tự null rộng nằm bên trong chuỗi. Để truyền dữ liệu nhị phân, hãy khởi tạo độ dài `UNICODE_STRING` bằng một bộ đệm đệm không-null có cùng kích thước, thay các byte `Buffer` bằng khối dữ liệu thực, rồi truyền nó cho `NtSetInformationThread`. Cách truyền dựa trên độ dài này khác với việc truyền trực tiếp mã shellcode cho `SetThreadDescription` dưới dạng chuỗi kết thúc bằng ký tự null.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: trở về sau khi chờ hàng đợi

Liệt kê các luồng bằng `NtQuerySystemInformation(SystemProcessInformation)`, rồi tìm `ThreadState == Waiting` cùng với `WaitReason == WrQueue`. Một luồng bị chặn trong trình bao syscall như `NtWaitForWorkViaWorkerFactory` có địa chỉ trả về của caller được lưu tại `[Rsp]`. Thay ô trên ngăn xếp đó sẽ chuyển hướng lệnh `ret` của trình bao đến một stub mà không thay đổi `Rip` thông qua `SetThreadContext`. Stub phải lưu cờ và thanh ghi, **gọi** một payload có thể trả về, khôi phục trạng thái, rồi nhảy qua địa chỉ trả về ban đầu đã lưu.<sup>[[2]](#references)[[3]](#references)</sup>

Trong PoC x64, stub có một ô lưu địa chỉ trả về dài 8 byte tại `+0x00`, các lệnh tại `+0x08` và payload tại `+0x45`. Ô trên ngăn xếp nhận `allocation_base + 0x08`, không phải địa chỉ ô dữ liệu. Chỉ riêng `WrQueue` thì **không phải bằng chứng** cho thấy luồng đang chờ worker factory: nghiên cứu ban đầu cũng xác định `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` là một đường chờ hàng đợi. Hãy kiểm tra ngăn xếp chờ/gọi thực tế và xác nhận `[Rsp]` là ô trả về dự kiến trước khi dựa vào bố cục này.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Kết hợp TNC và WTH mà không ghi xuyên tiến trình

WhisperHijack minh họa quy trình kết hợp trên một tiến trình x64 gốc hiện có. Writer chọn một tiến trình/luồng ứng viên, trong khi tiến trình con Flipper kế thừa các handle cần thiết cho bước bàn giao cuối cùng. Handle tiến trình yêu cầu `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **không phải** `PROCESS_VM_WRITE`; tuy vậy, PoC hiện tại mở luồng với `THREAD_ALL_ACCESS`. Các kiểm tra quyền truy cập và biện pháp giảm thiểu của tiến trình vẫn được áp dụng.<sup>[[3]](#references)[[4]](#references)</sup>

PoC kết hợp sử dụng trình tự sau; các APC sao chép bộ nhớ thực thi trong tiến trình đích thay vì thông qua một handle có quyền ghi từ xa.<sup>[[4]](#references)</sup>

1. Dành sẵn các khối trống căn chỉnh 64 KB trong tiến trình đích, rồi commit các trang 4 KB của chúng thành `PAGE_READWRITE`. PoC dò các địa chỉ ứng viên cố định bằng `NtQueryVirtualMemory`; đây là lựa chọn triển khai, không phải yêu cầu của TNC hay WTH.
2. Lắp ráp `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, trong đó con trỏ cuối cùng là `allocation_base + 0x08`. Chuyển bộ đệm này bằng vòng lặp chia khối TNC.
3. Trong Flipper, lấy `Rsp` của luồng đang chờ bằng `NtGetContextThread(CONTEXT_CONTROL)`. Xếp hàng một APC `RtlMoveMemory` chạy bên trong tiến trình đích để sao chép giá trị 8 byte ban đầu tại `[Rsp]` vào ô dữ liệu của stub.
4. Đổi vùng đã chuẩn bị thành vùng thực thi bằng `NtProtectVirtualMemory`. PoC này chọn `PAGE_EXECUTE_READWRITE` vì payload đa hình của nó tự giải mã; bản thân WTH không yêu cầu payload tự sửa đổi.
5. Xếp hàng một APC `RtlMoveMemory` khác chạy bên trong tiến trình đích để sao chép **con trỏ đuôi đã được chuẩn bị sẵn** vào `[Rsp]`, rồi gọi `NtAlertThread`. Thứ tự FIFO của APC lưu địa chỉ trả về ban đầu trước khi thay thế nó; khi trình bao trả về, luồng đi vào stub và tiếp tục tại caller ban đầu sau khi payload trả về.

Việc không có `NtWriteVirtualMemory` **không** có nghĩa là không có thao tác ghi vào tiến trình đích: `GetThreadDescription` và `RtlMoveMemory` thực hiện các thao tác này bên trong tiến trình đích.<sup>[[1]](#references)[[3]](#references)</sup> Việc chuyển APC thông thường của user cũng phụ thuộc vào việc luồng được chọn xử lý hàng đợi APC của nó; ảnh chụp trạng thái `WrQueue` và một lệnh alert không đảm bảo nói chung rằng việc thực thi sẽ diễn ra ngay lập tức.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Ví dụ này tránh tạo luồng từ xa, tạm dừng và thay thế trực tiếp ngữ cảnh, nhưng vẫn có thể bị phát hiện thông qua các APC và bước chuyển đổi quyền bảo vệ bộ nhớ.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Nghiên cứu Check Point – Gọi tên luồng](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Nghiên cứu Check Point – Chiếm quyền luồng đang chờ](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – PoC WhisperHijack và README](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – Triển khai WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
