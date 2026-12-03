# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG - Trình tạo giao diện Mach

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

MIG được tạo ra để **đơn giản hóa quá trình tạo mã Mach IPC** . Về cơ bản, nó **tạo mã cần thiết** để máy chủ và máy khách giao tiếp theo một định nghĩa nhất định. Dù mã được tạo ra có xấu đến đâu, nhà phát triển chỉ cần nhập mã đó vào, và mã của họ sẽ đơn giản hơn nhiều so với trước.<sup>[[1]](#references)</sup>

Định nghĩa được chỉ định bằng Ngôn ngữ Định nghĩa Giao diện (IDL) với phần mở rộng `.defs`.

Các định nghĩa này có 5 phần:

- **Khai báo subsystem**: Từ khóa subsystem được dùng để chỉ định **tên** và **id**. Bạn cũng có thể đánh dấu nó là **`KernelServer`** nếu máy chủ cần chạy trong kernel.<sup>[[4]](#references)</sup>
- **Chỉ thị include và import**: MIG sử dụng bộ tiền xử lý C nên có thể dùng các chỉ thị import. Ngoài ra, có thể dùng `uimport` và `simport` cho mã được tạo cho phía người dùng hoặc máy chủ.
- **Khai báo kiểu**: Có thể định nghĩa các kiểu dữ liệu, mặc dù thông thường sẽ import `mach_types.defs` và `std_types.defs`. Có thể dùng một số cú pháp sau cho các kiểu tùy chỉnh:
  - \[`n/out]tran`: Hàm cần chuyển đổi từ một thông điệp đến hoặc sang một thông điệp đi
  - `c[user/server]type`: Ánh xạ sang một kiểu C khác.
  - `destructor`: Gọi hàm này khi kiểu dữ liệu được giải phóng.
- **Các thao tác**: Đây là các định nghĩa của những phương thức RPC. Có 5 loại khác nhau:
  - `routine`: Chờ phản hồi
  - `simpleroutine`: Không chờ phản hồi
  - `procedure`: Chờ phản hồi
  - `simpleprocedure`: Không chờ phản hồi
  - `function`: Chờ phản hồi

### <span class="translation-source-anchor" id="example"></span>Ví dụ

Tạo một tệp định nghĩa; trong trường hợp này, tệp có một hàm rất đơn giản:

```cpp:myipc.defs
subsystem myipc 500; // Arbitrary name and id

userprefix USERPREF;        // Prefix for created functions in the client
serverprefix SERVERPREF;    // Prefix for created functions in the server

#include <mach/mach_types.defs>
#include <mach/std_types.defs>

simpleroutine Subtract(
    server_port :  mach_port_t;
    n1          :  uint32_t;
    n2          :  uint32_t);
```

Lưu ý rằng **đối số đầu tiên là cổng cần liên kết** và MIG sẽ **tự động xử lý cổng phản hồi** (trừ khi gọi `mig_get_reply_port()` trong mã máy khách). Ngoài ra, **ID của các thao tác** sẽ được gán **tuần tự** , bắt đầu từ ID subsystem đã chỉ định (vì vậy nếu một thao tác bị loại bỏ, thao tác đó sẽ bị xóa và dùng `skip` để tiếp tục sử dụng ID của nó).

Bây giờ hãy dùng MIG để tạo mã máy chủ và máy khách có thể giao tiếp với nhau để gọi hàm Subtract:

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

Một số tệp mới sẽ được tạo trong thư mục hiện tại.

> [!TIP]
> Bạn có thể tìm thấy một ví dụ phức tạp hơn trên hệ thống của mình bằng lệnh: `mdfind mach_port.defs`\
> Và bạn có thể biên dịch ví dụ đó từ cùng thư mục với tệp bằng lệnh: `mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

Trong các tệp **`myipcServer.c`** và **`myipcServer.h`** , bạn có thể tìm thấy khai báo và định nghĩa của cấu trúc **`SERVERPREFmyipc_subsystem`**, về cơ bản cấu trúc này xác định hàm cần gọi dựa trên ID thông điệp nhận được (chúng ta đã chỉ định số bắt đầu là 500):

{{#tabs}}
{{#tab name="myipcServer.c"}}

```c
/* Description of this subsystem, for use in direct RPC */
const struct SERVERPREFmyipc_subsystem SERVERPREFmyipc_subsystem = {
	myipc_server_routine,
	500, // start ID
	501, // end ID
	(mach_msg_size_t)sizeof(union __ReplyUnion__SERVERPREFmyipc_subsystem),
	(vm_address_t)0,
	{
          { (mig_impl_routine_t) 0,
          // Function to call
          (mig_stub_routine_t) _XSubtract, 3, 0, (routine_arg_descriptor_t)0, (mach_msg_size_t)sizeof(__Reply__Subtract_t)},
	}
};
```

{{#endtab}}

{{#tab name="myipcServer.h"}}

```c
/* Description of this subsystem, for use in direct RPC */
extern const struct SERVERPREFmyipc_subsystem {
	mig_server_routine_t	server;	/* Server routine */
	mach_msg_id_t	start;	/* Min routine number */
	mach_msg_id_t	end;	/* Max routine number + 1 */
	unsigned int	maxsize;	/* Max msg size */
	vm_address_t	reserved;	/* Reserved */
	struct routine_descriptor	/* Array of routine descriptors */
		routine[1];
} SERVERPREFmyipc_subsystem;
```

{{#endtab}}
{{#endtabs}}

Dựa trên cấu trúc trước đó, hàm **`myipc_server_routine`** sẽ nhận **ID thông điệp** và trả về hàm thích hợp cần gọi:

```c
mig_external mig_routine_t myipc_server_routine
	(mach_msg_header_t *InHeadP)
{
	int msgh_id;

	msgh_id = InHeadP->msgh_id - 500;

	if ((msgh_id > 0) || (msgh_id < 0))
		return 0;

	return SERVERPREFmyipc_subsystem.routine[msgh_id].stub_routine;
}
```

Trong ví dụ này, chúng ta chỉ định nghĩa 1 hàm trong các định nghĩa. Nếu định nghĩa thêm các hàm khác, chúng sẽ nằm trong mảng **`SERVERPREFmyipc_subsystem`** ; hàm đầu tiên sẽ được gán ID **500**, hàm thứ hai được gán ID **501**...

Nếu hàm được cho là sẽ gửi một **phản hồi** , thì hàm `mig_internal kern_return_t __MIG_check__Reply__<name>` cũng sẽ tồn tại.

Trên thực tế, có thể nhận biết mối liên hệ này trong cấu trúc **`subsystem_to_name_map_myipc`** trong **`myipcServer.h`** (**`subsystem*to_name_map*\***`** trong các tệp khác):

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

Cuối cùng, một hàm quan trọng khác để máy chủ hoạt động là **`myipc_server`**, hàm này sẽ thực sự **gọi hàm** tương ứng với ID nhận được:<sup>[[3]](#references)</sup>

<pre class="language-c"><code class="lang-c">mig_external boolean_t myipc_server
	(mach_msg_header_t *InHeadP, mach_msg_header_t *OutHeadP)
{
	/*
	 * typedef struct {
	 * 	mach_msg_header_t Head;
	 * 	NDR_record_t NDR;
	 * 	kern_return_t RetCode;
	 * } mig_reply_error_t;
	 */

	mig_routine_t routine;

	OutHeadP->msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REPLY(InHeadP->msgh_bits), 0);
	OutHeadP->msgh_remote_port = InHeadP->msgh_reply_port;
	/* Minimal size: routine() will update it if different */
	OutHeadP->msgh_size = (mach_msg_size_t)sizeof(mig_reply_error_t);
	OutHeadP->msgh_local_port = MACH_PORT_NULL;
	OutHeadP->msgh_id = InHeadP->msgh_id + 100;
	OutHeadP->msgh_reserved = 0;

	if ((InHeadP->msgh_id > 500) || (InHeadP->msgh_id < 500) ||
<strong>	    ((routine = SERVERPREFmyipc_subsystem.routine[InHeadP->msgh_id - 500].stub_routine) == 0)) {
</strong>		((mig_reply_error_t *)OutHeadP)->NDR = NDR_record;
		((mig_reply_error_t *)OutHeadP)->RetCode = MIG_BAD_ID;
		return FALSE;
	}
<strong>	(*routine) (InHeadP, OutHeadP);
</strong>	return TRUE;
}
</code></pre>

Hãy kiểm tra các dòng đã tô sáng trước đó, nơi truy cập hàm cần gọi theo ID.

Sau đây là mã tạo một **máy chủ** và **máy khách** đơn giản, trong đó máy khách có thể gọi các hàm Subtract từ máy chủ:

{{#tabs}}
{{#tab name="myipc_server.c"}}

```c
// gcc myipc_server.c myipcServer.c -o myipc_server

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcServer.h"

kern_return_t SERVERPREFSubtract(mach_port_t server_port, uint32_t n1, uint32_t n2)
{
    printf("Received: %d - %d = %d\n", n1, n2, n1 - n2);
    return KERN_SUCCESS;
}

int main() {

    mach_port_t port;
    kern_return_t kr;

    // Register the mach service
    kr = bootstrap_check_in(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_check_in() failed with code 0x%x\n", kr);
        return 1;
    }

    // myipc_server is the function that handles incoming messages (check previous exlpanation)
    mach_msg_server(myipc_server, sizeof(union __RequestUnion__SERVERPREFmyipc_subsystem), port, MACH_MSG_TIMEOUT_NONE);
}
```

{{#endtab}}

{{#tab name="myipc_client.c"}}

```c
// gcc myipc_client.c myipcUser.c -o myipc_client

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcUser.h"

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Port right name %d\n", port);
    USERPREFSubtract(port, 40, 2);
}
```

{{#endtab}}
{{#endtabs}}

### <span class="translation-source-anchor" id="the-ndr_record"></span>NDR_record

NDR_record được `libsystem_kernel.dylib` xuất ra; đây là một cấu trúc cho phép MIG **chuyển đổi dữ liệu để dữ liệu không phụ thuộc vào hệ thống** đang sử dụng, vì MIG được thiết kế để hoạt động giữa các hệ thống khác nhau (chứ không chỉ trên cùng một máy).

Điều này đáng chú ý vì nếu tìm thấy `_NDR_record` trong một tệp nhị phân dưới dạng một phần phụ thuộc (`jtool2 -S <binary> | grep NDR` hoặc bằng `nm`), thì điều đó có nghĩa là tệp nhị phân đó là máy khách hoặc máy chủ MIG.

Ngoài ra, **máy chủ MIG** có bảng điều phối trong `__DATA.__const` (hoặc trong `__CONST.__constdata` ở nhân macOS và `__DATA_CONST.__const` ở các nhân hệ điều hành khác\*). Có thể kết xuất bảng này bằng **`jtool2`**.

Còn **máy khách MIG** sẽ dùng `__NDR_record` để gửi thông điệp đến máy chủ bằng `__mach_msg`.

## <span class="translation-source-anchor" id="binary-analysis"></span>Phân tích tệp nhị phân

### jtool

Vì hiện nay nhiều tệp nhị phân dùng MIG để cung cấp các cổng mach, nên cần biết cách **xác định MIG đã được sử dụng** và **các hàm mà MIG thực thi** theo từng ID thông điệp.

[**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2) có thể phân tích thông tin MIG từ tệp nhị phân Mach-O, cho biết ID thông điệp và xác định hàm cần thực thi:

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

Ngoài ra, các hàm MIG là những hàm bao quanh hàm thực tế được gọi. Vì vậy, bằng cách lấy mã dịch ngược và tìm `BL`, bạn có thể xác định hàm thực tế được gọi:

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>Tập hợp

Trước đó đã đề cập rằng hàm chịu trách nhiệm **gọi đúng hàm tùy theo ID thông điệp nhận được** là `myipc_server`. Tuy nhiên, thông thường bạn sẽ không có các ký hiệu của tệp nhị phân (không có tên hàm), vì vậy sẽ hữu ích nếu **xem mã sau khi dịch ngược trông như thế nào** , vì mã này luôn rất giống nhau (mã của hàm này độc lập với các hàm được cung cấp):

{{#tabs}}
{{#tab name="myipc_server decompiled 1"}}

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    if (*(int32_t *)(var_10 + 0x14) <= 0x1f4 && *(int32_t *)(var_10 + 0x14) >= 0x1f4) {
            rax = *(int32_t *)(var_10 + 0x14);
            // Call to sign_extend_64 that can help to identifyf this function
            // This stores in rax the pointer to the call that needs to be called
            // Check the used of the address 0x100004040 (functions addresses array)
            // 0x1f4 = 500 (the starting ID)
<strong>            rax = *(sign_extend_64(rax - 0x1f4) * 0x28 + 0x100004040);
</strong>            var_20 = rax;
            // If - else, the if returns false, while the else call the correct function and returns true
<strong>            if (rax == 0x0) {
</strong>                    *(var_18 + 0x18) = **_NDR_record;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
                    var_4 = 0x0;
            }
            else {
                    // Calculated address that calls the proper function with 2 arguments
<strong>                    (var_20)(var_10, var_18);
</strong>                    var_4 = 0x1;
            }
    }
    else {
            *(var_18 + 0x18) = **_NDR_record;
            *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
            var_4 = 0x0;
    }
    rax = var_4;
    return rax;
}
</code></pre>

{{#endtab}}

{{#tab name="myipc_server decompiled 2"}}
Đây là cùng một hàm được dịch ngược trong một phiên bản Hopper miễn phí khác:

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    r31 = r31 - 0x40;
    saved_fp = r29;
    stack[-8] = r30;
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f | 0x0;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    r8 = *(int32_t *)(var_10 + 0x14);
    r8 = r8 - 0x1f4;
    if (r8 > 0x0) {
            if (CPU_FLAGS & G) {
                    r8 = 0x1;
            }
    }
    if ((r8 & 0x1) == 0x0) {
            r8 = *(int32_t *)(var_10 + 0x14);
            r8 = r8 - 0x1f4;
            if (r8 < 0x0) {
                    if (CPU_FLAGS & L) {
                            r8 = 0x1;
                    }
            }
            if ((r8 & 0x1) == 0x0) {
                    r8 = *(int32_t *)(var_10 + 0x14);
                    // 0x1f4 = 500 (the starting ID)
<strong>                    r8 = r8 - 0x1f4;
</strong>                    asm { smaddl     x8, w8, w9, x10 };
                    r8 = *(r8 + 0x8);
                    var_20 = r8;
                    r8 = r8 - 0x0;
                    if (r8 != 0x0) {
                            if (CPU_FLAGS & NE) {
                                    r8 = 0x1;
                            }
                    }
                    // Same if else as in the previous version
                    // Check the used of the address 0x100004040 (functions addresses array)
<strong>                    if ((r8 & 0x1) == 0x0) {
</strong><strong>                            *(var_18 + 0x18) = **0x100004000;
</strong>                            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                            var_4 = 0x0;
                    }
                    else {
                            // Call to the calculated address where the function should be
<strong>                            (var_20)(var_10, var_18);
</strong>                            var_4 = 0x1;
                    }
            }
            else {
                    *(var_18 + 0x18) = **0x100004000;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                    var_4 = 0x0;
            }
    }
    else {
            *(var_18 + 0x18) = **0x100004000;
            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
            var_4 = 0x0;
    }
    r0 = var_4;
    return r0;
}

</code></pre>

{{#endtab}}
{{#endtabs}}

Thực ra, nếu truy cập hàm **`0x100004000`** , bạn sẽ tìm thấy mảng các cấu trúc **`routine_descriptor`** . Phần tử đầu tiên của cấu trúc là **địa chỉ** nơi **hàm** được triển khai, và **cấu trúc chiếm 0x28 byte**, vì vậy cứ mỗi 0x28 byte (bắt đầu từ byte 0), bạn có thể lấy 8 byte, đó sẽ là **địa chỉ của hàm** được gọi:

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

Có thể trích xuất dữ liệu này [**bằng tập lệnh Hopper này**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py).

Để biết quy trình tạo hạt giống và fuzz các chuỗi thông điệp MIG có trạng thái, hãy xem [Fuzz Mach IPC có trạng thái](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing).

### <span class="translation-source-anchor" id="debug"></span>Gỡ lỗi

Mã do MIG tạo ra cũng gọi `kernel_debug` để tạo nhật ký về các thao tác khi bắt đầu và kết thúc. Có thể kiểm tra chúng bằng **`trace`** hoặc **`kdv`**: `kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [bootstrap_cmds — `migcom.tproj` (bản thân trình biên dịch MIG)](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs` (ví dụ về định nghĩa phân hệ MIG)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h` (bố cục tiêu đề thông điệp Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs` (định nghĩa MIG của phân hệ task)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
