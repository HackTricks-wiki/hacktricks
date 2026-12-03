# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG - Mach 接口生成器

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

MIG 的创建是为了**简化 Mach IPC**代码的创建过程。它基本上会根据给定的定义，**生成所需代码**，让服务器和客户端能够通信。即使生成的代码并不美观，开发者只需导入这些代码，自己的代码就会比之前简洁得多。<sup>[[1]](#references)</sup>

定义使用接口定义语言（IDL）编写，并采用 `.defs` 扩展名。

这些定义分为 5 个部分：

- **子系统声明**：使用 subsystem 关键字来指定**名称**和**编号**。如果服务器应在内核中运行，也可以将其标记为 **`KernelServer`**。<sup>[[4]](#references)</sup>
- **包含和导入**：MIG 使用 C 预处理器，因此可以使用导入。此外，还可以使用 `uimport` 和 `simport` 来导入用户端或服务器端生成的代码。
- **类型声明**：虽然可以定义数据类型，但通常会导入 `mach_types.defs` 和 `std_types.defs`。自定义类型可以使用以下语法：
  - \[`n/out]tran`：将传入消息转换，或将传出消息转换的函数
  - `c[user/server]type`：映射到另一种 C 类型。
  - `destructor`：释放该类型时调用此函数。
- **操作**：这些是 RPC 方法的定义，共有 5 种类型：
  - `routine`：需要回复
  - `simpleroutine`：不需要回复
  - `procedure`：需要回复
  - `simpleprocedure`：不需要回复
  - `function`：需要回复

### <span class="translation-source-anchor" id="example"></span>示例

创建一个定义文件，在此例中使用一个非常简单的函数：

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

请注意，第一个**参数是要绑定的端口**，而 MIG 会**自动处理回复端口**（除非在客户端代码中调用 `mig_get_reply_port()`）。此外，**操作的 ID**将从指定的子系统 ID 开始**依次递增**（因此，如果某个操作已弃用，就删除它并使用 `skip`，以保留其 ID）。

现在使用 MIG 生成服务器端和客户端代码，使它们能够相互通信并调用 Subtract 函数：

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

当前目录中会创建几个新文件。

> [!TIP]
> 你可以在系统中找到一个更复杂的示例：`mdfind mach_port.defs`\
> 你也可以在文件所在的同一文件夹中使用以下命令编译它：`mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

在文件 **`myipcServer.c`** 和 **`myipcServer.h`** 中，可以找到结构体 **`SERVERPREFmyipc_subsystem`** 的声明和定义。该结构体基本上定义了根据收到的消息 ID 要调用的函数（我们指定的起始编号为 500）：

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

根据前面的结构体，函数 **`myipc_server_routine`** 会获取**消息 ID**并返回要调用的相应函数：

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

本例中，我们只在定义中定义了 1 个函数；但如果定义了更多函数，它们就会位于 **`SERVERPREFmyipc_subsystem`** 数组中，第一个函数会被分配到 ID **500**，第二个函数分配到 ID **501**……

如果函数需要发送**回复**，也会存在函数 `mig_internal kern_return_t __MIG_check__Reply__<name>`。

实际上，可以在 **`myipcServer.h`** 中的结构体 **`subsystem_to_name_map_myipc`** 里看到这种对应关系（其他文件中为 **`subsystem*to_name_map*\***`**）：

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

最后，另一个使服务器正常工作的关键函数是 **`myipc_server`**，它会实际**调用函数**来处理收到的 ID：<sup>[[3]](#references)</sup>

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

查看前面突出显示的代码行，了解如何通过 ID 访问要调用的函数。

以下代码将创建一个简单的**服务器**和**客户端**，客户端可以调用服务器中的 Subtract 函数：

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

NDR_record 由 `libsystem_kernel.dylib` 导出，它是一个结构体，可让 MIG**转换数据，使其与所用系统无关**。MIG 的设计初衷是用于不同系统之间的通信（而不仅仅是同一台机器上的通信）。

这很有意思，因为如果在二进制文件的依赖项中发现 `_NDR_record`（`jtool2 -S <binary> | grep NDR` 或使用 `nm`），就意味着该二进制文件是 MIG 客户端或服务器。

此外，**MIG 服务器**会将分发表放在 `__DATA.__const` 中（在 macOS 内核中为 `__CONST.__constdata`，而在其他 \*OS 内核中为 `__DATA_CONST.__const`）。可以使用 **`jtool2`** 转储此表。

而 **MIG 客户端**会使用 `__NDR_record`，通过 `__mach_msg` 向服务器发送消息。

## <span class="translation-source-anchor" id="binary-analysis"></span>二进制分析

### jtool

如今，许多二进制文件都使用 MIG 来公开 Mach 端口，因此了解如何**识别是否使用了 MIG**，以及 MIG 针对每个消息 ID 执行的**函数**，很有意义。

[**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2) 可以从 Mach-O 二进制文件中解析 MIG 信息，指出消息 ID 并识别要执行的函数：

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

此外，MIG 函数是对实际被调用函数的封装。因此，通过获取反汇编并搜索 `BL`，你或许可以找到实际调用的函数：

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>组装

前面提到，负责**根据收到的消息 ID 调用正确函数**的函数是 `myipc_server`。不过，你通常无法获得二进制文件的符号（没有函数名），因此 **查看它反编译后的样子** 很有意思，因为它总是非常相似（此函数的代码独立于所公开的函数）：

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
这是在另一个 Hopper 免费版中反编译的同一函数：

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

实际上，如果转到函数 **`0x100004000`**，就会找到 **`routine_descriptor`** 结构体数组。结构体的第一个元素是实现该**函数**的**地址**，而**结构体占用 0x28 字节**，因此每隔 0x28 字节（从字节 0 开始）读取 8 个字节，就能得到将被调用的**函数地址**：

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

可以[**使用这个 Hopper 脚本**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py)提取这些数据。

如需了解如何为有状态 MIG 消息序列生成种子并进行模糊测试，请参阅[有状态 Mach IPC 模糊测试](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing)。

### <span class="translation-source-anchor" id="debug"></span>调试

MIG 生成的代码还会调用 `kernel_debug`，以记录操作进入和退出时的信息。可以使用 **`trace`** 或 **`kdv`** 查看这些日志：`kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [bootstrap_cmds — `migcom.tproj`（MIG 编译器本身）](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs`（MIG 子系统定义示例）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h`（Mach 消息头布局）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs`（task 子系统 MIG 定义）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
