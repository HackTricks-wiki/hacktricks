# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>通过任务端口在 macOS 上注入线程

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>代码

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. 劫持线程

首先，在任务端口上调用 `task_threads()` 函数，以获取远程任务的线程列表。选择一个线程进行劫持。由于缓解措施会阻止 `thread_create_running()`，因此禁止创建新的远程线程；这种做法有别于传统的代码注入方法。<sup>[[1]](#references)</sup>

要控制该线程，需要调用 `thread_suspend()`，使其暂停执行。<sup>[[1]](#references)</sup>

对远程线程唯一允许的操作是**停止**和**启动**线程，以及**读取**/**修改**其寄存器值。远程函数调用通过将寄存器 `x0` 到 `x7` 设置为**参数**、将 `pc` 配置为目标函数，然后恢复线程执行来发起。为确保线程在函数返回后不会崩溃，必须检测函数返回。<sup>[[1]](#references)</sup>

一种策略是使用 `thread_set_exception_ports()` 为远程线程注册**异常处理程序**，并在函数调用前将 `lr` 寄存器设置为无效地址。这样，函数执行完毕后就会触发异常，并向异常端口发送消息，从而可以检查线程状态并获取返回值。另一种方法借鉴了 Ian Beer 的 *triple_fetch* 漏洞利用：将 `lr` 设置为无限循环，然后持续监视线程寄存器，直到 `pc` 指向该指令。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. 用于通信的 Mach 端口

接下来需要建立 Mach 端口，以便与远程线程通信。这些端口对于在任务之间传递任意发送/接收权限至关重要。<sup>[[1]](#references)</sup>

要实现双向通信，需要创建两个 Mach 接收权限：一个属于本地任务，另一个属于远程任务。随后，将每个端口的发送权限传递给对方任务，以便交换消息。<sup>[[1]](#references)</sup>

先看本地端口：接收权限由本地任务持有。使用 `mach_port_allocate()` 创建该端口。难点在于将该端口的发送权限传递到远程任务中。<sup>[[1]](#references)</sup>

一种策略是利用 `thread_set_special_port()`，将本地端口的发送权限放入远程线程的 `THREAD_KERNEL_PORT`。然后指示远程线程调用 `mach_thread_self()` 来获取该发送权限。<sup>[[1]](#references)</sup>

远程端口的处理过程基本上与此相反。指示远程线程通过 `mach_reply_port()` 创建 Mach 端口（由于返回机制的限制，不适合使用 `mach_port_allocate()`）。端口创建后，在远程线程中调用 `mach_port_insert_right()`，以创建发送权限。随后，使用 `thread_set_special_port()` 将该权限暂存于内核中。回到本地任务，使用 `thread_get_special_port()` 对远程线程进行操作，以获取指向远程任务中新分配的 Mach 端口的发送权限。<sup>[[1]](#references)</sup>

完成这些步骤后，就建立了 Mach 端口，为双向通信奠定了基础。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. 基本内存读写原语

本节重点介绍如何利用执行原语来建立基本的内存读写原语。这些初始步骤对于更好地控制远程进程至关重要，不过此阶段的原语用途不多。很快，它们就会升级为更高级的版本。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>使用 execute 原语读取和写入内存

目标是使用特定函数读取和写入内存。对于**读取内存**：

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

对于**写入内存**：

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

这些函数对应以下汇编代码：

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>识别合适的函数

对常用库进行扫描后，发现了适用于这些操作的候选函数：<sup>[[1]](#references)</sup>

1. **读取内存 — `property_getName()`**（libobjc）：

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **写入内存 — `_xpc_int64_set_value()`**（libxpc）：

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

要在任意地址执行 64 位写入：

```c
_xpc_int64_set_value(address - 0x18, value);
```

建立这些原语后，便为创建共享内存做好了准备，这标志着远程进程控制能力取得了重要进展。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. 共享内存设置

目标是在本地任务和远程任务之间建立共享内存，以简化数据传输，并便于调用带有多个参数的函数。此方法利用了 `libxpc` 及其 `OS_xpc_shmem` 对象类型，该类型基于 Mach 内存条目构建。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>流程概述

1. **内存分配**
   * 使用 `mach_vm_allocate()` 分配用于共享的内存。  
   * 使用 `xpc_shmem_create()` 为已分配的区域创建 `OS_xpc_shmem` 对象。
2. **在远程进程中创建共享内存**
   * 在远程进程中为 `OS_xpc_shmem` 对象分配内存（`remote_malloc`）。  
   * 复制本地模板对象；仍需修正偏移量 `0x18` 处嵌入的 Mach 发送权限。
3. **修正 Mach 内存条目**
   * 使用 `thread_set_special_port()` 插入发送权限，并将 `0x18` 字段覆盖为远程条目的名称。
4. **收尾**
   * 验证远程对象，并通过远程调用映射它：`xpc_shmem_remote()`。

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. 实现完全控制

一旦具备任意代码执行能力和共享内存反向通道，你就实际上完全控制了目标进程：<sup>[[1]](#references)</sup>

* **任意内存读写** — 使用 `memcpy()` 在本地内存区域与共享内存区域之间复制数据。  
* **调用参数超过 8 个的函数** — 按照 arm64 调用约定将额外参数放在栈上。  
* **Mach 端口传递** — 通过已建立的端口在 Mach 消息中传递权限。  
* **文件描述符传递** — 利用 fileport（参见 *triple_fetch*）。

以上功能都封装在 [`threadexec`](https://github.com/bazad/threadexec) 库中，便于重复使用。

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Apple Silicon (arm64e) 的细节

在 Apple Silicon 设备（arm64e）上，**指针认证码 (PAC)** 会保护所有返回地址和许多函数指针。线程劫持技术若*重用现有代码*，则仍然有效，因为 `lr`/`pc` 中的原始值已经带有有效的 PAC 签名。当你尝试跳转到攻击者控制的内存时，问题就出现了：

1. 在目标进程中分配可执行内存（远程调用 `mach_vm_allocate` + `mprotect(PROT_EXEC)`）。
2. 复制你的载荷。
3. 在*远程*进程中对指针签名：

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. 在被劫持线程的状态中设置 `pc = ptr`。

或者，通过串联现有的小工具/函数（传统 ROP）来保持符合 PAC 要求。

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. 使用 EndpointSecurity 进行检测与加固

**EndpointSecurity (ES)** 框架会公开内核事件，帮助防御者观察或阻止线程注入尝试：

* `ES_EVENT_TYPE_AUTH_GET_TASK` – 当进程请求另一个任务的端口时触发（例如 `task_for_pid()`）。
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – 每当在*另一个*任务中创建线程时发出。<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE`（在 macOS 14 Sonoma 中新增）– 表示对现有线程的寄存器进行操作。

用于打印远程线程事件的精简 Swift 客户端：

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

使用 **osquery** ≥ 5.8 查询：

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>强化运行时注意事项

分发应用时**不带** `com.apple.security.get-task-allow`权限，可以防止非 root 攻击者获取应用的任务端口。系统完整性保护 (SIP) 仍会阻止对许多 Apple 二进制文件的访问，但第三方软件必须明确选择退出。

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. 近期公开工具（2023-2025）

| 工具 | 年份 | 备注 |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | 简洁的概念验证程序，演示 Ventura/Sonoma 上支持 PAC 的线程劫持<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | 多个 EDR 厂商使用的 EndpointSecurity 辅助程序，可检测 `REMOTE_THREAD_CREATE` 事件 |

> 阅读这些项目的源代码有助于了解 macOS 13/14 引入的 API 变更，并确保兼容 Intel 和 Apple Silicon。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [使用 task_threads() 绕过平台二进制文件限制 - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine - GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Apple 开发者文档](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
