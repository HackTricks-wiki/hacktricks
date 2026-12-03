# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS xpc_connection_get_audit_token 攻击

{{#include ../../../../../../banners/hacktricks-training.md}}

**更多信息请查看原帖：** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)。以下是摘要：<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Mach 消息基础信息

如果你不知道 Mach 消息是什么，可以从这个页面开始了解：


{{#ref}}
../../
{{#endref}}

暂时记住以下内容（[摘自此处的定义](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)）：<sup>[[1]](#references)</sup>\
Mach 消息通过 _mach 端口_ 发送。这是一种内置于 Mach 内核中的**单接收方、多发送方通信**通道。**多个进程可以向一个 mach 端口发送消息**，但任何时候**都只有一个进程可以从中读取消息**。与文件描述符和套接字一样，mach 端口由内核分配和管理，进程只能看到一个整数，并可用它告知内核自己要使用哪个 mach 端口。

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC 连接

如果你不知道如何建立 XPC 连接，请查看：


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>漏洞摘要

你需要知道的是，**XPC 的抽象模型是一对一连接**，但它基于一种**可以有多个发送方的技术，因此：**

- Mach 端口只有一个接收方，但有**多个发送方**。
- XPC 连接的审计令牌是**从最近收到的消息复制而来的审计令牌**。
- 获取 XPC 连接的**审计令牌**对许多**安全检查**至关重要。<sup>[[1]](#references)</sup>

尽管上述情况听起来很有希望，但在某些情形下不会造成问题（[摘自此处](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)）：<sup>[[1]](#references)</sup>

- 审计令牌常用于授权检查，以决定是否接受连接。由于这是通过向服务端口发送消息来完成的，**此时尚未建立连接**。向此端口发送的更多消息只会被当作额外的连接请求来处理。因此，**接受连接之前进行的检查不会受到此漏洞影响**（这也意味着，在 `-listener:shouldAcceptNewConnection:` 中使用审计令牌是安全的）。因此，我们要**寻找会验证特定操作的 XPC 连接**。
- XPC 事件处理程序是同步执行的。这意味着，即使使用并发派发队列，也必须先完成一条消息的事件处理程序，才能处理下一条消息。因此，在 **XPC 事件处理程序内部，审计令牌不会被**其他普通（非回复!)消息覆盖。<sup>[[1]](#references)</sup>

这种情况可能有两种不同的利用方式：

1. Variant1:
   - **漏洞利用程序** **连接**到服务 **A** 和服务 **B**
     - 服务 **B** 可以调用服务 A 中的**特权功能**，而用户无法调用
   - 服务 **A** 在连接的 _**事件处理程序**_ 之外调用 **`xpc_connection_get_audit_token`**， 位于 **`dispatch_async`** 中某个连接的 **事件处理程序**。
     - 因此，**另一条**消息可能会**覆盖审计令牌**，因为它是在事件处理程序之外异步分派的。
   - 该漏洞利用将**服务 A 的 SEND 权限传递给服务 B**。
     - 因此，svc **B** 实际上会向服务 **A** **发送** **消息**。
   - **漏洞利用**试图**调用** **特权操作。** 在 RC 中，svc **A** 会在**svc B 覆盖审计令牌**时**检查**此**操作**的授权（使得 漏洞利用可以访问并调用特权操作）。
2. 变体 2：
   - 服务 **B** 可以调用服务 A 中的**特权功能**，而用户无法调用
   - 漏洞利用连接到**服务 A**，服务 A 向漏洞利用**发送**一条**需要回复的消息**，并指定一个**重放** **端口**。
   - 漏洞利用向服务 **B** 发送一条消息，并传递**该回复端口**。
   - 服务 **B 回复**时，会将消息**发送给服务 A**， **与此同时**，**漏洞利用程序**向**服务 A 发送另一条消息**，试图**访问特权功能**，并期待服务 B 的回复恰好在合适的时机覆盖审计令牌（竞态条件）。

## 变体 1：在事件处理程序外调用 xpc_connection_get_audit_token <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- 两个 Mach 服务 **`A`** 和 **`B`**，根据沙盒配置文件和接受连接前的授权检查，我们都可以连接到它们。
- _**A**_ 必须针对某个特定操作进行**授权检查**，而 **`B`** 可以通过该检查（但我们的应用无法通过）。
  - 例如，如果 B 拥有某些**权利**或以**root** 身份运行，它可能就能请求 A 执行特权操作。
- 对于这项授权检查，**`A`** 会异步获取审计令牌，例如通过从 **`dispatch_async`** 调用 `xpc_connection_get_audit_token`。

> [!CAUTION]
> 在这种情况下，攻击者可以触发**竞态条件**，构造一个**漏洞利用**，让它**多次请求 A 执行某项操作**， 同时让**B 向 `A` 发送消息**。当竞态条件**成功**时，**B** 的**审计令牌**会被复制到内存中，**此时** A 正在**处理**我们的**漏洞利用**请求， 从而使其**能够执行只有 B 才能请求的特权操作**。

这种情况曾发生在 **`A`** 为 `smd`、**`B`** 为 `diagnosticd` 时。可以使用 smb 中的函数 [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) 安装新的特权辅助工具（以 **root** 身份运行）。如果有一个**以 root 身份运行的进程联系** **smd**，则不会执行其他检查。

因此，服务 **B** 是 **`diagnosticd`**，因为它以 **root** 身份运行，并且可用于**监视**进程， 因此监视开始后，它将**每秒发送多条消息。**

要实施攻击：

1. 使用标准 XPC 协议与名为 `smd` 的服务建立**连接**。
2. 再与 `diagnosticd` 建立一个辅助**连接**。与常规做法不同，客户端端口的发送权限会替换为与 `smd` 连接关联的**发送权限**副本，而不是创建并发送两个新的 mach 端口。
3. 因此，XPC 消息可以分派给 `diagnosticd`，但来自 `diagnosticd` 的响应会被转发到 `smd`。对于 `smd` 来说，来自用户和 `diagnosticd` 的消息似乎都源自同一个连接。

![描绘漏洞利用过程的图像](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. 下一步是指示 `diagnosticd` 开始监视选定的进程（可能是用户自己的进程）。与此同时，向 `smd` 大量发送常规的 1004 消息。此举的目的是安装一个具有提升权限的工具。
5. 此操作会在 `handle_bless` 函数中触发竞态条件。时机至关重要：`xpc_connection_get_pid` 函数调用必须返回用户进程的 PID（因为特权工具位于用户的应用程序包中）。然而，`xpc_connection_get_audit_token` 函数，特别是 `connection_is_authorized` 子程序中的调用，必须引用属于 `diagnosticd` 的审计令牌。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>变体 2：回复转发

在 XPC（跨进程通信）环境中，尽管事件处理程序不会并发执行，但回复消息的处理方式有其独特之处。具体而言，发送需要回复的消息有两种不同的方法：

1. **`xpc_connection_send_message_with_reply`**：在此方法中，XPC 消息会在指定队列上接收并处理。
2. **`xpc_connection_send_message_with_reply_sync`**：相反，此方法会在当前调度队列上接收并处理 XPC 消息。

这种区别至关重要，因为这使得**回复数据包可能会在 XPC 事件处理程序执行期间被并发解析**。值得注意的是，虽然 `_xpc_connection_set_creds` 确实实现了锁定机制，以防止审计令牌被部分覆盖，但这种保护并未扩展到整个连接对象。因此，这会造成一个漏洞：在数据包解析完成到其事件处理程序执行之间的时间间隔内，审计令牌可能被替换。

要利用此漏洞，需要进行如下设置：

- 两个 mach 服务，分别称为 **`A`** 和 **`B`**，且二者均可建立连接。
- 服务 **`A`** 应包含一项针对特定操作的授权检查，而该操作只有 **`B`** 能够执行（用户的应用程序无法执行）。
- 服务 **`A`** 应发送一条预期会收到回复的消息。
- 用户可以向 **`B`** 发送一条它会作出响应的消息。

利用过程包含以下步骤：

1. 等待服务 **`A`** 发送一条需要回复的消息。
2. 不直接回复 **`A`**，而是劫持回复端口，并用它向服务 **`B`** 发送消息。
3. 随后，发送一条涉及被禁止操作的消息，并期待该消息与对 **`B`** 的回复同时得到处理。<sup>[[1]](#references)</sup>

以下是所述攻击场景的示意图：

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>发现过程中的问题

- **难以定位实例**：无论通过静态分析还是动态分析，查找使用 `xpc_connection_get_audit_token` 的实例都很困难。
- **方法**：使用 Frida 对 `xpc_connection_get_audit_token` 函数进行挂钩，并筛除并非源自事件处理程序的调用。不过，此方法仅适用于被挂钩的进程，而且需要主动使用该功能。
- **分析工具**：使用 IDA/Ghidra 等工具检查可达的 Mach 服务，但这一过程耗时较长，且涉及 dyld 共享缓存的调用使分析更加复杂。
- **脚本编写的局限性**：尝试编写脚本，分析来自 `dispatch_async` 代码块、针对 `xpc_connection_get_audit_token` 的调用时，因代码块解析复杂以及与 dyld 共享缓存的交互而受阻。<sup>[[1]](#references)</sup>

## 修复方案 <a href="#the-fix" id="the-fix"></a>

- **报告的问题**：已向 Apple 提交报告，详细说明在 `smd` 中发现的一般性问题和具体问题。
- **Apple 的响应**：Apple 在 `smd` 中将 `xpc_connection_get_audit_token` 替换为 `xpc_dictionary_get_audit_token`，以解决该问题。<sup>[[1]](#references)[[2]](#references)</sup>
- **修复的性质**：`xpc_dictionary_get_audit_token` 函数被认为是安全的，因为它会直接从与收到的 XPC 消息关联的 Mach 消息中获取审计令牌。不过，它与 `xpc_connection_get_audit_token` 一样，并非公共 API 的一部分。
- **缺乏更全面的修复**：目前仍不清楚 Apple 为何没有实施更全面的修复方案，例如丢弃与连接已保存的审计令牌不一致的消息。某些情况下审计令牌可能发生合法变化（例如使用 `setuid`）或许是原因之一。
- **当前状态**：该问题在 iOS 17 和 macOS 14 中仍然存在，这给试图发现并了解该问题的人带来了挑战。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>在实践中查找易受攻击的代码路径（2024–2025）

审计 XPC 服务是否存在此类漏洞时，应重点关注在消息事件处理程序之外执行的授权操作，或与回复处理并发执行的授权操作。

静态初筛提示：
- 查找从通过 `dispatch_async`/`dispatch_after` 或其他工作队列排入队列、且在消息处理程序之外运行的代码块中可达的 `xpc_connection_get_audit_token` 调用。
- 查找混用每个连接和每条消息的状态的授权辅助函数（例如，通过 `xpc_connection_get_pid` 获取 PID，却通过 `xpc_connection_get_audit_token` 获取审计令牌）。
- 对于 NSXPC 代码，请确认检查是在 `-listener:shouldAcceptNewConnection:` 中执行的；如果是逐条消息进行检查，则确认实现使用的是每条消息对应的审计令牌（例如，在较低层代码中通过消息的字典调用 `xpc_dictionary_get_audit_token`）。

动态初筛提示：
- Hook `xpc_connection_get_audit_token`，并标记用户态调用栈中不包含事件分发路径（例如 `_xpc_connection_mach_event`）的调用。Frida hook 示例：

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- 在 macOS 上，对受保护的 Apple 二进制文件进行插桩可能需要关闭 SIP 或使用开发环境；建议优先测试自己的构建版本或用户态服务。
- 对于回复转发竞态（变体 2），可通过模糊测试 `xpc_connection_send_message_with_reply` 与普通请求之间的时序，监控回复数据包的并发解析，并检查授权期间使用的有效审计令牌是否会受到影响。

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>你可能需要的利用原语

- 多发送方设置（变体 1）：创建到 A 和 B 的连接；复制 A 的客户端端口的发送权，并将其用作 B 的客户端端口，使 B 的回复发送到 A。

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- 劫持回复（变体 2）：从 A 的待处理请求（回复端口）中截获一次性发送权，然后使用该回复端口向 B 发送精心构造的消息，使 B 的回复在你的特权请求正在解析时到达 A。

这需要对 XPC 引导程序和消息格式进行底层 Mach 消息构造；请参阅本节中的 Mach/XPC 入门页面，了解确切的数据包布局和标志。

## <span class="translation-source-anchor" id="useful-tooling"></span>实用工具

- XPC 嗅探/动态检查：gxpc（开源 XPC 嗅探器）可帮助枚举连接并观察流量，以验证多发送方设置和时序。示例：`gxpc -p <PID> --whitelist <service-name>`。
- 针对 libxpc 的经典 dyld 插桩：对 `xpc_connection_send_message*` 和 `xpc_connection_get_audit_token` 进行插桩，以便在黑盒测试期间记录调用位置和调用栈。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [第 7 区——别同时开口!通过审计令牌欺骗提升 macOS 权限](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – 关于 macOS Ventura 13.4 的安全性内容（CVE‑2023‑32405）](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

