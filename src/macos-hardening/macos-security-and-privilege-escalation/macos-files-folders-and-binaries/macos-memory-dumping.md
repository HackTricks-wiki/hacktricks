# <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS 内存转储

{{#include ../../../banners/hacktricks-training.md}}

对于获取的系统内存映像或小型崩溃转储，请使用[跨平台内存分析索引](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task)。本页将 macOS 采集以及进程/堆检查内容集中在一起。

## <span class="translation-source-anchor" id="memory-artifacts"></span>内存痕迹

### <span class="translation-source-anchor" id="swap-files"></span>交换文件

交换文件（例如 `/private/var/vm/swapfile0`）会在物理内存已满时充当**缓存**。物理内存没有剩余空间时，其中的数据会转移到交换文件，并在需要时重新载入物理内存。可能会有多个交换文件，名称类似 swapfile0、swapfile1 等。

### <span class="translation-source-anchor" id="hibernate-image"></span>休眠映像

位于 `/private/var/vm/sleepimage` 的文件在**休眠模式**下至关重要。**OS X 进入休眠时，内存中的数据会存储在此文件中**。电脑唤醒后，系统会从该文件中恢复内存数据，让用户能够继续之前的工作。

在现代 macOS 系统中，此文件通常经过加密，因此难以恢复。

- 若要检查 sleepimage 是否启用了加密，可以运行命令 `sysctl vm.swapusage`。此命令会显示该文件是否已加密。

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>内存压力日志

macOS 上另一种与内存相关的痕迹是**内存压力日志**。这些日志包含内存使用情况和压力事件的信息，有助于了解系统随着时间推移如何管理内存。旧版系统可能会将相关文件存储在 `/var/log` 下；当前版本还可以通过统一日志和诊断报告查看内存压力信息。

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>使用 osxpmem 转储内存

若要在受支持的旧版 macOS 上转储物理内存，可以使用 [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip)。

**注意**：如今这基本上已是**旧版工作流程**。`osxpmem` 依赖加载内核扩展，而 [Rekall](https://github.com/google/rekall) 项目已归档， 最新版本发布于 **2017** 年，且已发布的二进制文件面向 **Intel Mac**。在当前 macOS 版本中，尤其是在 **Apple Silicon** 设备上，基于内核扩展的整机 RAM 获取通常会受到现代内核扩展限制、SIP 和平台签名要求的阻碍。实际上，在现代系统上，你更可能执行的是**针对特定进程的转储**，而非整个 RAM 的映像转储。

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

如果遇到此错误：`osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)`可以这样修复：

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**其他错误**可能可以通过在“安全性与隐私 --> 通用”中**允许加载内核扩展**来解决，只需点击**允许**即可。

你也可以使用这条**单行命令**来下载应用程序、加载内核扩展并转储内存：

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>使用 LLDB 实时转储进程

对于**较新版本的 macOS**，最实用的方法通常是转储**特定进程**的内存，而不是尝试对全部物理内存进行镜像。

LLDB 可以从正在运行的目标进程保存 Mach-O 核心转储文件：

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

默认情况下，这通常会创建一个**精简核心转储**。若要强制 LLDB 纳入进程的所有映射内存：

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

转储前可用的后续命令：

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

如果目标是恢复以下内容，这通常就足够了：

- 已解密的配置数据块
- 内存中的令牌、Cookie 或凭据
- 仅在静态存储时受到保护的明文机密
- 解包、JIT 或运行时修补后的已解密 Mach-O 页面

如果目标受到**强化运行时**保护，或者 `taskgated` 拒绝附加，通常需要满足以下条件之一：

- 目标携带 **`get-task-allow`**
- 调试器已使用适当的**调试器权限**签名
- 你是**root**，且目标是未启用强化运行时的第三方进程

有关如何获取任务端口及其用途的更多背景信息：

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>附加前的快速检查

在花时间使用 LLDB/Frida 之前，先快速确认目标是否确实**可转储**：

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

在实际操作中，这通常意味着：

- 携带 **`get-task-allow`** 的第三方应用通常可以直接用 LLDB 转储，而生成的转储可能会暴露该应用已访问过的 TCC 保护数据。<sup>[[1]](#references)</sup>
- 没有 `get-task-allow` 的**强化**目标通常会拒绝附加，即使你是 `root` 也一样；除非你能控制相关的调试器权限或策略路径。
- 未启用强化运行时的第三方进程仍然是使用 `lldb`、`vmmap`、Frida 或自定义 `task_for_pid`/`vm_read` 读取工具的最简单目标。

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>寻找可转储的嵌套辅助程序

近期关于经过公证的 macOS 应用的研究不断发现，**`get-task-allow` 出现在嵌套辅助程序中**，而非主 GUI 二进制文件中。如果顶层应用看起来启用了强化运行时，在放弃之前，请枚举其**XPC 服务**、**登录项**、**辅助工具**和捆绑的 CLI：

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

带有 `get-task-allow` 的嵌套可执行文件通常是使用 `lldb` 附加、转储核心文件或通过自定义 `task_for_pid` 客户端读取内存的最简单目标，即使主应用的强化措施更完善也是如此。

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>使用 Frida 或用户态读取工具进行选择性转储

完整核心转储包含太多杂项时，只转储**感兴趣的可读内存范围**通常会更快。一旦能够附加到进程，Frida 就特别有用，因为它非常适合**定向提取**。

示例方法：

1. 枚举可读/可写内存范围
2. 按模块、堆、栈或匿名内存筛选
3. 只转储包含候选字符串、密钥、protobuf、plist/XML 数据块或已解密代码/数据的区域

使用 Frida 转储所有可读匿名内存范围的最简示例：

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

如果要避免生成巨大的核心转储文件，并且只收集以下内容，这种方法就很有用：

- 包含机密信息的应用堆内存块
- 自定义加壳器或加载器创建的匿名内存区域
- 更改内存保护属性后生成的 JIT / 已解包代码页

如果目标进程在转储期间仍在**分配/释放内存**，对于不稳定的内存范围，优先使用 Frida 的 **`readVolatile()`** 原语，而不是`readByteArray()`。它速度较慢，但如果读取过程中某个页面变得不可读，就能避免目标进程崩溃。对于较大的采集任务，也可以使用`send(..., data)`将数据块流式传回，并在控制端压缩；这样通常比在目标进程中创建数千个小文件更简洁。

较早期的用户态工具，例如[`readmem`](https://github.com/gdbinit/readmem)，也仍然存在，但它们主要可用作直接执行`task_for_pid`/`vm_read`式转储的**源码参考**，对于现代 Apple Silicon 工作流程的维护并不完善。

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>使用`.memgraph`创建堆/虚拟内存快照

如果你主要关注**堆对象**、**分配来源**，或者需要将快照移至另一台机器，那么`.memgraph`通常比庞大的 Mach-O 核心转储更实用。`leaks`工具可以从正在运行的进程生成此类文件：<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

然后使用 Apple 标准工具离线分析：

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

之所以要保留带有`-fullContent`选项的采集结果，主要是为了使用`stringdups`，因为最精简的`.memgraph`不会包含描述内存内容的标签。

以下情况尤其适用：

- 你想要的是**更小、便于分享的快照**，而不是完整核心转储
- 已启用`MallocStackLogging`，并且你想要**分配回溯信息**
- 你已经知道一个**感兴趣的堆地址**，并想使用`malloc_history`进一步追查
- 在判断完整转储是否值得承受其杂项噪声之前，你需要快速了解**虚拟内存/堆的分布**

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>差分分析内存图

如果可以控制目标程序的启动方式，请在启动前启用**历史分配日志记录**，这样后续快照就会保留有用的分配/释放回溯信息：

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

然后，在相关操作前后采集快照，并离线进行差异比较：

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

这是一种实用的方法，可用于隔离**身份验证后的对象**、**大型 `CFData` 缓冲区**，或**匿名 VM 区域**；这些内容仅会在解密、解包或检索机密信息后出现。

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Swift 密集型目标：`swift-inspect`

对于将高价值数据保存在**Swift 运行时对象**中的应用，`swift-inspect`可以很好地补充 LLDB 或 Frida。你可以先不转储所有内容，而是从运行中的进程查询特定的 Swift 运行时结构：

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

这有助于识别：

- 缓存有趣数据的大型 Swift 数组
- 可揭示运行时已加载类型的元数据分配
- 在进行更有针对性的转储之前，查看 Swift 并发状态（`Task`、actor、线程之间的关系）

如果你已经能够检查进程，想要进一步进行对象级运行时分析，请参阅[关于内存中对象的专门页面](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md)。

## <span class="translation-source-anchor" id="quick-triage-notes"></span>快速分析要点

- `sysctl vm.swapusage`仍然是快速检查**交换空间用量**以及交换空间是否已**加密**的简便方法。
- `sleepimage`主要仍与**休眠/安全睡眠**场景相关，但现代系统通常会对其进行保护，因此应将其视为**值得检查的取证来源**，而非可靠的获取途径。
- 在较新的 macOS 版本中，除非你能控制启动策略、SIP 状态和 kext 加载，否则**进程级转储**通常比**完整物理内存映像**更可行。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [《允许或不允许 get-task-allow：macOS 安全分析》](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [leaks(1) 手册页](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
