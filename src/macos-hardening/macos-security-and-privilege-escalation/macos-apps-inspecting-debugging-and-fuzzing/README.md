# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS 应用——检查、调试与模糊测试

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>静态分析

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool、objdump 和 nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm（旧版 jtool2）

你可以[**从这里下载 disarm**](https://newosxbook.com/tools/disarm.html)。

> [!TIP]
> 请注意，**`disarm`** 也可以处理压缩的 IM4P 文件（例如 `kernelcache`），并且只提取所需部分，甚至可以在不提取的情况下分析所需部分。

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### Codesign / ldid

> [!TIP]
> **`Codesign`** 可在 **macOS** 中找到，而 **`ldid`** 可在 **iOS** 中找到

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) 是一款实用工具，可用于检查 **.pkg** 文件（安装程序），并在安装前查看其中的内容。\
这些安装程序带有 `preinstall` 和 `postinstall` Bash 脚本，恶意软件作者通常会滥用这些脚本，让**恶意软件** **持续** **驻留**。

### hdiutil

此工具会**挂载** Apple 磁盘映像（`.dmg`）文件，以便在运行任何内容之前进行检查：

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

它将挂载到 `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>加壳二进制文件

- 检查熵值是否偏高
- 检查字符串（如果几乎没有可读字符串，则可能已加壳）
- 适用于 macOS 的 UPX 加壳工具会生成一个名为 `__XHDR` 的段。

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Objective-C 静态分析

### <span class="translation-source-anchor" id="metadata"></span>元数据

> [!CAUTION]
> 请注意，用 Objective-C 编写的程序会**保留**其类声明，**编译**成 [Mach-O 二进制文件](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md) **时**。此类声明**包含**以下内容的名称和类型：

- 定义的接口
- 接口方法
- 接口实例变量
- 定义的协议

请注意，这些名称可能会被混淆处理，以增加逆向分析二进制文件的难度。

### <span class="translation-source-anchor" id="function-calling"></span>函数调用

在使用 Objective-C 的二进制文件中调用函数时，编译后的代码不会直接调用该函数，而是调用 **`objc_msgSend`**。它将调用最终函数：

![元数据 - 函数调用：在使用 Objective-C 的二进制文件中调用函数时，编译后的代码不会直接调用该函数，而是调用 objc_msgSend。它将……](<../../../images/image (305).png>)

此函数所需的参数为：

- 第一个参数（**self**）是“**指向接收消息的类实例的指针**”。简单来说，它就是调用该方法的对象。如果该方法是类方法，那么它将是类对象（作为整体）的一个实例；如果是实例方法，self 则会指向作为对象实例化的类实例。
- 第二个参数（**op**）是“处理该消息的方法的选择器”。简单来说，它就是**方法的名称。**
- 其余参数是该方法（op）所需的任何**值**。

请参阅本页，了解如何在 ARM64 中使用 **`lldb` 轻松获取此信息**：


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **参数**      | **寄存器**                                                    | **（用于）objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **第 1 个参数**  | **rdi**                                                         | **self：调用该方法的对象** |
| **第 2 个参数**  | **rsi**                                                         | **op：方法名称**                             |
| **第 3 个参数**  | **rdx**                                                         | **方法的第 1 个参数**                         |
| **第 4 个参数**  | **rcx**                                                         | **方法的第 2 个参数**                         |
| **第 5 个参数**  | **r8**                                                          | **方法的第 3 个参数**                         |
| **第 6 个参数**  | **r9**                                                          | **方法的第 4 个参数**                         |
| **第 7 个及后续参数** | <p><strong>rsp+</strong><br><strong>(在栈上)</strong></p> | **方法的第 5 个及后续参数**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>转储 Objective-C 元数据

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) 是一款用于转储 Objective-C 二进制文件中类信息的工具。GitHub 页面提到了动态库，但它也适用于可执行文件。

```bash
./dynadump dump /path/to/bin
```

撰写本文时，这是**目前效果最好的**。

#### <span class="translation-source-anchor" id="regular-tools"></span>常用工具

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) 是最初用于生成 Objective-C 格式代码中类、类别和协议声明的工具。

它年代久远且无人维护，因此可能无法正常工作。

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) 是一款现代化的跨平台 Objective-C 类转储工具。与现有工具相比，iCDump 可以脱离 Apple 生态系统独立运行，并提供 Python 绑定。

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Swift 静态分析

对于 Swift 二进制文件，由于存在 Objective-C 兼容性，有时可以使用 [class-dump](https://github.com/nygard/class-dump/) 提取声明，但并非总是可行。

使用 **`jtool -l`** 或 **`otool -l`** 命令行工具，可以找到若干以 **`__swift5`** 为前缀的节：

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

有关这些节中存储的信息，更多内容请参阅[**这篇博客文章**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)。<sup>[[5]](#references)</sup>

此外，**Swift 二进制文件可能包含符号**（例如，库需要存储符号，以便调用其中的函数）。**符号通常以一种不太美观的形式包含函数名称**和属性信息，因此非常有用；而且还有称为“**反修饰器”的工具**，可以还原原始名称：

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>动态分析

> [!WARNING]
> **不要将禁用 SIP 作为默认的调试步骤。** 启用 `com.apple.security.get-task-allow` 的开发版本可以在 SIP 保持启用的情况下进行调试。在尝试使用 LLDB 之前，请通过 `codesign -d --entitlements :- /path/to/binary` 检查目标。仅有调试器授权并不能获得访问受 SIP 保护目标的权限。<sup>[[15]](#references)</sup>
>
> 经过分发且启用了强化运行时的应用通常不会包含 `get-task-allow`，并且会阻止调试器附加。如果可能，请使用开发者提供的调试版本；对一次性副本重新签名可能会改变被测行为。如果受保护的目标要求禁用 SIP，请使用专用测试设备或虚拟机，而不是你赖以使用的机器。<sup>[[16]](#references)</sup>
>
> 此前针对隔离测试环境中受保护目标的指导列出了以下替代方案：
>
> 请注意，要调试二进制文件，需要禁用 SIP（`csrutil disable` 或 `csrutil enable --without debug`），或者将二进制文件复制到临时文件夹并移除签名，使用 `codesign --remove-signature <binary-path>` 或者允许调试该二进制文件（可以使用[此脚本](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b)）
>
> 这并非 SIP 的通用要求：优先使用调试版本，并注意复制文件或更改签名可能会改变被测行为。

> [!WARNING]
> 请注意，要在 macOS 上**对系统二进制文件进行插桩**（例如 `cloudconfigurationd`），**必须禁用 SIP**（仅移除签名不起作用）。

### <span class="translation-source-anchor" id="apis"></span>API

macOS 提供了一些有用的 API，可用于获取进程信息：

- `proc_info`：这是主要的信息获取接口，可提供大量有关各个进程的信息。要获取其他进程的信息，需要 root 权限，但不需要特殊授权或 mach 端口。
- `libsysmon.dylib`：通过 XPC 函数提供进程信息，但调用方需要具备 `com.apple.sysmond.client` 授权。

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot 与 microstackshot

**Stackshot** 是一种用于捕获进程状态的技术，包括所有运行中线程的调用栈。这对于调试、性能分析以及了解系统在特定时刻的行为尤其有用。在 iOS 和 macOS 上，可以使用多种工具和方法执行 stackshot，例如 **`sample`** 和 **`spindump`** 工具。

### <span class="translation-source-anchor" id="sysdiagnose"></span>系统诊断

此工具（`/usr/bini/ysdiagnose`）基本上会通过执行数十条不同的命令（如 `ps`、`zprint`……）来收集计算机上的大量信息。

必须以 **root** 身份运行，而守护进程 `/usr/libexec/sysdiagnosed` 拥有一些非常有意思的授权，例如 `com.apple.system-task-ports` 和 `get-task-allow`。

它的 plist 文件位于 `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`，其中声明了 3 个 MachServices：

- `com.apple.sysdiagnose.CacheDelete`：删除 /var/rmp 中的旧归档文件
- `com.apple.sysdiagnose.kernel.ipc`：特殊端口 23（内核）
- `com.apple.sysdiagnose.service.xpc`：通过 `Libsysdiagnose` Objective-C 类提供的用户模式接口。可以在字典中传递三个参数（`compress`、`display`、`run`）。

### <span class="translation-source-anchor" id="unified-logs"></span>统一日志

macOS 会生成大量日志，可用于分析应用程序的行为。

某些日志字段会包含 `<private>` 标记，以隐藏可识别用户或设备的信息。较早的说明有时会提到安装证书以显示这些字段；目前的调试指南则建议使用明确限定范围的配置描述文件并设置 `Enable-Private-Data`，或按应用程序配置 `OSLogPreferences`， 而具体行为可能因子系统和 macOS 版本而异。有关较早证书/描述文件的讨论仍保留在参考资料中。<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>左侧面板

在 Hopper 的左侧面板中，可以查看二进制文件的符号（**标签**）、过程和函数列表（**过程**）以及字符串（**字符串**）。这些并非全部字符串，而是 Mac-O 文件中若干部分（如 _cstring 或_ `objc_methname`）定义的字符串。

#### <span class="translation-source-anchor" id="middle-panel"></span>中间面板

在中间面板中可以查看**反汇编代码**。点击相应图标，还可以切换为**原始**反汇编、**图形**、**反编译**和**二进制**视图：

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

右键点击代码对象，可以查看**与该对象相关的引用**，甚至可以更改其名称（反编译的伪代码中无法进行此操作）：

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

此外，**可以在中间面板下方输入 Python 命令**。

#### <span class="translation-source-anchor" id="right-panel"></span>右侧面板

在右侧面板中，您可以查看一些有用信息，例如**导航历史记录**（以了解自己是如何到达当前位置的）， **调用图**，其中可以查看所有**调用此函数的函数**以及此函数调用的所有函数，并查看**此函数调用**的函数和**局部变量**信息。

### dtrace

它允许用户以极**低级别**访问应用程序，并为用户提供**跟踪** **程序**甚至更改其执行流程的方式。Dtrace 使用**探针**，这些探针**分布在整个内核中**，位于系统调用的开始和结束等位置。

DTrace 使用 **`dtrace_probe_create`** 函数为每个系统调用创建一个探针。这些探针可以在**每个系统调用的入口和出口处**触发。与 DTrace 的交互通过 /dev/dtrace 进行，该设备仅 root 用户可用。<sup>[[1]](#references)</sup>

> [!TIP]
> 若要在不完全禁用 SIP 保护的情况下启用 Dtrace，可以在恢复模式下执行：`csrutil enable --without dtrace`
>
> 你也可以对**自己编译的**二进制文件使用 **`dtrace`** 或 **`dtruss`**。

可以通过以下命令获取 dtrace 的可用探针：

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

探针名称由四部分组成：提供程序、模块、函数和名称（`fbt:mach_kernel:ptrace:entry`）。如果未指定名称的某一部分，Dtrace 会将该部分视为通配符。

要配置 DTrace 激活探针并指定探针触发时执行的操作，需要使用 D 语言。

更详细的说明和更多示例可见于 [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>示例

运行 `man -k dtrace` 可列出**可用的 DTrace 脚本**。示例：`sudo dtruss -n binary`

- 行内

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- 脚本

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

这是一种内核跟踪机制。文档记录的代码可在 **`/usr/share/misc/trace.codes`** 中找到。

诸如 `latency`、`sc_usage`、`fs_usage` 和 `trace` 等工具会在内部使用它。

要与 `kdebug` 交互，可通过 `kern.kdebug` 命名空间使用 `sysctl`；要使用的 MIB 可在 `sys/sysctl.h` 中找到，其函数实现在 `bsd/kern/kdebug.c` 中。

使用自定义客户端与 kdebug 交互通常需要执行以下步骤：

- 使用 KERN_KDSETREMOVE 移除现有设置
- 使用 KERN_KDSETBUF 和 KERN_KDSETUP 设置跟踪
- 使用 KERN_KDGETBUF 获取缓冲区条目数
- 使用 KERN_KDPINDEX 将客户端自身从跟踪中排除
- 使用 KERN_KDENABLE 启用跟踪
- 调用 KERN_KDREADTR 读取缓冲区
- 调用 KERN_KDTHRMAP，将每个线程与其进程对应起来。

若要获取这些信息，可以使用 Apple 工具 **`trace`**，或自定义工具 [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html)。

**请注意，Kdebug 同一时间只能供 1 个用户使用。** 因此，同一时间只能运行一个使用 k-debug 的工具。

### ktrace

`ktrace_*` API 来自 `libktrace.dylib`，它们封装了 `Kdebug` 的 API。客户端只需调用 `ktrace_session_create` 和 `ktrace_events_[single/class]`，为特定代码设置回调，然后调用 `ktrace_start` 启动即可。

即使 **启用了 SIP**，也可以使用这个工具

可以使用实用工具 `ktrace` 作为客户端：

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

或者使用 `tailspin`。

### kperf

此工具用于执行内核级性能分析，并基于 `Kdebug` 调用点构建。

基本上，系统会检查全局变量 `kernel_debug_active`；如果该变量已设置，就会使用 `Kdebug` 代码和调用内核帧的地址调用 `kperf_kdebug_handler`。如果 `Kdebug` 代码与某个已选代码匹配，就会执行配置为位图的“操作”（可查看 `osfmk/kperf/action.h` 了解相关选项）。

Kperf 也有一个 sysctl MIB 表：（以 root 身份运行）`sysctl kperf`。这些代码位于 `osfmk/kperf/kperfbsd.c`。

此外，Kperf 的部分功能由 `kpc` 提供，它可提供有关机器性能计数器的信息。

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) 是一款非常实用的工具，可用于检查进程正在执行的相关操作（例如，监控某个进程创建了哪些新进程）。

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) 是一款用于显示进程间关系的工具。\
你需要使用类似 **`sudo eslogger fork exec rename create > cap.json`** 的命令监控你的 Mac（启动该命令的终端需要获得 FDA 权限）。然后，你可以将 json 加载到此工具中，查看所有关系：

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) 可监控文件事件，例如创建、修改和删除。

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) 是一款图形界面工具，其外观和操作方式可能让 Windows 用户联想到 Microsoft Sysinternals 的 _Procmon_。该工具可以启动和停止对各种事件类型的记录，按文件、进程、网络等类别筛选事件，并支持将记录的事件保存为 JSON 格式。

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) 是 Xcode 开发者工具的一部分，可用于监控应用性能、识别内存泄漏并跟踪文件系统活动。

![Crescendo - Apple Instruments：Apple Instruments 是 Xcode 开发者工具的一部分，可用于监控应用性能、识别内存泄漏并跟踪文件系统活动](<../../../images/image (1138).png>)

### fs_usage

可以跟踪进程执行的操作：

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) 可用于查看二进制文件使用的**库**， 以及它使用的**文件**和**网络**连接。\
它还会通过 **virustotal** 检查二进制文件的进程，并显示有关该二进制文件的信息。

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

在[**这篇博客文章**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)中，你可以找到一个示例，介绍如何**调试正在运行的守护进程**。该进程使用了 **`PT_DENY_ATTACH`** 来 阻止调试，即使 SIP 已停用也是如此。<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` 是 Darwin 特有的 `ptrace(2)` 请求，值为 **31**（`0x1f`）；其他参数会被忽略。进程可以直接调用它，无需派生子进程，以拒绝后续的父进程跟踪。<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNU 状态与调用顺序

结果取决于哪个 `ptrace` 请求先到达 XNU：<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB 先附加：** `debugserver` 使用 `PT_ATTACHEXC`；XNU 将其转换为 `PT_ATTACH`，执行 `KAUTH_PROCESS_CANTRACE` 授权，并在目标进程上设置 `P_LTRACED`。后续的 `PT_DENY_ATTACH` 会检测到该标志，并以 `W_EXITCODE(ENOTSUP, 0)` 终止目标进程；LLDB 通常会将其显示为状态 **45**（`0x2d`）。
- **目标进程先拒绝：** XNU 设置 `P_LNOATTACH`。之后的附加请求会被进程跟踪授权拒绝；附加错误处理路径检测到 `P_LNOATTACH` 后，会向发起附加的进程发送 `SIGSEGV`，在 LLDB 中可能表现为与 `debugserver` 的连接丢失。

若要区分这两种情况，请在启动或附加之前启用 `debugserver` 日志，并检查其 `ptrace` 请求：<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>ARM64 静态识别与绕过

对于未混淆的 ARM64 Mach-O，找到导入的 `_ptrace` 存根并检查调用点。第一个整数参数通过 `w0` 传递，因此可以通过这段指令序列直接识别反调试请求。未找到该导入并不能作为定论，因为代码可能会动态解析 `ptrace`。导入的 `_sysctl` 也可能表明存在反调试检查，不过它也可能是动态解析的。<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

在演示样本中，将立即数从 `0x1f` 修补为 `0x0`，会将请求更改为 `PT_TRACE_ME`，使程序能够在 LLDB 下继续运行。这是**针对特定样本的绕过方法**，并非通用的空操作：在决定要更改请求、跳过调用还是强制返回成功之前，请先检查调用方对返回值的检查以及控制流。<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** 是 **事实上的工具**，用于 **macOS** 二进制文件的 **调试**。

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

在主目录中创建名为 **`.lldbinit`** 的文件，并添加以下行，即可在使用 lldb 时设置 intel 风格：

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> 在 lldb 中，使用 `process save-core` 转储进程

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Command</strong></td><td><strong>Description</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Start execution, which will continue until a breakpoint is hit or the process terminates.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Start execution and stop at the entry point.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Continue execution of the debugged process.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Execute the next instruction. This command skips over function calls.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Execute the next instruction. Unlike the <code>nexti</code> command, this command steps into function calls.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Execute the remaining instructions in the current function (frame), return, and halt.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Pause execution. If the process has been run (<code>r</code>) or continued (<code>c</code>), this causes it to halt wherever it is currently executing.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Any function called main</p>
<p><code>b &lt;binname&gt;`main</code> # Main function of the binary</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Main function of the indicated binary</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Any NSFileManager method</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Break in all functions of that library</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Breakpoint list</p>
<p><code>br e/dis &lt;num&gt;</code> # Enable/disable breakpoint</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Get help for the breakpoint command</p>
<p><code>help memory write</code> # Get help for writing to memory</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Display memory as a null-terminated string.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Display memory as an assembly instruction.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Display memory as a byte.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>This prints the object referenced by the parameter.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Most Apple Objective-C APIs or methods return objects and should therefore be displayed with the “print object” (<code>po</code>) command. If <code>po</code> does not produce meaningful output, use <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Write AAAA at that address<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Write AAAA at the address
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Disassemble the current function</p>
<p><code>dis -n &lt;funcname&gt;</code> # Disassemble a function</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Disassemble a function<br>
<code>dis -c 6</code> # Disassemble six lines<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Disassemble from one address to the other<br>
<code>dis -p -c 4</code> # Start disassembling at the current address</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Inspect an array of three components in the <code>x1</code> register</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Print a map of the current process memory.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Get the address of every symbol from CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> 调用 **`objc_sendMsg`** 函数时，**rsi** 寄存器保存着以空字符结尾的（“C”）字符串形式的**方法名称**。要通过 lldb 打印该名称，请执行：
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>反动态分析

#### <span class="translation-source-anchor" id="vm-detection"></span>虚拟机检测

- 在物理硬件上，命令 **`sysctl hw.model`** 通常会返回 Mac 型号标识符；在虚拟机中则可能返回不同的值。<sup>[[3]](#references)</sup>
- 一些恶意软件会通过摆弄 **`hw.logicalcpu`** 和 **`hw.physicalcpu`** 的值来尝试检测是否运行在虚拟机中。<sup>[[4]](#references)</sup>
- 解包下一阶段之前，加载器也可能通过 `sysctl` 查询 `kern.hv_vmm_present` 和 `machdep.cpu.brand_string`，以检查是否运行在虚拟机中。这些检查是对下文所述调试器附加检查的补充，而非替代。<sup>[[20]](#references)</sup>
- 一些恶意软件还可以根据 MAC 地址（00:50:56）**检测**机器是否基于 **VMware**。
- 也可以用如下简单代码检查**进程是否正在被调试**：
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- 它还可以使用 `ptrace` 系统调用并设置 `PT_DENY_ATTACH` 标志。这会阻止调试器附加并跟踪进程。关于其依赖调用顺序的 XNU 行为、`debugserver` 日志记录及 ARM64 修补工作流，请参阅 [PT_DENY_ATTACH 章节](#page-title)。<sup>[[7]](#references)[[12]](#references)</sup>
- 它还可以使用 **`ptrace`** 系统调用并设置 **`PT_DENY_ATTACH`** 标志。关于其依赖调用顺序的 XNU 行为、`debugserver` 日志记录及 ARM64 修补工作流，请参阅 [PT_DENY_ATTACH 章节](#page-title)。<sup>[[7]](#references)[[12]](#references)</sup>
  - 你可以检查 **`sysctl`** 或 **`ptrace`** 函数是否正在**导入**（不过恶意软件也可能动态导入这些函数）
  - 正如这篇文章所述，“[击败反调试技术：macOS ptrace 变体](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)”：<sup>[[7]](#references)</sup>\
    “_消息 Process # exited with **status = 45 (0x0000002d)** 通常是一个明显迹象，表明调试目标使用了 **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>`fork()` 进程交接

进程可以在启动时调用 `fork()`，终止父进程（`fork()` 返回一个正数的子进程 PID），并仅在子进程中继续执行受保护的逻辑（`fork()` 返回 `0`），从而避开仍附加在原始 PID 上的调试器。使用 `fork` 解析 `dlsym(RTLD_DEFAULT, "fork")` 也会移除直接的 `_fork` 调用点，但这只是一种反分析障碍：符号名称字符串和动态解析的数据流仍然能在 Mach-O 二进制文件中看到。<sup>[[13]](#references)[[14]](#references)</sup>

在 arm64 上，应通过追踪数据流而非固定地址来识别此模式：`dlsym`的前两个参数分别通过`x0`和`x1`传递，`RTLD_DEFAULT`可能显示为`-2`（例如`movn x0, #1`）， 而`adrp`/`add`指令对通常会构造`"fork"`字符串的地址。执行到`dlsym`存根的`bl`调用后，追踪从`x0`返回的指针，经过空值检查和存储，直至后续的间接`blr`调用。然后追踪`w0`中的`fork()`返回值：零会进入子进程后续路径，正值和`-1`则会进入父进程/错误路径。<sup>[[13]](#references)[[14]](#references)</sup>

一种静态绕过方法是抑制间接调用，并强制现有的结果检查进入子进程路径。例如，如果编译器生成了下方所示的指令序列，可将`blr`和结果存储指令修补为`nop`，提供一个合成的零结果，并保留比较/分支逻辑。这样，应用程序便会在原 PID 下继续运行，而不会创建子进程；指令寄存器和分支目标必须根据分析的构建版本进行调整。<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>核心转储

在以下情况下会创建核心转储：

- `kern.coredump` sysctl 设置为 1（默认值）
- 进程不是 suid/sgid，或者`kern.sugid_coredump`设置为 1（默认值为 0）
- `AS_CORE` 限制允许执行此操作。可以调用`ulimit -c 0`来禁止创建核心转储，并使用`ulimit -c unlimited`重新启用。

在这些情况下，核心转储会按照`kern.corefile` sysctl 的设置生成，通常存储在`/cores/core/.%P`。

## <span class="translation-source-anchor" id="fuzzing"></span>模糊测试

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **会分析崩溃的进程，并将崩溃报告保存到磁盘**。崩溃报告包含的信息**可以帮助开发者诊断**崩溃原因。\
对于**在每用户 launchd 上下文中运行**的应用程序和其他进程，ReportCrash 会作为 LaunchAgent 运行，并将崩溃报告保存在用户的`~/Library/Logs/DiagnosticReports/`\
对于守护进程、**在系统 launchd 上下文中运行**的其他进程以及其他特权进程，ReportCrash 会作为 LaunchDaemon 运行，并将崩溃报告保存在系统的`/Library/Logs/DiagnosticReports`

如果担心崩溃报告**会发送给 Apple**，可以将其禁用。否则，崩溃报告有助于**查明服务器崩溃的原因**。

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>睡眠

在 macOS 上进行模糊测试时，应防止 Mac 进入睡眠状态：

- systemsetup -setsleep 永不
- pmset、系统设置
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>SSH 断开连接

如果通过 SSH 连接进行模糊测试，务必确保会话不会超时。因此，请修改 sshd_config 文件，设置如下：

- TCPKeepAlive Yes
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>内部处理程序

**查看以下页面**，了解如何查找负责**处理指定方案或协议的**应用：


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>枚举网络进程

这有助于查找管理网络数据的进程：

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

或者使用 `netstat` 或 `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>有状态 Mach IPC 模糊测试

特权守护进程公开的 Mach 服务是很有价值的模糊测试目标，前提是非特权或沙盒化客户端能够获取发送权限。从守护进程的 `MachServices` launchd 条目入手，并使用 [MIG 分析工作流](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md)将消息 ID 映射到处理程序。修改字节之前，在正常客户端调用服务时，于 MIG 服务器例程处设置断点，并将有效请求消息保存为种子输入。保留必需的标头字段、消息大小和描述符布局，让变异后的消息能够到达处理程序，而不是在分发阶段就立即失败。<sup>[[17]](#references)</sup>

许多处理程序依赖先前的调用。让测试框架初始化服务状态，然后将每个模糊测试输入作为一系列**操作及参数**来处理：发送设置请求（例如 open 或 create），保留返回的标识符，并在后续请求中使用它们。这样，覆盖率反馈就能探索状态转换，而不是反复触发未初始化对象检查。<sup>[[17]](#references)</sup>

对于闭源目标，可使用 Jackalope/TinyInst 对调用 MIG 分发例程的进程内测试框架进行插桩。[CoreAudioFuzz 测试框架](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)是一个具体实现，并非可直接用于其他服务的通用测试框架。<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**通过真实 IPC 路径验证每次崩溃。** 直接分发的测试框架会跳过内核对 Mach 消息的验证，可能产生误报，尤其是在提供无效的带外（OOL）内存或端口描述符时。在测试框架中分配有效的 OOL 后备内存，然后从具有原始服务访问权限的客户端，通过 `mach_msg` 重放缩减后的测试用例，并确认守护进程仍会崩溃。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>模糊测试器

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

适用于命令行工具

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

它与许多 macOS 图形界面工具配合时“**开箱即用**”。某些应用程序有额外要求，例如文件名必须唯一、使用特定扩展名，或从其沙盒容器中读取文件（`~/Library/Containers/com.apple.Safari/Data`）。

一些示例：

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>更多 macOS 模糊测试信息

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OS X 事件响应：脚本编写与分析](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - 模糊测试之夏：MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Mac 恶意软件的艺术，第一卷：分析](https://taomm.org/)
- [4] [No Starch Press - Mac 恶意软件的艺术：恶意软件分析指南](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - 本篇博客文章各章节中存储的信息](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - 调试使用 Pt Deny Attach 的 Apple 二进制文件](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - 挫败反调试技术：macOS ptrace 变体](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple 开发者论坛 - Xcode 结构化日志与 `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - 在 macOS 统一日志中显示私有数据](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNU `ptrace.h` 请求定义](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Apple XNU 在 `mach_process.c` 中的 `ptrace` 实现](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - ptrace 内部机制：它如何阻止调试器附加](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - fork 示例](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - 使用 dlsym 和 fork 的反调试技术](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - 调试工具权限](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple 开发者论坛 - 调试经过强化的第三方应用](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - 突破声音屏障，第一部分：使用 Mach 消息对 CoreAudio 进行模糊测试](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzz 测试框架](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Jackalope 模糊测试工具](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - 新版 MacSync macOS 信息窃取程序瞄准加密货币爱好者和开发者](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
