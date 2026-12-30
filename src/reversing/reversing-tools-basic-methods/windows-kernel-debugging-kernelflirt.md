# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>使用 KernelFlirt 进行 Windows 内核调试

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt 是一款面向受控逆向工程实验室的 Windows x64 调试器。主机端的 WPF UI 或 `KfConsole.exe` 会向测试签名的 Windows 虚拟机中的 `KfRelay.exe` 发送命令。中继程序会将这些命令转换为发往 `DeviceIoControl` 的请求，由 `KernelFlirt.sys` 提供内存、寄存器、断点、执行控制和内核模块操作。该驱动还会通过 `KdpStub`/`KdTrap` 内联挂钩修改内核调试路径，因此只能在可丢弃的虚拟机中使用。<sup>[[1]](#references)</sup>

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

中继程序是一个特权调试边界，而不是普通的远程服务。请将 TCP `31337` 限制在隔离的仅主机网络中，切勿将测试签名驱动或中继程序暴露在不可信网络上。<sup>[[1]](#references)</sup>

在[Windows 内核研究索引](../../binary-exploitation/windows-kernel-exploitation/README.md)中选择一项驱动研究任务。相关的 Windows 漏洞利用技术：

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>实验环境搭建与首次中断

构建需要 Windows 10/11 x64、带 C++ 的 Visual Studio 2022、WDK 10.0.26100.0 或更高版本，以及 .NET 9。在虚拟机中加载驱动和中继程序，然后从主机连接。UI 可以打开远程 EXE 或 SYS，而**内核模块**视图可以在已加载的驱动中设置断点。<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

实验结束后，使用 `KfLoader.exe unload`。控制台支持未连接的 REPL、直接访问本地设备以及中继访问；只有中继模式实现了下文所述的确定性 `open` 工作流。<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

最简控制台工作流如下：<sup>[[2]](#references)</sup>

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

地址采用表达式形式。裸数字按十六进制处理；表达式可以使用寄存器、算术运算、如 `[rsp]` 这样的解引用，以及如 `ntdll!NtCreateFile` 这样的符号。只有在 `open` 或 `attach` 枚举模块并加载其 PDB 后，才能添加符号断点。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>使用 `EB FE` 确定性地陷入入口点

中继端的 `open` 会以挂起状态创建目标进程，保存其入口点处的首批字节，写入 `EB FE`，恢复入口线程，并轮询，直到其指令指针到达该地址。`EB FE` 是一条两字节的短跳转指令，会跳回自身， 因此无需依赖用户态调试异常的传递，就能陷住执行。随后，中继程序会恢复原始字节，并使目标进程停在其入口点。<sup>[[2]](#references)</sup>

如果需要在常规调试器设置完成前观察早期加载器路径，这种模式也很有用。<sup>[[2]](#references)</sup>

1. 以挂起状态创建进程，并在映像映射后解析其实际入口点。
2. 保存入口点处的原始字节，并将其替换为两字节的自循环跳转指令。
3. 恢复入口线程，并轮询其指令指针，直到它到达被修补的地址。
4. 挂起目标进程，并在继续分析前精确恢复原始字节。

这种技术有意采用了侵入式操作。如果调试器或中继程序在恢复前退出，目标进程可能会一直循环。KernelFlirt 本地模式不提供中继端入口点修补功能；请手动启动进程，并改用 `attach <pid>`。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>选择断点机制

KernelFlirt 提供多种断点机制，各自的副作用不同。当加壳代码会自行改写、可执行页面为只读，或软件断点字节受到完整性检查时，分析人员可以使用以下命令切换机制。<sup>[[1]](#references)[[2]](#references)</sup>

| 利用原语 | 命令 | 机制和用法 |
| --- | --- | --- |
| 软件 | `bp <expr>` | 由 MDL 支持的 `INT3`；可在 RX `.text` 页面上进行插桩 |
| 条件软件断点 | `bp <expr> if <condition>` | 每次命中时都会求值；条件为 false 时静默恢复执行 |
| 硬件执行断点 | `ba e1 <expr>` | 使用 DR0-DR3 中的一个，不更改代码字节 |
| 硬件数据断点 | `ba w4 <expr>` / `ba r8 <expr>` | 监视 1、2、4 或 8 字节的写入或读写操作 |
| 保护页 | `bm <expr> [size]` | 使用 `PAGE_GUARD` 设置内存范围断点 |
| 临时断点 | `g <expr>`、`p` 或 `o` | 运行到指定地址、单步越过和跳出时使用的辅助断点 |

使用 `bl` 区分软件、硬件、内存和临时条目，并使用 `bc <address|handle|all>` 将其移除。硬件槽位十分有限，并通过调试寄存器状态生效；保护页覆盖范围更大，但对同一页面上的无关访问也会触发。

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>原生 x64 与 WoW64 单步执行

原生 x64 单步执行通过 `IOCTL_KF_SINGLE_STEP` 设置处理器陷阱标志。单步越过会解码当前指令，并在其可能的后续地址处设置临时断点。跳出会从当前栈顶读取返回地址。在函数序言处，这种栈假设可能不成立，因此建议使用已知的内部断点。<sup>[[2]](#references)</sup>

`KdTrap` 钩子不会以相同方式捕获 32 位异常。对于 WoW64 目标，调试器使用 Iced 解码指令，在计算出的下一个 `EIP` 处写入 `EB FE`，并轮询线程指令指针。因此，`g <address>`不适用于 WoW64，而且单独执行 `g` 会让控制台一直等待，直到遇到断点。请先设置一个可到达的断点，并避免无限期运行，因为 `Ctrl+C` 会终止控制台，而不是取消轮询。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>内存、寄存器与符号辅助分析

控制台可以结合符号断点、内存检查和受控补丁。搜索调用支持字节通配符、ASCII 或 UTF-16，搜索范围上限为 4 MB，最多报告 256 个匹配项。分配和保护命令会映射到驱动程序的分配、释放和保护 IOCTL。<sup>[[2]](#references)</sup>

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

PDB 加载会读取每个远程模块的 PE 调试目录，提取其 RSDS 标识符，通过 DbgHelp/SymSrv 查找匹配的 PDB，并验证其已作为 PDB 加载。在中继计算机上，将私有 PDB 放在目标文件旁边，或在主机上将其目录添加到 `_NT_SYMBOL_PATH`。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>由内核支持的反调试状态更改

内核访问权限使调试器能够移除用户模式调试器无法可靠隐藏的标记。每次只应用一项更改，确认目标检查结果，并在结束会话前撤销相应的钩子。<sup>[[2]](#references)</sup>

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

- `clr_debug_port` 会清除 `EPROCESS.DebugPort`。
- `clr_thread_hide` 会从目标线程中移除 `HideFromDebugger`。
- `ntqsi on` 会伪造 `NtQuerySystemInformation` 类别 `0x23`（`SystemKernelDebuggerInformation`）的结果。
- `spoof on` 会使用户模式读取 `KUSER_SHARED_DATA.KdDebuggerEnabled` 时看到 false，同时保留陷阱机制所需的内核状态。
- `stats` 会检查钩子计数器以及记录的 `KiDebugRoutine`、`KdpStub` 和 `KdTrap` 状态。

这些操作会更改进程和内核状态。崩溃、过时的内联钩子、不正确的结构偏移量或未完成的补丁还原都可能导致虚拟机不稳定，因此必须使用快照和隔离的测试签名环境。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [KernelFlirt 仓库和主要文档](https://github.com/AkaTorich/KernelFlirt)
- [2] [KernelFlirt 控制台参考](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
