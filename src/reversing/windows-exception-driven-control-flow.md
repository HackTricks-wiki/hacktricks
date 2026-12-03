# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windows 异常驱动的控制流与反调试

{{#include ../banners/hacktricks-training.md}}

受保护的 Windows 程序可以将一个有意触发的异常用作分支：发生故障的指令只是进入处理程序的入口，由处理程序选择下一个用户代码地址。这样会隐藏线性反汇编中的控制流边，并将下一步交给异常分发。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>分发机制很重要

附加到进程的调试器会在应用程序处理程序之前收到**首次机会**异常。如果调试器将事件作为未处理事件传递，Windows 就会搜索进程的处理程序；如果异常没有对应的处理程序，就会作为**最后机会**异常返回给调试器。因此，调试器若拦截断点或单步事件，就可能改变程序处理程序是否会运行。<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` 会在向量处理程序列表的最前面注册一个进程级 VEH。它会先于基于栈帧的 SEH 运行，但之后注册的另一个最高优先级处理程序可以排到它前面。返回 `EXCEPTION_CONTINUE_SEARCH` 会将异常留给其他处理程序；`EXCEPTION_CONTINUE_EXECUTION` 则会从保存的 `CONTEXT` 恢复执行，其中包括处理程序所做的寄存器更改。<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

经典 x86 SEH 使用栈链接的注册记录，可以通过 `!exchain` 检查。原生 x64 使用 `RUNTIME_FUNCTION` 条目（位于 `.pdata` 中），并在 `.xdata` 中存放展开数据，而不是使用 x86 的那种链。不要将[x86 SEH 覆写流程](../binary-exploitation/stack-overflow/windows-seh-overflow.md)用于原生 x64 进程。<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>将故障转化为控制流边

例如，除数为零可以有意触发 `EXCEPTION_INT_DIVIDE_BY_ZERO`，而不是表示程序有缺陷。处理程序必须识别异常及故障地址，然后将 `ContextRecord->Rip`（或 x86 上的 `Eip`）设为有效的后续执行地址，再返回 `EXCEPTION_CONTINUE_EXECUTION`。<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

下面的处理程序核心假定 `fault_site` 和 `continuation` 是同一控制流上下文中的已知地址。实际实现必须保留预期的栈和寄存器状态，且不得从同一条故障指令恢复执行，否则会再次触发故障。<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

相同机制也可以处理有意触发的 `INT3`/`__debugbreak()`（`EXCEPTION_BREAKPOINT`）并重定向执行。**不要**盲目递增 `Rip` 来“跳过断点”：保存的地址以及所需的调整取决于陷阱、指令编码和调试器行为。将 `ExceptionRecord->ExceptionAddress` 与保存的指令指针进行比较，并反汇编字节后再选择后续执行地址。<sup>[[8]](#references)</sup> [向量重载加载器](../binary-exploitation/windows-vectored-overloading.md) 是另一个独立的硬件断点示例，它会更改加载器系统调用的返回状态。

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>由故障驱动的页面物化

VEH 可以将页面错误转化为**延迟加载器**，而不仅仅是一次跳转。预留一段私有映像地址范围，并让其中的页面保持未提交状态；也可以在支持的情况下，为已映射页面设置保护页。运行映像之前，按目标页面为重定位位置和 IAT 跳转表项建立索引。发生范围内的故障时，处理程序会提交页面或将其设为可写，复制该页面的节数据，应用该页面的重定位和导入项，设置最终保护属性，然后返回 `EXCEPTION_CONTINUE_EXECUTION`。随后会重试原始指令；**不要**像跳过故障的处理程序那样递增 `Rip`。从未访问过的页面不必在内存中包含有效载荷。<sup>[[11]](#references)</sup>

对于访问冲突，`ExceptionRecord->ExceptionAddress`标识发生故障的**指令**，而 `ExceptionInformation[1]` 标识被访问的地址。<sup>[[10]](#references)</sup>检查异常代码， 参数数量和被访问地址的范围，然后再实例化页面；否则可能会把无关故障误认为是加载器请求。<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` 在首次访问时会引发 `STATUS_GUARD_PAGE_VIOLATION`（`0x80000001`），而 Windows 会自动清除保护位， 因此重新设置保护是单独的一步，并非持续生效的钩子。<sup>[[12]](#references)</sup>在分发异常期间，应确保 VEH 及其所需的任何元数据都可访问。<sup>[[11]](#references)</sup>在 x64 上， 首次故障发生前可能就需要提供展开数据；被引用的加载器会在调用 `DllMain` 前主动实例化页面，以避免初始化竞争。<sup>[[11]](#references)</sup>写入代码后、执行代码前，应刷新指令缓存 写入代码后、执行代码前。<sup>[[13]](#references)</sup>

逆向分析时，若要还原这一流程，可在首次机会的保护页违规和访问冲突处设置断点，检查异常记录， 然后使用 `gn` 将事件交给应用程序的处理程序。<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup>在被访问的地址上使用 `!vprot` 检查当前页面保护属性。<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

处理程序实例化页面后，转储其字节并与文件映像进行比较。<sup>[[11]](#references)</sup>故障发生后执行 `!vprot`，无法证明该页面之前处于保护状态，因为保护状态是 一次性的。<sup>[[11]](#references)[[12]](#references)</sup>已知相关映像范围后，应缩小异常筛选范围或处理程序断点范围，以避免无关故障。<sup>[[16]](#references)</sup>有关筛选器设置，请参阅 [WinDbg 异常自动化](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception)，用于筛选器设置。<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>陷阱标志：依赖调试器的门控

`EFLAGS`/`RFLAGS` 中的位 `0x100` 是陷阱标志（TF）。设置该标志会使下一条指令执行到边界时引发 `STATUS_SINGLE_STEP`（`0x80000004`）。VEH 或 SEH 分支可以区分传递给应用程序的单步事件和被调试器处理的单步事件，但这只是**受调试器异常策略控制的启发式判断**， 不能作为调试器存在的可靠证据。<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

如果处理程序只需要单步执行一次，请在继续执行前清除恢复上下文 `EFlags` 中的 `0x100`。还应通过检查触发地址和调试状态，区分由 TF 触发的单步事件与硬件断点事件；两者都可能表现为 `EXCEPTION_SINGLE_STEP`。<sup>[[8]](#references)[[9]](#references)</sup>有关 WinDbg 的 `sxe`， `sxd` 和 `sxi` 首次机会/二次机会设置，请参阅 [WinDbg 异常自动化](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception)。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Check Point Research - 反调试：异常](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - 调试器异常处理](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [微软学习 - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - 向量化异常处理](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - x64 异常处理](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft 学习 - !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - 使用向量化异常处理程序](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - 反调试：汇编指令](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - x86 体系结构](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - 异常记录](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - 故障驱动的映像加载](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - 创建保护页](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [微软学习 - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr（显示异常记录）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft 学习 - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - sx 异常筛选器](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn（继续执行未处理的异常）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
