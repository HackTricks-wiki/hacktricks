# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) 是一款实用程序，可用于查找运行中的游戏在内存中存储重要数值的位置，并对其进行修改。\
下载并运行后，你会**看到**一份关于如何使用该工具的**教程**。如果你想学习如何使用该工具，强烈建议完成教程。

## <span class="translation-source-anchor" id="what-are-you-searching"></span>你要搜索什么？

![Cheat Engine - 你要搜索什么？：你要搜索什么？](<../../images/image (762).png>)

该工具非常适合查找程序**某个数值**（通常是数字）**在内存中的存储位置**。\
**数字通常**以**4 字节**格式存储，但也可能以**双精度**或**浮点数**格式存储；你也可以搜索**非数字内容**。因此，你需要确认自己**选择**了要**搜索的内容**：

![Cheat Engine - 你要搜索什么？：数字通常以 4 字节格式存储，但也可能以双精度或浮点数格式存储；你也可以搜索……](<../../images/image (324).png>)

你还可以指定**不同**类型的**搜索**：

![Cheat Engine - 你要搜索什么？：你还可以指定不同类型的搜索](<../../images/image (311).png>)

你还可以勾选此框，以便**扫描内存时暂停游戏**：

![Cheat Engine - 你要搜索什么？：你还可以勾选此框，以便扫描内存时暂停游戏](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>热键

在 _**Edit --> Settings --> Hotkeys**_ 中，你可以为不同用途设置不同的**热键**，例如**暂停** **游戏**（如果你想在某个时候扫描内存，这会非常有用）。还有其他选项：

![你要搜索什么？- 热键：在 Edit -- Settings -- Hotkeys 中，你可以为不同用途设置不同的热键，例如暂停游戏（如果你想在某个时候……，这会非常有用）](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>修改数值

找到你**要查找的** **数值** **所在的位置**后（后续步骤会进一步介绍），你可以双击它，然后双击其数值来**修改**：

![热键 - 修改数值：找到你要查找的数值所在的位置后（后续步骤会进一步介绍），你可以双击它，然后双击其数值来修改……](<../../images/image (563).png>)

最后**勾选复选框**，即可在内存中完成修改：

![热键 - 修改数值：最后勾选复选框，即可在内存中完成修改](<../../images/image (385).png>)

对**内存**的**更改**将立即**生效**（请注意，除非游戏再次使用该数值，否则该数值**不会在游戏中更新**）。

## <span class="translation-source-anchor" id="searching-the-value"></span>搜索数值

所以，假设有一个重要的数值（例如用户的生命值），你想要提高它，并且正在内存中寻找这个数值)

### <span class="translation-source-anchor" id="through-a-known-change"></span>通过已知变化查找

假设你要查找数值 100，**执行一次扫描**来搜索这个数值，就会找到许多匹配项：

![搜索数值 - 通过已知变化查找：假设你要查找数值 100，执行一次扫描来搜索这个数值，就会找到许多匹配项](<../../images/image (108).png>)

接着，做点什么让**数值发生变化**，然后**暂停**游戏并**执行**一次**再次扫描**：

![搜索数值 - 通过已知变化查找：接着，做点什么让数值发生变化，然后暂停游戏并执行再次扫描](<../../images/image (684).png>)

Cheat Engine 会搜索**从 100 变成新数值**的**数值**。恭喜，你已经**找到了**要找的数值的**地址**，现在可以修改它了。\
_如果还剩下多个数值，就再次做点什么来修改该数值，然后再执行一次“再次扫描”，以筛选这些地址。_

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>数值未知，变化已知

在**不知道数值**，但知道**如何让它变化**（甚至知道变化量）的情况下，你可以查找该数值。

首先，执行一次类型为“**初始数值未知**”的扫描：

![通过已知变化查找 - 数值未知，变化已知：首先，执行一次类型为“初始数值未知”的扫描](<../../images/image (890).png>)

然后让数值发生变化，指出**数值** **如何** **变化**（在我的例子中，它减少了 1），再执行一次**再次扫描**：

![通过已知变化查找 - 数值未知，变化已知：然后让数值发生变化，指出数值如何变化（在我的例子中，它减少了 1），再执行一次再次扫描](<../../images/image (371).png>)

系统会显示**所有按所选方式发生变化的数值**：

![通过已知变化查找 - 数值未知，变化已知：系统会显示所有按所选方式发生变化的数值](<../../images/image (569).png>)

找到目标数值后，就可以修改它了。

请注意，**可能的变化方式很多**，你可以根据需要重复这些**步骤**来筛选结果：

![通过已知变化查找 - 数值未知，变化已知：请注意，可能的变化方式很多，你可以根据需要重复这些步骤来筛选结果](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>随机内存地址 - 查找代码

到目前为止，我们已经学会了如何找到存储某个数值的地址，但在**游戏的不同运行过程中，该地址很可能位于内存中的不同位置**。那么，我们来看看如何始终找到这个地址。

使用前面提到的一些技巧，找到当前游戏存储重要数值的地址。然后（如果愿意，可以先暂停游戏），在找到的**地址**上**单击右键**，选择“**找出是什么访问了这个地址**”或“**找出是什么写入了这个地址**”：

![数值未知，变化已知 - 随机内存地址 - 查找代码：使用前面提到的一些技巧，找到当前游戏存储重要数值的地址。然后……](<../../images/image (1067).png>)

**第一个选项**有助于了解哪些**代码** **部分**正在**使用**这个**地址**（这对于了解更多信息也很有用，例如 **可以在哪里修改游戏代码**之类的事情很有用）。\
**第二个选项**更加**具体**，在这种情况下会更有帮助，因为我们想知道**这个值是从哪里写入的**。

选择其中一个选项后，**调试器**将**附加**到程序上，并会出现一个新的**空窗口**。现在，**玩** **游戏**并**修改**该**值**（不要重新启动游戏）。这个**窗口**中应该会**填入**正在**修改**该**值**的**地址**：

![未知值，已知变化 - 随机内存地址 - 查找代码：选择其中一个选项后，调试器将附加到程序上，并会出现一个新的空窗口……](<../../images/image (91).png>)

现在你已经找到了修改该值的地址，可以**随意修改代码**（Cheat Engine 可以很快将其修改为 NOP）：

![未知值，已知变化 - 随机内存地址 - 查找代码：现在你已经找到了修改该值的地址，可以随意修改代码（Cheat Engine……](<../../images/image (1057).png>)

因此，你现在可以修改代码，使其不影响你的数值，或者始终朝有利的方向影响数值。

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>随机内存地址 - 查找指针

按照前面的步骤，找到你感兴趣的值所在的位置。然后，使用“**找出哪些代码写入此地址**”来确定哪个地址会写入这个值，并双击它以打开反汇编视图：

![随机内存地址 - 查找代码 - 随机内存地址 - 查找指针：按照前面的步骤，找到你感兴趣的值所在的位置。然后，使用“找出……](<../../images/image (1039).png>)

然后，进行一次新扫描，**搜索“\[]”之间的十六进制值**（本例中是 $edx 的值）：

![随机内存地址 - 查找代码 - 随机内存地址 - 查找指针：然后，进行一次新扫描，搜索“ ()”之间的十六进制值（本例中是 $edx 的值）](<../../images/image (994).png>)

（_如果出现多个结果，通常需要选择地址最小的那个_）\
现在，我们已找**到将修改目标值的指针**。

点击“**手动添加地址**”：

![随机内存地址 - 查找代码 - 随机内存地址 - 查找指针：点击“手动添加地址”](<../../images/image (990).png>)

现在，勾选“指针”复选框，并在文本框中输入找到的地址（在本例中，上一张图中找到的地址是“Tutorial-i386.exe”+2426B0）：

![随机内存地址 - 查找代码 - 随机内存地址 - 查找指针：现在，勾选“指针”复选框，并在文本框中输入找到的地址（在本例中，……](<../../images/image (392).png>)

（注意，第一个“地址”会根据你输入的指针地址自动填入）

点击“确定”，即可创建一个新指针：

![随机内存地址 - 查找代码 - 随机内存地址 - 查找指针：点击“确定”，即可创建一个新指针](<../../images/image (308).png>)

现在，每次修改该值时，你修改的都是**这个重要的值，即使存储该值的内存地址发生了变化。**

### <span class="translation-source-anchor" id="code-injection"></span>代码注入

代码注入是一种将一段代码注入目标进程，然后重新定向代码的执行，使其经过你编写的代码的技术（例如，让你获得积分而不是失去积分）。

假设你找到了那个会让玩家生命值减 1 的地址：

![随机内存地址 - 查找指针 - 代码注入：假设你找到了那个会让玩家生命值减 1 的地址](<../../images/image (203).png>)

点击“显示反汇编器”以获取**反汇编代码**。\
然后，点击**CTRL+a**打开自动汇编窗口，并选择 _**模板 --> 代码注入**_

![随机内存地址 - 查找指针 - 代码注入：然后，点击 CTRL+a 打开自动汇编窗口，并选择“模板 -- 代码注入”](<../../images/image (902).png>)

填写**要修改的指令地址**（通常会自动填入）：

![随机内存地址 - 查找指针 - 代码注入：填写要修改的指令地址（通常会自动填入）](<../../images/image (744).png>)

系统将生成一个模板：

![随机内存地址 - 查找指针 - 代码注入：系统将生成一个模板](<../../images/image (944).png>)

将新的汇编代码插入“**newmem**”部分，并从“**originalcode**”中移除原始代码（如果你不想执行它）。在本例中，注入的代码会增加 2 点，而不是减去 1 点：

![随机内存地址 - 查找指针 - 代码注入：将新的汇编代码插入“ newmem ”部分，并从“ originalcode ”中移除原始代码（如果你……](<../../images/image (521).png>)

**点击“执行”等操作，你的代码就应该会被注入程序，从而改变该功能的行为!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>使用 AOB 特征码进行重定位安全的代码注入

钩取 `game.exe+123456` 的脚本可能会在 ASLR 生效或软件更新后失效。**字节数组（AOB）特征码**会根据指令周围的机器码来查找指令。使用 `aobscanmodule` 将搜索范围限定在一个模块内。特征码应足够长，以确保只匹配一处。将重定位字节、地址和其他可能变化的字节设为通配符。不要将需要还原的整条指令都设为通配符。<sup>[[4]](#references)</sup>

在内存视图中选择该指令，然后使用**工具 → 自动汇编 → 模板 → AOB 注入**。生成的 `[DISABLE]` 区块非常重要。它必须还原所有被覆盖的字节并释放分配的内存。<sup>[[4]](#references)</sup>

<details>
<summary>精简版 x64 AOB 注入框架</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

启用脚本前，请确认以下几点：

1. AOB 应只返回**一个**地址。如果返回多个地址，请在特征码两侧加入稳定的指令。
2. 跳转会替换完整指令。切勿拆分指令。
3. 生成的跳转可以到达分配的内存区域。在 x64 上，远距离分配可能需要 14 字节的跳转。
4. 注入的代码会保留原函数所需的寄存器、标志位和栈对齐。
5. 禁用代码块会还原完全一致的原始字节。保存表格前，请多次测试启用和禁用。

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>可靠的指针工作流程

一次运行中找到的指针只能算候选项。请在多次全新运行中生成指针映射，并根据所有映射重新扫描。每次捕获之间都要重启目标程序，以便 ASLR 和堆分配发生变化。优先选择基址为模块或其他稳定符号的路径。舍弃只在某个存档、关卡或对象实例中有效的路径。

**指针必须以特定偏移量结尾**筛选条件及其偏差选项，可以在相邻字段因版本构建不同而发生移动时保留有用的路径。7.5 版本还新增了此偏差控制选项。它只是筛选条件，并不能证明指针链稳定。<sup>[[1]](#references)</sup>

当结构移动过于频繁，无法进行指针扫描时，可以挂钩访问该结构的指令。将实时对象指针从寄存器捕获到已分配的符号中。这通常更适用于实体列表和托管对象。

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>追踪代码，而非扫描数值

当数值被直接修改时，使用 **找出是什么写入了此地址**。当你需要找到所属对象，或写入操作通过复制的数据进行时，使用 **找出是什么访问了此地址**。在目标程序中仅触发一个操作，然后比较命中次数和寄存器状态。

**Ultimap 2** 在受支持的 Intel CPU 上使用 Intel Processor Trace。它记录执行的控制流，相较于逐条单步执行，造成的中断更少。筛选出在目标操作发生时执行的代码，并移除在空闲捕获期间也执行的代码。Intel PT 并非隐身功能。目标程序仍可检测到追踪、计时变化或 Cheat Engine 本身。<sup>[[1]](#references)</sup>

Cheat Engine 7.5 还新增了由 Windows 提供的 Intel PT 接口。较旧的、基于 DBVM 的 Ultimap 模式与 Intel PT 模式对硬件和操作系统的要求不同。不要假设支持 DBVM 的 CPU 也支持 Intel PT。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>调试器与断点的选择

选择满足需求且干扰最小的调试器：

- **Windows 调试器**操作简单，但会产生常规调试事件。反调试检查可以检测到它。
- **VEH 调试器**通过向量化异常处理程序处理断点。它可以绕过一些基本的调试器检查，但并非隐形。
- **硬件断点**不会修改指令字节，但 x86/x64 只提供少量调试寄存器槽位。
- **软件断点**会将一个字节替换为 `INT3`。它们很容易被检测到，也可能与完整性检查冲突。
- **DBVM 调试器**会将某些操作移至来宾操作系统之下执行。它拥有更高的权限，若配置不当，可能导致宿主机崩溃。

当没有足够空间容纳常规相对跳转时，Cheat Engine 7.5 可以使用基于异常处理程序和 `INT3` 的单字节跳转。请将其视为软件断点。验证异常处理流程，不要假设它能绕过反篡改检查。<sup>[[1]](#references)</sup>

DBVM 是虚拟机监控程序，不是通用的隐身开关。仅在一次性实验环境中使用。不要让不受信任的代码访问其控制接口。内核级反作弊和终端安全产品仍可能检测到该驱动、虚拟机监控程序状态或被修改的内存。

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>托管运行时与近期的 7.6/7.7 功能

对于 Mono、IL2CPP、.NET 和 Java 目标，如果有运行时元数据可用，优先使用它，而不是盲目扫描。打开 **Mono → 激活 Mono 功能** 或相应的运行时信息窗口。先定位类、字段或方法。然后，如果托管方法已由 JIT 编译，再使用本机反汇编。

7.6 系列新增了仅针对可执行内存签名的 `AOBSCANEX`、`gdbserver` 调试器接口、Java 元数据检查、更快的 IL2CPP 枚举，以及一种指针扫描选项，可忽略 ARM 内存标记所用的指针高位字节。7.7 系列新增了原生 Linux 版本、`HOOK`/`UNHOOK`、`aobscanfunction`、更完善的 Mono 泛型方法查找、改进的 PDB 结构支持，以及基本的 Unreal Engine 结构解析。<sup>[[3]](#references)</sup>

这些新增功能可实现一套实用的工作流程：

1. 从元数据中解析托管方法或静态字段。
2. 跟踪或反汇编为该方法生成的本机代码。
3. 使用 `AOBSCANEX` 或 `aobscanfunction` 定位稳定的可执行代码签名。
4. 生成可撤销的钩子。保留原始指令，并验证禁用钩子的流程。
5. 每次目标更新后都重新检查签名。匹配成功并不意味着周边逻辑的含义仍然相同。

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>使用 `ceserver` 连接远程目标

`ceserver` 可向 Cheat Engine 图形界面提供进程枚举、内存访问和调试功能。官方版本支持 Linux 和 Android。在目标设备上运行相应架构的版本，然后通过**网络**选项卡进行连接。在 Android 上，转发默认端口可避免将其暴露在网络上：<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

第三方 `frida-ceserver` 桥接程序可为 iOS 目标提供兼容 Cheat Engine 的接口。它不是官方的 `ceserver`，支持的操作也可能有所不同。<sup>[[2]](#references)</sup>

请假定该协议授予调试器级别的访问权限。将其绑定到环回地址，或通过 SSH/ADB 隧道进行访问。切勿将 TCP 52736 暴露到不受信任的网络。会话结束后停止服务器。

## <span class="translation-source-anchor" id="operational-safety"></span>操作安全

仅连接到你拥有或获准测试的软件。不要在在线游戏或生产环境的终端旁运行 Cheat Engine。内存写入、注入代码、驱动程序和 DBVM 都可能导致目标崩溃或损坏。<sup>[[3]](#references)</sup>

从官方网站下载版本，或编译已发布的源代码。安全产品通常会将内存编辑器、调试器及其驱动程序归类为黑客工具。不要全局关闭主机防护。请使用专用虚拟机或实验主机，并在运行前验证程序文件。<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Cheat Engine 7.5 发行说明](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [用于远程目标的 frida-ceserver 桥接程序](https://github.com/gmh5225/frida-ceserver)
- [3] [Cheat Engine 官方发布消息](https://www.cheatengine.org/)
- [4] [Cheat Engine Wiki：Auto Assembler AOB](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
