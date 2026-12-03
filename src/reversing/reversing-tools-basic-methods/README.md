# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>逆向工具与基本方法

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>基于 ImGui 的逆向工具

Software:

- ReverseKit：[https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg 用户模式自动化

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Office 文档宏分析

对于可疑的 Office 文档，请检查[VBA 宏垃圾代码和隐藏的 UserForm 控件](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms)。

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows 异常驱动的控制流

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Windows 内核调试

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm 反编译器 / Wat 编译器

Online:

- 使用 [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) 将 wasm（二进制）**反编译**为 wat（易读文本）
- 使用 [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) 将 wat **编译**为 wasm
- 也可以尝试使用 [web-wasmdec](https://wwwg.github.io/web-wasmdec/)进行反编译。

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js / V8 缓存字节码

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>虚拟化载荷与自定义虚拟机

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET 反编译器

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek 是一款反编译器，可**反编译并检查多种格式**，包括**库**（.dll）、**Windows 元数据文件**（.winmd）和**可执行文件**（.exe）。反编译后，可以将程序集保存为 Visual Studio 项目（.csproj）。

其优点在于，如果需要从旧版程序集恢复丢失的源代码，这项操作可以节省时间。此外，dotPeek 提供了便捷的反编译代码导航功能，使其成为进行**Xamarin 算法分析**的理想工具之一。

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

凭借全面的加载项模型和可扩展工具以满足确切需求的 API，.NET Reflector 能节省时间并简化开发。下面来看看这款工具提供的众多逆向工程服务：

- 深入了解数据如何在库或组件中流动
- 深入了解 .NET 语言和框架的实现与用法
- 发现未公开或未记录的功能，更充分地利用所用的 API 和技术。
- 查找依赖项和不同的程序集
- 精确定位代码、第三方组件和库中的错误。
- 可深入调试你使用的所有 .NET 代码的源代码。

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) 和 [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[适用于 Visual Studio Code 的 ILSpy 插件](https://github.com/icsharpcode/ilspy-vscode)：可在任何操作系统上使用（可直接从 VSCode 安装，无需下载 Git。点击**扩展**并**搜索 ILSpy**）。\
如果需要再次**反编译**、**修改**并**重新编译**，可以使用[**dnSpy**](https://github.com/dnSpy/dnSpy/releases)或其仍在积极维护的分支， [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases)。（**右键单击 -> 修改方法**即可更改函数中的内容）。

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>使用 REA 进行无需执行的托管代码检查

**REA**无需加载程序集，即可检查 PE/CLI 元数据和 CIL。先确认工件身份，再检查成员和已声明的本机边界；在使用反编译器或运行程序之前审查可疑调用时，这种方法很有用。<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

进行版本差异比较时，`compare_managed_members`使用原始 CIL/签名标识和解码后的指令指纹，而不会将元数据令牌视为跨构建版本稳定不变。P/Invoke 声明并不能证明本机代码已运行；`verify_managed_native_boundaries`需要匹配的本机导出项或函数证据，才能检查该边界。请将工件摘要、MVID 和未解析的映射与结果一并保留。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy 日志记录

若要让**DNSpy 将一些信息记录到文件中**，可以使用以下代码片段：

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>DNSpy 调试

若要使用 DNSpy 调试代码，需要：

首先，更改与**调试**相关的**程序集特性**：

![DNSpy 日志记录 - DNSpy 调试：首先，更改与调试相关的程序集特性](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

然后点击**编译**：

![DNSpy 日志记录 - DNSpy 调试：然后点击编译](<../../images/image (314) (1).png>)

然后通过 _**文件 >> 保存模块...**_ 保存新文件：

![DNSpy 日志记录 - DNSpy 调试：然后通过“文件 >> 保存模块”保存新文件](<../../images/image (602).png>)

这很有必要，因为如果不这样做，在**运行时**代码会经过多项**优化**，可能导致调试时**断点永远不会命中**，或者某些**变量不存在**。

然后，如果你的 .NET 应用程序由 **IIS** **运行**，可以通过以下方式**重启**：

```
iisreset /noforce
```

然后，要开始调试，应关闭所有已打开的文件，并在**调试选项卡**中选择**附加到进程...**：

![DNSpy 日志记录 - DNSpy 调试：然后，要开始调试，请关闭所有已打开的文件，并在“调试”选项卡中选择“附加到进程”](<../../images/image (318).png>)

然后选择 **w3wp.exe** 以附加到 **IIS 服务器**，并点击 **附加**：

![DNSpy 日志记录 - DNSpy 调试：然后选择 w3wp.exe 以附加到 IIS 服务器，并点击“附加”](<../../images/image (113).png>)

现在我们正在调试该进程，接下来需要停止它并加载所有模块。首先点击 _调试 >> 全部中断_，然后点击 _**调试 >> 窗口 >> 模块**_：

![DNSpy 日志记录 - DNSpy 调试：现在我们正在调试该进程，接下来需要停止它并加载所有模块。首先点击“调试”“全部中断”，然后点击“调试”“窗口”“模块”](<../../images/image (132).png>)

![DNSpy 日志记录 - DNSpy 调试：现在我们正在调试该进程，接下来需要停止它并加载所有模块。首先点击“调试”“全部中断”，然后点击“调试”“窗口”“模块”](<../../images/image (834).png>)

在 **模块** 中点击任意模块，然后选择 **打开所有模块**：

![DNSpy 日志记录 - DNSpy 调试：在“模块”中点击任意模块，然后选择“打开所有模块”](<../../images/image (922).png>)

在 **程序集资源管理器** 中右键点击任意模块，然后点击 **对程序集排序**：

![DNSpy 日志记录 - DNSpy 调试：在“程序集资源管理器”中右键点击任意模块，然后点击“对程序集排序”](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Java 反编译器

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>调试 DLL

### <span class="translation-source-anchor" id="using-ida"></span>使用 IDA

- **加载 rundll32**（64 位使用 C:\Windows\System32\rundll32.exe，32 位使用 C:\Windows\SysWOW64\rundll32.exe）
- 选择 **Windbg** 调试器
- 选择“**在库加载/卸载时暂停**”

![调试 DLL - 使用 IDA：选择“在库加载/卸载时暂停”](<../../images/image (868).png>)

- 配置执行的**参数**，填入 **DLL 的路径**以及要调用的函数：

![调试 DLL - 使用 IDA：配置执行参数，填入 DLL 的路径以及要调用的函数](<../../images/image (704).png>)

然后，开始调试时，**每个 DLL 加载时都会暂停执行**；当 rundll32 加载你的 DLL 时，执行就会暂停。

此方法会在模块加载事件发生时暂停，但与下面的 x64dbg 工作流程相比，到达已加载 DLL 的入口点不那么直接。

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>使用 x64dbg/x32dbg

- **加载 rundll32**（64 位使用 C:\Windows\System32\rundll32.exe，32 位使用 C:\Windows\SysWOW64\rundll32.exe）
- **更改命令行**（_文件 --> 更改命令行_），并设置 DLL 的路径以及要调用的函数，例如：“C:\Windows\SysWOW64\rundll32.exe” “Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll”,DLLMain
- 更改 _Options --> Settings_，然后选择“**DLL Entry**”。
- 然后**开始执行**，调试器会在每个 DLL 主函数处暂停；之后某个时刻，你会**在 DLL 的入口点处暂停**。接下来，只需找到你想设置断点的位置。

请注意，在 win64dbg 中，无论因何种原因暂停执行，都可以在 **win64dbg 窗口顶部**查看**当前所在的代码**：

![使用 IDA - 使用 x64dbg/x32dbg：请注意，在 win64dbg 中，无论因何种原因暂停执行，都可以在 win64dbg 窗口顶部查看当前所在的代码](<../../images/image (842).png>)

此指示器可确认执行已在你要调试的 DLL 内暂停。

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>图形界面应用 / 电子游戏

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) 是一款实用程序，可用于查找运行中的游戏将重要数值存储在内存中的位置并修改这些数值。更多信息：


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) 是 GNU 项目调试器 (GDB) 的前端和逆向工程工具，专注于游戏。不过，它也可用于任何与逆向工程相关的工作

[**Decompiler Explorer**](https://dogbolt.org/) 是一个面向多种反编译器的 Web 前端。此 Web 服务可让你比较不同反编译器对小型可执行文件的反编译结果。

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot PCK 解密与项目恢复

对于已发布的 Godot 游戏，请在独立的 `.pck` 文件、附加或嵌入的可执行文件包，或 APK 的 `assets` 目录中找到其 PCK。[gore](https://github.com/figurophobia/gore) 可检查并提取该包， 而完整的脚本和资源重建则需要 GDRE Tools（运行 `gore setup` 可安装，或使用 `--gdre`）。此工具在该工作流程中支持 Godot 4.x 的 PCK 格式 v2–v4；它可以检测 v1 标头，但使用 v1 格式时必须提供密钥。<sup>[[25]](#references)</sup>

自动恢复密钥需要加密的文件表；如果只有文件内容经过加密，则应提供已知密钥。恢复失败并不能证明该包未加密。<sup>[[28]](#references)</sup>

密钥搜索**并非** AES-256 密钥空间攻击。加密的文件表会暴露其明文的 MD5、明文长度、IV 和 AES-256-CFB 密文。<sup>[[27]](#references)</sup> `gore` 会将游戏可执行文件或相邻文件中连续 32 字节的数据作为候选密钥进行测试。它会根据解密后的路径长度和前缀是否合理来筛选候选项， 然后通过解密整个文件表并检查其 MD5，来确认二进制扫描命中的候选项。<sup>[[26]](#references)[[28]](#references)</sup>它会先搜索已初始化的 PE/ELF 数据段，若未找到则回退到全文件扫描；`--scan` 会将其他候选文件也纳入搜索。<sup>[[28]](#references)</sup>

如果未找到嵌入的密钥，则会尝试一个小型内置密码列表；`--wordlist` 可指定其他候选项。每个密码都会以引擎派生的密钥表示形式、补零后的字面值或 64 位十六进制字符密钥进行测试。与二进制扫描命中的候选项不同，在此实现中，词表命中的候选项只会通过路径结构筛选。请打开该包并验证提取出的资源，以确认这些候选项。<sup>[[26]](#references)[[28]](#references)</sup>

本地获取游戏文件后，请选择分析所需的阶段。`recover` 会调用 GDRE 来重建一个可打开的项目，而 `extract` 只会解包原始文件。`key` 会输出一个候选密钥，供其他工具使用。<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>使用 REA 进行有证据支撑的原生代码分析

**REA** 通过 CLI 和 MCP 提供 Hopper、Ghidra 和 IDA 分析功能。它需要 Node.js 22.x（至少 22.19）、24.x（至少 24.11）或 26+，以及 npm。先配置现有的原生代码分析提供程序；运行 `rea providers --json` 查看，并在多个提供程序都支持目标时明确选择一个。在下方用清单中观察到的函数名称或地址替换 `0x1000`。<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

从特征字符串或符号入手，跟踪引用和调用者，然后使用 `rea decompile` 检查选定函数的详情和伪代码。REA 会将会话绑定到所选提供程序，而不会在失败后悄然改用其他提供程序。对于可重复执行的查询，`--snapshot PATH` 仅在制品字节、提供程序、设置、操作和参数均匹配时才会复用；快照是本地缓存，并非已保存的提供程序数据库。保留返回的证据以及明确标示的未知项，不要把推断出的路径或反编译器文本当作原始源代码。<sup>[[16]](#references)[[18]](#references)</sup>

有关从 JavaScript/Electron 入口进入原生扩展的内容，请参阅 [Electron 桌面应用](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea)。

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>通过本地 TCP 桥接进行脚本化 IDA 和 Ghidra 分析

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) 在**已打开**的 IDA 数据库或 Ghidra CodeBrowser 程序中运行，允许独立脚本查询和修改该分析数据库。从 IDA 的 Python CLI 运行 `ID_Server.py`（`import ID_Server`），或从 Ghidra 的脚本管理器运行 `Ghidra_Server.py`。IDA 从端口 `5073` 开始绑定到 `127.0.0.1`，并继续扫描更高端口。当前的 Ghidra 脚本从端口 `5093` 开始，并依次尝试十个端口，直到 `5102`；其 Java 套接字绑定到通配地址，而非仅绑定到环回地址。连接前，请检查实例显示的端口。与无头分析器不同，此桥接操作的是该 GUI 实例中当前打开的程序。<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

每个连接**发送一条以换行符结尾的命令**，并读取以换行符结尾的响应。结果通常为 JSON。例如，找到与输入路径相关的导入 API 后，`IMPORTXREF` 可查找其调用位置；随后，`DECOMP_XREF` 可对所选地址的调用者进行批量反编译。`FUNC` 用于检查函数， 而 `PCODE` 会返回反编译器的中间表示。请使用当前数据库中的地址，而不要使用从重定位基址不同的二进制文件中复制的地址。下例使用 IDA 的默认端口；对于 Ghidra，请使用其脚本显示的端口。<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

同一通道也可以**更改分析数据库**：`RENAME_FUNC`、`RETYPE`、`SETCONV`、`DEFSTRUCT`/`SETFIELD`、`MAKEFUNC` 和 `PATCH` 可修改名称、类型、结构定义、函数边界或存储的字节。`PATCH` 是对数据库的编辑，**并不**能证明实时进程已被修补。这两个监听器都未说明是否提供身份验证。IDA 仅监听环回地址，但 Ghidra 可能可通过网络接口访问；使用 Ghidra 监听器时，请限制其访问范围。`QUIT` 可停止任一监听器， IDA 还提供 `ida_bridge_stop()`。<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM 和 MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Shellcode

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>使用 BlobRunner 调试 shellcode

[**BlobRunner**](https://github.com/OALabs/BlobRunner) 会分配 **shellcode**，打印其**内存地址**，然后暂停执行。\
附加 IDA 或 x64dbg 等调试器，在打印出的地址处设置断点，然后恢复执行以调试 shellcode。

GitHub 发布页面包含已编译版本的压缩包：[https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
你可以在以下链接中找到略作修改的 BlobRunner 版本。要编译它，只需**在 Visual Studio Code 中创建 C/C++ 项目，复制并粘贴代码，然后进行构建**。


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>使用 jmp2it 调试 shellcode

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) 与 BlobRunner 类似。它会分配 shellcode 并进入无限循环。附加调试器，恢复执行**2–5 秒**，在该循环内暂停，然后单步执行到后续调用；该调用会将执行转移到已分配的 shellcode。

![调试器在 jmp2it 的无限循环中暂停，位置紧接着调用已分配的 shellcode 之前](<../../images/image (509).png>)

你可以在[发布页面中下载编译好的 jmp2it 版本](https://github.com/adamkramer/jmp2it/releases/)。

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>使用 Cutter 调试 shellcode

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) 是 radare 的图形界面。使用 Cutter，你可以模拟 shellcode 并动态检查它。

请注意，Cutter 提供“打开文件”和“打开 Shellcode”选项。就我而言，将 shellcode 作为文件打开时，它能正确反编译；但将其作为 shellcode 打开时则不行：

![Cutter 将相同字节分别作为文件和 shellcode 打开时显示了不同的分析结果](<../../images/image (562).png>)

若要从指定位置开始模拟，请在那里设置断点；显然，Cutter 会自动从该处开始模拟：

![启动 Cutter 模拟前，在所需的 shellcode 入口处设置断点](<../../images/image (589).png>)

![Cutter 模拟器在选定的 shellcode 断点处暂停](<../../images/image (387).png>)

例如，你可以在十六进制转储中查看堆栈：

![在 Cutter 的十六进制转储中查看模拟的 shellcode 堆栈](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>反混淆 shellcode 并获取已执行的函数

你可以试试 [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152)。\
它会告诉你 shellcode 使用了**哪些函数**，以及它是否会在内存中自行**解码**。

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg 还提供图形化启动器，你可以在其中选择所需选项并执行 shellcode

![用于选择 shellcode 仿真和跟踪选项的 scDbg 图形化启动器](<../../images/image (258).png>)

**创建转储**选项会在 shellcode 于内存中动态发生变化时转储最终的 shellcode（便于下载解码后的 shellcode）。**起始偏移**可用于从特定偏移处开始执行 shellcode。**调试 Shell**选项可用于通过 scDbg 终端调试 shellcode（不过，我觉得前面介绍的选项更适合这一用途，因为你可以使用 Ida 或 x64dbg）。

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>使用 CyberChef 反汇编

将 shellcode 文件作为输入上传，并使用以下配方对其进行反编译： [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>MBA 混淆的去混淆

**混合布尔-算术（MBA）** 混淆会将 `x + y` 之类的简单表达式隐藏在混合了算术运算（`+`、`-`、`*`）和位运算符（`&`、`|`、`^`、`~`、移位）的公式背后。关键在于，这些恒等式通常只在**固定宽度的模运算**下成立，因此进位和溢出都很重要：

```c
(x ^ y) + 2 * (x & y) == x + y
```

如果使用通用代数工具简化这类表达式，很容易得出错误结果，因为这些工具忽略了位宽语义。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>实用工作流程

1. 保留从提升后的代码/IR/反编译器输出中获得的**原始位宽**（`8/16/32/64` 位）。
2. 尝试简化之前，先**对表达式分类**：
   - **线性**：位运算原子的加权和
   - **半线性**：线性项加上常量掩码，例如 `x & 0xFF`
   - **多项式**：包含乘积
   - **混合型**：乘积与位逻辑交织出现，通常还包含重复子表达式
3. 使用随机测试或 SMT 证明来**验证每个候选改写**。如果无法证明等价，就保留原始表达式，不要猜测。

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>通过缩小执行片段绕过控制流扁平化

通常没有必要恢复完整的控制流图。对于控制流扁平化、不透明谓词、大型分发器或大量使用 MBA 的代码，可以从加密数据块和输出缓冲区的引用出发，追踪到对它们进行转换的最小例程。然后只复现该数据流片段，或单独执行它；如果可以直接初始化相关状态，就不需要分发器。<sup>[[7]](#references)</sup>

一种实用的工作流程如下：<sup>[[7]](#references)</sup>

1. 盘点可执行段和数据段、重定位项及交叉引用。导出 `.rodata` 中的候选表，同时保留其字节顺序和元素宽度。
2. 找出最后一个写入明文或输出缓冲区的例程。记录其输入、引用的表、导入函数调用及所需的全局状态。
3. 仅将这些操作提升为定宽 Python 模型。如果该代码片段仍依赖过多状态，就用 Unicorn、QEMU 或调试器调用该例程，并钩取无关的导入函数，而不是模拟整个程序。
4. 验证提取器确实从给定二进制文件中推导输出：移除静默回退，搜索其中是否嵌入答案，并使用字符串、密钥、标识符、布局和混淆种子均已更改的未知构建版本进行测试。

适合初步排查的命令有：<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>识别伪装成常量的 MBA 表达式

一个看似依赖输入的字节表达式，可能会完全抵消输入。提取其表后，在完整的 8 位取值域上计算该表达式；若输出集合只有一个值，就能证明该字节是常量，无需恢复周围的状态机。<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

保留最终掩码，因为原始加法会发生字节宽度的回绕。对于更宽的取值域，可以询问 SMT 求解器：对于两个同宽符号输入，`f(x1) != f(x2)` 是否可满足：`unsat` 可证明函数不变，而 `sat` 则会给出反例，说明不能丢弃该输入。<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>识别受环境影响的解码

反分析检查不一定会触发分支或导致崩溃。解码器可以将传感器结果混入密钥位、不透明谓词常量或扁平化分派器状态中，随后正常继续运行，并在模拟器中生成看似合理但错误的明文。因此，仅修补可见的失败分支并不足够；应跟踪环境探测结果到解码器状态的数据依赖，并在真实设备与模拟器上比较同一代码片段， 再测试强制设定每个传感器结果会如何改变最终缓冲区。<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) 是一款实用的 MBA 简化工具，适用于恶意软件分析和受保护二进制文件逆向工程。它会对表达式分类，并将其交由专用处理流程，而不是对所有表达式都采用同一种通用重写方式。<sup>[[2]](#references)</sup>

快速用法：

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

适用场景：

- **线性 MBA**：CoBRA 会在布尔输入上计算表达式，推导其特征，并并行尝试多种恢复方法，例如模式匹配、ANF 转换和系数插值。
- **半线性 MBA**：通过按位分区重建带常量掩码的原子项，确保被掩码区域仍能正确处理。
- **多项式/混合 MBA**：将乘积分解为核心项，并可将重复子表达式提取为临时变量，然后再简化外层关系。

一种通常值得尝试恢复的混合恒等式示例：

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

它可以化简为：

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>逆向工程笔记

- 最好在 **提升后的 IR 表达式** 或反编译器输出上运行 CoBRA，此前先隔离出精确的计算过程。
- 如果表达式来自掩码算术或窄寄存器，请显式使用 `--bitwidth`。
- 如果需要更强的证明步骤，请查看这里的 Z3 本地说明：


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA 也以 **LLVM pass 插件**（`libCobraPass.so`）的形式提供；如果你想在后续分析 pass 之前规范化含有大量 MBA 的 LLVM IR，这会很有用。
- 对于不受支持且对进位敏感的混合域残余表达式，应将其视为一个信号：保留原始表达式，并手动分析进位路径。

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>还原 XOR 状态控制流平坦化

OLLVM 风格的平坦化器可能会将当前基本块状态保存在两个 64 位寄存器中，并在分发器处通过 XOR 重建状态。每个原始代码块都会写入表示其下一状态的一对值，然后跳回分发器。条件代码块可以使用 `CMOVcc`，根据 CPU 标志替换这对值中的一半，因此只跟踪可见的分支指令会漏掉两个后继块。与间接跳转分发器不同，这种结构可以全程使用直接回边。<sup>[[19]](#references)[[20]](#references)</sup>

要还原控制流图，请找出分发器的比较树和两个状态寄存器，将每个被比较的 XOR 状态映射到其目标代码块，然后追踪每个原始代码块中对这对寄存器的到达定义。对于条件写入，应将设置标志的指令以及 `CMOVcc` 的两种结果都纳入考虑。将每个代码块退出到分发器的跳转改写为已解析出的直接后继或条件分支；无需修补二进制文件，分发器随后便会变得不可达。这是一种完整 CFG 的处理方法；如果只关心一个解码器，上文的[窄化执行切片工作流](#bypass-flattened-control-flow-with-a-narrow-execution-slice)可能更快。<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis)可以在 Binary Ninja 中自动处理这种结构。将 `plugins/DispatchThis` 复制到 Binary Ninja 的用户插件目录，然后重启。在受影响的函数中，打开**函数设置**并选择 `OLLVM_XOR_64`；如果分析没有启动，请使用**分析 → 重新分析所有函数**。此模式会改写 MLIL 控制流边，而非文件字节，并且不需要 Z3 或间接跳转解析器。已在 Binary Ninja 5.3.9757+ 上进行测试；它不会删除每个代码块中无用的状态写入，因此不要将这些写入误认为仍然有效的状态转换。<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

此混淆器会用基于 `mov` 的指令序列替换程序操作，并利用信号/异常处理来改变控制流。详情请见：

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

对于受支持的二进制文件，[demovfuscator](https://github.com/kirschju/demovfuscator) 可以对其进行反混淆。它有若干依赖项。

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

并且[安装 keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md)（`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`）

如果你正在参加**CTF，以下这个查找 flag 的变通方法**可能会非常有用：[https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

要查找**入口点**，可以像下面这样按 `::main` 搜索函数：

![在 Ghidra 中通过搜索包含双冒号 main 的函数名来查找 Rust 入口点](<../../images/image (1080).png>)

在这个例子中，二进制文件名为 authenticator，因此很明显这就是值得关注的 main 函数。\
知道被调用**函数**的**名称**后，可以在**互联网上**搜索这些函数，了解它们的**输入**和**输出**。

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>从 ELF 固件中恢复 Rust 字符串

在 **Rust ELF** 二进制文件中，许多静态字符串并非通过 C 风格的 NUL 结尾指针引用。常见的 `rustc` 布局是在 **`.data.rel.ro`** 中存放一个**指针/长度元组**，指向存储在 **`.rodata`** 中的实际字符串数据：

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

这意味着 `strings` 或 Ghidra 的默认分析可能会合并相邻字符串，或者完全漏掉交叉引用。<sup>[[3]](#references)</sup>

快速工作流：

```bash
readelf -S <bin>
objdump -h <bin>
```

1. 获取 **`.rodata`** 的虚拟地址和大小。
2. 逐字遍历 **`.data.rel.ro`**。
3. 将 `.rodata` 地址范围内的任何值视为候选字符串指针。
4. 将下一个字视为候选长度。
5. 应用合理性筛选条件（例如，保留长度在 **4** 到 **100** 字节之间的字符串）。
6. 从 `.rodata` 中准确读取 `length` 个字节，而不是一直扫描到 `0x00`。

最简提取器逻辑：

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

这在固件逆向分析中尤其有用，因为恢复出的 Rust 字符串通常会揭示 **HTTP 路由、RPC 名称、日志消息、断言、文件名、配置键、命令处理程序以及与身份验证相关的逻辑**。

如果 Ghidra 漏掉了这些字符串，可以运行自定义脚本/插件，应用相同的启发式方法，并在引用到的 `.rodata` 偏移处创建字符串数据。Pen Test Partners 发布的 `rust-strings` 和 `RustStrings.py` 工具是很好的参考，可用于调整此方法，以适配其他**字长、字节序和节区布局**。<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

对于 Delphi 编译的二进制文件，可以使用 [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

如果需要逆向分析 Delphi 二进制文件，我建议使用 IDA 插件 [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

在 IDA 中按 **Alt+F7** 加载 Python 插件，然后选择插件文件。

该插件会执行二进制文件，并在调试开始时动态解析函数名称。开始调试后，再次按下 Start 按钮（绿色按钮或 f9），程序就会在实际代码的开头命中断点。

如果你在图形应用程序中按下某个按钮，调试器就可以在该按钮调用的函数中暂停。

## <span class="translation-source-anchor" id="golang"></span>Go 语言

对于普通的 Go 二进制文件，[IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) 可以恢复运行时结构，并改善 IDA 中的函数名称。按 **Alt+F7** 加载其 Python 插件。

如果需要逆向分析 Golang 二进制文件，我建议使用 IDA 插件 [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

在 IDA 中按 **Alt+F7** 加载 Python 插件，然后选择插件文件。

这样即可解析函数名称。

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>在没有符号表的情况下恢复元数据

经过剥离的 Go 可执行文件仍然需要运行时元数据，才能将程序计数器映射到函数。[GoReSym](https://github.com/mandiant/GoReSym) 使用源自 Go 运行时的代码，定位并解析 `pclntab` 和 `moduledata` 等结构。无需依赖传统符号表，即可恢复函数边界、名称、源代码路径、类型和构建信息。<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

混淆器可能会保留这些结构，使其仍可用，同时替换恢复出的名称。例如，Garble 会对标识符和包路径进行哈希处理，并移除构建、模块和调试信息。<sup>[[12]](#references)</sup>同一包中的各个函数必须使用一致的混淆包标记。根据重复出现的标记对函数分组，从被调用函数、字符串和 API 推断出一个包，再将该包标签传播到整个组。<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>使用 GoResolver 恢复 Garble 名称

[GoResolver](https://github.com/volexity/GoResolver) 将运行时符号提取与干净参考样本生成及控制流图（CFG）匹配相结合。按以下步骤操作：<sup>[[10]](#references)[[13]](#references)</sup>

1. **确定编译器版本。** 首先尝试使用 `BuildInfo` 和嵌入的版本字符串。如果混淆器移除了这些信息，请将捆绑的 Go 运行时部分内容与带版本信息的参考运行时进行比较。在 Volexity 的测试中，只需约 `2%` 的运行时内容，就足以区分 Go 的主要版本。应将其视为经验性优化，而非通用阈值。<sup>[[13]](#references)</sup>
2. **构建匹配用参考样本。** 针对已确定的 Go 版本、目标架构和可能使用的库，生成未混淆的二进制文件。匹配工具链可减少编译器生成的 CFG 差异。<sup>[[10]](#references)[[13]](#references)</sup>
3. **比较函数。** GoGrapher 会匹配函数 CFG，并输出从 `0.0` 到 `1.0` 的归一化分数。它通过对相似指令进行加权比较来匹配基本块。高置信度匹配可将随机化后的函数映射到未混淆的实现。置信度较低的匹配仍可用于识别包或模块。<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **验证并导入。** 根据调用关系、常量、字符串和副作用确认建议的名称，然后使用适用于 IDA 或 Ghidra 的 GoResolver 插件导入 JSON 报告。<sup>[[10]](#references)[[13]](#references)</sup>

安装工具链并运行组合提取器和图匹配器：<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

默认的重要匹配阈值为 `0.9`。`--extract` 和 `--graph` 开关可以分别运行其中一个阶段；默认情况下会同时运行两者，因为恢复出的运行时元数据和 CFG 证据可以相互补充。<sup>[[10]](#references)</sup> CFG 分数是启发式的：内联、构建标志、体系结构和库版本差异都可能改变图的形状，因此应保留尚未解析的函数，而不是强行赋予低置信度的名称。<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>恢复 Go 字符串表

Go 二进制文件会将所有已链接软件包中的字符串字节放在一个连续的表中。表项不以 NUL 结尾，运行时结构也不会公开该表的基址或大小。不过，在不同操作系统和体系结构下，编译器都会先按长度、再按字母顺序排列表项。因此，分析人员找到一个表项后，就可以遍历相邻表项，并利用数据交叉引用将字符串与代码关联起来。<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) 可在 IDA Pro 和 Ghidra 中自动完成这一流程。请先等待自动分析完成，因为该插件依赖数据段交叉引用。它默认以运行时字符串 `entersyscall` 为锚点，随后可以向任一方向扫描，在数据库中定义恢复出的字符串，并导出字符串到引用它们的函数的 JSON 映射。<sup>[[14]](#references)</sup>

按引用函数所属的软件包筛选报告，以便将应用程序或恶意软件代码与已链接库的干扰区分开来。此技术无法恢复被混淆处理破坏的字面量，例如 Garble 的 `-literals` 转换所破坏的内容。但它仍可整理未被混淆的运行时字符串。<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>恢复 Go 运行时类型

Go 会嵌入运行时类型信息，供垃圾回收等功能使用。如果构建信息已被剥离，或反汇编程序未解析这些元数据，指令可能看起来是在加载任意数据地址，并且目标区域仍未进行类型标注。恢复这些元数据后，这些地址会变成易读的类型引用，也更容易了解各软件包的功能。<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) 可以提取符号并将运行时类型解析为 JSON 报告。当前 CLI 使用 `resolve` 子命令：<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

`-y`/`--types` 选项用于启用类型解析。使用 GoResolver 的 IDA Pro 或 Ghidra 插件导入报告，即可定义恢复出的类型，并在分析数据库中应用其引用。在随此功能引入的报告格式中，省略 `-y` 会使 RTTI 地址和恢复类型成员的值为 null。<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver 支持 x86、AMD64、ARM 和 ARM64 架构的 PE、ELF 和 Mach-O 样本，因此同一工作流程适用于来自 Windows、Linux 和 macOS 的 Go 二进制文件。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>编译后的 Python

在本页面中，你可以了解如何从 ELF/EXE 格式的 Python 编译二进制文件中获取 Python 代码：


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - 游戏男孩进阶版

如果你获得了 GBA 游戏的**二进制文件**，就可以使用不同的工具来**模拟**和**调试**它：

- [**no$gba**](https://problemkaputt.de/gba.htm)（_下载调试版_）- 内置带界面的调试器
- [**mgba** ](https://mgba.io)- 内置命令行调试器
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Ghidra 插件
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Ghidra 插件

在 [**no$gba**](https://problemkaputt.de/gba.htm) 中，打开 _**Options --> Emulation Setup --> Controls**_，即可查看如何按下 Game Boy Advance 的**按键**

![no$gba 控制设置界面，显示 Game Boy Advance 按键映射](<../../images/image (581).png>)

按下时，每个**按键都有一个用于识别它的值**：

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

因此，在这类程序中，有趣的部分是**程序如何处理用户输入**。在地址 **0x4000130** 处可以找到常见的函数：**KEYINPUT**。

![Ghidra 中的 GBA 二进制文件视图，显示在地址 0x4000130 处引用 KEYINPUT](<../../images/image (447).png>)

在上一张图中可以看到，该函数由 **FUN_080015a8** 调用（地址：_0x080015fa_ 和 _0x080017ac_）。

在该函数中，执行了一些初始化操作（无关紧要）之后：

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

可以找到以下代码：

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

最后一个 if 检查 **`uVar4`** 是否属于**上一次按下的按键**，且不是当前按键；这也称为松开按键（当前按键存储在 **`uVar1`** 中）。

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

在前面的代码中可以看到，我们将 **uVar1**（存放**按下按键的值**的位置）与一些值进行比较：

- 首先，它会与**值 4**（**SELECT** 按钮）进行比较：在这个挑战中，该按钮会清除屏幕
- 然后，它会将该值与 **8**（**START** 按钮）进行比较；在这个挑战中，该分支会检查输入的代码是否有效。
  - 在这种情况下，变量 **`DAT_030000d8`** 会与 0xf3 比较；如果值相同，就会执行一些代码。
- 在其他所有情况下，程序会检查并递增一个计数器（`DAT_030000d4`）。\
当计数器小于 8 时，按键值会累加到 `DAT_030000d8` 中。

因此，在这个挑战中，知道各个按键的值后，你需要**按下一个长度小于 8、且各值相加结果为 0xf3 的组合。**

**本教程参考资料：** [Nostalgia 挑战题解（存档）](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)。<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>课程

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD)（二进制反混淆）

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [使用 CoBRA 简化 MBA 混淆](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Trail of Bits CoBRA 代码库](https://github.com/trailofbits/CoBRA)
- [3] [解码 Rust 字符串 - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/逆向工程 - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - GBA 逆向分析教程（存档）](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [挫败 AI 辅助逆向工程，或者至少试一试](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [一种基于基本块匹配的控制流图比较方法](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexity GoResolver 代码库](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble 混淆机制](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver：利用控制流图相似性自动反混淆 Go 二进制文件](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexity GoStringExtractor 代码库](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em：Volexity Go 语言工具的更新](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA：逆向分析一切](https://github.com/morluto/rea)
- [17] [REA 托管代码分析](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA CLI 和证据指南](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis：Binary Ninja 控制流反扁平化工作流](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire：PaperCut MF 零日入侵、Java 加载器、Web Shell 和 AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [IDA-Ghidra-bridge 自述文件](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [IDA 桥接服务器实现](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Ghidra 桥接服务器实现](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) 会绑定到通配地址](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore：Godot 逆向工程工具包](https://github.com/figurophobia/gore)
- [26] [gore 密钥恢复实现](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [gore 加密数据块格式](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [gore 命令与恢复实现](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
