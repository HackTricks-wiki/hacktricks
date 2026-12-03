# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>可写系统 PATH + DLL 劫持提权

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>简介

如果你可以**写入系统范围的 `PATH` 中的目录**（而不仅仅是你的用户 `PATH`），就可能在系统上**提升权限**。

当权限更高的服务或进程尝试加载某个 DLL，但该 DLL 不存在于较早的搜索位置，最终转而搜索可写的系统 `PATH` 目录时，就可以利用**DLL 劫持**。

可写的 Machine `PATH` 条目只是一个**利用基础**，并不能证明可以执行代码。对于使用标准搜索顺序的未打包应用程序，搜索到 `PATH` 之前会依次检查重定向、API 集、SxS、已加载模块列表、KnownDLLs、应用程序目录和 Windows 目录，以及当前目录。完整路径或 `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` 策略可能会完全排除 `PATH`。<sup>[[4]](#references)</sup>

有关**DLL 劫持**的更多信息，请参阅：

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>使用 DLL 劫持进行提权

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>查找缺失的 DLL

首先，**找出一个进程**：它以**更高权限**运行，并尝试**从可写的系统 `PATH` 目录加载 DLL**。

请记住，这种技术依赖的是**Machine/System PATH** 条目，而不只是**User PATH**。因此，在花时间使用 Procmon 之前，最好先枚举**Machine PATH** 条目，并检查哪些条目可写：<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

ACL 文本可能会产生误导，因为组成员身份、拒绝 ACE 和继承权限都会影响最终结果。在获得授权的测试中，可以通过创建/删除探测来检查**当前令牌的有效访问权限**（此操作具有侵入性，可能触发警报）：<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>确认目标进程的有效 `PATH`

从注册表读取的 Machine `PATH` 是配置数据；加载器使用的是**目标进程**的环境块。每个进程都有自己的环境块，子进程通常会继承父进程环境的副本。因此，长时间运行的服务可能保留较旧的值，而使用自定义环境启动的服务，其环境也可能与 shell 中看到的值不同。应将 Procmon 观察到的目标 PID 对确切目录发起的探测视为事实依据；在实验环境中更改 `PATH` 后，应重启相关进程树或重新启动系统，再判断是否不会发生该查找。<sup>[[5]](#references)</sup>

这类情况下的问题在于，这些进程可能已经在运行。若要识别服务尝试加载但失败的 DLL，请尽早启动 Procmon（在这些进程启动之前），然后：

> [!WARNING]
> 将用户可写目录添加到 Machine `PATH` 中，会**造成易受攻击的条件**。仅在隔离的研究虚拟机中这样做，以查明哪些高权限进程会访问 `PATH`；在受评估的主机上，应监视现有的可写条目，不要更改系统配置。<sup>[[1]](#references)</sup>

- **创建**文件夹 `C:\privesc_hijacking`，并将路径 `C:\privesc_hijacking` 添加到**系统 Path 环境变量**。你可以**手动**完成，也可以使用 **PS**：

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- 启动 **`procmon`**，然后转到 **`Options`** --> **`Enable boot logging`**，并在提示框中按 **`OK`**。
- 然后，**重新启动**。计算机重启后，**`procmon`** 将尽快开始**记录**事件。
- 一旦 **Windows** **启动后，再次执行 `procmon`**，它会告知你它一直在运行，并会**询问你是否要将**事件保存到一个 文件中。选择 **是**，然后**将事件保存到文件中**。
- **文件** **生成** **后**，**关闭**已打开的 **`procmon`** 窗口，然后**打开事件文件**。
- 添加以下**筛选器**，以找出所有尝试从可写 System Path 文件夹**加载 DLL 的进程**：

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **仅当服务启动过早，无法通过其他方式观察时，才需要启用启动日志记录**。如果你可以**按需触发目标服务/程序**（例如，通过与其 COM 接口交互、重启服务或重新启动计划任务）， 通常保留一个带筛选器的常规 Procmon 捕获会更快，例如 **`Path contains .dll`**、**`Result is NAME NOT FOUND`** 和 **`Path begins with <writable_machine_path>`**。

### <span class="translation-source-anchor" id="missed-dlls"></span>未捕获的 DLL

在一台免费的**虚拟（vmware）Windows 11 计算机**上运行后，我得到了以下结果：

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

在这种情况下，请忽略 `.exe` 结果。缺失 DLL 的探测来自：

| 服务                         | DLL                | CMD 命令行                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| 任务计划程序 (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| 诊断策略服务 (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

以下示例使用了本文中描述的技术：[**滥用 `WptsExtensions.dll` 提升权限**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>其他值得进一步筛查的候选项

`WptsExtensions.dll` 是一个很好的例子，但它并不是特权服务中反复出现的唯一**幽灵 DLL**。现代狩猎规则和公开的劫持目录仍在追踪以下名称：<sup>[[2]](#references)</sup>

| 服务 / 场景 | 缺失 DLL | 备注 |
| --- | --- | --- |
| 任务计划程序 (`Schedule`) | `WptsExtensions.dll` | 在客户端系统上，这是一个经典的 **SYSTEM** 候选项。当可写目录位于**计算机 PATH** 中，且服务在启动期间探测该 DLL 时，此项尤其有用。 |
| Windows Server 上的 NetMan | `wlanhlp.dll` / `wlanapi.dll` | 在**服务器版本**中值得关注：该服务以**SYSTEM**身份运行，并且在某些版本中，**普通用户可以按需触发**，因此比只能通过重启触发的情况更好。 |
| 连接设备平台服务（`CDPSvc`） | `cdpsgshims.dll` | 通常首先会以 **`NT AUTHORITY\LOCAL SERVICE`** 身份运行。这往往也足够了，因为该令牌具有 **`SeImpersonatePrivilege`**，因此可以将其与[RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md)串联使用。 |

将这些名称视为**排查线索**，而非必定奏效的办法：它们取决于**SKU/版本**，微软也可能在不同版本间改变其行为。关键在于查找**会遍历计算机级 PATH 的特权服务中缺失的 DLL**，尤其是当该服务可以**无需重启即可再次触发**时。

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>武器化前先验证候选项

仅有一个`NAME NOT FOUND`事件并不足够。放置载荷前，请验证完整链条：<sup>[[1]](#references)[[4]](#references)</sup>

1. 该事件对应预期的**PID、命令行、服务帐户和完整性级别**，并且缺失的路径确实是可写的计算机级`PATH`目录。
2. 对于相同的 DLL 基名称，之前的目录都没有返回`SUCCESS`，并且该模块也没有通过已加载模块列表、KnownDLLs、重定向或 SxS 清单得到满足。
3. 低权限用户调用预期触发方式时，探测会再次发生。仅在启动时查找虽然可用，但在实际操作上远不如按需触发。
4. 载荷架构必须与进程匹配。如果应用程序之后会解析导出项，请代理合法 DLL 或导出预期符号；参见[创建和编译 DLL](README.md#creating-and-compiling-dlls)。
5. 首先使用无害的金丝雀 DLL，记录 PID、身份和时间戳。在 Procmon 中，应确认从植入路径成功发生 **`Load Image`**，而不要想当然地认为此前的文件探测导致了代码执行。

### <span class="translation-source-anchor" id="exploitation"></span>漏洞利用

要**提升权限**，劫持 **`WptsExtensions.dll`**。确定**路径**和**名称**后，生成恶意 DLL。

你可以[**尝试使用以下任一示例**](README.md#creating-and-compiling-dlls)。可以运行诸如获取反向 shell、添加用户、执行信标等载荷……

> [!WARNING]
> 请注意，**并非所有服务都以** **`NT AUTHORITY\SYSTEM`** 身份运行。有些服务以 **`NT AUTHORITY\LOCAL SERVICE`** 身份运行，其**权限较少**，因此滥用这些服务可能无法创建新用户。\
> 不过，该帐户具有 **`SeImpersonatePrivilege`** 用户权限，因此你可以使用[**Potato 工具套件来提升权限**](../roguepotato-and-printspoofer.md)。在这种情况下，反向 shell 比尝试创建用户更合适。

**任务计划程序**服务通常以 **`NT AUTHORITY\SYSTEM`** 身份运行，但请核实实际部署情况，不要仅凭服务名称推断执行身份：<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

**生成恶意 DLL 后**（_我这里使用了 x64 反向 shell，成功拿到了 shell，但 Defender 因为它是用 msfvenom 生成的而将其终止_）， 将其以**WptsExtensions.dll**为名保存在可写的 System Path 中，然后**重启**计算机（或重启服务，或采取任何必要措施来重新运行受影响的服务/程序）。

服务重新启动后，**DLL 应该会被加载并执行**（你可以**再次使用** **Procmon**技巧，检查**库是否按预期加载**）。

> [!NOTE]
> 触发前先规划清理步骤。服务可能会继续映射 DLL 并锁定文件，直到服务停止；对于 `WptsExtensions.dll`，停止任务计划程序需要提升权限。取得预期上下文后，安全地停止目标、移除有效载荷，并恢复任何仅用于实验环境的 `PATH` 更改。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>修复与检测

从每个 Machine `PATH` 目录中移除权限过宽的写入授权，并删除过时条目。开发人员应通过完整路径加载可信库，或使用 `SetDefaultDllDirectories` / `LoadLibraryEx` 搜索标志限制解析范围。防御人员可以关联 Machine `PATH` 的更改，以及特权进程从非系统、用户可写目录加载 DLL 的行为。<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Windows DLL 劫持（希望这次说清楚了）](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [为实现持久化或权限提升而加载的可疑 DLL](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL 劫持 – Windows 权限提升](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [动态链接库搜索顺序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [环境变量](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
