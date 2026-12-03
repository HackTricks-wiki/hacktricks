# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>使用 Autoruns 提权

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** 可用于在**启动时**运行程序。使用以下命令查看哪些二进制文件已设置为在启动时运行：

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>计划任务

可以将**任务**安排为按**特定频率**运行。使用以下命令查看哪些二进制文件已安排运行：

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

使用 `/sc ONLOGON /rl HIGHEST` 创建的任务会请求其注册主体**可用的最高运行级别**；仅使用该开关不会更改该主体，也不会绕过 UAC。低权限进程无法注册最高运行级别的任务，也无法将 SYSTEM 选为任务身份。请将上面的示例视为已提升权限的调用方执行的操作，而不是从标准用户提权至 SYSTEM 的途径。<sup>[[8]](#references)</sup>

即使任务定义和操作文件受到保护，以 SYSTEM 身份运行的已启用任务仍值得审查。[任务计划程序要求拥有该任务的执行权限，才能按需运行该任务](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)。如果低权限用户拥有该权限，请检查具体操作，尤其是会修改 Active Directory ACL 或重置帐户保护设置的 PowerShell 脚本。检查任务的 `AllowDemandStart` 设置，并验证脚本的输入和效果；仅拥有启动固定任务的权限，并不意味着可以执行任意代码。

## <span class="translation-source-anchor" id="folders"></span>文件夹

位于**启动文件夹中的所有二进制文件都会在启动时执行**。常见的启动文件夹如下文所列，但具体启动文件夹由注册表指定。[阅读本文了解其位置。](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

高权限用户的启动项可能会启动一个受保护的脚本，而该脚本会反复从其他用户可写的目录中打开文件。在将该目录视为提权途径之前，请检查启动项的**实际登录身份**、脚本的输入目录及其 ACL，以及具体操作。特别是，[`hh.exe` 可打开已编译的 HTML 帮助（`.chm`）文件](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program)；如果脚本将调用方提供的文件传递给它，即使检查了文件名或开头的字节，也会跨越内容信任边界。[HTML 帮助策略可以限制可执行快捷方式](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands)，因此请确认已安装的策略以及可访问内容的行为。仅凭 `.chm` 扩展名或魔数，无法证明会执行更高权限的代码。枚举时请检查自动运行项、进程命令行和路径权限，但不要打开不可信文件。

当高权限用户从其他用户可以替换文件的文档文件夹中**手动打开** `.chm` 文件时，也存在同样的内容信任边界。请确认具体文件和父目录的写入权限、实际查看者的身份及打开事件，以及生效的 HTML 帮助策略。文件夹可写，或有人要求审查文档，都不能证明高权限身份打开了攻击者控制的内容。

> **供参考**：归档文件解压中的*路径遍历*漏洞（例如 WinRAR 7.13 之前版本中遭利用的漏洞——CVE-2025-8088）可被用于在解压过程中**将有效载荷直接放入这些启动文件夹**， 从而在用户下次登录时执行代码。有关此技术的深入分析，请参阅：


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>注册表

> [!TIP]
> [从此处开始的注释](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f)：注册表项 **Wow6432Node** 表示你使用的是 64 位 Windows 版本。操作系统使用此项，为在 64 位 Windows 版本上运行的 32 位应用程序显示 HKEY_LOCAL_MACHINE\SOFTWARE 的单独视图。

### <span class="translation-source-anchor" id="runs"></span>运行

**常见的** AutoRun 注册表项：

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

名为 **Run** 和 **RunOnce** 的注册表项用于在用户每次登录系统时自动运行程序。作为注册表项数据值的命令行长度不得超过 260 个字符。<sup>[[2]](#references)</sup>

**服务运行项**（可控制服务在启动期间是否自动启动）：

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx：**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

在 Windows Vista 及更高版本中，不会自动生成 **Run** 和 **RunOnce** 注册表项。这些项中的条目可以直接启动程序，也可以将程序指定为依赖项。例如，要在登录时加载 DLL 文件，可以使用 **RunOnceEx** 注册表项以及一个“Depend”项。以下示例通过添加注册表项，在系统启动期间执行“C:\temp\evil.dll”：<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **利用方式 1**：如果你能在 **HKLM** 中提及的任一注册表项下写入内容，那么当其他用户登录时，你就能提升权限。

> [!TIP]
> **利用方式 2**：如果你能覆盖 **HKLM** 中任一注册表项所指向的二进制文件，就能将其替换为含有后门的文件；当其他用户登录时，该后门便会运行，从而提升权限。

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>启动路径

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

放置在 **Startup** 文件夹中的快捷方式会在用户登录或系统重启时自动触发服务或应用程序启动。**Startup** 文件夹的位置由注册表针对**本地计算机**和**当前用户**范围分别定义。这意味着，添加到这些指定 **Startup** 位置的任何快捷方式，都会确保所链接的服务或程序在登录或重启后启动， 这是一种安排程序自动运行的简便方法。<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> 如果你能覆盖 **HKLM** 下的任何 \[User] Shell Folder，就可以将其指向你控制的文件夹，并放置一个后门，使其在用户每次登录系统时运行，从而提升权限。

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### <span class="translation-source-anchor" id="userinitmprlogonscript"></span>用户初始化 MPR 登录脚本

- `HKCU\Environment\UserInitMprLogonScript`

此用户专属的注册表值可以指向一段脚本或命令，该脚本或命令会在该用户登录时执行。它主要是一种**持久化**机制，因为它只会在受影响用户的上下文中运行，但在后渗透和自动运行项审查期间仍值得检查。<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> 如果你能为当前用户写入此值，就可以在下次交互式登录时重新触发执行，而无需管理员权限。如果你能为其他用户的注册表配置单元写入此值，那么当该用户登录时，你可能就能获得代码执行能力。

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- 优先使用完整路径，指向目标用户已可读取的 `.bat`、`.cmd`、`.ps1` 或其他启动器文件。
- 此设置会在注销或重启后继续生效，直到被移除。
- 与 `HKLM\...\Run` 不同，此设置本身**不会**授予提权能力；它属于用户范围的持久化机制。

### <span class="translation-source-anchor" id="winlogon-keys"></span>Winlogon 注册表项

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

通常，**Userinit** 注册表项被设置为 **userinit.exe**。但是，如果修改了此注册表项，用户登录时，**Winlogon** 也会启动指定的可执行文件。类似地，**Shell** 注册表项应指向 **explorer.exe**，这是 Windows 的默认 shell。<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> 如果你能覆盖该注册表值或二进制文件，就能够提升权限。

### <span class="translation-source-anchor" id="policy-settings"></span>策略设置

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

检查 **Run** 注册表项。

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### <span class="translation-source-anchor" id="alternateshell"></span>备用 Shell

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>更改安全模式命令提示符

在 Windows 注册表的 `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot` 下，有一个 **`AlternateShell`** 值，默认设置为 `cmd.exe`。这意味着，在启动时选择“带命令提示符的安全模式”（按 F8），系统会使用 `cmd.exe`。但是，你可以将计算机设置为自动以此模式启动，无需按 F8 并手动选择。

创建一个可自动以“带命令提示符的安全模式”启动的启动选项，步骤如下：<sup>[[5]](#references)</sup>

1. 更改 `boot.ini` 文件属性，移除只读、系统和隐藏标记：`attrib c:\boot.ini -r -s -h`
2. 打开 `boot.ini` 进行编辑。
3. 插入类似下面的一行：`multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. 保存对 `boot.ini` 的更改。
5. 恢复文件原有属性：`attrib c:\boot.ini +r +s +h`

- **利用方式 1：** 更改 **AlternateShell** 注册表项可设置自定义命令 shell，可能被用于未经授权的访问。
- **利用方式 2（PATH 写入权限）：** 如果对系统 **PATH** 变量中的任意部分具有写入权限，尤其是位于 `C:\Windows\system32` 之前的部分，就可以执行自定义的 `cmd.exe`；如果系统以安全模式启动，这可能成为后门。
- **利用方式 3（PATH 和 boot.ini 写入权限）：** 对 `boot.ini` 具有写入权限，即可启用自动进入安全模式，从而在下次重启时获得未授权访问权限。

要检查当前的 **AlternateShell** 设置，请使用以下命令：

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>已安装的组件

Active Setup 是 Windows 的一项功能，**会在桌面环境完全加载之前启动**。它会优先执行某些命令；这些命令必须完成后，用户登录才能继续。此过程甚至会在触发其他启动项（例如 Run 或 RunOnce 注册表项中的启动项）之前发生。

Active Setup 通过以下注册表项进行管理：

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

这些注册表项下包含多个子项，每个子项对应一个特定组件。特别值得关注的键值包括：

- **IsInstalled：**
  - `0` 表示不会执行该组件的命令。
  - `1` 表示每位用户都会执行一次该命令；如果缺少 `IsInstalled` 值，这也是默认行为。
- **StubPath：** 定义由 Active Setup 执行的命令。它可以是任何有效的命令行，例如启动 `notepad`。

**安全提示：**

- 如果某个注册表项中的 **`IsInstalled`** 设置为 `"1"`，且指定了 **`StubPath`**，则修改或写入该项可能导致命令被未授权执行，并可能被用于提升权限。
- 如果拥有足够的权限，修改任何 **`StubPath`** 值所引用的二进制文件，也可能实现权限提升。

要检查 Active Setup 组件中的 **`StubPath`** 配置，可以使用以下命令：

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>浏览器帮助程序对象

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>浏览器帮助程序对象（BHO）概述

浏览器帮助程序对象（BHO）是为 Microsoft Internet Explorer 添加额外功能的 DLL 模块。每次启动时，它们都会加载到 Internet Explorer 和 Windows 资源管理器中。不过，将 **NoExplorer** 键设为 1 可阻止它们随 Windows 资源管理器实例加载。<sup>[[1]](#references)</sup>

Windows 10 可通过 Internet Explorer 11 支持 BHO，但 Microsoft Edge（较新版本 Windows 中的默认浏览器）不支持 BHO。

要查看系统中注册的 BHO，可以检查以下注册表项：

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

每个 BHO 在注册表中都由其 **CLSID** 表示，作为唯一标识符。每个 CLSID 的详细信息可在 `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}` 下找到。

可以使用以下命令查询注册表中的 BHO：

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Internet Explorer 扩展

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

请注意，注册表中每个 DLL 都会有一个新的注册项，并以 **CLSID** 表示。你可以在 `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}` 中找到 CLSID 信息。

### <span class="translation-source-anchor" id="font-drivers"></span>字体驱动程序

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>打开命令

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>上下文菜单 COM 处理程序

Explorer 上下文菜单处理程序是注册在诸如 `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` 和 `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers` 等项下的 Shell 扩展。处理程序的默认值有时是其键名，通常则是一个 CLSID。根据该 CLSID 找到 `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`；其默认值指定了调用处理程序时加载的 DLL。

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

请检查 32 位和 64 位注册表视图。`HKCR` 合并了按用户和计算机范围的类注册信息，因此请确认进程实际解析到哪个底层项。如果低权限身份可以修改计算机范围的 `InprocServer32` 值，就可能将权限更高的进程重定向到另一个 DLL；但要实现提权，该进程必须调用此处理程序。即使注册表值本身受到保护，可写的 DLL 路径也会带来类似风险。

### <span class="translation-source-anchor" id="image-file-execution-options"></span>映像文件执行选项

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

请注意，所有可以找到自动运行项的位置都[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe) **已搜索过**。不过，如果要获取**更全面的自动执行**文件列表，可以使用 systinternals 提供的 [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)：

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>更多

**在** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup> 中查找更多类似注册表的自动运行项

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [常见的恶意软件持久化机制](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – 启动或登录自动启动执行：注册表 Run 键/启动文件夹](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – 启动或登录初始化脚本：登录脚本（Windows）](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – 自动启动类别（《使用 Windows Sysinternals 工具进行故障排除》第 2 版）](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [如何添加一个启动选项来启动备用 shell？](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Metasploit 总结 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [Metasploit 拉取请求 #21032 – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – 任务的安全上下文](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
