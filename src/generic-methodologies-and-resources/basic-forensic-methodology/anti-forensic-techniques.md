# <span class="translation-source-anchor" id="anti-forensic-techniques"></span>反取证技术

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="timestamps"></span>时间戳

攻击者可能会尝试**更改文件的时间戳**以避免被发现。\
可以在 MFT 的属性 `$STANDARD_INFORMATION` \_\_ 和 \_\_ `$FILE_NAME` 中找到时间戳。

这两个属性都包含 4 个时间戳：**修改**、**访问**、**创建**和**MFT 记录修改**（MACE 或 MACB）。

**Windows 资源管理器**和其他工具会显示来自 **`$STANDARD_INFORMATION`** 的信息。

### <span class="translation-source-anchor" id="timestomp---anti-forensic-tool"></span>TimeStomp - 反取证工具

此工具会**修改** **`$STANDARD_INFORMATION`** 中的时间戳信息 **但** **不会**修改 **`$FILE_NAME`** 中的信息。因此，可以**识别** **可疑** **活动**。

### Usnjrnl

**USN 日志**（更新序列号日志）是 NTFS（Windows NT 文件系统）的一个功能，用于跟踪卷上的更改。[**UsnJrnl2Csv**](https://github.com/jschicht/UsnJrnl2Csv) 工具可用于检查这些更改。

![TimeStomp - 反取证工具 - Usnjrnl：USN 日志（更新序列号日志）是 NTFS（Windows NT 文件系统）的一个功能，用于跟踪卷上的更改。……](<../../images/image (801).png>)

上图是该**工具**显示的**输出**，可以看到文件发生了**一些更改**。

### $LogFile

**文件系统中的所有元数据更改都会被记录**，这一过程称为[预写式日志记录](https://en.wikipedia.org/wiki/Write-ahead_logging)。记录的元数据保存在一个名为 `**$LogFile**` 的文件中，该文件位于 NTFS 文件系统的根目录。可以使用 [LogFileParser](https://github.com/jschicht/LogFileParser) 等工具解析此文件并识别更改。

![Usnjrnl - $LogFile：文件系统中的所有元数据更改都会被记录，这一过程称为预写式日志记录。记录的元数据保存在一个名为 $LogFile 的文件中，该文件位于根目录……](<../../images/image (137).png>)

同样，在工具的输出中可以看到**进行了一些更改**。

使用同一工具还可以识别**时间戳被修改成了什么时间**：

![Usnjrnl - $LogFile：使用同一工具还可以识别时间戳被修改成了什么时间](<../../images/image (1089).png>)

- CTIME：文件创建时间
- ATIME：文件修改时间
- MTIME：文件 MFT 注册表修改时间
- RTIME：文件访问时间

### <span class="translation-source-anchor" id="standard_information-and-file_name-comparison"></span>`$STANDARD_INFORMATION` 与 `$FILE_NAME` 的比较

识别可疑修改文件的另一种方法，是比较这两个属性的时间，查找其中的**不匹配**之处。

### <span class="translation-source-anchor" id="nanoseconds"></span>纳秒

**NTFS** 时间戳的**精度**为 **100 纳秒**。因此，发现时间戳类似 2010-10-10 10:10:**00.000:0000 的文件非常可疑**。

### <span class="translation-source-anchor" id="setmace---anti-forensic-tool"></span>SetMace - 反取证工具

此工具可以修改 `$STARNDAR_INFORMATION` 和 `$FILE_NAME` 两个属性。不过，从 Windows Vista 开始，必须在运行中的操作系统中修改这些信息。

## <span class="translation-source-anchor" id="data-hiding"></span>数据隐藏

NFTS 使用簇和最小信息大小。这意味着，如果一个文件占用了一个半簇，**剩下的半个簇将一直无法使用**，直到文件被删除。此时，就可以**在这个松弛空间中隐藏数据**。

像 slacker 这样的工具可以在这个“隐藏”空间中隐藏数据。不过，分析 `$logfile` 和 `$usnjrnl` 可以发现有数据被添加：

![SetMace - 反取证工具 - 数据隐藏：像 slacker 这样的工具可以在这个“隐藏”空间中隐藏数据。不过，分析 $logfile 和 $usnjrnl 可以发现……](<../../images/image (1060).png>)

然后，可以使用 FTK Imager 等工具检索松弛空间。请注意，这类工具保存的内容可能经过混淆甚至加密。

## UsbKill

这是一个工具，一旦检测到 USB 端口发生任何变化，就会**关闭计算机**。\
一种发现它的方法是检查正在运行的进程，并**查看每个正在运行的 Python 脚本**。

## <span class="translation-source-anchor" id="live-linux-distributions"></span>Linux 实时发行版

这些发行版**在 RAM 内存中运行**。只有在 **NTFS 文件系统以写入权限挂载的情况下**，才能检测到它们。如果只以读取权限挂载，就无法检测到入侵。

## <span class="translation-source-anchor" id="secure-deletion"></span>安全删除

[https://github.com/Claudio-C/awesome-data-sanitization](https://github.com/Claudio-C/awesome-data-sanitization)

### <span class="translation-source-anchor" id="delayed-windows-self-deletion"></span>Windows 延迟自删除

Windows 映像在对应进程运行期间可能会被锁定。进程可以将删除操作交给子进程 `cmd.exe`，使用 `choice` 作为计时器，并在 shell 执行到 `del` 之前退出。延迟可让原进程释放其映像句柄；如果路径中包含空格，则必须为完整路径加引号。<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

```cmd
cmd.exe /C choice /C Y /N /D Y /T 6 ^>nul ^& Del /F /Q "<full-path-of-current-executable>"
```

直接将此字符串作为 `cmd.exe` 的参数传入，而不是在另一个交互式 `cmd` 提示符中输入时，请使用 `&` 而非 `^&`，并使用 `>nul` 而非 `^>nul`。这会移除目录项；这**并非安全擦除**，也不会清除执行记录、任务记录、文件系统日志或其他取证痕迹。查找命令行中包含 `cmd.exe` 子进程的短暂进程，其命令行同时包含 `choice /T`、`Del` 和父进程的映像路径。<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="windows-configuration"></span>Windows 配置

可以禁用多种 Windows 日志记录方法，从而大幅增加取证调查的难度。

### <span class="translation-source-anchor" id="disable-timestamps---userassist"></span>禁用时间戳 - UserAssist

这是一个注册表项，用于记录用户运行每个可执行文件的日期和时间。

禁用 UserAssist 需要两个步骤：

1. 将两个注册表项 `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackProgs` 和 `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackEnabled` 都设为零，以表明我们要禁用 UserAssist。
2. 清除看起来像 `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\<hash>` 的注册表子树。

### <span class="translation-source-anchor" id="disable-timestamps---prefetch"></span>禁用时间戳 - Prefetch

此功能会保存有关已执行应用程序的信息，旨在提升 Windows 系统的性能。不过，这些信息也可用于取证。

- 运行 `regedit`
- 选择文件路径 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SessionManager\Memory Management\PrefetchParameters`
- 右键单击 `EnablePrefetcher` 和 `EnableSuperfetch`
- 分别选择“修改”，将每个值从 1（或 3）更改为 0
- 重新启动

### <span class="translation-source-anchor" id="disable-timestamps---last-access-time"></span>禁用时间戳 - 上次访问时间

每当从 Windows NT 服务器上的 NTFS 卷打开文件夹时，系统都会**更新列表中每个文件夹的时间戳字段**，该字段称为上次访问时间。在负载较重的 NTFS 卷上，这可能会影响性能。

1. 打开注册表编辑器 (Regedit.exe)。
2. 浏览至 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem`。
3. 查找 `NtfsDisableLastAccessUpdate`。如果不存在，则新建此 DWORD，并将其值设为 1，以禁用此过程。
4. 关闭注册表编辑器，然后重新启动服务器。

### <span class="translation-source-anchor" id="delete-usb-history"></span>删除 USB 历史记录

所有**USB 设备条目**都存储在 Windows 注册表中，位于 **USBSTOR** 注册表项下。该项包含一些子项，每当将 USB 设备插入电脑或笔记本电脑时，系统都会创建这些子项。可以在此处找到此项：H`KEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR`。**删除此项**即可删除 USB 历史记录。\
你也可以使用工具 [**USBDeview**](https://www.nirsoft.net/utils/usb_devices_view.html)，以确认已将它们删除（也可以用它们来删除）。

另一个会保存 USB 相关信息的文件是 `setupapi.dev.log`，位于 `C:\Windows\INF`。这个文件也应删除。

### <span class="translation-source-anchor" id="disable-shadow-copies"></span>禁用卷影副本

使用 `vssadmin list shadowstorage`\
**列出**卷影副本；运行 `vssadmin delete shadow`**删除**它们

你也可以按照 [https://www.ubackup.com/windows-10/how-to-delete-shadow-copies-windows-10-5740.html](https://www.ubackup.com/windows-10/how-to-delete-shadow-copies-windows-10-5740.html)中提供的步骤，通过图形界面将它们删除。

要禁用卷影副本，请按照[此处的步骤](https://support.waters.com/KB_Inf/Other/WKB15560_How_to_disable_Volume_Shadow_Copy_Service_VSS_in_Windows)操作：

1. 点击 Windows“开始”按钮后，在文本搜索框中输入“services”，打开“服务”程序。
2. 在列表中找到“Volume Shadow Copy”，选中它，然后右键单击并打开“属性”。
3. 在“启动类型”下拉菜单中选择“禁用”，然后点击“应用”和“确定”以确认更改。

也可以在注册表中修改卷影副本所要复制的文件配置`HKLM\SYSTEM\CurrentControlSet\Control\BackupRestore\FilesNotToSnapshot`

### <span class="translation-source-anchor" id="overwrite-deleted-files"></span>覆盖已删除的文件

- 你可以使用一个**Windows 工具**：`cipher /w:C`。这会指示 cipher 清除 C 盘可用未使用空间中的所有数据。
- 你也可以使用 [**Eraser**](https://eraser.heidi.ie) 等工具。

### <span class="translation-source-anchor" id="delete-windows-event-logs"></span>删除 Windows 事件日志

- Windows + R --> eventvwr.msc --> 展开“Windows 日志”--> 右键单击每个类别并选择“清除日志”
- `for /F "tokens=*" %1 in ('wevtutil.exe el') DO wevtutil.exe cl "%1"`
- `Get-EventLog -LogName * | ForEach { Clear-EventLog $_.Log }`

### <span class="translation-source-anchor" id="disable-windows-event-logs"></span>禁用 Windows 事件日志

- `reg add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\eventlog' /v Start /t REG_DWORD /d 4 /f`
- 在“服务”中禁用“Windows Event Log”服务
- `WEvtUtil.exec clear-log` 或 `WEvtUtil.exe cl`

### <span class="translation-source-anchor" id="disable-usnjrnl"></span>禁用 $UsnJrnl

- `fsutil usn deletejournal /d c:`

---

## <span class="translation-source-anchor" id="advanced-logging--trace-tampering-2023-2025"></span>高级日志记录与跟踪篡改（2023-2025）

### <span class="translation-source-anchor" id="powershell-scriptblockmodule-logging"></span>PowerShell 脚本块/模块日志记录

较新版本的 Windows 10/11 和 Windows Server 会在
`Microsoft-Windows-PowerShell/Operational`下保留**丰富的 PowerShell 取证痕迹**（事件 4104/4105/4106）。  
攻击者可以实时禁用或清除此类记录：

```powershell
# Turn OFF ScriptBlock & Module logging (registry persistence)
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\PowerShell\\3\\PowerShellEngine" \
                 -Name EnableScriptBlockLogging -Value 0 -PropertyType DWord -Force
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging" \
                 -Name EnableModuleLogging -Value 0 -PropertyType DWord -Force

# In-memory wipe of recent PowerShell logs
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' |
  Remove-WinEvent               # requires admin & Win11 23H2+
```

防御人员应监控这些注册表项的更改，以及大量删除 PowerShell 事件的行为。

### <span class="translation-source-anchor" id="etw-event-tracing-for-windows-patch"></span>ETW（Windows 事件跟踪）补丁

终端安全产品严重依赖 ETW。2024 年一种流行的规避方法是
在内存中修补 `ntdll!EtwEventWrite`/`EtwEventWriteFull`，使每次 ETW 调用都返回 `STATUS_SUCCESS`
，但不发出事件：<sup>[[5]](#references)</sup>

```c
// 0xC3 = RET on x64
unsigned char patch[1] = { 0xC3 };
WriteProcessMemory(GetCurrentProcess(),
                   GetProcAddress(GetModuleHandleA("ntdll.dll"), "EtwEventWrite"),
                   patch, sizeof(patch), NULL);
```

公开的概念验证代码（例如 `EtwTiSwallow`）使用 PowerShell 或 C++ 实现相同的原语。  
由于此修补仅限于**进程本地**，在其他进程中运行的 EDR 可能无法发现。<sup>[[5]](#references)</sup>
检测方法：比较内存中的 `ntdll` 与磁盘上的版本，或在用户模式之前挂钩。

### <span class="translation-source-anchor" id="alternate-data-streams-ads-revival"></span>备用数据流（ADS）的复兴

2023 年的恶意软件活动（例如**FIN12**加载器）被发现将第二阶段二进制文件
暂存到 ADS 中，以躲避传统扫描器的检测：

```cmd
rem Hide cobalt.bin inside an ADS of a PDF
type cobalt.bin > report.pdf:win32res.dll
rem Execute directly
wmic process call create "cmd /c report.pdf:win32res.dll"
```

使用 `dir /R`、`Get-Item -Stream *` 或 Sysinternals `streams64.exe` 枚举数据流。
将宿主文件复制到 FAT/exFAT 文件系统或通过 SMB 复制，会剥离隐藏数据流，调查人员可利用这一点
恢复载荷。

### <span class="translation-source-anchor" id="byovd--aukill-2023"></span>BYOVD 与“AuKill”（2023）

自带易受攻击驱动程序（Bring-Your-Own-Vulnerable-Driver）已成为勒索软件
入侵中常用的**反取证**手段。  
开源工具 **AuKill** 会加载一个已签名但存在漏洞的驱动程序（`procexp152.sys`），以便
在**加密和销毁日志之前**挂起或终止 EDR 与取证传感器：<sup>[[1]](#references)</sup>

```cmd
AuKill.exe -e "C:\\Program Files\\Windows Defender\\MsMpEng.exe"
AuKill.exe -k CrowdStrike
```

之后会移除该驱动程序，只留下极少的痕迹。<sup>[[1]](#references)</sup>  
缓解措施：启用 Microsoft 易受攻击驱动程序阻止列表（HVCI/SAC），
并针对从用户可写路径创建内核服务发出警报。

---

## <span class="translation-source-anchor" id="linux-anti-forensics-self-patching-and-cloud-c2-20232025"></span>Linux 反取证：自我修补与云端 C2（2023–2025）

### <span class="translation-source-anchor" id="selfpatching-compromised-services-to-reduce-detection-linux"></span>自我修补遭入侵的服务以降低被检测的风险（Linux）
攻击者越来越多地在利用漏洞后立即对服务进行“自我修补”，既防止再次遭利用，也压制基于漏洞的检测。其思路是用最新的正版上游二进制文件/JAR 替换存在漏洞的组件，使扫描器报告主机已完成修补，同时保留持久化和 C2。<sup>[[3]](#references)</sup>

示例：Apache ActiveMQ OpenWire 远程代码执行（CVE‑2023‑46604）。<sup>[[3]](#references)[[4]](#references)</sup>
- 利用漏洞后，攻击者从 Maven Central（repo1.maven.org）下载正版 JAR，删除 ActiveMQ 安装目录中存在漏洞的 JAR，然后重启消息代理。
- 此举修复了最初的远程代码执行漏洞，同时保留了其他立足点（cron、SSH 配置变更、独立的 C2 植入程序）。

操作示例（仅供说明）
```bash
# ActiveMQ install root (adjust as needed)
AMQ_DIR=/opt/activemq
cd "$AMQ_DIR"/lib

# Fetch patched JARs from Maven Central (versions as appropriate)
curl -fsSL -O https://repo1.maven.org/maven2/org/apache/activemq/activemq-client/5.18.3/activemq-client-5.18.3.jar
curl -fsSL -O https://repo1.maven.org/maven2/org/apache/activemq/activemq-openwire-legacy/5.18.3/activemq-openwire-legacy-5.18.3.jar

# Remove vulnerable files and ensure the service uses the patched ones
rm -f activemq-client-5.18.2.jar activemq-openwire-legacy-5.18.2.jar || true
ln -sf activemq-client-5.18.3.jar activemq-client.jar
ln -sf activemq-openwire-legacy-5.18.3.jar activemq-openwire-legacy.jar

# Apply changes without removing persistence
systemctl restart activemq || service activemq restart
```

取证/威胁狩猎提示
- 检查服务目录中是否存在未按计划替换的二进制文件/JAR：
  - Debian/Ubuntu：`dpkg -V activemq`，并将文件哈希/路径与仓库镜像进行比较。
  - RHEL/CentOS：`rpm -Va 'activemq*'`
  - 检查磁盘上是否存在未由软件包管理器管理的 JAR 版本，或是否有符号链接被绕过常规流程更新。
- 时间线：`find "$AMQ_DIR" -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort`通过比对 ctime/mtime 与入侵时间段进行关联。
- Shell 历史记录/进程遥测：查找初次利用后立即使用 `curl`/`wget` 访问 `repo1.maven.org` 或其他制品 CDN 的证据。
- 变更管理：核实是谁应用了“补丁”以及原因，而不仅仅是确认存在已打补丁的版本。

### <span class="translation-source-anchor" id="cloudservice-c2-with-bearer-tokens-and-antianalysis-stagers"></span>使用持有者令牌和反分析引导程序的云服务 C2
观察到的攻击手法结合了多条远程 C2 通道和反分析封装：<sup>[[3]](#references)</sup>
- 使用受密码保护的 PyInstaller ELF 加载器来阻碍沙箱检测和静态分析（例如，加密的 PYZ、在 `/_MEI*` 下临时提取）。
  - 指标：`strings` 命中项，例如 `PyInstaller`、`pyi-archive`、`PYZ-00.pyz`、`MEIPASS`。
  - 运行时痕迹：提取到 `/tmp/_MEI*` 或自定义的 `--runtime-tmpdir` 路径。
- 由 Dropbox 支持、使用硬编码 OAuth 持有者令牌的 C2
  - 网络标记：`api.dropboxapi.com` / `content.dropboxapi.com`，以及 `Authorization: Bearer <token>`。
  - 在代理、NetFlow、Zeek 和 Suricata 中搜寻：查找来自通常不会同步文件的服务器工作负载、发往 Dropbox 域名的出站 HTTPS 流量。
- 通过隧道建立并行/备用 C2（例如 Cloudflare Tunnel `cloudflared`），以便在某个通道被阻断时仍能维持控制。
  - 主机 IOC：`cloudflared` 进程/单元、位于 `~/.cloudflared/*.json` 的配置，以及到 Cloudflare 边缘节点的出站 443 流量。

### <span class="translation-source-anchor" id="persistence-and-hardening-rollback-to-maintain-access-linux-examples"></span>持久化与“安全加固回滚”以维持访问（Linux 示例）
攻击者经常将自我打补丁与持久访问途径结合起来：<sup>[[3]](#references)</sup>
- Cron/Anacron：修改各个 `/etc/cron.*/` 目录中的 `0anacron` 存根，以便定期执行。
  - Hunt:
    ```bash
    for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done
    grep -R --line-number -E 'curl|wget|python|/bin/sh' /etc/cron.*/* 2>/dev/null
    ```
- 回滚 SSH 配置加固：启用 root 登录，并修改低权限账户的默认 shell。
  - 搜寻启用 root 登录的情况：
    ```bash
    grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config
    # flag values like "yes" or overly permissive settings
    ```
  - 搜寻系统账户（例如 `games`）上可疑的交互式 shell：
    ```bash
    awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
    ```
- 随机生成的短名称信标痕迹（8 个字母字符）被写入磁盘，同时还会连接云端 C2：
  - Hunt:
    ```bash
    find / -maxdepth 3 -type f -regextype posix-extended -regex '.*/[A-Za-z]{8}$' \
      -exec stat -c '%n %s %y' {} \; 2>/dev/null | sort
    ```

防御人员应将这些痕迹与外部暴露情况和服务打补丁事件关联起来，以发现用于掩盖初始入侵的反取证式自我修复行为。

## <span class="translation-source-anchor" id="static-embedded-shell-execution"></span>静态嵌入式 shell 执行

带有嵌入式解释器和命令实现的脚本封装器，可以在单个可执行文件中运行受支持的 shell 操作，而无需启动 `/bin/sh` 和单独的实用程序进程。HimitsuShell 会构建此类静态 musl 二进制文件。与 [SHc 封装器](../../linux-hardening/processes-crontab-systemd-dbus/cron-and-systemd-timers.md)不同，它的内置命令无需启动主机 shell 或单独的实用程序进程。不受支持的命令可以回退到系统 shell。<sup>[[9]](#references)</sup>

这会降低 shell 进程和子进程 `execve` 的可见性。<sup>[[9]](#references)</sup>通过内核跟踪点仍可观察到封装器进程及其系统调用，因此不应将该项目所称的“即使内核跟踪也不可见”当作字面事实。<sup>[[9]](#references)[[11]](#references)</sup>

对于文档中说明的 x86_64 构建，请保留名为 `launcher.sh` 的输入文件，并在编译前将其复制到容器中。输出文件为 `safeLauncher`：<sup>[[9]](#references)</sup>

```bash
curl -LO https://github.com/HimitsuShell/Himitsu/releases/download/v2.1.0/himitsu_core_x86_64_linux_musl.tar.gz
docker load -i himitsu_core_x86_64_linux_musl.tar.gz
docker run --name himitsu_core -d -it himitsu_core
docker cp launcher.sh himitsu_core:/var/work/
docker exec himitsu_core /var/work/compile.sh
docker cp himitsu_core:/var/work/safeLauncher .
```

公开的 `compile.sh` 使用 AES-256-CTR 加密脚本，使用 AES-256-CBC 加密过期值和中间密钥/IV，将加密文件转换为 C 数组（使用 `xxd -i`），并通过 `-static -s` 将它们与 `lib.bc` 链接。最终加密密钥和 IV 也会嵌入其中，因此这只能抵御随手进行的静态提取，并不能确保秘密永远无法被恢复。<sup>[[10]](#references)</sup>

默认的 LLVM 传递选项为 `-sobf` 和 `-sub`。构建前编辑 `/var/work/compile.sh`，即可启用文档中提到的替代选项，例如控制流平坦化（`fla`）或虚假控制流（`bcf`）。<sup>[[9]](#references)[[10]](#references)</sup>

在依赖此包装器之前，请先测试脚本兼容性：该项目以 POSIX shell 语法为目标，并警告 Bash/Zsh 脚本可能无法运行，同时说明内置命令集以外的命令会调用系统 shell。<sup>[[9]](#references)</sup>

关于平坦化控制流的分析，请参阅 [通过狭窄的执行切片绕过平坦化控制流](../../reversing/reversing-tools-basic-methods/#bypass-flattened-control-flow-with-a-narrow-execution-slice)。

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Sophos X-Ops——AuKill：用于禁用 EDR 的武器化易受攻击驱动程序（2023 年 3 月）](https://news.sophos.com/en-us/2023/03/07/aukill-a-weaponized-vulnerable-driver-for-disabling-edr)
- [2] [Red Canary——修补 EtwEventWrite 以实现隐蔽：检测与狩猎（2024 年 6 月）](https://redcanary.com/blog/etw-patching-detection)
- [3] [Red Canary——为持久化打补丁：DripDropper Linux 恶意软件如何在云环境中传播](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [CVE‑2023‑46604——Apache ActiveMQ OpenWire 远程代码执行（NVD）](https://nvd.nist.gov/vuln/detail/CVE-2023-46604)
- [5] [隐藏你的 .NET——ETW（Adam Chester / XPN）](https://blog.xpnsec.com/hiding-your-dotnet-etw/)
- [6] [FortiGuard Labs——揭露嵌入合法软件中的 SectopRAT 变种](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [7] [Microsoft Learn——choice 命令](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/choice)
- [8] [Microsoft Learn——del 命令](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/del)
- [9] [HimitsuShell 自述文件](https://github.com/HimitsuShell/HimitsuShell)
- [10] [HimitsuShell 构建脚本](https://github.com/HimitsuShell/HimitsuShell/blob/main/inside_container/compile.sh)
- [11] [Linux 内核事件直方图与系统调用跟踪](https://docs.kernel.org/trace/histogram.html)
