# <span class="translation-source-anchor" id="有趣的-windows-registry-键"></span><span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>有趣的 Windows 注册表项

{{#include ../../../banners/hacktricks-training.md}}

Windows 注册表配置单元是从 _发生了什么？_ 快速追查到 _哪个用户、何时、从哪里？_ 的有效途径之一。进行实时分析时，优先使用 `CurrentControlSet`；分析离线配置单元时，应先确定哪个 `ControlSet00x` 处于活动状态，而不要直接假定为 `ControlSet001`。

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows 版本和所有者信息

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`：Windows 版本/内部版本、安装时间、注册所有者、产品名称以及其他内部版本元数据。
- `SYSTEM\Select`：将 `Current`、`Default` 和 `LastKnownGood` 映射到系统使用的实际 `ControlSet00x` 值。

### <span class="translation-source-anchor" id="computer-name"></span>计算机名称

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`：当前主机名。

### <span class="translation-source-anchor" id="time-zone-setting"></span>时区设置

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`：已配置的时区和与 DST 相关的值。

### <span class="translation-source-anchor" id="access-time-tracking"></span>访问时间跟踪

- `SYSTEM\CurrentControlSet\Control\FileSystem`：`NtfsDisableLastAccessUpdate` 表示是否正在更新 NTFS 的最后访问时间戳。
- 若要启用此功能，请使用：`fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>关机详情

- `SYSTEM\CurrentControlSet\Control\Windows`：上次关机时间。
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`：较旧的系统可能还会公开关机计数器。

### <span class="translation-source-anchor" id="network-configuration"></span>网络配置

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`：接口 IP、DHCP 租约、网关和 DNS 数据。<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`：网络配置文件名称/SSID，以及首次和最近连接时间。
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` 和 `...\Unmanaged\{GUID}`：配置文件关联数据，例如网关 MAC 地址和 DNS 后缀。
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`：此主机发布的本地共享文件夹。

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>远程访问和网络共享历史记录

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`：出站 RDP 最近使用列表（`MRU0`..`MRU9`）。<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`：按主机记录的出站 RDP 历史。子项通常存储 `UsernameHint`，而该项的 `LastWrite` 时间是一个有用的追查线索。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`：与特定用户关联的映射网络驱动器、UNC 共享和可移动介质挂载点。

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>自动启动程序和计划任务持久化

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` 和 `...\Tasks\{GUID}`：计划任务元数据。如果此处存在任务，但 `Tree\<TaskName>` 中缺少 `SD` 值，应怀疑存在 Tarrask 风格的隐藏任务篡改，并将其与 `C:\Windows\System32\Tasks\<TaskName>` 进行关联分析。

### <span class="translation-source-anchor" id="搜索键入的路径和-mru"></span><span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>搜索、输入的路径和 MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`：文件资源管理器搜索词。<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`：在资源管理器中手动输入的路径。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`：最近 26 条 `Win + R` 命令。`MRUList` 保留其顺序。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`：最近打开的文档和文件夹。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`：Office 最近使用的文件。

### <span class="translation-source-anchor" id="user-activity-tracking"></span>用户活动跟踪

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`：由 GUI 操作触发的执行历史记录。值名称采用 ROT13 编码，二进制数据包含运行计数和上次运行时间。<sup>[[1]](#references)</sup>
- 应将 `UserAssist` 视为有力的佐证，而非单独的定论：它主要跟踪通过资源管理器启动的应用或 `.lnk` 文件，可能会遗漏命令行或服务执行。在 Windows 10 及更高版本中，某些条目并不一定意味着进程已完整运行。
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` 和 `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`：现代 Windows 10/11 执行痕迹，包含 SID 归属信息和上次执行时间。这些信息对本地执行的二进制文件尤其有用，但较早的条目可能很快过期，而来自网络共享/可移动介质的执行记录可靠性较低。
- 如需了解更广泛的执行痕迹，例如 Prefetch、Amcache、ShimCache 和 SRUM，请参阅[Windows 取证概览](./#programs-executed)。

### Shellbags

- Shellbags 存储在 `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` 和 `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` 中。<sup>[[1]](#references)</sup>
- `NTUSER.DAT` 条目对 UNC/网络浏览尤其有用，而在 Windows Vista 及更高版本中，Windows 通常将本地/可移动文件夹的 shellbags 存储在 `UsrClass.dat` 中。
- 即使文件夹已被删除，它们仍可显示文件夹是否存在、是否曾被遍历，以及文件夹视图首选项。类似资源管理器的归档文件访问行为也可能留下 shellbag 痕迹。<sup>[[1]](#references)</sup>
- 并非每个 shellbag 都能证明文件夹已成功访问，因此应结合 LNK、Jump Lists、时间戳或卷映射进行佐证。
- 使用 **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** 或 **SBECmd** 解析这些数据。

### <span class="translation-source-anchor" id="usb-information"></span>USB 信息

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`：USB 大容量存储设备的主要清单（厂商、产品、修订版本、序列号/设备实例）。
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`：范围更广的 USB 设备清单，包括非存储设备。
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`：在较新的 Windows 10/11 版本中，这里是一个极具价值的位置，可查找每台设备的生命周期时间戳，例如安装时间、首次安装时间、最近接入时间和最近移除时间。<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`：将卷和设备标识符映射到驱动器号/卷 GUID。对于给定的驱动器号，可能只会保留最后一次映射。
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`：可用于追查卷序列号和先前介质元数据。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`：特定用户与驱动器号和共享的交互历史记录。<sup>[[2]](#references)</sup>
- 通过 MTP/PTP 连接的现代手机和平板电脑可能**不会**出现在 `USBSTOR` 下。也请检查 `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` 和 `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`。<sup>[[2]](#references)</sup>
- 若要将设备关联到用户，可从设备或卷标识符入手，追查到 shellbags、LNK、Jump Lists、`RecentDocs` 和 `MountPoints2` 等按用户区分的痕迹。<sup>[[2]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Windows 注册表取证速查表 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Windows 10 和 11 上的 USB 设备取证 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
