# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows 事件日志分析

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>日志位置和查看器

根据事件提供程序的不同，Windows 事件可能包含：

- 发生了什么
- `TimeCreated` 时间戳；必须结合事件架构和主机时间背景进行解读
- 涉及的用户
- 涉及的主机（主机名、IP 地址）
- 访问的资产（文件、文件夹、打印机或服务）。<sup>[[6]](#references)</sup>

在 Windows Vista 之前，事件日志通常采用旧版二进制格式，存储在 `C:\Windows\System32\config` 下；Vista 及更高版本使用 Windows 事件日志格式，通常存储在 `C:\Windows\System32\winevt\Logs` 下，其中的 `.evtx` 文件包含以 XML 呈现的事件数据。<sup>[[3]](#references)[[4]](#references)</sup>

SYSTEM 注册表在 **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** 下存储通道配置，其中包括配置的文件路径和保留设置。<sup>[[4]](#references)</sup>

可以使用 Windows 事件查看器（**`eventvwr.msc`**）或 [**Event Log Explorer**](https://eventlogxp.com) 等工具查看， 以及 [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md)。<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>了解 Windows 安全性事件记录

在 Vista 及更高版本中，Security 通道通常存储于 `C:\Windows\System32\winevt\Logs\Security.evtx`。其最大大小和保留策略均可配置；使用循环记录时，文件达到上限后，较早的记录可能会被覆盖。启用相关审核后，该通道可以记录身份验证、注销、特权、审核策略和对象访问事件。<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>用户身份验证的关键事件 ID：

- **事件 ID 4624**：账户成功登录。<sup>[[7]](#references)</sup>
- **事件 ID 4625**：账户登录失败。<sup>[[8]](#references)</sup>
- **事件 ID 4634**：登录会话已终止。<sup>[[9]](#references)</sup>
- **事件 ID 4647**：用户发起了注销。<sup>[[10]](#references)</sup>
- **事件 ID 4672**：新登录被分配了特殊权限；系统账户和管理员账户通常会出现这种情况，因此单凭此事件并不能证明存在恶意活动。<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624、4625、4634 和 4647 中常见的登录类型：

- **交互式 (2)**：本地交互式登录。
- **网络 (3)**：访问共享资源。
- **批处理 (4)**：批处理进程登录。
- **服务 (5)**：服务登录。
- **解锁 (7)**：解锁工作站。
- **网络明文 (8)**：网络登录时，向身份验证包提供明文凭据。
- **新凭据 (9)**：使用提供的备用凭据建立登录，以用于出站连接。
- **远程交互式 (10)**：远程桌面或终端服务登录。
- **缓存交互式 (11)**：使用缓存的域凭据进行交互式登录。
- **缓存远程交互式 (12)**：缓存的远程交互式登录。
- **缓存解锁 (13)**：使用缓存凭据进行的解锁。<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>事件 ID 4625 的状态代码和子状态代码：

- **0xC0000064**：不存在此用户。
- **0xC000006A**：用户名正确，但密码错误。
- **0xC0000234**：账户已锁定。
- **0xC0000072**：账户已禁用。
- **0xC000006F**：在允许的时间之外登录。
- **0xC0000070**：违反工作站限制。
- **0xC0000193**：账户已过期。
- **0xC0000071**：密码已过期。
- **0xC0000133**：客户端与服务器的时间差过大。
- **0xC0000224**：账户必须更改密码。
- **0xC0000225**：`STATUS_NOT_FOUND`；仅凭此代码无法判定系统故障或攻击。
- **0xC000015B**：未向该帐户授予请求的登录类型。<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>事件 ID 4616：

- **时间更改**：系统时间已更改。许多事件反映的是常规时间服务校正，因此在将其视为篡改之前，请关联分析操作者和时间源。<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>事件 ID 12、13、1074、6005、6006、6008 和 6009：

- **电源与服务上下文**：事件 12 记录操作系统启动，事件 13 记录操作系统关机，事件 1074 记录计划内关机或重启，事件 6008 表示意外关机，事件 6009 则记录启动时的 Windows 版本。事件 6005 和 6006 分别表示事件日志服务已启动和已停止；它们本身并不能证明操作系统已启动或关闭。<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>事件 ID 1102：

- **日志删除**：事件 1102 记录了安全审核日志已清除；应调查操作者及前后相关事件，而不要仅凭此事件就假定其意图。<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USB 设备跟踪事件 ID：

- **20001 / 20003**：`UserPnp` 设备安装事件，可帮助确认首次使用或安装活动。
- **10000 / 10100**：`DriverFrameworks-UserMode` 事件，可能伴随设备活动出现。
- **事件 ID 112**：`DeviceSetupManager/Admin` 活动，可提供与设备插入相关的时间戳。
- 不同 Windows 版本中的提供程序、通道和事件含义可能各不相同；在确定其含义之前，请检查提供程序名称和事件负载。<sup>[[16]](#references)</sup>

有关登录类型及其关联凭据材料的实际示例，请参阅 [Altered Security 的详细指南](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)。<sup>[[17]](#references)</sup>

事件详细信息（包括登录类型、状态、子状态、源地址和进程字段）可为事件 ID 4625 提供上下文；状态代码或反复出现的失败模式只是调查线索，而非结论。<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>恢复 Windows 事件

由于事件日志通常采用循环记录方式，被日志记录器覆盖的记录可能无法恢复。与在线系统交互之前，请先保留取证映像或工作副本；只有在确认工具版本支持目标 `.evtx` 数据后，才使用经过验证的解析器或数据提取工具，例如 **Bulk_extractor**， 并且不要仅仅为了尝试恢复事件而拔掉正在运行的系统。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>通过 Windows 事件识别常见攻击

如需实用的事件 ID 参考，请参阅现有的[红队实战指南](https://redteamrecipe.com/event-codes/)链接，并根据上文的提供程序文档验证其中的示例。

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>暴力破解攻击

将反复出现的事件 ID 4625 登录失败与之后的 4624 登录成功、登录类型、状态、来源和账户上下文关联起来；这一事件序列是需要调查的指标，而非攻击的确凿证据。<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>时间更改

事件 ID 4616 记录系统时间更改，这可能使时间线分析变得复杂；请将其与时间服务和主机证据进行比对。<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB 设备跟踪

USB 事件 ID 因提供程序而异；将 `UserPnp` 20001/20003、`DriverFrameworks-UserMode` 10000/10100 和 `DeviceSetupManager/Admin` 112 与 [SetupAPI](README.md#setupapi) 及[注册表痕迹](interesting-windows-registry-keys.md#usb-information)关联起来。<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>系统电源事件

使用 12/13/1074/6008/6009 了解操作系统启动、关机、重启和意外断电情况；6005/6006 表示事件日志服务已启动/停止。<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>日志删除

安全事件 ID 1102 记录了安全审核日志已被清除，应与相关账户和进程关联起来。<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>相关 Windows 痕迹

对于文件系统、应用程序和注册表证据，请参阅 [Windows 痕迹目录](README.md#choose-by-evidence-type)。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Eric Zimmerman 取证工具](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI 设备安装日志条目](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [事件日志文件格式](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog 注册表项](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated 事件属性](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [事件 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [事件 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [事件 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [事件 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [事件 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF：NTSTATUS 值](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [事件 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [使用系统事件日志排查意外重启](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [排查关机过程中出现的问题](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Windows 10 USB 存储设备取证](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [精彩的 Windows 登录类型](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [事件日志资源管理器](https://eventlogxp.com)
- [19] [事件 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
