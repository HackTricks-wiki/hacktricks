# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>基础取证方法

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>按证据类型选择

在书籍导航中选择 **数字取证** 部分，或根据已有证据选择一个入口。以下各部分还链接到特定平台的工件和恶意软件分析内容。

| 证据或任务 | 从这里开始 |
| --- | --- |
| 待采集的设备或磁盘映像 | [映像采集与验证](image-acquisition-and-mount.md#acquisition) |
| 待挂载以供检查的映像 | [挂载映像并处理具有恶意性的文件系统](image-acquisition-and-mount.md#mount) |
| 获取实时系统内存 | [各平台的内存获取入口](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| 内存映像 | [内存转储分析与 Volatility](memory-dump-analysis/README.md#volatility) |
| 小型崩溃转储 | [Minidump 崩溃报告检查](memory-dump-analysis/README.md#mini-dump-crash-report) |
| 网络捕获文件 | [PCAP 检查与信息提取](pcap-inspection/README.md#extract-information) |
| Zeek 日志 | [Zeek 连接与 DNS 日志分析](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windows 文件系统、应用程序或注册表证据 | [Windows 工件目录](windows-forensics/README.md#choose-by-evidence-type) |
| Windows 事件日志 (EVTX) | [日志位置、查看器和事件分析](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux 系统/身份验证日志和历史记录 | [Linux 日志文件和历史记录工件](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd 日志或审计记录 | [日志保留、离线检查和筛选](linux-log-analysis.md#systemd-journal-triage-journalctl)；[auditd 归因和键值搜索](linux-log-analysis.md#audit-framework-triage-auditd) |
| 文件更改或基线偏移 | [文件完整性监控 (FIM) 和基线比较](file-integrity-monitoring.md#baseline) |
| 恢复的应用程序或文件格式工件 | [针对特定软件和文件类型的检查](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>创建和挂载镜像


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>恶意软件分析

**获取镜像后，这并非必须执行的第一步**。但如果你有一个文件、文件系统镜像、内存镜像、pcap……也可以独立使用这些恶意软件分析技术，因此最好**牢记这些操作**：


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>检查镜像

如果你拿到的是设备的**取证镜像**，可以开始**分析分区和所用的文件系统**，并**恢复**可能**有价值的文件**（包括已删除的文件）。了解方法请参阅：


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

根据所用操作系统，甚至平台的不同，需要查找的有价值痕迹也会有所不同：


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

有关已锁定 Android 设备、数据获取途径和内存成像，请参阅[Android 取证](android-forensics.md)。

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>深入检查特定文件类型和软件

如果你有一个非常**可疑的** **文件**，那么**根据文件类型及创建它的软件**，一些**技巧**可能会有所帮助。\
阅读以下页面，了解一些有用的技巧：


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

对于可能隐藏数据的图像、音频、文档或其他恢复的文件，在进行特定格式的数据提取前，请使用[隐写术初步筛查工作流](../../stego/workflow/README.md#quick-triage-checklist)。

我特别想提一下这个页面：


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>内存转储检查


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap 检查


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**反取证技术**

请记住，可能会使用反取证技术：


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>文件完整性监控与基线


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

{{#include ../../banners/hacktricks-training.md}}
