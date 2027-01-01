# <span class="translation-source-anchor" id="memory-dump-analysis"></span>内存转储分析

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>按证据或任务选择

为已有证据选择分析路径，或查看特定平台的采集链接。每个工作流都包含采集前提条件和限制。

| 证据或任务 | 从这里开始 |
| --- | --- |
| 已采集的系统内存映像 | [Volatility 概览](#volatility)和[操作系统符号与配置文件](volatility-cheatsheet.md#os-profiles) |
| 小型崩溃转储 | [Minidump 崩溃报告检查](#mini-dump-crash-report) |
| 从正在运行的 Linux 系统采集内存 | [LiME 采集、匹配的内核头文件和输出格式](../linux-forensics.md#memory-dump) |
| 采集 Android 物理内存 | [LiME 采集以及设备/内核前提条件](../android-forensics.md#memory) |
| 从受支持的旧款 Intel Mac 采集物理内存 | [osxpmem 工作流和现代 macOS 的限制](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| 捕获 macOS 进程核心转储 | [LLDB 进程转储和附加前提条件](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| 捕获或检查 macOS 堆/虚拟内存快照 | [`.memgraph` 捕获、离线检查和差分初步分析](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility 是一个用于内存转储分析的开源框架**。这个 Python 工具可以分析来自外部来源或 VMware 虚拟机的转储，并根据转储的操作系统配置文件识别进程、密码等数据。它支持通过插件进行扩展，因此在取证调查中用途广泛。<sup>[[1]](#references)[[2]](#references)</sup>

[**在此查找速查表**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Mini 转储崩溃报告

如果转储文件很小（只有几 KB，最多几 MB），它可能是 Mini 转储崩溃报告，而不是完整的内存转储。<sup>[[3]](#references)</sup>

![Volatility - Mini 转储崩溃报告：一个被识别为 Mini DuMP 崩溃报告的小型转储文件](<../../../images/image (532).png>)

如果已安装 Visual Studio，可以打开此文件查看进程名称、体系结构、异常详细信息和已加载模块等基本信息：<sup>[[4]](#references)</sup>

![Volatility - Mini 转储崩溃报告：如果已安装 Visual Studio，可以打开此文件并获取进程名称、体系结构、异常信息等基本信息……](<../../../images/image (263).png>)

你还可以检查异常并查看模块的反汇编代码。<sup>[[4]](#references)</sup>

![Visual Studio 的迷你转储“操作”面板，提供本机调试和设置符号路径等选项](<../../../images/image (142).png>)

![Visual Studio 中对迷你转储异常相关指令的反汇编](<../../../images/image (610).png>)

不过，Visual Studio 并不是深入分析转储文件的最佳工具。

你应该使用 **IDA** 或 **Radare** **打开**它，以便进行**深入**检查。

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>相关 PCAP 证据

开始在 pcap 中**搜索** **恶意软件**。使用[**恶意软件分析**](../malware-analysis.md)中提到的**工具**。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Volatility 框架](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility 用法](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [迷你转储文件](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [在 Visual Studio 调试器中使用转储文件](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
