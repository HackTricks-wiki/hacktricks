# Memory dump analysis

{{#include ../../../banners/hacktricks-training.md}}

## Choose by evidence or task

Choose an analysis path for the evidence you already have, or follow the platform-specific acquisition links. Collection prerequisites and limitations remain with each workflow.

| Evidence or task | Start here |
| --- | --- |
| Acquired system-memory image | [Volatility overview](#volatility) and [OS symbols and profiles](volatility-cheatsheet.md#os-profiles) |
| Small crash dump | [Minidump crash-report inspection](#mini-dump-crash-report) |
| Acquire memory from a running Linux system | [LiME acquisition, matching kernel headers, and output formats](../linux-forensics.md#memory-dump) |
| Acquire Android physical memory | [LiME acquisition and device/kernel prerequisites](../android-forensics.md#memory) |
| Acquire physical memory from a supported legacy Intel Mac | [osxpmem workflow and modern macOS limitations](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Capture a macOS process core | [LLDB process dumping and attach prerequisites](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Capture or inspect a macOS heap/VM snapshot | [`.memgraph` capture, offline inspection, and differential triage](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility is an open-source framework for memory dump analysis**. This Python tool analyzes dumps from external sources or VMware VMs, identifying data like processes and passwords based on the dump's OS profile. It's extensible with plugins, making it highly versatile for forensic investigations.<sup>[[1]](#references)[[2]](#references)</sup>

[**Find here a cheatsheet**](volatility-cheatsheet.md)

## Mini dump crash report

When the dump is small (just some KB, maybe a few MB), it may be a mini dump crash report rather than a full memory dump.<sup>[[3]](#references)</sup>

![Volatility - Mini dump crash report: A small dump file identified as a Mini DuMP crash report](<../../../images/image (532).png>)

If you have Visual Studio installed, you can open this file to view basic information such as the process name, architecture, exception details, and loaded modules:<sup>[[4]](#references)</sup>

![Volatility - Mini dump crash report: If you have Visual Studio installed, you can open this file and bind some basic information like process name, architecture, exception info and...](<../../../images/image (263).png>)

You can also inspect the exception and view the module's disassembly.<sup>[[4]](#references)</sup>

![Visual Studio minidump Actions panel with options to debug natively and set symbol paths](<../../../images/image (142).png>)

![Visual Studio disassembly of instructions from the minidump exception](<../../../images/image (610).png>)

Anyway, Visual Studio isn't the best tool to perform an analysis of the depth of the dump.

You should **open** it using **IDA** or **Radare** to inspection it in **depth**.

## Related PCAP evidence

Start **searching** for **malware** inside the pcap. Use the **tools** mentioned in [**Malware Analysis**](../malware-analysis.md).

## References

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility Usage](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Minidump Files](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Use dump files in the Visual Studio debugger](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
