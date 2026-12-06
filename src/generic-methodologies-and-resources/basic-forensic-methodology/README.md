# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>基础取证方法

{{#include ../../banners/hacktricks-training.md}}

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

## <span class="translation-source-anchor" id="threat-hunting"></span>威胁狩猎


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

{{#include ../../banners/hacktricks-training.md}}
