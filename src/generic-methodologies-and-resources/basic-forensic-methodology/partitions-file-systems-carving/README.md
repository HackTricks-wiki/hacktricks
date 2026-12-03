# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>分区/文件系统/数据雕刻

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>分区

磁盘可以包含多个**分区**：它们是块的逻辑范围，并非物理上独立的存储空间。分区的起始位置和长度以**逻辑扇区**为单位；不要假设所有映像都使用 512 字节扇区，因为也存在 4096 字节的逻辑扇区。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR（主引导记录）

MBR 占用第一个逻辑扇区（LBA 0）；其四个 16 字节的分区条目从字节偏移 446 处开始。前面的区域包含引导代码，也可能包含磁盘签名。<sup>[[4]](#references)</sup>\
它最多支持**4 个分区**（其中**最多只有 1 个**可以设为活动/**可引导**）。但是，如果需要更多分区，可以使用**扩展分区**。512 字节 MBR 的最后**两个字节**是引导签名 **0x55 0xAA**。只能将一个分区标记为活动分区。\
使用 512 字节逻辑扇区时，MBR 的 32 位扇区字段将可寻址容量限制在约**2 TiB**（2.2 TB）。<sup>[[4]](#references)</sup>

![分区 - MBR（主引导记录）：MBR 最大支持 2.2 TB](<../../../images/image (350).png>)

![分区 - MBR（主引导记录）：MBR 最大支持 2.2 TB](<../../../images/image (304).png>)

从 MBR 的**第 440 至第 443 字节**可以找到**Windows 磁盘签名**（如果使用 Windows）。硬盘的逻辑驱动器号取决于 Windows 磁盘签名。更改此签名可能导致 Windows 无法启动（工具：[**Active Disk Editor**](https://www.disk-editor.org/index.html)**）**。

![分区 - MBR（主引导记录）：从 MBR 的第 440 至第 443 字节可以找到 Windows 磁盘签名（如果使用 Windows）。硬盘的逻辑驱动器号……](<../../../images/image (310).png>)

**格式**

| 偏移量      | 长度     | 项目                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | 引导代码           |
| 446 (0x1BE) | 16 (0x10)  | 第一个分区     |
| 462 (0x1CE) | 16 (0x10)  | 第二个分区    |
| 478 (0x1DE) | 16 (0x10)  | 第三个分区     |
| 494 (0x1EE) | 16 (0x10)  | 第四个分区    |
| 510 (0x1FE) | 2 (0x2)    | 签名 0x55 0xAA |

**分区记录格式**

| 偏移量    | 长度   | 项目                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | 活动标志（0x80 = 可启动）                          |
| 1 (0x01)  | 1 (0x01) | 起始磁头                                             |
| 2 (0x02)  | 1 (0x01) | 起始扇区（位 0-5）；柱面高位（6-7） |
| 3 (0x03)  | 1 (0x01) | 起始柱面的最低 8 位                           |
| 4 (0x04)  | 1 (0x01) | 分区类型代码（0x83 = Linux）                     |
| 5 (0x05)  | 1 (0x01) | 结束磁头                                               |
| 6 (0x06)  | 1 (0x01) | 结束扇区（位 0-5）；柱面高位（6-7）   |
| 7 (0x07)  | 1 (0x01) | 结束柱面的最低 8 位                             |
| 8 (0x08)  | 4 (0x04) | 分区前的扇区数（小端序）            |
| 12 (0x0C) | 4 (0x04) | 分区中的扇区数                                   |

要检查整盘 MBR 映像中的分区，请先获取其起始 LBA 和逻辑扇区大小。`mount` 接受的是**字节偏移量**，而不是 LBA；以下示例仅适用于扇区大小为 512 字节且分区从 LBA 63 开始的映像。对于不可信映像或日志型文件系统，请改用[映像获取与挂载](../image-acquisition-and-mount.md)中介绍的隔离式只读工作流程。<sup>[[5]](#references)[[11]](#references)</sup>

![分区 - MBR（主引导记录）：要在 Linux 中挂载 MBR，首先需要获取起始偏移量（可以使用 fdisk 和 p 命令）](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA（逻辑块寻址）**

**逻辑块寻址**（**LBA**）是一种常见方案，用于**指定数据块的位置**，这些数据块存储在计算机存储设备上，通常是硬盘驱动器等辅助存储系统中。LBA 是一种特别简单的线性寻址方案；**通过整数索引定位数据块**，第一个数据块的 LBA 为 0，第二个为 LBA 1，依此类推。

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT（GUID 分区表）

GUID 分区表（GPT）为每个分区存储唯一的 GUID，并使用主元数据和备份元数据。其布局与 MBR 的不同之处如下：<sup>[[4]](#references)</sup>

- **位置和大小**：LBA 0 包含一个**保护性 MBR**。主 GPT 头位于 LBA 1；分区项数组紧随其后，而备份数组和头位于磁盘末尾。GPT 使用 64 位 LBA 字段，MBR 分区项则使用 32 位 LBA 字段。
- **分区限制**：常见的 16 KiB 分区项数组可容纳**128 个 128 字节的分区项**，但 GPT 并未固定分区项数量，该数量记录在头部中。可寻址容量也取决于逻辑扇区大小（扇区大小为 512 字节时约为**9.4 ZB**）。<sup>[[4]](#references)</sup>
- **分区名称**：支持为分区命名，名称最多可包含 36 个 Unicode 字符。

**数据弹性与恢复**：

- **冗余**：与 MBR 不同，GPT 不会将分区和启动数据限制在单一位置，而是在磁盘上复制这些数据，从而增强数据完整性和弹性。
- **循环冗余校验（CRC）**：头部和分区项数组各自都有一个 CRC32。CRC 可检测不一致，但不会持续监控磁盘，也不能自行修复磁盘。如果主副本无效，请在对工作副本执行任何恢复操作之前，验证位于最后一个 LBA 的备份。<sup>[[4]](#references)</sup>

**保护性 MBR（LBA0）**：

- GPT 通过保护性 MBR 保持向后兼容。此功能位于旧版 MBR 区域中，旨在防止较旧的、基于 MBR 的实用程序误覆盖 GPT 磁盘，从而保护 GPT 格式磁盘上的数据完整性。

![GPT 磁盘布局：包含保护性 MBR、主分区表以及位于磁盘末尾的备份表](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [维基共享资源](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG，240 × 330。

**混合 MBR（LBA 0 + GPT）**

[摘自维基百科](https://en.wikipedia.org/wiki/GUID_Partition_Table)。<sup>[[1]](#references)</sup>

在支持通过 BIOS 服务而非 EFI 实现**基于 GPT 的启动**的操作系统中，第一个扇区也仍可用于存储**引导加载程序**代码的第一阶段，但必须经过**修改**以识别**GPT** **分区**。MBR 中的引导加载程序不得假定扇区大小为 512 字节。

**分区表头（LBA 1）**

[摘自维基百科](https://en.wikipedia.org/wiki/GUID_Partition_Table)。<sup>[[1]](#references)</sup>

分区表标头定义磁盘上的可用块。它还定义了构成分区表的分区项的数量和大小（表中的偏移量 80 和 84）。

| 偏移量    | 长度   | 内容                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 字节  | 签名（“EFI PART”，45h 46h 49h 20h 50h 41h 52h 54h，或在小端序机器上为 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)） |
| 8 (0x08)  | 4 字节  | UEFI 2.8 的修订版本 1.0 (00h 00h 01h 00h)                                                                                                                                  |
| 12 (0x0C) | 4 字节  | 小端序的标头大小（以字节为单位，通常为 5Ch 00h 00h 00h，即 92 字节）                                                                                                 |
| 16 (0x10) | 4 字节  | 标头的 [CRC32](https://en.wikipedia.org/wiki/CRC32)（偏移量 +0 至标头大小），以小端序存储；计算时此字段置零                             |
| 20 (0x14) | 4 字节  | 保留；必须为零                                                                                                                                                       |
| 24 (0x18) | 8 字节  | 当前 LBA（此标头副本的位置）                                                                                                                                   |
| 32 (0x20) | 8 字节  | 备份 LBA（另一个标头副本的位置）                                                                                                                               |
| 40 (0x28) | 8 字节  | 分区的第一个可用 LBA（主分区表最后一个 LBA + 1）                                                                                                       |
| 48 (0x30) | 8 字节  | 最后一个可用 LBA（次分区表第一个 LBA − 1）                                                                                                                    |
| 56 (0x38) | 16 字节 | 混合端序的磁盘 GUID                                                                                                                                                    |
| 72 (0x48) | 8 字节  | 分区项数组的起始 LBA（主副本中始终为 2）                                                                                                     |
| 80 (0x50) | 4 字节  | 数组中的分区项数量                                                                                                                                         |
| 84 (0x54) | 4 字节  | 单个分区项的大小（通常为 80h 或 128）                                                                                                                        |
| 88 (0x58) | 4 字节  | 分区项数组的 CRC32（小端序）                                                                                                                            |
| 92 (0x5C) | \*       | 保留；块的其余部分必须为零（扇区大小为 512 字节时为 420 字节；扇区大小更大时也可能更多）                                      |

**分区条目（LBA 2–33）**

| GUID 分区条目格式 |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| 偏移量                      | 长度   | 内容                                                                                                      |
| 0 (0x00)                    | 16 字节 | [分区类型 GUID](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs)（混合端序） |
| 16 (0x10)                   | 16 字节 | 唯一分区 GUID（混合端序）                                                                          |
| 32 (0x20)                   | 8 字节  | 起始 LBA（[小端序](https://en.wikipedia.org/wiki/Little_endian)）                                      |
| 40 (0x28)                   | 8 字节  | 结束 LBA（含该扇区，通常为奇数）                                                                             |
| 48 (0x30)                   | 8 字节  | 属性标志（例如，第 60 位表示只读）                                                               |
| 56 (0x38)                   | 72 字节 | 分区名称（36 个 [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE 代码单元）                               |

**分区类型**

![MBR（主引导记录）- GPT（GUID 分区表）：56（0x38）| 72 字节 | 分区名称（36 个 UTF-16LE 代码单元）](<../../../images/image (83).png>)

更多分区类型请见 [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table)。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>检查

使用 [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/) 挂载取证镜像后， 你可以使用 Windows 工具 [**Active Disk Editor**](https://www.disk-editor.org/index.html) 检查第一个扇区。 在下图中，检测到 **MBR** 位于 **扇区 0**，并对其进行了分析：

![GPT（GUID 分区表）- 检查：使用 ArsenalImageMounter 挂载取证镜像后，你可以使用 Windows 工具 Active Disk Editor 检查第一个扇区。在……](<../../../images/image (354).png>)

对于 GPT，请在主标头的 **LBA 1** 处查找 _EFI PART_ 签名；LBA 0 仍包含保护性 MBR。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>查找已列出分区之外的数据

已删除的分区条目或特意留出的空隙，可能导致文件系统位于当前分区映射之外。在**已验证的原始工作副本**上，列出未分配范围，然后将候选起始 LBA 作为文件系统进行测试。`mmls` 和 `fsstat` 使用**扇区偏移量**；请为二者提供实际的逻辑扇区大小。不要将 GPT 元数据扇区误认为隐藏卷。<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

如果 `fsstat` 无法识别间隙起始处的文件系统，请使用 TestDisk 的 **Analyse → Quick Search**，必要时再使用 **Deeper Search**。在候选项上按 `P` 检查文件；切勿在证据上选择 **Write**。对于 GPT 镜像，`sgdisk --verify disk.img` 会检查 CRC 和主副本的一致性，但重新分区后，备份标头可能已过期， 因此，恢复前应依据文件系统结构核实候选边界。<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>文件系统

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Windows 文件系统列表

- **FAT12/16**：MSDOS、WIN95/98/NT/200
- **FAT32**：95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**：2008/2012/2016/VISTA/7/8/10
- **NTFS**：XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**：2012/2016

### FAT

**FAT（文件分配表）** 文件系统围绕其核心组件——位于卷起始处的文件分配表——构建。一个卷通常有 **两个 FAT 副本**，尽管 BPB 允许只有一个。FAT12/16 将根目录放在固定区域；FAT32 则将根目录存储在数据区域中，位置由 `BPB_RootClus` 指定的簇决定。<sup>[[7]](#references)</sup>

分配单位是一个**簇**：`BPB_BytsPerSec × BPB_SecPerClus`，不一定是 512 字节。FAT 类型由数据簇的数量决定，而不是由引导扇区中的版本字符串决定。簇数量的界限如下：<sup>[[7]](#references)</sup>

- **FAT12**：数据簇少于 4,085 个。
- **FAT16**：数据簇为 4,085 至 65,524 个。
- **FAT32**：数据簇至少为 65,525 个；每个 32 位 FAT 条目中只有 28 位用于表示簇号。

32 位文件大小字段将普通文件的大小限制为 **2³²−1 字节**（略低于 4 GiB）。<sup>[[7]](#references)</sup>

根目录的主要组成部分，尤其是 FAT12 和 FAT16 的根目录，包含：

- **文件/文件夹名称**（最多 8 个字符）
- **属性**
- **创建、修改和最后访问日期**
- **FAT 表地址**（指示文件的起始簇）
- **文件大小**

### EXT

**Ext2** 是**非日志式**分区（**不常发生变化的分区**）最常用的文件系统，例如引导分区。**Ext3/4** 是**日志式**文件系统，通常用于**其他分区**。

## <span class="translation-source-anchor" id="metadata"></span>**元数据**

有些文件包含元数据。这些信息描述文件内容，有时对分析人员可能很有帮助；根据文件类型，元数据可能包含以下信息：

- 标题
- 使用的 MS Office 版本
- 作者
- 创建日期和最后修改日期
- 相机型号
- GPS 坐标
- 图像信息

你可以使用 [**exiftool**](https://exiftool.org) 和 [**Metadiver**](https://www.easymetadata.com/metadiver-2/) 等工具获取文件的元数据。

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**已删除文件恢复**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>已记录的已删除文件

如前所述，文件被“删除”后，仍有几个地方保存着该文件。这是因为，通常从文件系统中删除文件时，只会将其标记为已删除，而不会触碰其中的数据。接下来，可以检查文件记录（例如 MFT），并找到已删除的文件。<sup>[[2]](#references)</sup>

此外，操作系统通常会保存大量有关文件系统变更和备份的信息，因此可以尝试利用这些信息恢复文件，或尽可能多地恢复相关信息。


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**文件雕刻**

**文件雕刻**是一种尝试**从海量数据中查找文件**的技术。此类工具主要有 3 种工作方式：**依据文件类型的文件头和文件尾**、依据文件类型的**结构**，以及依据**内容**本身。

简单的文件头/文件尾雕刻假定数据块是连续的；如果文件被分割，就可能只能返回其中一部分。但这并非绝对限制：PhotoRec 提供了一个 CPU 密集型选项 **Paranoid → bruteforce**，可用于处理某些碎片化的 JPEG；而针对格式的碎片重组也能恢复其他受支持的文件类型。有关当前的碎片重组工作流程，请参阅[文件雕刻和恢复工具](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving)。<sup>[[8]](#references)</sup>

你可以使用多种工具进行文件雕刻，并指定要搜索的文件类型


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>数据流**雕**刻

数据流雕刻与文件雕刻类似，但**它不查找完整文件，而是查找有价值的信息片段**。\
例如，这项技术不会查找包含已记录 URL 的完整文件，而是直接搜索 URL。


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>安全删除

显然，有办法 **“安全地”删除文件及其相关日志的一部分**。例如，可以多次用无用数据**覆盖文件内容**，然后从 **$MFT** 和 **$LOGFILE** 中**删除**有关该文件的**日志**， 并**删除卷影副本**。<sup>[[3]](#references)</sup>\
你可能会注意到，即使执行了这些操作，仍可能**有其他地方记录着该文件的存在**。确实如此，寻找这些记录也是取证专业人员工作的一部分。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [GUID 分区表 - 维基百科](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [如何扫描 NTFS $I30（目录）条目以查找已删除文件的证据](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [卷影复制服务 (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [UEFI 规范：GPT 磁盘布局](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [The Sleuth Kit mmls 手册](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [The Sleuth Kit fsstat 手册](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft FAT 规范](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [PhotoRec 恢复选项](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [TestDisk 已删除分区恢复](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [sgdisk 手册](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [mount(8) 手册](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
