# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>文件/数据雕刻与恢复工具

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>雕刻与恢复工具

始终对**经过验证的副本**进行雕刻，而不是原始设备。请参阅[映像获取与挂载](../image-acquisition-and-mount.md)，了解只读获取和哈希工作流程。

更多工具见 [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### <span class="translation-source-anchor" id="autopsy"></span>尸检

取证中最常用于从映像中提取文件的工具是 [**Autopsy**](https://www.autopsy.com/download/)。下载并安装它，然后让它载入该文件以查找“隐藏”文件。请注意，Autopsy 支持磁盘映像和其他类型的映像，但不支持简单文件。

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** 是一款用于分析二进制文件、查找其中嵌入内容的工具。**Binwalk v3** 是用 Rust 重写的版本，支持自动提取（`-e`）、对已知和未知对象进行原始雕刻（`-c`）、递归/套娃扫描（`-M`）以及可配置的工作线程。项目建议在需要所有外部提取器时使用其 Docker 构建版本；`cargo install binwalk` 会安装 Rust CLI，但不会安装这些外部依赖。<sup>[[11]](#references)</sup>

**实用的 v3 命令**：

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

旧版 v2 的 `--dd='.*'` 用法**并不**等同于 v3 的 `-c`；使用旧版 CTF/解题文章中的命令时，请先检查 `binwalk --version`。<sup>[[11]](#references)</sup>

⚠️  **安全提示** – **2.1.2b 至 2.3.3** 版本受**路径遍历**漏洞影响（CVE-2022-4510）；公告中没有列出已修补的 pip 版本。请勿使用受影响版本提取不可信样本，或使用容器/非特权 UID 隔离该工具。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>最前端

另一款常用于查找隐藏文件的工具是 **foremost**。foremost 的配置文件位于 `/etc/foremost.conf`。如果只想搜索某些特定文件，请取消对应项目的注释。如果不取消任何注释，foremost 将搜索其默认配置的文件类型。

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** 是另一款可用于查找和提取**嵌入在文件中的文件**的工具。在这种情况下，你需要在配置文件（_/etc/scalpel/scalpel.conf_）中取消所需提取文件类型的注释。

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Scalpel3 碎片雕刻

当优先依据元数据恢复和连续数据雕刻工具无法完整恢复分散的文件时，**Scalpel3** 可以使用文件/块验证器重新组装受支持的格式。它与上文的旧版 `scalpel` 命令使用不同的代码库。首先，使用雕刻时相同的**块大小**创建其所需的 blockmap；如果已知，请使用 `fsstat` 给出的文件系统簇大小；否则，在扫描分区映像前确定一个有充分依据的值。仅对经过验证的副本运行，并将输出保存到单独的卷。<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

将 `4096` 替换为选定的块大小。`-w` 会保留**PROMISING** 候选项和已验证的候选项，而 `-b` 会写入 blockvector，以便检查重建后的布局。处于 PROMISING 状态的文件，或扩展名看起来熟悉的文件，都不能证明恢复完整；使用前请验证内容。<sup>[[13]](#references)[[14]](#references)</sup> 要在雕刻前定位已删除的分区或空隙， 请参阅[查找列出的分区之外的数据](./#finding-data-outside-listed-partitions)。

### Bulk Extractor 2.x   

此工具包含在 Kali 中，但你也可以在这里找到它：<https://github.com/simsong/bulk_extractor>

Bulk Extractor 可以扫描证据映像，**使用多个扫描器并行**提取 **pcap 片段**、**网络痕迹（URL、域名、IP、MAC、电子邮件）** 以及许多其他对象。

v2.1.1 版本文档介绍了 Autotools 构建方式，以及用于提取所有连续 JPEG 的 `-S jpeg_carve_mode=2` 设置。<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

随附的 `bulk_diff.py` 可比较两次 bulk_extractor 运行的结果，而 `bulk_extractor_reader.py` 可读取报告和特征文件。<sup>[[3]](#references)</sup>

### PhotoRec

你可以在 <https://www.cgsecurity.org/wiki/TestDisk_Download> 找到它。

它提供 GUI 和 CLI 版本。你可以选择希望 PhotoRec 搜索的**文件类型**。

![运行所有扫描器，积极提取 JPEG 并生成 bodyfile - PhotoRec：它提供 GUI 和 CLI 版本。你可以选择希望 PhotoRec 搜索的文件类型](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover`（优先使用元数据）

在进行原始签名提取之前，如果卷元数据仍可解析，请先尝试感知文件系统的恢复方式。`tsk_recover` 默认仅导出未分配文件；`-a` 用于选择已分配文件，`-e` 则导出两者。对于整盘映像，将 `mmls` 显示的分区**起始扇区**传递给 `-o`（不要将其换算成字节）。如果输入已经是分区映像，则省略 `-o`。<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

此步骤可以保留由文件系统信息还原出的名称和路径，而这些信息无法通过文件头/文件尾提取获得；之后对元数据缺失或不可用的条目运行 Foremost、Scalpel 或 PhotoRec。<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview（对故障硬盘进行成像）

物理硬盘不稳定时，最佳做法是先**为其创建映像**，然后仅针对映像运行提取工具。`ddrescue`（GNU 项目）专注于可靠地复制故障磁盘，同时记录无法读取的扇区。

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

**`--cluster-size`** 选项控制每次复制的扇区数；较小的值可能有助于处理速度较慢的硬盘。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic（EXT 3/4 文件取消删除）

如果源文件系统基于 Linux EXT，你或许可以**无需完整提取**就恢复最近删除的文件；这些基于日志的工具可用于已卸载的文件系统或只读映像。<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **兼容性说明** – ext4magic 已停止维护；其项目页面警告称，它已不再兼容当前的文件系统。<sup>[[10]](#references)</sup>

> 🛈 如果文件系统在删除后曾被挂载，数据块可能已经被重新使用——这种情况下仍需进行适当的文件提取（Foremost/Scalpel）。

### binvis

查看[代码](https://code.google.com/archive/p/binvis/)和[网页工具](https://binvis.io/#/)。

#### <span class="translation-source-anchor" id="features-of-binvis"></span>BinVis 的功能

- 可视化交互式**结构查看器**
- 针对不同焦点的多种图表
- 聚焦样本的部分内容
- 查看 PE 或 ELF 可执行文件中的**字符串和资源**等内容
- 从文件中获取用于密码分析的**模式**
- **识别**加壳器或编码器算法
- 通过模式**识别**隐写术
- **可视化**二进制差异分析

在黑盒分析场景中，BinVis 是**熟悉未知目标的绝佳起点**。

恢复可疑文件后，请遵循[隐写术分诊工作流](../../../stego/workflow/README.md#quick-triage-checklist)，区分嵌入文件或附加字节与内容级隐藏。

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>专用数据雕刻工具

### FindAES

通过搜索 AES 密钥编排来查找 AES 密钥。能够找到 128、192 和 256 位密钥，例如 TrueCrypt 和 BitLocker 使用的密钥。

在[此处](https://sourceforge.net/projects/findaes/)下载。

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X（用于分诊雕刻出的伪影）

[YARA-X](https://github.com/VirusTotal/yara-x) 是 YARA 的 Rust 重写版本，于 2024 年推出；VirusTotal 报告称，某些正则表达式和复杂循环规则的运行速度显著提升。<sup>[[5]](#references)</sup>其命令行界面名为 `yr`， 而 `scan` 命令支持递归扫描、指定线程数以及输出元数据。<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>辅助工具

你可以使用 [**viu** ](https://github.com/atanunq/viu)在终端中查看图像。  \
你可以使用 Linux 命令行工具 **pdftotext** 将 PDF 转换为文本并阅读。







## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Autopsy 4.21 发行说明](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [bulk_extractor v2.1.1 README](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [bulk_extractor Python 工具 README](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [binwalk 中的路径遍历（CVE-2022-4510）- GitHub 安全公告数据库](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA 已死，YARA-X 万岁 - VirusTotal 博客](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X 命令行命令](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [GNU ddrescue 手册](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [ext4magic 手册](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [ext4magic 项目状态](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3 自述文件](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit：tsk_recover 手册](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3 自述文件](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Scalpel3 手册](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3 测试工作流程](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
