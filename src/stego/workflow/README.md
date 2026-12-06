# <span class="translation-source-anchor" id="stego-workflow"></span>隐写工作流

{{#include ../../banners/hacktricks-training.md}}

系统化排查通常比随机尝试工具更快解决隐写问题。

## <span class="translation-source-anchor" id="core-flow"></span>核心流程

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>快速初步排查清单

目标是高效回答两个问题：

1. 实际的容器/格式是什么？
2. 载荷位于元数据、附加字节、嵌入文件中，还是通过内容级隐写隐藏？

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) 识别容器

```bash
file target
ls -lah target
```

如果 `file` 的结果与扩展名不符，应检查文件签名，而不要相信后缀。`file` 也采用启发式判断，可能会被格式错误或多格式文件混淆。适当情况下，应将常见格式视为容器（例如，OOXML 文档是 ZIP 包）。<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) 查找元数据和明显的字符串

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

尝试多种编码：

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) 检查附加数据/嵌入文件

```bash
binwalk target
binwalk -e target
```

如果提取失败但检测到了文件签名，可使用 `dd` 手动提取指定偏移处的数据，然后对提取出的区域重新运行 `file`。

如果起始对象是磁盘映像，而不是已恢复的文件， 请先使用[取证文件雕刻和恢复工具](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md)恢复候选文件；然后对每个文件继续执行此工作流。

#### <span class="translation-source-anchor" id="4-if-image"></span>4) 如果是图像

- 检查异常：`magick identify -verbose file`
- 如果是 PNG/BMP，枚举位平面/LSB：`zsteg -a file.png`
- 验证 PNG 结构：`pngcheck -v file.png`
- 当内容可能通过通道/平面变换显现时，使用视觉滤镜（Stegsolve / StegoVeritas）

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) 如果是音频

- 先查看频谱图（Sonic Visualiser）
- 解码/检查流：`ffmpeg -v info -i file -f null -`
- 如果音频听起来像是结构化音调，可尝试 DTMF 解码

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>基础常用工具

这些工具可捕获高频的容器级情况：元数据载荷、附加字节，以及伪装成其他扩展名的嵌入文件。<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

代码库：https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

项目代码库：`korczis/foremost`。<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>容器、附加数据与多格式文件技巧

许多隐写挑战题会在有效文件末尾附加额外字节，或将归档文件嵌入其中并伪装扩展名。

#### <span class="translation-source-anchor" id="appended-payloads"></span>附加载荷

许多格式会忽略末尾字节。可以在图像/音频容器后附加 ZIP/PDF/脚本。

快速检查：

```bash
binwalk file
tail -c 200 file | xxd
```

如果知道偏移量，可用 `dd` 提取：

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>魔数

如果 `file` 无法判断，可用 `xxd` 查找魔数，并与已知签名进行比较：

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>伪装成其他类型的 ZIP

即使扩展名不是 zip，也可以试试 `7z` 和 `unzip`：

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>隐写相关的异常现象

以下是一些经常与隐写相伴出现的模式的快捷链接（由二进制数据生成 QR 码、盲文等）。

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>由二进制数据生成 QR 码

如果数据块长度是完全平方数，它可能是图像/QR 码的原始像素数据。

```python
import math
math.isqrt(2500)  # 50
```

二进制转图像工具：

- dCode 二进制图像工具。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>盲文

- Branah 盲文翻译器。<sup>[[6]](#references)</sup>

如需查看更全面的隐写工具集合和针对特定技术的资源，请参阅捆绑的隐写工具包和 0xRick 精选列表。<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [DominicBreuker/stego-toolkit - 集合了最常用隐写工具的 Docker 镜像](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston 等人 — ECMA-376 开放式封装约定](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — 二进制图像](https://www.dcode.fr/binary-image)
- [6] [Branah — 盲文翻译器](https://www.branah.com/braille-translator)
- [7] [0xRick - 隐写术资源](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
