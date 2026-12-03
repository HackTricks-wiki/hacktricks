# <span class="translation-source-anchor" id="zips-tricks"></span>ZIP 技巧

{{#include ../../../banners/hacktricks-training.md}}

**命令行工具**对于管理**ZIP 文件**至关重要，可用于诊断、修复和破解 ZIP 文件。以下是一些常用工具：<sup>[[1]](#references)</sup>

- **`unzip`**：查明 ZIP 文件无法解压的原因。
- **`zipdetails -v`**：详细分析 ZIP 文件格式字段。<sup>[[3]](#references)</sup>
- **`zipinfo`**：列出 ZIP 文件内容，但不提取文件。
- **`zip -F input.zip --out output.zip`** 和 **`zip -FF input.zip --out output.zip`**：尝试修复损坏的 ZIP 文件。
- **[fcrackzip](https://github.com/hyc/fcrackzip)**：用于对 ZIP 密码进行字典攻击和暴力破解的工具；能否破解取决于密码的搜索空间。<sup>[[15]](#references)</sup>

[Zip 文件格式规范](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)详细介绍了 ZIP 文件的结构和标准。<sup>[[4]](#references)</sup>

传统的受密码保护 ZIP 文件通常会公开文件名和文件大小，这与 RAR 和 7z 支持的文件头加密模式不同。ZipCrypto 已知明文攻击可恢复**内部加密密钥**，但不一定能恢复原始密码；这些密钥足以解密使用相同密码加密的条目。<sup>[[13]](#references)</sup>该攻击需要已知数据流在**加密前**的字节：对于未压缩存储的成员，这些字节是原始文件字节；而对于 DEFLATE 成员，则是压缩后的字节， 这可能需要重新生成完全相同的压缩输出。<sup>[[13]](#references)[[14]](#references)</sup>如需了解实用流程，请参阅[ZIP 已知明文攻击](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack)。有关密码分析的背景信息，请参阅[论文](https://math.ucr.edu/~mike/zipattacks.pdf)和[操作演示](https://www.hackthissite.org/articles/read/793)。<sup>[[11]](#references)[[12]](#references)</sup>这种 ZipCrypto 攻击不适用于使用 AES 加密的 ZIP 条目。<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>利用篡改的 ZIP 文件头在 APK 中实施反逆向技巧

现代 Android 恶意软件投放器会使用格式错误的 ZIP 元数据破坏静态分析工具（jadx/apktool/unzip），同时让 APK 仍可在设备上安装。最常见的技巧包括：<sup>[[2]](#references)</sup>

- 通过设置 ZIP 通用用途位标志（GPBF）的第 0 位伪造加密
- 滥用大型/自定义 Extra 字段迷惑解析器
- 利用文件/目录名称冲突隐藏真实文件（例如，在真正的 `classes.dex` 旁放置一个名为 `classes.dex/` 的目录）

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) 伪造加密（设置 GPBF 第 0 位），但实际上未使用加密算法

Symptoms:
- `jadx-gui` 会报错，例如：
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` 会要求输入核心 APK 文件的密码，尽管有效的 APK 不可能加密 `classes*.dex`、`resources.arsc` 或 `AndroidManifest.xml`：
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

使用 zipdetails 检测：

```bash
zipdetails -v sample.apk | less
```

检查本地文件头和中央目录文件头中的通用用途位标志。一个明显的迹象是，即使是核心条目，第 0 位（加密）也处于置位状态：

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

经验法则：如果 APK 能在设备上安装并运行，但工具却将核心条目显示为“已加密”，那么 GPBF 就遭到了篡改。

修复方法是清除本地文件头（LFH）和中央目录（CD）条目中的 GPBF 第 0 位。最精简的字节修补器：

<details>
<summary>最精简的 GPBF 位清除修补器</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

只应更改第 0 位：例如，`0A09` 应变为 `0A08`，而不是 `0000`。这个精简修补器会在原始字节中扫描头部签名，因此文件数据中类似签名的字节可能导致误匹配；请对副本进行操作，并在使用输出结果前确认条目列表和头部。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) 利用大型/自定义 Extra 字段破坏解析器

攻击者会在头部塞入过大的 Extra 字段和异常 ID，以干扰反编译器。在实际样本中，可能会看到嵌入其中的自定义标记（例如 `JADXBLOCK` 之类的字符串）。

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

观察到的示例：未知 ID（如 `0xCAFE`（“Java Executable”）或 `0x414A`（“JA:”））携带大型负载。<sup>[[2]](#references)</sup>

数字取证与事件响应（DFIR）经验法则：
- 如果核心条目（`classes*.dex`、`AndroidManifest.xml`、`resources.arsc`）中的 Extra 字段异常大，则发出警报。
- 将这些条目中的未知 Extra ID 视为可疑项。

实用的缓解方法：重建归档文件（例如，重新压缩提取出的文件）可以剥除恶意 Extra 字段。如果工具因虚假加密而拒绝提取，先按上述方法清除 GPBF 第 0 位，然后重新打包：

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) 文件/目录名称冲突（隐藏真实文件）

ZIP 中可以同时包含文件 `X` 和目录 `X/`。一些提取器和反编译器会因此混淆，可能用目录条目覆盖或隐藏真实文件。已观察到与 `classes.dex` 等 APK 核心名称冲突的条目。

分流分析与安全提取：

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

修复后的程序化检测：

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

蓝队检测思路：
- 标记本地头部指示已加密（GPBF 第 0 位 = 1）但仍能安装/运行的 APK。
- 标记核心条目中大型/未知的 Extra 字段（留意 `JADXBLOCK` 等标记）。
- 针对 `AndroidManifest.xml`、`resources.arsc` 和 `classes*.dex`，标记路径冲突（`X` 和 `X/`）。

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>其他恶意 ZIP 技巧（2024–2026）

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>拼接中央目录（利用多个 EOCD 规避检测）

在 2024 年的一场网络钓鱼活动中，攻击者发送了一个单独的数据块，实际上是**两个 ZIP 文件拼接而成**。每个文件都有自己的中央目录结束记录（EOCD）和中央目录。不同的解压工具解析了不同的目录（7-Zip 读取第一个，而 WinRAR 读取最后一个），使攻击者能够隐藏载荷，只有部分工具能看到；只检查一个目录的扫描器可能会漏掉另一个归档。<sup>[[5]](#references)[[6]](#references)</sup>

**初步排查命令**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

如果出现多个 EOCD，或有“载荷后仍有数据”警告，请拆分数据块并检查各部分：

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>引用重叠／条目重叠炸弹（非递归）

引用重叠 ZIP 炸弹会构造一个很小的**内核**（高度压缩的 DEFLATE 数据块），并在重叠条目间重复使用。完全重叠变体会让多个中央目录条目指向同一个本地文件头，而引用重叠变体则会在 DEFLATE 流中引用本地文件头；已公开的构造无需嵌套归档即可达到超过 28M:1 的压缩比。<sup>[[7]](#references)</sup>

**快速检测（重复的 LFH 偏移量）**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**处理**
- 先进行试运行遍历：`zipdetails -v file.zip | grep -n "Local Header Offset"`，并比较引用的本地文件头偏移量和压缩数据范围；重复偏移量表明存在完全重叠变体。<sup>[[7]](#references)[[8]](#references)</sup>
- 提取前，使用解析器限制允许的未压缩总大小和条目数；`zipinfo -t file.zip` 会报告总量，但不会强制执行安全限制。<sup>[[8]](#references)</sup>
- 如果必须提取，请在设有 CPU 和磁盘限制的 cgroup/虚拟机中进行（避免因无界膨胀而崩溃）。<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>本地文件头与中央目录解析器混淆

近期的差分解析器研究表明，ZIP 歧义在现代工具链中仍可被利用。核心思路很简单：有些软件信任**本地文件头 (LFH)**，而另一些则信任**中央目录 (CD)**，因此同一个归档可以向不同工具呈现不同的文件名、路径、注释、偏移量或条目集合。<sup>[[9]](#references)</sup>

实际攻击用途：
- 让上传过滤器、反病毒预扫描或软件包验证器从 CD 中看到无害文件，而解压工具却采用不同的 LFH 名称／路径。
- 利用重复名称、只存在于其中一种结构中的条目，或含糊不清的 Unicode 路径元数据（例如 Info-ZIP Unicode Path Extra Field `0x7075`），使不同解析器重建出不同的目录树。
- 将其与路径遍历结合，可把“无害”的归档视图变成提取时的写入原语。有关提取端的内容，请参阅[归档提取路径遍历](../../../generic-hacking/archive-extraction-path-traversal.md)。

数字取证与事件响应初步排查：

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

还可结合以下措施：

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- 对于安全敏感的文件接收流程，应拒绝或隔离 LFH/CD 名称不匹配、文件名重复、包含多个 EOCD 记录，或最终 EOCD 之后有尾随字节的归档。<sup>[[9]](#references)[[10]](#references)</sup>
- 如果不同工具对解压后的目录树存在分歧，应将使用了非寻常 Unicode 路径扩展字段或注释不一致的 ZIP 视为可疑。<sup>[[4]](#references)[[9]](#references)</sup>
- 如果分析比保留原始字节更重要，可在沙箱中提取后，使用严格解析器重新打包归档，并将生成的文件列表与原始元数据进行比较。

这一点的影响不止于软件包生态：同类歧义也可用于向邮件网关、静态扫描器和自定义接收流水线隐藏载荷；这些系统会先“窥探” ZIP 内容，再由另一个解压工具处理归档。<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [CTF 取证实战指南（Mike 的博客，CTF 分类）](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – 第 1 部分 – 多阶段投放器（APK ZIP 反逆向）](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails（IO::Compress 脚本）](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [ZIP 文件格式规范（PKWARE APPNOTE.TXT）](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [利用 ZIP 压缩包的灵活结构隐藏恶意软件，使其不被检测（Perception Point）](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [黑客将恶意软件藏入新型 ZIP 文件攻击中——拼接 ZIP 中央目录](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [更好的 ZIP 炸弹（David Fifield，USENIX WOOT 2019）](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [了解 ZIP 炸弹：重叠/引用重叠内核构造](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [我的 ZIP 和你的 ZIP 不一样：识别并利用 ZIP 解析器之间的语义差异（USENIX Security 2025）](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [防止针对 Python 软件包安装程序的 ZIP 解析器混淆攻击](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [已知明文更少的 ZIP 攻击（Michael Stay，AccessData Corporation）](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site：真实场景 Web 任务，第 15 关（已知明文 ZIP 攻击）](https://www.hackthissite.org/articles/read/793)
- [13] [bkcrack 使用方法](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrack 已知明文教程](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzip 代码仓库](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
