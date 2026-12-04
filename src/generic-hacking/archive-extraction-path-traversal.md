# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>归档解压路径遍历（“Zip-Slip”）

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

许多归档格式（ZIP、RAR、TAR、7-ZIP 等）都允许每个条目包含自己的**内部路径**》。如果解压工具盲目遵循该路径，那么精心构造的文件名中只要包含 `..` 或**绝对路径**（例如 `C:\Windows\System32\`），文件就会被写入用户指定目录之外。  
这种漏洞通常称为*Zip-Slip*或**归档解压路径遍历**。<sup>[[6]](#references)</sup>

后果从覆盖任意文件，到将载荷写入 Windows *启动*文件夹等**自动运行**位置以直接实现**远程代码执行（RCE）**，不一而足。

## <span class="translation-source-anchor" id="root-cause"></span>根本原因

1. 攻击者创建一个归档文件，其中一个或多个文件头包含：
   * 相对路径遍历序列（`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`）
   * 绝对路径（`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`）
   * 或者精心构造的**符号链接**，其解析结果位于目标目录之外（在 *nix* 上的 ZIP/TAR 中很常见）。 
2. 受害者使用存在漏洞的工具解压归档文件；该工具信任其中嵌入的路径（或跟随符号链接），而不是对其进行清理或强制将文件解压到所选目录之下。
3. 文件被写入攻击者控制的位置，并在系统或用户下次触发该路径时执行或加载。

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>.NET `Path.Combine` + `ZipArchive` 路径遍历

常见的 .NET 反模式是将预期目标路径与**用户控制的** `ZipArchiveEntry.FullName` 组合，然后不做路径规范化就进行解压：<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- 如果 `entry.FullName` 以 `..\\` 开头，就会发生路径遍历；如果它是**绝对路径**，左侧的路径组件会被完全丢弃，从而以解压进程的身份造成**任意文件写入**。
- 用于写入由计划扫描器监控的同级 `app` 目录的概念验证归档文件：

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

将该 ZIP 文件放入受监控的收件箱后，会生成 `C:\samples\app\0xdf.txt`，这证明路径遍历可越出 `C:\samples\queue\`，并为后续攻击手段（例如 DLL 劫持）创造条件。

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>用户控制的解压根目录

还要测试**传递给解压器的目录**，而不仅仅是归档成员名称。应用程序可能会根据标题、项目名称或其他请求字段来确定该目录。像 `../../../../app/module` 这样的值，可能会在解压器处理任何成员之前，就将解压根目录移出上传区域。在这种情况下，即使归档文件中只包含安全的基本文件名 `api.py`，也可能覆盖应用程序代码。<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

这与经典 Zip-Slip 的边界检查是不同的。应同时验证解析后的解压根目录和每个解析后的成员路径。检查根目录时，可以使用路径组件而非字符串前缀：<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

为了安全测试，请上传一个包含单个金丝雀文件的有效归档，并在可能用于指定解压目录的每个字段中放入路径遍历序列。同时监控预期目录和一个可丢弃的外部路径。如果目标位置可触及已导入的模块，那么覆盖该模块可能会在工作进程重新加载时导致代码执行；重新加载期间出现 HTTP 500 或连接重置，并不能证明写入失败。<sup>[[14]](#references)[[15]](#references)</sup>另请参阅更全面的[文件上传测试方法](../pentesting-web/file-upload/)。

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>高级归档逃逸原语

应将解压视为一系列文件系统变更，而不是相互独立的文件名检查。解析时安全的条目，可能会在前面的成员创建或替换链接后变得不安全；如果解压器缓存某个目录为安全状态，之后却改变了它的类型，也会出现同样的问题。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>链接跳转与条目冲突

* **符号链接写穿**：创建`pivot -> /tmp`，然后将一个普通成员解压为`pivot/PWNED.txt`。如果解压器在写入第二个成员时跟随第一个成员，那么即使第二个名称中没有`..`，写入也会逃逸。
* **目录缓存/TOCTOU 冲突**：先生成目录`d/sub/`，再将`d/sub`替换为指向`/tmp`的符号链接，最后生成`d/sub/PWNED.txt`。此方法针对的是只验证或缓存一次目录、在最终写入前不再重新检查的解压器。
* **硬链接读取/覆盖**：TAR 和 RAR 可表示硬链接。指向现有主机文件的硬链接，可能会在后续组件提供解压后名称的内容时暴露该文件内容；与之冲突的普通条目则可能覆盖该链接指向的 inode。此方法受同一文件系统限制以及操作系统的硬链接权限规则约束。
* **预先存在或跨归档跳转**：在非空目标目录中重试。即使每个归档都通过无状态的头部文件名检查，一个归档仍可植入链接，后续解压再通过该链接写入。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>文件系统等价性冲突

应依据接收这些文件的文件系统语义比较名称。有用的差异测试案例包括：在大小写不敏感的文件系统中比较`LINK`与`link`，比较 NFC 与 NFD Unicode 拼写，比较兼容性等价名称（例如`ﬁle`与`file`），以及会将路径从目录变为符号链接的重复成员；以及仅在 Windows 上会被解释为分隔符的反斜杠。还应测试包含 ADS 的 NTFS 名称。这些情况可能导致验证器认为是两条路径，而文件系统却将其解析为同一条路径。<sup>[[5]](#references)[[11]](#references)</sup>

因此，精简测试集应测试以下有序组合：**目录 → 符号链接 → 子项**、**符号链接 → 冲突的普通文件**、**硬链接 → 冲突的普通文件**、混用`/`和`\`、绝对路径/根路径，以及`.tar.gz`等压缩封装格式。仅在一次性 VM/容器中运行，并同时监视目标路径和预期的外部金丝雀路径。<sup>[[11]](#references)</sup>

ZIP 特有的结构歧义可能导致预扫描与实际解压器看到不同的条目名称或目录树。请参阅[本地文件头与中央目录解析器混淆](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) ，不要只信任一个 ZIP 库的输出。

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>真实案例 – WinRAR ≤ 7.12（CVE-2025-8088）

Windows 版 WinRAR 及其 Windows RAR/UnRAR 组件在解压时未能验证文件名。此漏洞利用 NTFS 备用数据流（ADS）绕过选定的解压路径，将文件写入非预期位置。<sup>[[5]](#references)</sup>
一个包含如下条目的恶意 RAR 归档：

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

最终会落在所选输出目录**之外**，并进入用户的 *Startup* 文件夹。ESET 发现恶意 LNK 文件被解包到那里，并在用户登录时执行，从而实现持久化并提供一条通往 RCE 的路径。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>制作 PoC 压缩包（Linux/Mac）

由于 CVE-2025-8088 利用了 ADS 名称中的路径遍历路径，请使用专用生成器创建 RAR 文件，然后仅在隔离实验环境中使用存在漏洞的 WinRAR 版本测试解压。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>野外发现的利用活动

ESET 报告称，RomCom（Storm-0978/UNC2596）开展了鱼叉式网络钓鱼活动，随附滥用 CVE-2025-8088 的 RAR 压缩包，以部署定制后门并助长勒索软件行动。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>较新的案例（2024–2026）

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>7-Zip ZIP 符号链接路径遍历 → RCE（CVE-2025-11001 / ZDI-25-949）
* **漏洞**：解压时会跟随作为**符号链接**的 ZIP 条目，攻击者因此能够逃出目标目录并覆盖任意路径。用户只需*打开/解压*压缩包即可触发。<sup>[[1]](#references)</sup>
* **受影响版本**：早于 **25.00** 的 7-Zip 版本。符号链接处理缺陷已在 **25.00**（2025 年 7 月）及后续版本中修复。<sup>[[1]](#references)[[10]](#references)</sup>
* **影响路径**：覆盖 `Start Menu/Programs/Startup` 或由服务运行的位置 → 在下次登录或服务重启时执行代码。
* **快速符号链接处理测试样例（Linux）**：
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  此压缩包包含一个指向解压目录之外的符号链接条目；请使用一次性测试目标，并确认解压工具不会跟随该链接。要测试写入穿透，还需要在符号链接下方放置一个普通文件条目。

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Go mholt/archiver `Unarchive()` 符号链接冲突（CVE-2025-3445）
* **漏洞**：`archiver.Unarchive()` 可以先解压 ZIP 符号链接，然后在后续普通成员具有相同名称时跟随该链接，从而将表面上发生在根目录内的写入变成根目录外的写入。<sup>[[2]](#references)</sup>
* **受影响版本**：`github.com/mholt/archiver` ≤ 3.5.1（该项目现已弃用）。<sup>[[2]](#references)</sup>
* **修复方法**：改用 `mholt/archives` ≥ 0.1.0，或拒绝链接，并在打开目标文件前立即重新解析每个目标路径。<sup>[[2]](#references)</sup>
* **最小冲突生成器**（然后调用 `archiver.Unarchive("exploit.zip", "/tmp/safe")`）：<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>CPython 过滤式 TAR 解压绕过（CVE-2026-11940）

即使使用 `tarfile.extractall(filter="data")` 和 `filter="tar"`，也曾出现过链接顺序绕过问题。在此案例中，一个硬链接引用了归档中位于更深层路径的符号链接；回退解压逻辑在该深层位置验证了相对符号链接，却在硬链接较浅的位置重新创建它，而相同的相对目标在该位置会逃出解压目录。这是一个很有用的通用测试：让验证与实际创建所依据的基目录或最终成员类型不一致。<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Node `tar` 通过符号链接链逃逸的硬链接目标（GHSA-83g3-92jg-28cx）

Node.js `tar` 包的 `tar.extract()` 接受了一个硬链接，其目标在词法上看似位于解压根目录内，却通过前面两个符号链接解析到了根目录之外。该攻击在默认解压选项下即可奏效：目标父目录检查仅覆盖硬链接在根目录内的名称，而硬链接目标在未解析完整链接链以确认其是否位于根目录内的情况下，就被传递给了文件系统。`tar` ≤ 7.5.7 受影响；7.5.8 修复了此问题。<sup>[[13]](#references)</sup>

重要的测试夹具是成员之间的**有序关系**，而不是这些字面名称：<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

如果提取成功，`exfil`仍会清晰地出现在输出目录树中，但它与选定的外部文件共享同一个 inode；读取它会泄露该文件的内容，而写入它则会修改原文件。这种绕过说明了为什么仅检查最终路径名、剥除绝对路径前缀，或在硬链接头中屏蔽`..`都不够：必须在应用所有先前已提取的文件系统状态后验证链接目标。<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>检测建议

* **静态检查** – 列出所有成员名称及链接目标。标记`../`、`..\\`、绝对路径/根路径、符号链接、硬链接、特殊文件、重复名称、类型变更，以及大小写或 Unicode 等价冲突。审查时保留条目顺序，因为攻击可能依赖先前的成员。<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **规范化** – 确保解析后的父目录与最终基本名称仍位于解析后的目标目录之下（比较路径组件，而非原始字符串前缀）。在每个先前成员之后重新检查；一次性的`realpath(join(dest, name))`检查容易受到链接替换攻击，而且对于尚未创建的叶节点可能失效。<sup>[[3]](#references)[[11]](#references)</sup>
* **在沙箱中提取** – 使用具备路径/符号链接检查功能的提取器，将文件解压到全新、可丢弃的目录中（例如 bsdtar 的默认安全检查或 7-Zip ≥ 25.00），然后确认生成的目录树中没有指向外部的链接。隔离措施必须确保已触发的路径逃逸无法触及主机路径。<sup>[[1]](#references)[[9]](#references)</sup>
* **后续读取同样重要** – 即使提取本身没有在外部创建文件，残留的符号链接或硬链接也可能在预览器、CDN、文件浏览器或软件包流水线稍后打开或提供已提取的名称时，成为任意文件读取的手段。<sup>[[11]](#references)</sup>
* **端点监控** – 如果 WinRAR/7-Zip 等程序打开归档文件后不久，在`Startup`/`Run`/`cron`位置写入了新的可执行文件，则发出警报。

## <span class="translation-source-anchor" id="mitigation--hardening"></span>缓解与加固

1. **更新提取器** – WinRAR 7.13+、7-Zip 25.00+ 和 Node `tar` 7.5.8+ 均已修复所述的路径/符号链接/链接目标问题。<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. 尽可能使用“**不提取路径**”/“**忽略路径**”选项提取归档文件。对于不可信输入，除非应用明确需要，否则应拒绝符号链接、硬链接、设备文件和 FIFO。<sup>[[9]](#references)[[11]](#references)</sup>
3. 提取到一个**新的空目录**中。不要将不可信成员合并到包含攻击者可替换路径的目录树中，也不要重复使用先前归档文件预先布置的目录。<sup>[[11]](#references)</sup>
4. 在 Unix 上，降低权限并将目标目录隔离在**chroot/挂载命名空间**中；在 Windows 上，使用**AppContainer**或沙箱。仅在提取后扫描并不足够，因为越界写入发生在扫描之前。<sup>[[11]](#references)</sup>
5. 在自定义代码中，应用目标操作系统的分隔符/大小写/Unicode 规则，并验证成员和链接目标。解析并打开目标目录时不要跟随链接；不要将路径包含性检查与之后的创建/替换操作分开执行。验证器必须使用与写入路径完全相同的基准路径和链接模拟语义。<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>其他受影响案例 / 历史案例

* 2018 – Snyk 发布大规模*Zip-Slip*安全公告，涉及许多 Java/Go/JS 库。<sup>[[6]](#references)</sup>
* 2025 – HashiCorp `go-slug`（CVE-2025-0377）：slug 中的 TAR 提取路径遍历漏洞（已在 v0.16.3 中修复）。<sup>[[7]](#references)</sup>
* 任何自定义提取逻辑若只验证标头字符串，而不验证链接目标以及每次写入所使用的最终文件系统路径。<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Trend Micro ZDI-25-949 – 7-Zip 符号链接 ZIP 路径遍历（CVE-2025-11001）](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [JFrog Research – mholt/archiver Zip-Slip（CVE-2025-3445）](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – 在 .NET 中防止 Zip Slip](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – HTB Bruno ZipSlip → DLL 劫持链](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [ESET Research – 立即更新 WinRAR 工具：RomCom 等攻击者正在利用零日漏洞（CVE-2025-8088）](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – 公开披露严重的任意文件覆盖漏洞：Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01：go-slug 易受 Zip Slip 攻击（CVE-2025-0377）](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Path.Combine 方法](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – bsdtar 安全提取标志](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – 7-Zip 中 CVE-2025-11001 的概念验证漏洞利用已被报告](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – Zip Slip、Tar Slip、符号链接、硬链接、冲突等带来的黑客乐趣](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Python Security Announce – CVE-2026-11940 tarfile 提取过滤器绕过](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [GitHub Security Advisory – node-tar 通过符号链接链逃逸硬链接目标](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [Rhino Security Labs CVE PoC – 用户可控的 SCORM 提取根目录](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Frappe LMS 中的多个漏洞可导致远程代码执行](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
