# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**基本信息**

macOS 中的 **系统完整性保护（SIP）** 是一种机制，旨在防止权限最高的用户也对重要系统文件夹进行未经授权的更改。此功能通过限制在受保护区域中添加、修改或删除文件等操作，在维护系统完整性方面发挥着至关重要的作用。SIP 保护的主要文件夹包括：

- **/System**
- **/bin**
- **/sbin**
- **/usr**

SIP 行为的规则定义在配置文件 **`/System/Library/Sandbox/rootless.conf`** 中。该文件中以星号（\*）为前缀的路径表示例外，不受 SIP 通常严格限制的约束。

请看下面的示例：

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

这段内容表明，虽然 SIP 通常会保护 **`/usr`** 目录，但某些子目录（`/usr/libexec/cups`、`/usr/local` 和 `/usr/share/man`）允许进行修改，路径前的星号（\*）即表示这一点。

要验证某个目录或文件是否受 SIP 保护，可以使用 **`ls -lOd`** 命令检查是否存在 **`restricted`** 或 **`sunlnk`** 标记。例如：

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

在此例中，**`sunlnk`** 标记表示 `/usr/libexec/cups` 目录本身**无法删除**，但可以在其中创建、修改或删除文件。

另一方面：

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

这里，**`restricted`** 标记表示 `/usr/libexec` 目录受 SIP 保护。在受 SIP 保护的目录中，无法创建、修改或删除文件。

此外，如果文件具有扩展**属性** **`com.apple.rootless`**，该文件也会**受到 SIP 保护**。

> [!TIP]
> 请注意，**Sandbox** 钩子 **`hook_vnode_check_setextattr`** 会阻止任何修改扩展属性 **`com.apple.rootless` 的尝试。**

**SIP 还会限制其他 root 操作**，例如：

- 加载不受信任的内核扩展
- 获取 Apple 签名进程的任务端口
- 修改 NVRAM 变量
- 允许内核调试

这些选项以位标志的形式保存在 nvram 变量中（Intel 上为 `csr-active-config`；ARM 上则从已启动的设备树读取 `lp-sip0`）。你可以在 XNU 源代码的 `csr.sh` 中找到这些标志：

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>SIP 状态

你可以使用以下命令检查系统是否已启用 SIP：

```bash
csrutil status
```

如果需要停用 SIP，必须先将电脑重新启动到恢复模式（启动时按住 Command+R），然后执行以下命令：

```bash
csrutil disable
```

如果想继续启用 SIP，但移除调试保护，可以执行以下命令：

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>其他限制

- **禁止加载未签名的内核扩展**（kext），确保只有经过验证的扩展才能与系统内核交互。
- **阻止对 macOS 系统进程进行调试**，保护核心系统组件免受未经授权的访问和修改。
- **禁止 dtrace 等工具**检查系统进程，进一步保护系统运行的完整性。

[**在这场演讲中进一步了解 SIP 信息**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP 相关权限**

- `com.apple.rootless.xpc.bootstrap`：控制 launchd
- `com.apple.rootless.install[.heritable]`：访问文件系统
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`：管理 UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`：XPC 设置功能
- `com.apple.rootless.xpc.effective-root`：通过 launchd XPC 获取 root 权限
- `com.apple.rootless.restricted-block-devices`：访问原始块设备
- `com.apple.rootless.internal.installer-equivalent`：不受限制地访问文件系统
- `com.apple.rootless.restricted-nvram-variables[.heritable]`：完全访问 NVRAM
- `com.apple.rootless.storage.label`：修改带有相应标签的、受 com.apple.rootless xattr 限制的文件
- `com.apple.rootless.volume.VM.label`：在卷上维护 VM 交换空间

## <span class="translation-source-anchor" id="sip-bypasses"></span>绕过 SIP

绕过 SIP 可使攻击者：

- **访问用户数据**：从所有用户账户读取邮件、消息和 Safari 浏览历史记录等敏感用户数据。
- **绕过 TCC**：直接操纵 TCC（透明度、同意与控制）数据库，以获取未经授权的摄像头、麦克风及其他资源访问权限。
- **建立持久性**：将恶意软件放置在 SIP 保护的位置，使其难以移除，即使拥有 root 权限也无法轻易删除。还可能篡改恶意软件移除工具（MRT）。
- **加载内核扩展**：尽管还有其他防护措施，绕过 SIP 会简化加载未签名内核扩展的过程。

### <span class="translation-source-anchor" id="installer-packages"></span>安装器软件包

**使用 Apple 证书签名的安装器软件包**可以绕过其防护措施。这意味着，即使是由普通开发者签名的软件包，只要尝试修改受 SIP 保护的目录，也会被阻止。

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>不存在的 SIP 文件

一个潜在的漏洞在于，如果 **`rootless.conf` 中指定的文件当前不存在**，就可以创建该文件。恶意软件可能利用这一点在系统上**建立持久性**。例如，如果 `/System/Library/LaunchDaemons` 中的某个 .plist 文件列在 `rootless.conf` 中但尚不存在，恶意程序就可以创建它。

### com.apple.rootless.install.heritable

> [!CAUTION]
> 授权 **`com.apple.rootless.install.heritable`** 可用于绕过 SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

研究人员发现，**在系统验证安装器软件包的代码签名后，可以替换该软件包**，随后系统便会安装恶意软件包，而非原始软件包。由于这些操作由 **`system_installd`** 执行，因此可以借此绕过 SIP。<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

如果软件包是从已装载的映像或外置驱动器安装的，**安装器**会从**该文件系统**（而非受 SIP 保护的位置）**执行**二进制文件，从而使 **`system_installd`** 执行任意二进制文件。<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**这篇博客文章中的研究人员**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)发现了一项漏洞 ，存在于 macOS 的系统完整性保护 (SIP) 机制中，该漏洞被称为“Shrootless”漏洞。该漏洞与 **`system_installd`** 守护进程有关。该进程拥有授权 **`com.apple.rootless.install.heritable`**，允许其任意子进程绕过 SIP 的文件系统限制。<sup>[[4]](#references)</sup>

**`system_installd`** 守护进程会安装由 **Apple** 签名的软件包。

研究人员发现，安装由 Apple 签名的软件包（.pkg 文件）时，**`system_installd`** 会**运行**软件包中包含的所有**安装后**脚本。这些脚本由默认 shell **`zsh`** 执行；如果 **`/etc/zshenv`** 文件存在，zsh 会自动**运行**其中的命令，即使处于非交互模式也是如此。攻击者可以利用这一行为：创建恶意的 `/etc/zshenv` 文件，并等待 **`system_installd` 调用 `zsh`**，即可在设备上执行任意操作。<sup>[[4]](#references)</sup>

此外，研究人员发现，**`/etc/zshenv` 还可作为一种通用攻击手段**，并非仅用于绕过 SIP。每个用户配置文件都有一个 `~/.zshenv` 文件，其行为与 `/etc/zshenv` 相同，但不需要 root 权限。该文件可用作持久化机制，在每次 `zsh` 启动时触发；也可用作权限提升机制。如果管理员用户通过 `sudo -s` 或 `sudo <command>` 提升为 root，`~/.zshenv` 文件就会被触发，从而有效地获得 root 权限。<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

在 [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) 中发现，同一个 **`system_installd`** 进程仍可能遭到滥用，因为它会将 **安装后脚本放在 `/tmp` 内一个受 SIP 保护的随机命名文件夹中**。问题在于，**`/tmp` 本身并未受到 SIP 保护**，因此可以在其上**挂载**一个**虚拟映像**，随后**安装器**会将**安装后脚本**放入其中，再**卸载**该虚拟映像， **重新创建**所有**文件夹**并**添加** **安装后**脚本以及 **有效载荷**的安装后脚本。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_cs 实用工具](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

发现一个漏洞：由于 **`fsck_cs`** 会跟随**符号链接**，因此可诱使它破坏关键文件。具体而言，攻击者构造了一个从 _`/dev/diskX`_ 指向文件 `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist` 的链接。在 _`/dev/diskX`_ 上执行 **`fsck_cs`** 会导致 `Info.plist` 损坏。该文件的完整性对操作系统的 SIP（系统完整性保护）至关重要，因为 SIP 负责控制内核扩展的加载。文件一旦损坏，SIP 管理内核排除项的能力就会受到破坏。<sup>[[6]](#references)</sup>

利用此漏洞的命令如下：

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

利用此漏洞会造成严重影响。通常负责管理内核扩展权限的 `Info.plist` 文件将失去作用。这会导致无法将某些扩展列入黑名单，例如 `AppleHWAccess.kext`。因此，SIP 的控制机制失效后，该扩展便可被加载，从而未经授权地读取和写入系统 RAM。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[挂载到受 SIP 保护的文件夹上](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

可以在**受 SIP 保护的文件夹上挂载新的文件系统，以绕过保护**。<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[升级程序绕过（2016）](https://objective-see.org/blog/blog_0x14.html)

系统配置为使用 `bless` 实用工具，从 `Install macOS Sierra.app` 中的嵌入式安装器磁盘映像启动，以升级操作系统。所用命令如下：<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

如果攻击者在启动前修改升级映像（`InstallESD.dmg`），此过程的安全性就可能受到破坏。攻击策略是用恶意版本的动态加载器（dyld）（`libBaseIA.dylib`）替换原有加载器。替换后，在启动安装器时就会执行攻击者的代码。<sup>[[7]](#references)</sup>

攻击者的代码会在升级过程中获得控制权，利用系统对安装程序的信任。攻击通过方法调配（method swizzling）修改 `InstallESD.dmg` 镜像来进行，特别是针对 `extractBootBits` 方法。这样便能在磁盘映像被使用前注入恶意代码。<sup>[[7]](#references)</sup>

此外，`InstallESD.dmg` 中还包含一个 `BaseSystem.dmg`，它是升级代码的根文件系统。向其中注入动态库后，恶意代码便能在一个可修改操作系统级文件的进程中运行，从而大幅增加系统遭到入侵的风险。<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="systemmigrationd-2023"></span>[systemmigrationd（2023）](https://www.youtube.com/watch?v=zxZesAN-TEk)

在这场 [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) 演讲中，演讲者展示了 **`systemmigrationd`**（可绕过 SIP）如何执行 **bash** 和 **perl** 脚本， 这些脚本可通过环境变量 **`BASH_ENV`** 和 **`PERL5OPT`** 加以利用。<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

正如[**这篇博客文章中所述**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)，`InstallAssistant.pkg` 软件包中的 `postinstall` 脚本可以执行以下操作：<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

并且可以在 `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` 中创建符号链接，使用户能够**解除对任意文件的限制，绕过 SIP 保护**。<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> 授权项 **`com.apple.rootless.install`** 可用于绕过 SIP

已知授权项 `com.apple.rootless.install` 可在 macOS 上绕过系统完整性保护（SIP）。特别是在讨论 [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/) 时曾提及这一点。<sup>[[10]](#references)</sup>

在这一特定案例中，位于 `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` 的系统 XPC 服务拥有此授权项。这使相关进程能够绕过 SIP 限制。此外，该服务还提供了一种无需执行任何安全检查即可移动文件的方法。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>密封系统快照

密封系统快照是 Apple 在 **macOS Big Sur（macOS 11）** 中引入的一项功能，属于其 **系统完整性保护（SIP）** 机制的一部分，旨在进一步增强安全性和系统稳定性。它们本质上是系统宗卷的只读版本。

下面详细介绍一下：

1. **不可变系统**：密封系统快照使 macOS 系统宗卷变为“不可变”，也就是说无法对其进行修改。这可防止未经授权或意外的更改危及系统安全或稳定性。
2. **系统软件更新**：安装 macOS 更新或升级时，macOS 会创建新的系统快照。随后，macOS 启动宗卷会使用 **APFS（Apple 文件系统）** 切换到这一新快照。由于系统在更新过程中出现问题时始终可以回退到之前的快照，因此整个更新应用过程会更加安全可靠。
3. **数据分离**：结合 macOS Catalina 引入的数据卷与系统卷分离概念，密封系统快照功能可确保所有数据和设置都存储在单独的“**数据**”卷上。这种分离使数据独立于系统，从而简化系统更新流程并增强系统安全性。

请记住，这些快照由 macOS 自动管理；得益于 APFS 的空间共享功能，它们不会占用磁盘上的额外空间。还需注意，这些快照不同于 **Time Machine 快照**，后者是用户可访问的整个系统备份。

### <span class="translation-source-anchor" id="check-snapshots"></span>检查快照

命令 **`diskutil apfs list`** 会列出**APFS 卷的详细信息**及其布局：

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

从前面的输出中可以看到，**用户可访问的位置**挂载在 `/System/Volumes/Data` 下。

此外，**macOS 系统卷快照**挂载在 `/`，并且已**密封**（由操作系统进行加密签名）。因此，如果 SIP 被绕过并且该快照被修改，**操作系统将无法启动**。

此外，也可以通过运行以下命令来**验证密封是否已启用**：

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

此外，快照磁盘也以**只读**方式挂载：

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [SyScan360 - Stefan Esser - OS X El Capitan 正在击沉 S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See 博客](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854：“Unauthd”（三个）逻辑漏洞 ftw! - Objective-See 博客](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft 发现 macOS 新漏洞 Shrootless，可绕过系统完整性保护](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [技术分析：CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apple 的无根安全机制被一段短到能发推文的代码攻破 - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] 绕过 Apple 的系统完整性保护 - Objective-See 博客](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - 令人头疼的难题 - MacOS 上独特的 SIP 绕过方法 - Pearse、Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple 缓解安装器脚本中的漏洞 - Kandji 博客](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712：SIP 绕过漏洞的 POC 甚至短到能发推文](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
