# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS 内核扩展与内核缓存

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

内核扩展（Kext）是带有 **包** 的 **`.kext`** 扩展名的文件，**直接加载到 macOS 内核空间**，为主操作系统提供额外功能。

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>弃用状态与 DriverKit / 系统扩展  
从 **macOS Catalina (10.15)** 开始，Apple 将大多数旧版 KPI 标记为*已弃用*，并引入了在**用户空间**运行的 **系统扩展与 DriverKit** 框架。从 **macOS Big Sur (11)** 开始，除非以**降低安全性**模式启动电脑，否则操作系统将*拒绝加载*依赖已弃用 KPI 的第三方内核扩展。在 Apple Silicon 上，启用内核扩展还需要用户执行以下操作：

1. 重新启动并进入 **恢复模式** → *启动安全性实用工具*。
2. 选择**降低安全性**，并勾选 **“允许用户管理来自已识别开发者的内核扩展”**。
3. 重新启动，然后前往 **系统设置 → 隐私与安全性**批准内核扩展。

使用 DriverKit/系统扩展编写的用户空间驱动程序可大幅**缩小攻击面**，因为崩溃或内存损坏会被限制在沙盒进程中，而非发生在内核空间。<sup>[[1]](#references)</sup>  

> 📝 从 macOS Sequoia (15) 开始，Apple 已彻底移除若干旧版网络和 USB KPI——对供应商而言，唯一能确保未来兼容的解决方案是迁移到系统扩展。

### <span class="translation-source-anchor" id="requirements"></span>要求

显然，这种机制非常强大，因此**加载内核扩展的过程很复杂**。内核扩展必须满足以下**要求**才能加载：

- **进入恢复模式**时，必须**允许加载内核扩展**：

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- 内核扩展必须**使用内核代码签名证书签名**，而该证书只能由 **Apple 授予**。Apple 会详细审核公司及其所需该证书的原因。
- 内核扩展还必须经过**公证**，以便 Apple 检查其中是否含有恶意软件。
- 随后，只有 **root** 用户才能**加载内核扩展**，并且软件包中的文件必须**归 root 所有**。
- 上传过程中，必须在**受保护的非 root 位置**准备软件包：`/Library/StagedExtensions`（需要授予 `com.apple.rootless.storage.KernelExtensionManagement` 权限）。
- 最后，尝试加载时，用户将[**收到确认请求**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html)；若用户接受，则必须**重新启动**电脑才能加载该扩展。

### <span class="translation-source-anchor" id="loading-process"></span>加载过程

在 Catalina 中，过程是这样的：值得注意的是，**验证**过程发生在**用户空间**。不过，只有获得 **`com.apple.private.security.kext-management`** 权限的应用程序才能**请求内核加载扩展**：`kextcache`、`kextload`、`kextutil`、`kextd`、`syspolicyd`

1. **`kextutil`** 命令行工具**启动**加载扩展的**验证**过程
   - 它会通过发送消息与 **`kextd`** 通信，使用的是 **Mach 服务**。
2. **`kextd`** 会检查多项内容，例如**签名**
   - 它会与 **`syspolicyd`** 通信，以**检查**该扩展是否可以**加载**。
3. 如果该扩展此前尚未加载，**`syspolicyd`** 会向**用户** **发出提示**。
   - **`syspolicyd`** 会将结果报告给 **`kextd`**
4. 最后，**`kextd`** 就能**告知内核加载**该扩展

如果 **`kextd`** 不可用，**`kextutil`** 可以执行相同的检查。

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>枚举与管理（已加载的 kext）

`kextstat` 曾是传统工具，但在近期 macOS 版本中已**弃用**。现代接口是 **`kmutil`**：

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

旧版语法仍可供参考：

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

还可以使用 `kmutil inspect` 来**转储内核集合（KC）的内容**，或验证 kext 是否解析了所有符号依赖项：

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>内核缓存

> [!CAUTION]
> 尽管内核扩展应该位于 `/System/Library/Extensions/` 中，但进入此文件夹后**找不到任何二进制文件**。这是因为存在**内核缓存**；若要逆向分析一个 `.kext`，你需要设法获取它。

**内核缓存**是 **预编译、预链接的 XNU 内核版本**，其中还包含必要的设备**驱动程序**和**内核扩展**。它以**压缩**格式存储，并在启动过程中解压到内存中。内核缓存预先准备了可运行的内核和关键驱动程序，从而**加快启动速度**；这减少了启动时动态加载和链接这些组件所需的时间与资源。

内核缓存的主要优势是**加载速度**快，且所有模块都已预链接（不会造成加载时间上的延迟）。而且所有模块预链接完成后，KXLD 就可以从内存中移除，因此 **XNU 无法加载新的 KEXT。**

> [!TIP]
> 该 [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) 工具可以解密 Apple 的 AEA（Apple 加密归档 / AEA 资源）容器——这是 Apple 用于 OTA 资源和部分 IPSW 组件的加密容器格式—— 并生成其中的 .dmg/资源归档文件，然后你可以使用提供的 aastuff 工具提取它。


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>本地内核缓存
  
在 iOS 中，它位于 **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`**；在 macOS 中，可以通过以下方式找到：**`find / -name "kernelcache" 2>/dev/null`** \
在我的 macOS 系统中，我找到的位置是：

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

此处还可以找到[**带符号的 14 版内核缓存**](https://x.com/tihmstar/status/1295814618242318337?lang=en)。

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2（LZFSE）压缩格式

IMG4 文件格式是 Apple 在其 iOS 和 macOS 设备中使用的一种容器格式，用于安全地**存储和验证固件**组件（例如**内核缓存**）。IMG4 格式包含一个标头和多个标签，用于封装不同的数据，包括实际载荷（如内核或引导加载程序）、签名以及一组清单属性。该格式支持加密验证，使设备能够在执行固件组件之前确认其真实性和完整性。

它通常由以下组件构成：

- **载荷 (IM4P)**：
  - 通常经过压缩（LZFSE4、LZSS、……）
  - 可选择加密
- **清单 (IM4M)**：
  - 包含签名
  - 其他键/值字典
- **恢复信息 (IM4R)**：
  - 也称为 APNonce
  - 防止重放某些更新
  - 可选：通常不会包含此项

解压缩 Kernelcache：

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>为内核符号反混淆

**`Disarm`** 可使用匹配器为 kernelcache 中的函数添加符号。这些匹配器只是简单的模式规则（文本行），用于告知 disarm 如何识别并自动为二进制文件中的函数、参数以及 panic/log 字符串添加符号。

基本上，你只需指明函数使用的字符串，disarm 就会找到它并**为其添加符号**。

你可以在 [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) 的 **`Matchers`** 部分找到一些 `xnu.matchers`。你也可以创建自己的匹配器。

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>下载

**IPSW（iPhone/iPad 软件）** 是 Apple 用于设备恢复、更新和完整固件包的固件包格式。其中包含**kernelcache**等内容。

- [**KernelDebugKit GitHub**](https://github.com/dortania/KdkSupportPkg/releases)

在 [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) 中可以找到所有内核调试套件。你可以下载并挂载它，然后使用 [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html) 工具打开，访问 **`.kext`** 文件夹并**将其提取**。

使用以下命令检查其中是否包含符号：

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x)**，** [**ipsw.me**](https://ipsw.me/)**，** [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Apple 有时会发布带有**符号**的 **kernelcache**。你可以通过这些页面上的链接下载一些包含符号的固件。固件中除其他文件外，还会包含 **kernelcache**。

要**提取**内核缓存，可以执行：

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

另一种**提取**文件的方法是先将扩展名从 `.ipsw` 改为 `.zip`，然后**解压**。

提取固件后，你会得到一个类似这样的文件：**`kernelcache.release.iphone14`**。它采用 **IMG4** 格式，你可以使用以下工具提取所需信息：

[**pyimg4**](https://github.com/m1stadev/PyIMG4)**：**

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**：**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**：**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>检查内核缓存

检查内核缓存是否包含符号：

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

这样我们现在就可以**提取所有扩展**，或提取**你感兴趣的扩展：**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>近期漏洞与利用技术

| 年份 | CVE | 摘要 |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | **`storagekitd`** 中的逻辑漏洞允许 *root* 攻击者注册恶意文件系统捆绑包，最终加载**未签名的 kext**，从而**绕过系统完整性保护（SIP）** 并植入持久化 rootkit。已在 macOS 14.2 / 15.2 中修复。<sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892**（*Shrootless*） | 拥有 `com.apple.rootless.install` 权限的安装守护进程可能遭到滥用，以执行任意安装后脚本、禁用 SIP 并加载任意 kext。<sup>[[3]](#references)</sup> |

**红队人员须知**

1. **查找与磁盘仲裁、安装程序或 Kext 管理交互且具有相应权限的守护进程（`codesign -dvv /path/bin | grep entitlements`）。**  
2. **滥用 SIP 绕过几乎总能获得加载 kext 的能力 → 执行内核代码**。

**防御建议**

*保持 SIP 启用*，监控来自非 Apple 二进制文件的 `kmutil load`/`kmutil create -n aux` 调用，并对任何写入 `/Library/Extensions` 的行为发出警报。Endpoint Security 事件 `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` 可提供近乎实时的可见性。

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>调试 macOS 内核与内核扩展

Apple 建议的工作流程是构建与当前运行版本匹配的 **内核调试套件（KDK）**，然后通过 **KDP（内核调试协议）** 网络会话连接 **LLDB**。

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>一次性本地调试内核崩溃

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>从另一台 Mac 进行实时远程调试

1. 下载并安装与目标机器完全匹配的 **KDK** 版本。
2. 使用 **USB-C 或 Thunderbolt 线缆**连接目标 Mac 和主机 Mac。
3. 在**目标设备**上：

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. 在**主机**上：

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>将 LLDB 附加到特定的已加载内核扩展

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP 仅提供**只读**接口。要进行动态插桩，你需要修补磁盘上的二进制文件、利用**内核函数挂钩**（例如 `mach_override`），或将驱动迁移到**虚拟机监控程序**，以获得完整的读写能力。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [macOS 的 DriverKit 安全性 - Apple 平台安全指南](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [分析 CVE-2024-44243：通过内核扩展绕过 macOS 系统完整性保护 - Microsoft 安全博客](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft 发现 macOS 新漏洞 Shrootless，可能绕过系统完整性保护 - Microsoft 安全博客](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
