# <span class="translation-source-anchor" id="macos-launchenvironment-constraints--trust-cache"></span>macOS 启动/环境约束与信任缓存

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

macOS 引入启动约束以增强安全性，**规范进程如何、由谁以及从何处启动**。启动约束始于 macOS Ventura，它提供了一个框架，可将**每个系统二进制文件归入不同的约束类别**。这些类别定义在**信任缓存**中；信任缓存是一个包含系统二进制文件及其各自哈希值的列表。这些约束适用于系统中的每个可执行二进制文件，并包含一组**规则**，用于规定**启动特定二进制文件**的要求。这些规则包括二进制文件必须满足的自身约束、其父进程必须满足的父进程约束，以及其他相关实体必须遵守的责任进程约束。<sup>[[1]](#references)[[4]](#references)</sup>

从 macOS Sonoma 开始，该机制还通过**环境约束**扩展到第三方应用，开发者可以通过指定一组环境约束的**键和值**来保护应用。<sup>[[5]](#references)</sup>

你可以在约束字典中定义**启动环境约束和库约束**，并将这些字典保存到 **`launchd` 属性列表文件**中，或保存到代码签名时使用的**独立属性列表**文件中。<sup>[[5]](#references)</sup>

约束分为 4 种类型：

- **自身约束**：应用于**正在运行的**二进制文件的约束。
- **父进程**：应用于**进程的父进程**的约束（例如，运行 XP 服务的 **`launchd`**）
- **责任进程约束**：应用于 XPC 通信中**调用服务的进程**的约束
- **库加载约束**：用于选择性地描述可以加载的代码

因此，当一个进程尝试启动另一个进程——通过调用 `execve(_:_:_:)` 或 `posix_spawn(_:_:_:_:_:_:)`——操作系统会检查 **可执行**文件是否**满足**其**自身约束**。操作系统还会检查**父** **进程的**可执行文件是否**满足**该可执行文件的**父进程约束**， 并且，**负责** **进程**的可执行文件**满足可执行文件的责任进程约束**。如果这些启动约束中有任何一项未得到满足，操作系统就不会运行该程序。

如果加载库时，**库约束的任何部分不成立**，你的进程就**不会加载**该库。

## <span class="translation-source-anchor" id="lc-categories"></span>LC 类别

LC 由**事实**以及用于组合事实的**逻辑运算**（与、或等）构成。

[**LC 可使用的事实已在此处说明**](https://developer.apple.com/documentation/security/defining_launch_environment_and_library_constraints)。例如：

- is-init-proc：一个布尔值，表示可执行文件是否必须是操作系统的初始化进程（`launchd`）。
- is-sip-protected：一个布尔值，表示可执行文件是否必须是受系统完整性保护（SIP）保护的文件。
- `on-authorized-authapfs-volume:` 一个布尔值，表示操作系统是否从经授权且经过身份验证的 APFS 卷加载了该可执行文件。
- `on-authorized-authapfs-volume`：一个布尔值，指示操作系统是否从经授权且经过身份验证的 APFS 卷加载了可执行文件。
  - Cryptexes 卷
- `on-system-volume:`一个布尔值，指示操作系统是否从当前启动的系统卷加载了可执行文件。
  - 位于 /System... 内
- ...

Apple 二进制文件签名时，会**将其分配到某个 LC 类别**，并将其放入**信任缓存**中。

- **iOS 16 的 LC 类别**已[**在此处逆向分析并记录**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)。<sup>[[6]](#references)</sup>
- 当前的**LC 类别（macOS 14** - Somona）已完成逆向分析，其[**说明见此处**](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)。<sup>[[7]](#references)</sup>

例如，类别 1 为：<sup>[[7]](#references)</sup>

```
Category 1:
        Self Constraint: (on-authorized-authapfs-volume || on-system-volume) && launch-type == 1 && validation-category == 1
        Parent Constraint: is-init-proc
```

- `(on-authorized-authapfs-volume || on-system-volume)`：必须位于 System 或 Cryptexes 卷中。
- `launch-type == 1`：必须是系统服务（位于 LaunchDaemons 中的 plist）。
- `validation-category == 1`：操作系统可执行文件。
- `is-init-proc`: Launchd

### <span class="translation-source-anchor" id="reversing-lc-categories"></span>逆向分析 LC 类别

[**此处有关于它的更多信息**](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)，但简单来说，它们定义在 **AMFI（AppleMobileFileIntegrity）** 中， 因此你需要下载 Kernel Development Kit 来获取 **KEXT**。以 **`kConstraintCategory`** 开头的符号才是**值得关注的**。提取这些符号后，你会得到 DER（ASN.1）编码的数据流，需要使用 [ASN.1 解码器](https://holtstrom.com/michael/tools/asn1decoder.php)或 python-asn1 库及其 `dump.py` 脚本进行解码， [andrivet/python-asn1](https://github.com/andrivet/python-asn1/tree/master) 会为你生成更易理解的字符串。<sup>[[3]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="environment-constraints"></span>环境约束

这些是在**第三方应用**中配置的启动约束。开发者可以选择要使用的**事实**和**逻辑运算符**，以限制对其应用本身的访问。

可以使用以下命令枚举应用的环境约束：

```bash
codesign -d -vvvv app.app
```

## <span class="translation-source-anchor" id="trust-caches"></span>信任缓存

在 **macOS** 中，有几个信任缓存：

- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4`**
- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4`**
- **`/System/Library/Security/OSLaunchPolicyData`**

在 iOS 中，它似乎位于 **`/usr/standalone/firmware/FUD/StaticTrustCache.img4`**。

> [!WARNING]
> 在 Apple Silicon 设备上运行的 macOS 中，如果 Apple 签名的二进制文件不在信任缓存中，AMFI 将拒绝加载它。

### <span class="translation-source-anchor" id="enumerating-trust-caches"></span>枚举信任缓存

之前的信任缓存文件采用 **IMG4** 和 **IM4P** 格式，其中 IM4P 是 IMG4 格式的负载部分。

你可以使用 [**pyimg4**](https://github.com/m1stadev/PyIMG4) 提取数据库的负载：

```bash
# Installation
python3 -m pip install pyimg4

# Extract payloads data
cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/BaseSystemTrustCache.img4 -p /tmp/BaseSystemTrustCache.im4p
pyimg4 im4p extract -i /tmp/BaseSystemTrustCache.im4p -o /tmp/BaseSystemTrustCache.data

cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/StaticTrustCache.img4 -p /tmp/StaticTrustCache.im4p
pyimg4 im4p extract -i /tmp/StaticTrustCache.im4p -o /tmp/StaticTrustCache.data

pyimg4 im4p extract -i /System/Library/Security/OSLaunchPolicyData -o /tmp/OSLaunchPolicyData.data
```

（另一种方法是使用 [**img4tool**](https://github.com/tihmstar/img4tool) 工具。即使是在 M1 上，也可以运行这个较旧版本；如果将它安装到正确的位置，也可以在 x86_64 上运行。）

现在，你可以使用 [**trustcache**](https://github.com/CRKatri/trustcache) 工具，以易读的格式获取信息：

```bash
# Install
wget https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_arm64
sudo mv ./trustcache_macos_arm64 /usr/local/bin/trustcache
xattr -rc /usr/local/bin/trustcache
chmod +x /usr/local/bin/trustcache

# Run
trustcache info /tmp/OSLaunchPolicyData.data | head
trustcache info /tmp/StaticTrustCache.data | head
trustcache info /tmp/BaseSystemTrustCache.data | head

version = 2
uuid = 35EB5284-FD1E-4A5A-9EFB-4F79402BA6C0
entry count = 969
0065fc3204c9f0765049b82022e4aa5b44f3a9c8 [none] [2] [1]
00aab02b28f99a5da9b267910177c09a9bf488a2 [none] [2] [1]
0186a480beeee93050c6c4699520706729b63eff [none] [2] [2]
0191be4c08426793ff3658ee59138e70441fc98a [none] [2] [3]
01b57a71112235fc6241194058cea5c2c7be3eb1 [none] [2] [2]
01e6934cb8833314ea29640c3f633d740fc187f2 [none] [2] [2]
020bf8c388deaef2740d98223f3d2238b08bab56 [none] [2] [3]
```

信任缓存遵循以下结构，因此 **LC 类别是第 4 列**

```c
struct trust_cache_entry2 {
	uint8_t cdhash[CS_CDHASH_LEN];
	uint8_t hash_type;
	uint8_t flags;
	uint8_t constraintCategory;
	uint8_t reserved0;
} __attribute__((__packed__));
```

然后，你可以使用[**这个脚本**](https://gist.github.com/xpn/66dc3597acd48a4c31f5f77c3cc62f30)之类的工具提取数据。

根据这些数据，你可以找出**启动约束值为 `0`** 的应用，这些应用不受约束（每个值的含义请[**参阅此处**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)）。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="attack-mitigations"></span>攻击缓解措施

启动约束本可以缓解一些旧式攻击，方法是**确保进程不会在意料之外的条件下执行：** 例如从意料之外的位置启动，或由意料之外的父进程调用（如果该进程本应只能由 launchd 启动）。

此外，启动约束还能**缓解降级攻击。**

但是，它们**无法缓解常见的 XPC** 滥用、**Electron** 代码注入，或未启用库验证时的 **dylib 注入**（除非已知允许加载库的团队 ID）。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="xpc-daemon-protection"></span>XPC 守护进程保护

在 Sonoma 版本中，一个值得注意的方面是守护进程 XPC 服务的**责任配置**。XPC 服务由自身负责，而不是由连接它的客户端负责。反馈报告 FB13206884 中对此有记录。这种设置看起来可能有缺陷，因为它允许与 XPC 服务进行某些交互：

- **启动 XPC 服务**：如果将其视为一个漏洞，这种设置并不允许通过攻击者代码启动 XPC 服务。
- **连接到正在运行的服务**：如果 XPC 服务已经在运行（可能是由其原始应用激活的），连接它就没有任何限制。

虽然为 XPC 服务添加约束可能有助于**缩小潜在攻击的窗口期**，但这并未解决主要问题。要确保 XPC 服务的安全，根本上需要**有效验证连接的客户端**。这仍然是增强服务安全性的唯一方法。另外值得注意的是，前述责任配置目前正在生效，这可能与预期设计不符。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="electron-protection"></span>Electron 保护

即使要求应用必须由 **LaunchService 启动**（作为父进程约束的一部分），也可以通过 **`open`**（它可以设置环境变量）或使用 **Launch Services API**（可以在其中指定环境变量）来实现。<sup>[[3]](#references)</sup>

有关特定策略生成属性背后的通用 MACF 机制，请参阅[MACF 特定策略生成属性](macos-macf-mandatory-access-control-framework.md#policy-specific-spawn-attributes-as-a-macf-input)。

### <span class="translation-source-anchor" id="cve-2025-43253---overriding-the-built-in-constraints-at-spawn-time"></span>CVE-2025-43253 - 在生成时覆盖内置约束

启动约束（正式名称为**轻量级代码要求**，*LWCR*）由**AMFI MAC 策略**强制执行。`posix_spawn`允许调用方通过 **`posix_spawnattr_setmacpolicyinfo_np()`** 向 MAC 策略传入任意数据块， 而 AMFI 会通过该路径接受调用方提供的 LWCR 字典。问题在于，**攻击者提供的约束会取代二进制文件内置的约束**，而不是在内置约束之外额外进行检查：

- 构建一个最简的（甚至为空的）启动约束字典。
- 将**约束类别设为`127`**。AMFI 允许在生成属性中使用该值，但**不会强制执行**——它只会记录`Launch Constraint Violation (not enforcing)`，而不会阻止执行。
- 通过生成属性传入该字典后，进程便会在其实际自身约束或父级约束原本会禁止的上下文中启动。

修复后，**内置约束和**提供的约束都会经过验证，因此提供的字典无法再削弱内置约束。<sup>[[2]](#references)</sup>

> [!TIP]
> 审计约束强制机制时，应留意这种常见情形：允许不可信输入*提供*策略的 API 值得关注，尤其是当策略引擎将所提供的值视为替代项，而非附加要求时。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [海上目标会议 #OBTS v6.0 第二天（直播）](https://youtu.be/f1HA5QhLQ7Y?t=24146)
- [2] [CVE-2025-43253：绕过 macOS 启动约束（wts.dev）](https://wts.dev/posts/bypassing-launch-constraints/)
- [3] [启动与环境约束深入解析 - theevilbit](https://theevilbit.github.io/posts/launch_constraints_deep_dive/)
- [4] [为什么系统应用或命令行工具无法运行？启动约束与信任缓存 - The Eclectic Light Company](https://eclecticlight.co/2023/06/13/why-wont-a-system-app-or-command-tool-run-launch-constraints-and-trust-caches/)
- [5] [通过环境约束保护你的 Mac 应用 - WWDC23](https://developer.apple.com/videos/play/wwdc2023/10266/)
- [6] [iOS 16 中引入的启动约束说明（LinusHenze gist）](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)
- [7] [macOS Sonoma (14) 启动约束（theevilbit gist）](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)
- [8] [超越老式 LaunchAgents——点击此处了解](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)
{{#include ../../../banners/hacktricks-training.md}}
