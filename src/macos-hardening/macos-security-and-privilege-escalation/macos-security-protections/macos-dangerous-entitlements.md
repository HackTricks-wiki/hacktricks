# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>macOS 危险权利与 TCC 权限

{{#include ../../../banners/hacktricks-training.md}}

权利声明操作系统授予已签名代码的功能和安全例外。以下条目重点介绍在攻击性审查中特别有用的权利。<sup>[[13]](#references)</sup>

> [!WARNING]
> 请注意，以 **`com.apple`** 开头的权利不向第三方开放，只有 Apple 能授予这些权利……不过，如果你使用的是企业证书，实际上也可以创建以 **`com.apple`** 开头的自定义权利，从而绕过基于此的保护。

## <span class="translation-source-anchor" id="high"></span>高危

### `com.apple.rootless.install.heritable`

权利 **`com.apple.rootless.install.heritable`** 允许进程**绕过 SIP**。请查看[此处了解更多信息](macos-sip.md#com.apple.rootless.install.heritable)。

### **`com.apple.rootless.install`**

权利 **`com.apple.rootless.install`** 允许进程**绕过 SIP**。请查看[此处了解更多信息](macos-sip.md#com.apple.rootless.install)。

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports`（以前称为 `task_for_pid-allow`）**

此权利允许进程获取除内核之外**任何进程的任务端口**。请查看[**此处了解更多信息**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html)。

### `com.apple.security.get-task-allow`

此权利允许其他拥有 **`com.apple.security.cs.debugger`** 权利的进程获取由拥有此权利的二进制文件启动的进程的任务端口，并在其上**注入代码**。请查看[**此处了解更多信息**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html)。

### `com.apple.security.cs.debugger`

拥有调试工具权利的应用可以调用 `task_for_pid()`，为已设置 `Get Task Allow` 权利的未签名应用和第三方应用获取有效的任务端口；该权利的值为 `true`。然而，即使拥有调试工具权利，调试器**也无法获取**那些**没有 `Get Task Allow` 权利**、因此受系统完整性保护机制保护的进程的任务端口。请查看[**此处了解更多信息**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)。<sup>[[3]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

此权利允许应用**加载框架、插件或库，而无需它们由 Apple 签名或与主可执行文件使用相同的团队 ID**，因此攻击者可能滥用任意库加载来注入代码。请查看[**此处了解更多信息**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)。<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

此权利与 **`com.apple.security.cs.disable-library-validation`** 非常相似，但它**不是** **直接禁用**库验证，而是允许进程在运行时**调用 `csops` 系统调用来禁用库验证**。

权利名称在 XNU 中是硬编码的，就在使用该权利的 `csops` 操作旁边：<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

`CS_OPS_CLEAR_LV`（`bsd/kern/kern_proc.c`）的内核处理程序准确展示了这一原语的适用范围有多窄：<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

因此，该操作：

- **仅适用于 macOS**（在所有其他平台上均返回 `ENOTSUP`）。
- 只对**自身**有效（`forself == 1`）——无法借此移除其他进程的库验证。
- 要求进程确实**持有该权利**；如果进程被标记为 `CS_INSTALLER`，或在子系统根路径下运行，则会拒绝操作。
- 从进程的代码签名标志中清除 **`CS_REQUIRE_LV | CS_FORCED_LV`**。

XNU 中的注释解释了预期用途，也说明了它为何会引起攻击者的兴趣：

> 此选项用于从正在运行的进程中移除库验证。当程序需要加载不受信任的库时，插件架构会用到此选项。[...]进程加载了不受信任的库后，之后再依赖库验证就不起作用了。

换句话说，**任何带有此授权的二进制文件都是 dylib 注入目标**：在它放弃 `CS_REQUIRE_LV` 后，让代码在其中运行（或说服它加载你的插件），你就能继承宿主进程获准执行的所有操作。

### `com.apple.security.cs.allow-dyld-environment-variables`

此授权允许**使用 DYLD 环境变量**，这些变量可能被用于注入库和代码。更多信息请查看[**此处**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` 或 `com.apple.rootless.storage`。`TCC`

[**根据这篇博客**](https://objective-see.org/blog/blog_0x4C.html) **和** [**这篇博客**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)， 这些授权允许进程**修改** **TCC** 数据库。<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>授权权限 **`system.install.apple-software`** 和 **`system.install.apple-software.standard-user`**

这些授权服务权限用于管理 Apple 提供的软件安装。获准获取这些权限的进程可以绕过常规授权流程，这可能有助于**提升权限**。<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

请求**内核加载内核扩展**所需的授权。

### **`com.apple.private.icloud-account-access`**

授权 **`com.apple.private.icloud-account-access`** 可与 **`com.apple.iCloudHelper`** XPC 服务通信，该服务会**提供 iCloud 令牌**。

**iMovie** 和 **Garageband** 曾拥有此授权。

有关利用该授权**获取 iCloud 令牌**的漏洞的更多**信息**，请查看演讲：[**#OBTS v5.0：“Mac 上发生的事，会留在 Apple 的 iCloud 上吗？!” - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

待办：我不知道这能做什么

### `com.apple.private.apfs.revert-to-snapshot`

待办：[**这份报告**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)提到，此授权可用于在重启后更新受 SSV 保护的内容。如果你知道具体方法，请提交 PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

待办：[**同一份报告**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)提到，创建密封快照可用于在重启后更新受 SSV 保护的内容。如果你知道具体方法，请提交 PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

此授权会列出应用可访问的 **钥匙串**组：

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

授予**完全磁盘访问权限**，这是 TCC 中最高级别的权限之一。

### **`kTCCServiceAppleEvents`**

允许应用向其他应用发送事件，这些应用通常用于**自动执行任务**。通过控制其他应用，它可以滥用授予这些应用的权限。

例如，让它们要求用户输入密码：

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

或者让它们执行**任意操作**。

### **`kTCCServiceEndpointSecurityClient`**

除其他权限外，还允许**写入用户的 TCC 数据库**。

### **`kTCCServiceSystemPolicySysAdminFiles`**

允许**更改**用户的 **`NFSHomeDirectory`** 属性，从而更改其主文件夹路径，进而**绕过 TCC**。

### **`kTCCServiceSystemPolicyAppBundles`**

允许修改应用包（app.app 内部）的文件，而这**默认是不允许的**。

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

可以在 _系统设置_ > _隐私与安全性_ > _App 管理_ 中查看哪些应用拥有此访问权限。

### `kTCCServiceAccessibility`

该进程将能够**滥用 macOS 辅助功能**，这意味着，例如，它可以模拟按键。因此，它可以请求获得控制 Finder 等应用的权限，并通过此权限批准对话框。

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>与 Trustcache/CDhash 相关的权利

某些权利可用于绕过 Trustcache/CDhash 保护机制，该机制用于阻止执行降级版本的 Apple 二进制文件。

## <span class="translation-source-anchor" id="medium"></span>中危

### `com.apple.security.cs.allow-jit`

此权利允许进程通过向系统函数 `mmap()` 传递 `MAP_JIT` 标志，**创建可写且可执行的内存**。如需了解更多信息，请查看[**此处**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)。<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

此权利允许**覆盖或修补 C 代码**、使用早已弃用的 **`NSCreateObjectFileImageFromMemory`**（其设计本质上并不安全），或使用 **DVDPlayback** 框架。如需了解更多信息，请查看[**此处**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)。<sup>[[11]](#references)</sup>

> [!CAUTION]
> 包含此权利会使你的应用面临内存不安全编程语言中常见的漏洞。请仔细考虑你的应用是否需要此例外。

### `com.apple.security.cs.disable-executable-page-protection`

此权利允许**修改磁盘上自身可执行文件的部分内容**，以强制退出。如需了解更多信息，请查看[**此处**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)。<sup>[[12]](#references)</sup>

> [!CAUTION]
> “禁用可执行内存保护”权利是一项极端权利，会移除应用的一项基本安全保护，使攻击者能够在不被发现的情况下改写应用的可执行代码。请尽可能优先使用范围更窄的权利。

### `com.apple.security.cs.allow-relative-library-loads`

待办

### `com.apple.private.nullfs_allow`

此权利允许挂载 nullfs 文件系统（默认禁止）。工具：[**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master)。

### `kTCCServiceAll`

根据这篇博客文章，此 TCC 权限通常以如下形式出现：

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

允许进程**请求所有 TCC 权限**。

### **`kTCCServicePostEvent`**

允许通过 `CGEventPost()` 在整个系统范围内**注入合成键盘和鼠标事件**。拥有此权限的进程可以在任何应用中模拟按键、鼠标点击和滚动事件，从而有效地实现对桌面的**远程控制**。

若与 `kTCCServiceAccessibility` 或 `kTCCServiceListenEvent` 结合使用，则尤其危险，因为这既允许读取输入，也允许注入输入。

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

允许在整个系统范围内**拦截所有键盘和鼠标事件**（输入监控/键盘记录）。进程可以注册 `CGEventTap`，捕获在任何应用中输入的每一次按键，包括密码、信用卡号和私人消息。

有关详细的利用技术，请参阅：

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

允许**读取显示缓冲区**——对任何应用进行屏幕截图和屏幕录像，包括安全文本字段。结合 OCR 后，可以自动从屏幕中提取密码和敏感数据。

> [!WARNING]
> 从 macOS Sonoma 开始，屏幕捕获时菜单栏会持续显示指示标记。在较早版本中，屏幕录制可以完全静默进行。

### **`kTCCServiceCamera`**

允许通过内置摄像头或连接的 USB 摄像头**拍摄照片和视频**。向拥有摄像头权限的二进制文件注入代码，即可进行隐蔽的视觉监控。

### **`kTCCServiceMicrophone`**

允许从所有输入设备**录制音频**。拥有麦克风访问权限的后台守护进程可持续进行环境音频监控，且不会显示应用窗口。

### **`kTCCServiceLocation`**

允许通过 Wi-Fi 三角定位或蓝牙信标查询设备的**实际位置**。持续监控会泄露家庭和工作地址、出行模式以及日常作息。

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

访问**通讯录**（姓名、电子邮件、电话——可用于鱼叉式网络钓鱼）、**日历**（会议安排、参会者名单）和**照片**（个人照片，以及可能包含凭据的位置截图和元数据）。

有关通过 TCC 权限窃取凭据的完整利用技术，请参阅：

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>沙盒与代码签名授权

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**沙盒临时例外**允许与系统范围的 Mach/XPC 服务通信，而这些服务通常会被沙盒阻止，因此会削弱 App Sandbox。这是**沙盒逃逸的主要原语**——遭到入侵的沙盒应用可以利用 mach-lookup 例外访问特权守护进程，并攻击其 XPC 接口。

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

有关详细的利用链：沙盒应用 → mach-lookup 例外 → 有漏洞的守护进程 → 沙盒逃逸，请参阅：

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

**DriverKit 授权**允许用户空间驱动程序二进制文件通过 IOKit 接口直接与内核通信。DriverKit 二进制文件负责管理硬件：USB、Thunderbolt、PCIe、HID 设备、音频和网络。

攻陷 DriverKit 二进制文件可实现：
- 通过格式错误的 `IOConnectCallMethod` 调用攻击**内核攻击面**
- **USB 设备欺骗**（模拟键盘以进行 HID 注入）
- 通过 PCIe/Thunderbolt 接口发起**DMA 攻击**

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

有关 IOKit/DriverKit 利用的详细信息，请参阅：

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [XNU — `bsd/sys/codesign.h`（`CS_OPS_*` 操作和 `CLEAR_LV_ENTITLEMENT`）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c`（`csops` / `CS_OPS_CLEAR_LV` 处理程序）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — 调试工具授权（`com.apple.security.cs.debugger`）](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — 禁用库验证授权](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — 允许使用 DYLD 环境变量授权](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934：绕过 TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — 播放音乐并绕过 TCC，又名 CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0：“Mac 上发生的事，会留在 Apple 的 iCloud 中吗？!”——Wojciech Regula（YouTube）](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Apple OTA 更新的噩梦：绕过签名验证并攻陷内核](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — 允许执行 JIT 编译代码授权（`com.apple.security.cs.allow-jit`）](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — 允许未签名可执行内存授权](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — 禁用可执行内存保护授权](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple 开发者 — 权限](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple 开发者存档 — 授权服务编程指南](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)

{{#include ../../../banners/hacktricks-training.md}}
