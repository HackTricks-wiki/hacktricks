# <span class="translation-source-anchor" id="macos-security-protections"></span>macOS 安全防护

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="gatekeeper"></span>门禁程序（Gatekeeper）

Gatekeeper 通常指 **隔离机制（Quarantine）+ Gatekeeper + XProtect** 的组合，这 3 个 macOS 安全模块会尝试**阻止用户运行下载的潜在恶意软件**。

更多信息：


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>进程限制

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - 系统完整性保护


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>沙盒

macOS 沙盒会**限制应用程序**在沙盒中运行时只能执行其沙盒配置文件中**指定的允许操作**。这有助于确保**应用程序只能访问预期的资源**。


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **透明度、同意与控制**

**TCC（透明度、同意与控制）** 是一种安全框架。它旨在**管理应用程序的权限**，特别是通过限制应用程序对敏感功能的访问。这包括**定位服务、通讯录、照片、麦克风、摄像头、辅助功能和全磁盘访问权限**等项目。TCC 可确保应用只有在获得用户明确同意后才能访问这些功能，从而加强隐私保护和对个人数据的控制。


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>启动/环境限制与信任缓存

macOS 中的启动限制是一项安全功能，通过定义**谁可以启动进程**、**如何启动**以及**从何处启动**，来**规范进程的启动**。这项功能于 macOS Ventura 中引入，会将系统二进制文件归入**信任缓存**中的不同限制类别。每个可执行二进制文件的**启动**都设有**规则**，包括**自身**、**父进程**和**责任进程**限制。在 macOS Sonoma 中，这些功能扩展至第三方应用，称为**环境**限制；它们通过管理进程启动条件，帮助降低系统遭受潜在攻击的风险。


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - 恶意软件移除工具

恶意软件移除工具（MRT）是 macOS 安全体系的另一部分。顾名思义，MRT 的主要功能是**从受感染的系统中移除已知恶意软件**。

一旦 Mac 检测到恶意软件（无论是通过 XProtect 还是其他方式），就可以使用 MRT 自动**移除恶意软件**。MRT 会在后台静默运行，通常会在系统更新或下载新的恶意软件定义时运行（MRT 用于检测恶意软件的规则似乎位于其二进制文件中）。

虽然 XProtect 和 MRT 都属于 macOS 的安全措施，但它们执行的功能各不相同：

- **XProtect** 是一种预防性工具。它会**在文件下载时（通过某些应用程序）检查文件**，如果检测到任何已知类型的恶意软件，就会**阻止文件打开**，从而从一开始就防止恶意软件感染系统。
- 另一方面，**MRT** 是一种**响应式工具**。它会在系统检测到恶意软件后运行，目标是移除有害软件以清理系统。

MRT 应用程序位于 **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>后台任务管理

**macOS** 现在每当工具使用广为人知的**代码执行持久化技术**（例如登录项、守护进程等）时，都会向用户**发出提醒**，让用户更清楚地了解**哪些软件正在实现持久化**。<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

此功能由位于 `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` 的**守护进程**和位于 `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup> 的**代理**共同实现。

**`backgroundtaskmanagementd`** 通过**获取 FSEvents** 并为其创建一些**处理程序**，来判断某项内容是否安装在持久化目录中。<sup>[[1]](#references)</sup>

此外，还有一个 plist 文件，其中包含由 Apple 维护的、频繁实现持久化的**知名应用程序**，位于：`/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>枚举

可以运行 Apple 的命令行工具来**枚举所有**已配置的后台项目：<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

此外，也可以使用 [**DumpBTM**](https://github.com/objective-see/DumpBTM) 列出这些信息。<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

这些信息存储在 **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** 中，且终端需要 FDA 权限。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>干扰 BTM

发现新的持久化项目时，会产生一个类型为 **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** 的事件。因此，无论是**阻止**发送此**事件**，还是**阻止代理向用户发出提醒**，都会帮助攻击者 _**绕过**_ BTM。<sup>[[1]](#references)</sup>

- **重置数据库**：运行以下命令可重置数据库（理论上会从头开始重建）。但是，执行此操作后，**在系统重新启动之前，不会再出现新的持久化提醒**。<sup>[[1]](#references)</sup>
  - 需要 **root** 权限。

```bash
# Reset the database
sfltool resettbtm
```

- **停止代理**：可以向代理发送停止信号，这样当发现新的项目时，它就**不会向用户发出提醒**。<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **漏洞**：如果**创建持久化项目的进程随后立即退出**，守护进程会尝试获取相关**信息**，但**会失败**， 并且**无法发送事件**来表明有新项目正在实现持久化。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OBTS v6.0：《揭秘（并绕过）macOS 的后台任务管理》- Patrick Wardle 和 Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [新（开发者）工具：《DumpBTM》- Patrick Wardle（Patreon）](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [在 Mac 上管理登录项和后台任务 - Apple 平台部署](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
