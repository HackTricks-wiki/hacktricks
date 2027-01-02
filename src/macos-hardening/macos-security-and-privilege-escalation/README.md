# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOS 安全与权限提升

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOS 基础知识

如果您不熟悉 macOS，请先了解基础知识，以及下方列出的事件响应、恶意软件分析和命令参考资料。<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- macOS 特殊**文件与权限：**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- 常见 macOS **用户**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **内核**的**架构**


{{#ref}}
mac-os-architecture/
{{#endref}}

- 常见 macOS **网络服务和协议**


{{#ref}}
macos-protocols.md
{{#endref}}

- **开源 macOS：** [Apple 开源项目](https://opensource.apple.com/)通过其[版本目录](https://opensource.apple.com/releases/)提供已发布操作系统组件的链接。浏览源码时，请使用目录中的 GitHub 链接，而不要使用旧的 `/source/...` URL。<sup>[[6]](#references)</sup>
  - 在 [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) 中选择 macOS 版本标签，并沿着组件固定的子模块查看该版本发布的源码，不要假定组件的 `main` 分支与之匹配。<sup>[[7]](#references)</sup>
  - 对于 [dyld](https://github.com/apple-oss-distributions/dyld) 等单独组件，请使用**标签**选择版本，并下载其 **tar.gz** 或 **zip** 快照（例如， [dyld-852.2 源码归档](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)）。<sup>[[8]](#references)[[9]](#references)</sup>另请参阅[XNU 内核架构](mac-os-architecture/)。

### macOS MDM

在企业环境中，macOS 系统通常通过移动设备管理（MDM）进行管理。因此，从攻击者的角度来看，了解 MDM 的工作方式很有用：


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS——检查、调试与模糊测试


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOS 安全防护


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>攻击面

### <span class="translation-source-anchor" id="file-permissions"></span>文件权限

如果**以 root 身份运行的进程写入**用户可控制的文件，用户就可以利用这一点来**提升权限**。\
以下情况可能会导致这种问题：

- 所用文件已由用户创建（归用户所有）
- 由于所属组的权限，用户可以写入所用文件
- 所用文件位于用户拥有的目录中（用户可以创建该文件）
- 所用文件位于 root 拥有的目录中，但用户因所属组权限而拥有该目录的写入权限（用户可以创建该文件）

能够**创建**一个将被**root 使用**的文件，意味着用户可以**利用其内容**，甚至创建指向其他位置的**符号链接/硬链接**。

对于这类漏洞，别忘了**检查存在漏洞的 `.pkg` 安装程序**：


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>文件扩展名与 URL 方案应用处理程序

为文件扩展名或 URL 方案注册的意外应用程序可能暴露有用的攻击面或处理程序劫持机会。


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS TCC / SIP 权限提升

在 macOS 中，**应用程序和二进制文件可以拥有访问文件夹或设置的权限**，因此其权限可能高于其他程序。

因此，想要成功攻陷 macOS 设备的攻击者需要**提升其 TCC 权限**（或者根据需要，甚至**绕过 SIP**）。

这些权限通常通过代码签名**授权项**授予，或通过用户批准的访问权限记录在**TCC 数据库**中。根据防护机制和执行链的不同，某些权限也可能从父进程继承。<sup>[[5]](#references)</sup>

请参阅以下链接，了解如何[**提升 TCC 权限**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses)、[**绕过 TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html)，以及 了解过去[**如何绕过 SIP**](macos-security-protections/macos-sip.md#sip-bypasses)。

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>macOS 传统权限提升

从红队的角度来看，提升至 root 权限是另一项重要目标。以下页面介绍了常见方法：


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>macOS 合规性

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OS X 事件响应：脚本编写与分析](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [《Mac 恶意软件艺术》第 1 卷——分析](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - macOS/Linux/Windows 命令和安全工具](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - macOS 安全资源](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - macOS 本地安全：逃离沙盒并绕过 TCC（YouTube）](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple 开源项目 - 发布版本](https://opensource.apple.com/releases/)
- [7] [Apple 开源项目 - macOS 发行版](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Apple 开源项目 - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub 文档 - 下载源代码存档](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
