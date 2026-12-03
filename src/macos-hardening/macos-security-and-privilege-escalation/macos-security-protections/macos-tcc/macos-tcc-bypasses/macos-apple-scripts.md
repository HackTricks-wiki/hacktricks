# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOS AppleScript

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>AppleScript

AppleScript 是一种自动化语言，可以向可编写脚本的应用发送 Apple 事件。获得相关授权后，恶意软件可以将 JavaScript 注入可编写脚本的浏览器标签页，或使用 System Events/辅助功能点击权限对话框。Apple 事件和辅助功能是不同的 TCC 服务，通常需要分别获得用户批准。<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

`abbeycode/AppleScripts` 代码库包含自动化示例。<sup>[[7]](#references)</sup>\
在[**此处**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)了解更多有关恶意软件使用 AppleScript 的信息。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>自动化 / TCC 注意事项

Apple 事件的授权具有**方向性**：提示针对的是一组**源进程 -> 目标进程**配对。用户点击**允许**后，来自同一源进程、发往同一目标进程的后续请求都会获准，直到该条目被重置。测试期间，授予一次`Terminal -> Finder`或`Terminal -> System Events`权限后，之后即可重复使用，无需再次弹出提示。<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

当**目标**是**Finder**时，这一点尤其重要，因为 Finder 始终拥有**完全磁盘访问权限**，即使它未显示在 FDA 界面中也是如此。因此，任何已获准对 Finder 执行自动化的主机，都可充当 AppleScript/JXA 代理，以访问受 TCC 保护的文件。<sup>[[1]](#references)</sup>通用的 Finder 和 System Events 载荷已 记录在[TCC 主页面](../README.md)和[Apple 事件页面](../macos-apple-events.md)中。

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>现代攻击技术

`/usr/bin/osascript`只是最显眼的入口。AppleScript 和 JXA 也可以通过**Mach-O 二进制文件**中的 **`NSAppleScript`** / **`OSAScript`** 执行， 这既有助于规避检测，也能让代码驻留在已拥有有用 TCC 授权的主机中。<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

如果你要构建一个直接发送 Apple 事件的自定义辅助程序，为其设置**真实的应用身份**，能让测试和实际运行可靠得多。实际操作中，这意味着要嵌入包含 `CFBundleIdentifier` 和 `NSAppleEventsUsageDescription` 的 `Info.plist`、对二进制文件签名，并授予 `com.apple.security.automation.apple-events` 权限。否则，Apple 事件提示通常会归因于**父主机**（例如 `Terminal`），或者 `NSAppleScript` 执行会失败，并显示令人困惑的 `-1750` / `errOSASystemError` 错误。<sup>[[2]](#references)</sup>

AppleScript 可以保存为编译后的形式，通常可用 `osadecompile` 反编译。

不过，这些脚本也可以**导出为“只读”**（通过“导出...”选项）：

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

在这种情况下，`osadecompile` 会拒绝还原常规源代码，但仍可分析字节码和 Apple 事件术语。

SentinelOne 关于仅运行脚本的研究介绍了如何在这种限制下恢复其结构。`applescript-disassembler` 和 `aevt_decompile` 有助于检查编译后的脚本和 Apple 事件数据。<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [意外与有意绕过 macOS TCC 用户隐私保护](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [让 AppleScript 在 macOS 命令行工具中运行：未公开的部分](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [攻击者如何利用 AppleScript 攻击 macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | 逆向分析仅运行恶意 AppleScript 的历险](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScripts 示例](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
