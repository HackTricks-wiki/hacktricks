# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>逃离 KIOSK

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>检查物理设备

| 组件    | 操作                                                             |
| ------------ | ------------------------------------------------------------------ |
| 电源按钮 | 关闭设备再重新启动，可能会显示启动屏幕    |
| 电源线  | 检查短暂断电后设备是否会重启 |
| USB 端口    | 连接具有更多快捷键的实体键盘                      |
| 以太网     | 网络扫描或嗅探可能有助于进一步利用漏洞           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>检查 GUI 应用程序中是否有可执行的操作

**常见对话框**是指**保存文件**、**打开文件**、选择字体、颜色等选项。它们中的大多数都**提供完整的资源管理器功能**。这意味着，如果你能访问这些选项，就能够使用资源管理器的功能：

- 关闭/另存为
- 打开/打开方式
- 打印
- Export/Import
- 搜索
- 扫描

你应该检查是否可以：

- 修改或创建新文件
- 创建符号链接
- 访问受限区域
- 运行其他应用

### <span class="translation-source-anchor" id="command-execution"></span>命令执行

也许**使用 `Open with`选项**，你就能打开/执行某种 shell。

#### Windows

例如 _cmd.exe、command.com、Powershell/Powershell ISE、mmc.exe、at.exe、taskschd.msc……_ 在此处查找更多可用于执行命令（并执行意外操作）的二进制文件：[https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash、sh、zsh……_ 更多内容：[https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>绕过路径限制

- **环境变量**：许多环境变量都指向某个路径
- **其他协议**：_about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **符号链接**
- **快捷键**：CTRL+N（打开新会话）、CTRL+R（执行命令）、CTRL+SHIFT+ESC（任务管理器）、Windows+E（打开资源管理器）、CTRL-B、CTRL-I（收藏夹）、CTRL-H（历史记录）、CTRL-L、CTRL-O（文件/打开对话框）、CTRL-P（打印对话框）、CTRL-S（另存为）
  - 隐藏的管理菜单：CTRL-ALT-F8、CTRL-ESC-F9
- **Shell URI**：_shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC 路径**：用于连接共享文件夹的路径。你可以尝试连接本机的 C$（“\\\127.0.0.1\c$\Windows\System32”）
  - **更多 UNC 路径：**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>受限桌面突破（Citrix/RDS/VDI）

- **利用对话框切换路径**：将*打开/保存/打印到文件*对话框用作简易版资源管理器。在文件名字段中尝试 `*.*` / `*.exe`，右键单击文件夹并选择**在新窗口中打开**，然后使用**属性 → 打开文件位置**来扩展导航。<sup>[[1]](#references)</sup>
- **从对话框创建执行路径**：新建文件并将其重命名为 `.CMD` 或 `.BAT`，或者创建指向 `%WINDIR%\System32`（或特定二进制文件，如 `%WINDIR%\System32\cmd.exe`）的快捷方式。
- **Shell 启动切入点**：如果可以浏览到 `cmd.exe`，尝试将任意文件**拖放**到它上面以启动命令提示符。如果可以访问任务管理器（`CTRL+SHIFT+ESC`），则使用**运行新任务**。
- **绕过任务计划程序**：如果交互式 Shell 被阻止，但允许任务计划，则创建一个任务来运行 `cmd.exe`（通过图形界面使用 `taskschd.msc` 或 `schtasks.exe`）。
- **薄弱的允许列表**：如果执行权限按**文件名/扩展名**授予，请将有效载荷重命名为允许的名称。如果按**目录**授予权限，请将有效载荷复制到允许的程序文件夹中并在那里运行。
- **查找可写入的暂存路径**：从 `%TEMP%` 开始，并使用 Sysinternals AccessChk 枚举可写入的文件夹。

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **下一步**：如果获得 Shell，则转到 Windows LPE 检查清单：
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>下载二进制文件

控制台：[https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
文件资源管理器：[https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
注册表编辑器：[https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>通过浏览器访问文件系统

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | 文件:/C:/windows\\ | 文件:/C:\windows    |
| 文件:/C:\windows\\  | 文件:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| 文件://C:/windows\\ | 文件://C:\windows | 文件://C:\windows/ | 文件://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>快捷方式

- 粘滞键 – 按 SHIFT 5 次
- 鼠标键 – SHIFT+ALT+NUMLOCK
- 高对比度 – SHIFT+ALT+PRINTSCN
- 切换键 – 按住 NUMLOCK 5 秒
- 筛选键 – 按住右侧 SHIFT 12 秒
- WINDOWS+F1 – Windows 搜索
- WINDOWS+D – 显示桌面
- WINDOWS+E – 启动 Windows 资源管理器
- WINDOWS+R – 运行
- WINDOWS+U – 轻松使用中心
- WINDOWS+F – 搜索
- SHIFT+F10 – 上下文菜单
- CTRL+SHIFT+ESC – 任务管理器
- CTRL+ALT+DEL – 较新版本 Windows 中的启动画面
- F1 – 帮助 F3 – 搜索
- F6 – 地址栏
- F11 – 在 Internet Explorer 中切换全屏模式
- CTRL+H – Internet Explorer 历史记录
- CTRL+T – Internet Explorer – 新建选项卡
- CTRL+N – Internet Explorer – 新建页面
- CTRL+O – 打开文件
- CTRL+S – 保存；CTRL+N – 新建 RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>滑动手势

- 从左侧向右滑动，可查看所有打开的 Windows 窗口，同时最小化 KIOSK 应用并直接访问整个操作系统；
- 从右侧向左滑动，可打开操作中心，同时最小化 KIOSK 应用并直接访问整个操作系统；
- 从顶部边缘向内滑动，可显示全屏模式下打开的应用的标题栏；
- 在全屏应用中从底部向上滑动，可显示任务栏。

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Internet Explorer 技巧

#### <span class="translation-source-anchor" id="image-toolbar"></span>“图像工具栏”

单击图像时，其左上方会出现一个工具栏。您可以保存、打印、通过邮件发送，或在资源管理器中打开“我的图片”。Kiosk 必须使用 Internet Explorer。

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell 协议

输入以下 URL，可打开资源管理器视图：

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> 控制面板
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> 我的电脑
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> 网上邻居
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>显示文件扩展名

查看此页面了解更多信息：[https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>浏览器技巧

备份 iKat 版本：

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

使用 JavaScript 创建通用对话框并访问文件浏览器：`document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
来源：https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>手势和底部操作

- 用四指（或五指）向上轻扫 / 连按两次主屏幕按钮：查看多任务视图并切换 App
- 用四指或五指向左或向右轻扫：切换到下一个/上一个 App
- 用五指捏合屏幕 / 按下主屏幕按钮 / 用一根手指从屏幕底部快速向上轻扫：返回主屏幕
- 用一根手指从屏幕底部缓慢向上轻扫约 1–2 英寸：Dock 将会出现
- 用一根手指从屏幕顶部向下轻扫：查看通知
- 用一根手指从屏幕右上角向下轻扫：查看 iPad Pro 的控制中心
- 用一根手指从屏幕左侧向右轻扫约 1–2 英寸：查看“今日”视图
- 用一根手指从屏幕中央快速向左或向右轻扫：切换到下一个/上一个 App
- 按住 **iPad +** 右上角的开机/**关机**/睡眠按钮，将“滑动来**关机**”滑块一直向右滑动：关闭电源
- 按住位于 iPad 右上角的开机/**关机**/睡眠按钮和 **iPad 与主屏幕按钮几秒钟**：强制关机
- 快速按下 iPad 右上角的开机/**关机**/睡眠按钮和**iPad 与主屏幕按钮**：截取屏幕快照，快照会显示在屏幕左下角。非常短暂地同时按下这两个按钮；如果按住几秒钟，就会强制关机。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>快捷键

你需要有 iPad 键盘或 USB 键盘适配器。此处只列出有助于退出应用程序的快捷键。<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| 按键 | 名称         |
| --- | ------------ |
| ⌘   | 命令      |
| ⌥   | Option（Alt） |
| ⇧   | Shift        |
| ↩   | 回车       |
| ⇥   | Tab 键          |
| ^   | Control 键      |
| ←   | 左箭头   |
| →   | 右箭头  |
| ↑   | 上箭头     |
| ↓   | 下箭头   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>系统快捷键

这些快捷键用于调整视觉设置和声音设置，具体取决于 iPad 的使用情况。

| 快捷键 | 操作                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | 调暗屏幕                                                                    |
| F2       | 调亮屏幕                                                                |
| F7       | 上一首歌曲                                                                  |
| F8       | Play/pause                                                                     |
| F9       | 跳过歌曲                                                                      |
| F10      | 静音                                                                           |
| F11      | 降低音量                                                                |
| F12      | 调高音量                                                                |
| ⌘ 空格键  | 显示可用语言列表；若要选择一种语言，请再次按下空格键。 |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>iPad 导航

| 快捷键                                           | 操作                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | 前往主屏幕                                              |
| ⌘⇧H（Command-Shift-H）                              | 前往主屏幕                                              |
| ⌘（空格键）                                          | 打开 Spotlight                                          |
| ⌘⇥（Command-Tab）                                   | 列出最近使用的十个 App                                 |
| ⌘\~                                                | 切换到上一个 App                                       |
| ⌘⇧3（Command-Shift-3）                              | 截屏（会显示在左下角，可保存或进行其他操作） |
| ⌘⇧4                                                | 截屏并在编辑器中打开                    |
| 按住 ⌘                                   | 列出此 App 可用的快捷键                 |
| ⌘⌥D（Command-Option/Alt-D）                         | 调出程序坞                                      |
| ^⌥H（Control-Option-H）                             | 主屏幕按钮                                             |
| ^⌥H H（Control-Option-H-H）                         | 显示多任务栏                                      |
| ^⌥I（Control-Option-i）                             | 项目选择器                                            |
| 退出                                             | 返回按钮                                             |
| → (右箭头)                                    | 下一个项目                                               |
| ← (左箭头)                                     | 上一个项目                                           |
| ↑↓ (上箭头、下箭头)                          | 同时轻点所选项目                        |
| ⌥ ↓ (Option-下箭头)                            | 向下滚动                                             |
| ⌥↑ (Option-上箭头)                               | 向上滚动                                               |
| ⌥← or ⌥→ (Option-左箭头 or Option-右箭头) | 向左或向右滚动                                    |
| ^⌥S（Control-Option-S）                             | 打开或关闭 VoiceOver 语音                         |
| ⌘⇧⇥（命令-上档-制表）                            | 切换到上一个 App                              |
| ⌘⇥（Command-Tab）                                   | 切换回原来的 App                         |
| ←+→，然后按 Option + ← 或 Option+→                   | 在程序坞中导航                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari 快捷键

| 快捷键                | 操作                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L（Command-L）          | 打开位置                                    |
| ⌘T                      | 打开新标签页                                   |
| ⌘W                      | 关闭当前标签页                            |
| ⌘R                      | 刷新当前标签页                          |
| ⌘.                      | 停止加载当前标签页                     |
| ^⇥                      | 切换到下一个标签页                           |
| ^⇧⇥（Control-Shift-Tab） | 切换到上一个标签页                         |
| ⌘L                      | 选中文本输入框/URL 栏以进行修改     |
| ⌘⇧T（Command-Shift-T）   | 重新打开上次关闭的标签页（可多次使用） |
| ⌘\[                     | 在浏览历史记录中后退一页      |
| ⌘]                      | 在浏览历史记录中前进一页   |
| ⌘⇧R                     | 启用阅读器模式                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>邮件快捷键

| 快捷键                   | 操作                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | 打开位置                |
| ⌘T                         | 打开新标签页               |
| ⌘W                         | 关闭当前标签页        |
| ⌘R                         | 刷新当前标签页      |
| ⌘.                         | 停止加载当前标签页 |
| ⌘⌥F（Command-Option/Alt-F） | 在邮箱中搜索       |

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [突破 Citrix 和其他受限桌面环境](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [给我一个浏览器，我就给你一个 shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [你需要了解的 6 个 iPad 专属手势](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [iPad 快捷键指南](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [最佳 iPad 键盘快捷键](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad 键盘快捷键](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - 在 Windows 资源管理器中显示文件扩展名](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
