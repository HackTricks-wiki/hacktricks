# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows 痕迹

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>按证据类型选择

对于 EVTX 文件和事件 ID 的解读，请参阅[Windows 事件日志分析](windows-event-logs.md#log-locations-and-viewers)。对于其他 Windows 证据，请从下方选择一个工件类别。

| 证据或任务 | 从这里开始 |
| --- | --- |
| 通知、时间线、Recall 或记事本状态 | [应用程序活动工件](#generic-windows-artifacts) |
| 已删除文件、卷影副本或 Office 恢复 | [文件备份](#file-backups) |
| 最近使用的文档和跳转列表 | [Shell 项目](#shell-items) |
| 可移动设备历史记录 | [USB 工件和 SetupAPI](#use-of-windows-usbs) |
| 邮件存储和附件 | [电子邮件工件](#emails) |
| 缩略图数据库 | [图像缩略图](#image-thumbnails) |
| 注册表配置单元分析 | [配置单元位置、工具和时间戳](#windows-registry-information) |
| 执行记录和应用程序清单 | [已执行的程序](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>通用 Windows 痕迹

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10 通知

每用户通知数据库位于 `%LOCALAPPDATA%\Microsoft\Windows\Notifications`（例如 `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`）。早期 Windows 10 版本使用 `appdb.dat`；周年更新（1607）引入了 `wpndatabase.db`。SQLite 数据库包含一个 `Notification` 表，其中存有通知负载和时间字段，但数据保留情况及可用数据会因版本和清理策略而异。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>时间线

Windows 时间线是一项活动历史记录功能，可包含受支持的应用程序、文档和其他用户活动的记录；其覆盖范围取决于应用程序和 Windows 版本。<sup>[[4]](#references)</sup>

数据库位于 `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`。可使用 SQLite 打开数据库，也可使用 [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd) 进行解析，然后用 [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md) 查看其输出。<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recall 快照（Copilot+ PC）

在受支持的 Windows 11 Copilot+ PC 上，Recall 默认选择启用。当前版本会使用与 Windows Hello 和 VBS 安全区关联的密钥加密快照及其索引。不要将商店的离线副本视为明文 SQLite 数据库；2024 年预览版与正式发布的设计在访问属性上有所不同。<sup>[[60]](#references)</sup>

对于**正在运行且已启用 Recall 的会话**，同一用户的 `AIXHost.exe` 渲染进程是另一种访问途径。TotalRecall Reloaded 概念验证会向该进程注入 DLL，并调用其 Recall COM 接口。要提取完整历史记录，用户仍需通过 Windows Hello 身份验证；这并非离线解密，也不是绕过 Hello。研究人员在 Windows 11 ARM64 上记录了该工具，因此在依赖它之前，请先确认它与目标版本兼容。<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` 使用 `GetRecentCaptureThumbnail` 请求最新捕获内容的大尺寸呈现版本，无需 Hello。完成授权后，`--wait` 可提取屏幕截图、OCR 文本以及每次捕获的元数据，包括应用程序和窗口上下文。输出会写入带时间戳的 `extraction_*` 目录。这些是基于概念验证的、取决于具体构建版本的发现，并不保证 Recall 已启用，也不保证捕获了所有屏幕。<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11 记事本会话状态（未保存文本）

在启用了标签页/会话恢复功能的 Windows 11 版本中，打包版记事本会将每用户状态保存在 `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\` 下。`TabState\{GUID}.bin` 可能包含未保存标签页中的文本，或基于文件的标签页中尚未保存的编辑内容，即使这些文本并未出现在已保存的文件中。`WindowState` 用于标识打开的标签页顺序和当前活动标签页。因此，状态文件是获取访问权限后查看便笺、脚本和意外粘贴的机密信息的实用来源；它与较早的 [Notepad 内存转储提取](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text) 不同。<sup>[[62]](#references)</sup>

复制**整个** `TabState` 和 `WindowState`目录，然后再打开、关闭或编辑 Notepad：这些操作可能会刷新或删除尚未保存的编辑块。<sup>[[62]](#references)</sup>然后使用 [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library) 离线解析副本；该工具会为标签页和窗口状态写入 CSV，并且， 在非精简构建版本中，还会生成编辑块的可视化结果。<sup>[[63]](#references)</sup>检查恢复的标签页内容和编辑块：即使当前标签页看起来无害，后者仍可能保留已删除的文本。<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

在解读数据缺失前，请检查记事本的**应用版本和设置**：会话状态存储可能已停用。<sup>[[62]](#references)</sup>在 Markdown 格式的标签页中，当前内容会被存储，但不再像以前那样逐键保存未保存的片段， 因此无法重放编辑操作。<sup>[[65]](#references)</sup>对记事本 11.2508.38.0 的研究还发现，已保存文件的标签页不再显示以前的`file_content`、哈希值和最后写入时间字段；不要假设每个版本都会保留完整的已保存文件。<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS（备用数据流）

从本地信任边界之外下载的文件可能包含 **`Zone.Identifier`备用数据流**，其中记录区域信息，也可能包含 URL 等来源元数据。它是否存在以及包含哪些字段，取决于生成程序和系统策略。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**文件备份**

### <span class="translation-source-anchor" id="recycle-bin"></span>回收站

在 Vista 及更高版本中，**回收站**位于驱动器根目录下的 **`$Recycle.bin`** 文件夹中（例如 `C:\$Recycle.bin`）。\
在此文件夹中删除文件时，会创建两个特定文件：

- `$I{id}`：文件信息，包括删除时间和原始路径
- `$R{id}`：文件内容

![文件备份 - 回收站：$R{id}：文件内容](<../../../images/image (1029).png>)

有了这些文件，便可使用 [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) 提取原始路径和删除时间（请使用适用于目标 Windows 版本的版本）。<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![文件备份 - 回收站：rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>卷影副本

卷影复制服务 (VSS) 可以在文件正在使用时创建卷的时间点影子副本；影子副本不能替代取证映像。<sup>[[8]](#references)</sup>

副本元数据通常与卷根目录下的 `\System Volume Information` 相关联，其标识符因系统而异：

![回收站 - 卷影副本：这些备份通常位于文件系统根目录下的 System Volume Information 中，名称由以下所示的 UID 组成……](<../../../images/image (94).png>)

使用合适的取证挂载工具挂载映像后，可使用 [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) 枚举可用的 VSS 快照，并浏览或复制其中的文件。<sup>[[9]](#references)</sup>

![回收站 - 卷影副本：使用 ArsenalImageMounter 挂载取证映像后，可使用 ShadowCopyView 工具检查影子副本，甚至提取文件……](<../../../images/image (576).png>)

VSS 注册表写入器配置包含 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`，可指定备份时排除的文件和项：<sup>[[10]](#references)[[11]](#references)</sup>

![回收站 - 卷影副本：注册表项 HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore 中包含不应备份的文件和项](<../../../images/image (254).png>)

`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` 项也包含 VSS 服务配置。<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Office 自动保存文件

自动恢复位置因 Office 应用程序、版本和配置而异。对于 Word，Microsoft 将 `%APPDATA%\Microsoft\Word` 记录为默认位置；请检查应用程序设置以确认当前路径。<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Shell 项

Shell 项是包含如何访问另一个文件相关信息的项。

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>最近使用的文档 (LNK)

用户打开或以其他方式访问某项时，Windows 通常会创建最近项目快捷方式：

- Win7-Win10：`%APPDATA%\Microsoft\Windows\Recent\`
- Office：`%APPDATA%\Microsoft\Office\Recent\`

访问文件夹时，也可能会为该文件夹及相关父文件夹创建链接。

这些链接文件可能包含目标类型、目标 MAC 时间、卷信息和目标路径等信息。这些元数据或有助于识别已删除的目标，但该工件本身并不能证明某个特定用户曾打开该目标。<sup>[[13]](#references)[[14]](#references)</sup>

LNK 文件自身的文件系统时间戳与其中嵌入的目标时间戳是不同的。如果没有其他工件佐证，不要将链接创建时间视为首次使用时间，也不要将链接修改时间视为最后使用时间；该格式会将目标时间戳与链接文件自身的时间戳分开存储。<sup>[[13]](#references)[[14]](#references)</sup>

现有的 [**LinkParser**](http://4discovery.com/our-tools/) 链接作为历史选项保留，但审核期间无法获取其文档。如需有文档说明的命令行解析器，请使用 [**LECmd**](https://github.com/EricZimmerman/LECmd)。<sup>[[15]](#references)</sup>

这些工具通常会显示两组时间戳：

- **目标时间戳：**
  1. 文件修改日期
  2. 文件访问日期
  3. 文件创建日期
- **链接文件时间戳：**
  1. 链接修改日期
  2. 链接访问日期
  3. LinkCreationDate.

第一组指向目标；第二组指向 LNK 文件本身。请结合解析器文档和文件系统上下文解读这两组信息。<sup>[[14]](#references)[[15]](#references)</sup>

也可以运行 Windows 命令行工具获取相同信息：[**LECmd.exe**](https://github.com/EricZimmerman/LECmd)。<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

在此示例中，信息将保存到 CSV 文件中。

### <span class="translation-source-anchor" id="jumplists"></span>跳转列表

跳转列表是按应用程序划分的最近项目或特定任务项目列表，可以是自动列表，也可以是自定义列表。<sup>[[13]](#references)</sup>

自动跳转列表存储在 `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` 中，文件名类似 `{id}.automaticDestinations-ms`，其中 ID 用于标识应用程序。

自定义跳转列表存储在 `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\` 中；应用程序会控制创建哪些任务或项目条目。

文件系统记录的创建时间和修改时间描述的是跳转列表文件，而不一定是其中每个目标的首次和最后访问时间。请将解析出的条目与文件时间戳及其他取证痕迹关联分析。<sup>[[13]](#references)</sup>

可以使用 [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md) 检查跳转列表。<sup>[[5]](#references)</sup>

![最近文档 (LNK) - 跳转列表：可以使用 JumplistExplorer 检查跳转列表](<../../../images/image (168).png>)

(_请注意，JumplistExplorer 提供的时间戳对应的是跳转列表文件本身_)

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

[**点击此链接，了解什么是 shellbag。**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Windows USB 的使用情况

有时，可以通过访问可移动介质中的文件时生成的取证痕迹来佐证 USB 的使用情况，包括：

- Windows“最近使用”文件夹
- Microsoft Office“最近使用”文件夹
- 跳转列表

[**USBDetective**](https://usbdetective.com) 等工具可以将这些取证痕迹与 USB 设备记录关联起来，但能否获取这些痕迹取决于 Windows 版本和应用程序。<sup>[[18]](#references)</sup>

针对 Windows XP 和 Windows 7 的 MTP 工作流程所做的测试记录显示，某些 LNK 指向的是 `WPDNSE` 文件夹，而非原始路径。<sup>[[16]](#references)</sup>

![Shellbag - Windows USB 的使用情况：请注意，有些 LNK 文件指向的是 WPDNSE 文件夹，而非原始路径](<../../../images/image (218).png>)

该研究发现，副本位于 `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` 下；在其测试中，临时内容在重启后不会保留，并且可以将该 GUID 与 shellbag 数据关联起来。请将此视为受操作系统、设备和应用程序影响的行为，而非普遍规律。<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>注册表信息

[查看此页面，了解](interesting-windows-registry-keys.md#usb-information)哪些注册表项包含有关已连接 USB 设备的有用信息。

### setupapi

在 Vista 及更高版本中，检查 `C:\Windows\inf\setupapi.dev.log`，查看设备安装活动。节标题包含 `Section start` 时间戳；它们记录安装程序处理情况，应结合其他连接证据进行分析，而不应将其视为设备实际插入时间的精确记录。<sup>[[17]](#references)</sup>

![注册表信息 - setupapi：检查文件 C: Windows inf setupapi.dev.log，获取 USB 连接发生时间的时间戳（搜索 Section start）](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) 可用于获取有关已连接到映像的 USB 设备的信息。<sup>[[18]](#references)</sup>

![setupapi - USB Detective：USBDetective 可用于获取有关已连接到映像的 USB 设备的信息](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>即插即用清理

名为 `Plug and Play Cleanup` 的计划任务会删除过时的驱动程序版本。Adam Harrison 记录的一项 Windows 10 任务定义也会针对 30 天未活动的驱动程序，因此可移动设备的驱动程序证据可能会被清理；在推广这一行为之前，请确认本地任务定义和 Windows 版本。<sup>[[1]](#references)</sup>

该任务位于以下路径：`C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`。

![Windows 即插即用清理计划任务的 XML 定义](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**任务的关键组件和设置：**

- **pnpclean.dll**：此 DLL 负责执行实际的清理过程。
- **UseUnifiedSchedulingEngine**：设置为 `TRUE`，表示使用通用任务计划引擎。
- **MaintenanceSettings**：
  - **Period ('P1M')**：指示任务计划程序在常规自动维护期间每月启动清理任务。
  - **Deadline ('P2M')**：指示任务计划程序在任务连续两个月失败时，于紧急自动维护期间执行该任务。

此配置安排定期维护，并在连续失败后重试；具体 XML 和行为因版本而异。<sup>[[1]](#references)</sup>

**如需了解更多信息，请查看：** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>电子邮件

电子邮件包含**两个有用部分：邮件头和邮件内容**。在**邮件头**中可以找到以下信息：

- 发送邮件的**发件人**（电子邮件地址、IP 地址、转发邮件的邮件服务器）
- **何时**发送了这封电子邮件

此外，`References` 和 `In-Reply-To` 标头可以包含用于将回复与对话关联起来的邮件 ID。<sup>[[59]](#references)</sup>

![即插即用清理 - 电子邮件：何时发送了这封电子邮件](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windows 邮件应用

此应用会将电子邮件内容保存为辅助文本或 HTML 文件，存放在类似 `\Users\<username>\AppData\Local\Comms\Unistore\data\3\` 的路径下；具体的编号文件夹和文件布局可能因工件而异。<sup>[[58]](#references)</sup>

电子邮件的**元数据**和**联系人**可以在**ESE 数据库**中找到`\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`。<sup>[[58]](#references)</sup>

`store.vol` 使用可扩展存储引擎（ESE）格式。请使用副本，并使用 ESE 解析器（例如[ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)）；如果某个工具要求文件后缀为`.edb`，只需重命名副本， 并在依赖`Message`表之前验证表结构。<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

检查 Outlook MAPI 属性时，常见的规范属性包括：

- `PidTagClientSubmitTime`：客户端提交邮件时的 UTC 时间。
- `PidTagConversationIndex`：邮件在会话线程中的相对位置。
- `PidTagEntryId`：邮件对象的标识符。
- `PidTagMessageFlags`：状态标志，例如已提交、已读、未读或包含附件。
- `PidTagLastVerbExecuted`：记录的邮件最后操作，例如打开、回复或转发。<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Outlook 数据文件的位置因版本和帐户类型而异。Microsoft 列出了以下 PST/OST 文件的常见位置：

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook`（WinXP）
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

注册表路径 `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` 可能会标明 Outlook 配置文件及相关的数据文件配置。

PST 文件可能包含邮件、联系人、日历数据以及其他 Outlook 项目。你可以使用[**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html)检查副本。<sup>[[25]](#references)[[50]](#references)</sup>

![Windows 邮件应用 - Microsoft Outlook：您可以使用 Kernel PST Viewer 工具打开 PST 文件](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST 文件

**OST 文件**是 Exchange 或 Microsoft 365 帐户的本地缓存；缓存 Exchange 模式不适用于 POP 或 IMAP 帐户。离线期限可配置，默认通常为 12 个月；PST/OST 大小限制则是单独的可配置设置。要查看 OST 文件，可以使用[**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html)。<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>检索附件

丢失的附件可能可以从以下位置恢复：

- 旧版 Outlook/IE 配置：`%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- 对于较新的 Outlook/IE11 配置：`%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`。<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX 文件

**Thunderbird** 将配置文件数据存储在 `%APPDATA%\Thunderbird\Profiles` 下；邮件文件夹通常使用无扩展名的 mbox 文件，存放于各账户对应的 `Mail` 或 `ImapMail` 目录中。<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>图像缩略图

- **Windows XP**：缩略图预览通常存储在每个文件夹中的 `thumbs.db` 文件里。
- **网络文件夹**：启用相关缩略图行为时，UNC 文件夹仍可能创建 `thumbs.db` 文件；不要假设所有 Windows 版本或策略都会创建该文件。
- **Windows Vista 及更新版本**：系统缩略图缓存集中存储在 `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` 下，文件名类似 **thumbcache_xxx.db**。[**Thumbsviewer**](https://thumbsviewer.github.io) 可以解析旧版 `Thumbs.db`， 而 [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) 可以解析现代缩略图缓存数据库。<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Windows 注册表信息

存储系统和用户配置数据的 Windows 注册表包含在配置单元文件中，位置如下：

- `%WINDIR%\System32\Config`，用于存放支撑各个 `HKEY_LOCAL_MACHINE` 子项的计算机配置单元。
- `%USERPROFILE%\NTUSER.DAT`，用于存放用户的 `HKEY_CURRENT_USER` 配置单元。
- 某些较旧的 Windows 安装会在 `%WINDIR%\System32\Config\RegBack\` 中保存副本；除非启用了定期备份，否则 Windows 10 版本 1803 及更高版本不会自动填充此目录。<sup>[[34]](#references)[[35]](#references)</sup>
- 在现代 Windows 中，每个用户的 shell 和类注册数据通常也存储在 `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` 中。<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>工具

有些工具可用于分析注册表配置单元；使用输出前，请确认各工具支持的配置单元格式和版本：

- **注册表编辑器**：Windows 自带此工具。它是一个图形界面，可用于浏览当前会话的 Windows 注册表。
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md)：可加载注册表文件，并通过图形界面进行浏览。它还包含书签，可标示包含有用信息的键。
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0)：同样提供图形界面，可浏览已加载的注册表；还包含一些插件，可突出显示已加载注册表中的有用信息。
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html)：另一款图形界面应用程序，可从已加载的注册表配置单元中提取信息。<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>恢复已删除的元素

已删除的 hive 单元可能会保留，直到其空间被重新利用；但能否恢复取决于 hive 状态和解析器。应将恢复的已删除项视为需要验证的证据，而非有保证的记录。

### <span class="translation-source-anchor" id="last-write-time"></span>最后写入时间

注册表项带有最后写入时间戳；Windows 会为该项或其任意值条目提供此时间戳，因此某个值不一定有自己的独立修改时间戳。<sup>[[52]](#references)</sup>

### SAM

**SAM** hive 包含本地用户和组帐户数据，包括由系统启动密钥材料保护的密码哈希。<sup>[[38]](#references)[[39]](#references)</sup>

在 `SAM\Domains\Account\Users` 中，可以获取帐户标识符以及一些登录和策略字段。离线提取哈希还需要 `SYSTEM` hive，以恢复相关的启动密钥材料。<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Windows 注册表中的重要条目


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>已执行的程序

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Windows 基本进程

关于常见 Windows 进程的[文章](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)仍可作为扩展阅读；请依据最新的 Windows 文档和本地证据，佐证任何有关进程行为的说法。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Windows 最近使用的应用

在提供此项功能的 Windows 10 版本中，`NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`包含按应用程序划分的子项，其中有上次使用时间和启动次数等字段；此取证痕迹已从后续版本中移除，因此请核实目标版本。<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM（后台活动调节器）

在提供后台活动调节器的系统上，请检查 `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` 或较新的 `...\bam\State\UserSettings\{SID}` 路径。这些值以用户 SID 为键，可能包含被跟踪的可执行文件路径和类似 FILETIME 的执行数据；此取证痕迹因版本而异，应结合其他证据进行佐证。<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Windows 预取

预取功能会缓存资源和启动元数据，使程序能够更快启动。

预取文件以 `.pf` 文件的形式存储在 `C:\Windows\Prefetch` 中；格式、保留期限和文件数量限制因 Windows 版本而异。Microsoft 文档指出，在 Windows 8 及更高版本中会保留最近八次执行时间，最多可保留 1024 个文件，因此不应将较早的固定限制概述泛化应用。<sup>[[13]](#references)</sup>

文件名通常采用 `{program_name}-{hash}.pf` 的格式，其中哈希值根据路径和参数等执行上下文生成；Windows 10 及更高版本可能会压缩该文件。文件存在可作为有用的执行证据，但本身并不能证明是用户执行的，应结合其他取证工件进行判断。<sup>[[13]](#references)</sup>

要检查这些文件，可以使用 [**PECmd.exe**](https://github.com/EricZimmerman/PECmd)；其文档介绍了目录解析、CSV/HTML 输出，以及对适用的 Windows 10 预取文件的解压缩支持。<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM（后台活动调节器）- Windows 预取：PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>超级预取

**Superfetch/SysMain** 通过利用历史使用模式来改进加载，是 Prefetch 的补充。在生成此类文件的系统上，其数据库文件通常位于 `C:\Windows\Prefetch\Ag*.db`；其格式和是否存在取决于 Windows 版本。<sup>[[41]](#references)</sup>

这些数据库可能包含应用程序名称、使用次数、访问过的文件或卷、路径和时间范围，但不应将其视为精确的执行日志。<sup>[[41]](#references)</sup>

保留现有的 [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) 链接作为可能的解析工具；使用前，请根据该工具的文档确认其当前是否可用以及支持的输出格式。

### SRUM

**系统资源使用监视器**（SRUM）记录应用程序和用户的资源使用情况。它在 Windows 8 中首次引入，并将数据存储在 ESE 数据库 `C:\Windows\System32\sru\SRUDB.dat` 中。<sup>[[13]](#references)</sup>

它提供以下信息：

- AppID 和路径
- 与记录关联的用户/SID
- 发送字节数
- 接收字节数
- 网络接口
- 连接持续时间
- 进程持续时间

收集频率和保留期限取决于具体实现；不要假设每条记录都代表一个精确的 60 分钟执行区间。<sup>[[13]](#references)</sup>

你可以使用 [**srum_dump**](https://github.com/MarkBaggett/srum-dump) 提取和查看数据，具体选项请参阅当前版本工具的文档。<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### <span class="translation-source-anchor" id="appcompatcache-shimcache"></span>AppCompatCache（ShimCache）

**AppCompatCache**（也称为 **ShimCache**）是 Windows 应用程序兼容性基础结构的一部分，用于记录文件元数据，以便进行兼容性判定。注册表配置单元路径、记录格式、保留容量和字段因 Windows 版本而异；在现代 Windows 系统中，仅凭 ShimCache 无法证明用户执行过某个文件。使用 [**AppCompatCacheParser** 工具](https://github.com/EricZimmerman/AppCompatCacheParser)解析相关的 `SYSTEM` 配置单元，并结合其他执行痕迹来核实其输出。<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache)：要解析存储的信息，建议使用 AppCompatCacheParser 工具](<../../../images/image (75).png>)

### Amcache

**Amcache.hve** 文件是一个注册表配置单元，用于清点 Windows 观察到的应用程序和文件。其通常位于 `C:\Windows\AppCompat\Programs\Amcache.hve`。

其中可能包含相关联和未关联的文件条目、路径及 SHA1 值，但它的存在只能作为清点记录，不能单独证明某个进程曾经执行。<sup>[[13]](#references)[[44]](#references)</sup>

要提取并分析 **Amcache.hve**，请使用 [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser) 工具。此命令会解析配置单元并写入 CSV 输出。<sup>[[44]](#references)</sup>

例如：

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

生成的 CSV 文件中，`Amcache_Unassociated file entries` 在调查未与已识别程序关联的文件时可能很有用。<sup>[[44]](#references)</sup>

### RecentFileCache

在 Windows 7 系统上，`C:\Windows\AppCompat\Programs\RecentFileCache.bcf` 可能包含近期发现的二进制文件信息；其可用性和含义取决于 Windows 版本。

可以使用 [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) 解析该文件。<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>计划任务

现代任务的计划任务证据可能位于 `C:\Windows\System32\Tasks`，旧版任务的证据可能位于 `C:\Windows\Tasks`，并以 `.job` 文件形式存储；请检查适用于该操作系统的任务定义格式。<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>服务

服务控制管理器数据库位于 `SYSTEM\CurrentControlSet\Services`（对于脱机 SYSTEM hive，请检查相应的 control-set 键）；其中包含服务和驱动程序配置，例如可执行文件路径和启动类型。<sup>[[55]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Windows 应用商店**

已安装的 Windows Store 应用可能记录在 `\ProgramData\Microsoft\Windows\AppRepository\` 下，其中包括数据库 **`StateRepository-Machine.srd`**。架构和路径因 Windows 版本而异。<sup>[[54]](#references)</sup>

数据库可能包含应用标识符、程序包编号和显示名称。标识符存在间隔本身并不能证明应用已卸载；应结合程序包和注册表状态进行佐证。

程序包注册信息也可能出现在 `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` 下。Microsoft 文档提到，特定版本中已移除预配应用的 `Deprovisioned` 子项；不要假定每个版本都存在 `Deleted` 子项。<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Windows 即插即用清理](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - 调查常见 Windows 进程](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Windows 10 通知的数字取证视角](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Eric Zimmerman 取证工具](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier 和备用数据流](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [卷影复制服务](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [VSS 下的注册表备份与还原操作](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [用于备份和还原的注册表项](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Word 在自动恢复位置上的性能问题](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [事件响应指南](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK：Shell 链接二进制文件格式](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTP 取证：识别数据外泄痕迹](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [SetupAPI 设备安装日志条目](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID 和相关类型](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [查找并传输 Outlook 数据文件](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [启用缓存 Exchange 模式](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [仅同步了部分项目](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [配置 Outlook 数据文件的大小限制](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [配置文件 - Thunderbird 存储用户数据的位置](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbird 帐户设置和 mbox 目录](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCache 接口](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [缩略图查看器](https://thumbsviewer.github.io)
- [33] [缩略图缓存查看器](https://thumbcacheviewer.github.io)
- [34] [注册表配置单元](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [未备份到 RegBack 的系统注册表](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Windows 注册表恢复](https://www.mitec.cz/wrr.html)
- [38] [远程编辑注册表](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [密码技术概述](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetch 证据](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [后台活动调节器](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [注册表 - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Outlook 桌面版中的快速打印无法打印 PDF 附件](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Windows 注册表文件](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Kernel PST 查看器](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Kernel OST 查看器](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [更新期间阻止已移除的应用重新出现](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT：FTK 和注册表查看器测试结果](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [已安装服务数据库](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [任务](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [计划任务失败，错误提示“任务计划程序服务不可用”](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [浏览 Windows 邮件数据库](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322：互联网消息格式](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [管理 Windows 客户端的 Recall](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [那个 Windows 记事本窗口真的空着吗？](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [记事本状态库和 WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [探索 Windows 伪影：记事本文件](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Windows 记事本 Markdown 支持](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
