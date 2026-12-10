# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows 痕迹

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>通用 Windows 痕迹

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10 通知

每用户通知数据库位于 `%LOCALAPPDATA%\Microsoft\Windows\Notifications`（例如 `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`）。早期 Windows 10 版本使用 `appdb.dat`；周年更新（1607）引入了 `wpndatabase.db`。SQLite 数据库包含一个 `Notification` 表，其中存有通知负载和时间字段，但数据保留情况及可用数据会因版本和清理策略而异。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>时间线

Windows 时间线是一项活动历史记录功能，可包含受支持的应用程序、文档和其他用户活动的记录；其覆盖范围取决于应用程序和 Windows 版本。<sup>[[4]](#references)</sup>

数据库位于 `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`。可使用 SQLite 打开数据库，也可使用 [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd) 进行解析，然后用 [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md) 查看其输出。<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recall 快照（Copilot+ PC）

在受支持的 Windows 11 Copilot+ PC 上，Recall 默认选择启用。当前版本会使用与 Windows Hello 和 VBS 安全区关联的密钥加密快照及其索引。不要将存储的离线副本当作明文 SQLite 数据库；2024 年预览版与正式发布版本的设计具有不同的访问属性。<sup>[[77]](#references)</sup>

对于**正在运行且已启用 Recall 的会话**，同一用户的 `AIXHost.exe` 渲染进程是另一种访问途径。TotalRecall Reloaded 概念验证会向该进程注入 DLL，并调用其 Recall COM 接口。要提取完整历史记录，用户仍需通过 Windows Hello 身份验证；这并非离线解密，也不是绕过 Hello。研究人员记录了该工具在 Windows 11 ARM64 上的情况，因此使用前请确认其与目标版本兼容。<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` 使用 `GetRecentCaptureThumbnail` 请求最新捕获内容的大尺寸呈现版本，无需 Hello。完成授权后，`--wait` 可提取屏幕截图、OCR 文本以及每次捕获的元数据，包括应用程序和窗口上下文。输出会写入带时间戳的 `extraction_*` 目录。这些是基于概念验证得出的、依赖具体版本的发现，并不保证 Recall 已启用，也不保证捕获了每个屏幕。<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11 记事本会话状态（未保存文本）

在启用了标签页/会话恢复功能的 Windows 11 版本中，打包版记事本会将每用户状态保存在 `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\` 下。`TabState\{GUID}.bin` 可能包含未保存标签页中的文本，或基于文件的标签页中尚未保存的编辑内容，即使这些文本并未出现在已保存的文件中。`WindowState` 用于标识打开的标签页顺序和当前活动标签页。这使状态文件成为访问后获取便笺、脚本以及意外粘贴的机密信息的有用来源；它与较早的[记事本内存转储提取](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text)并不相同。<sup>[[79]](#references)</sup>

在打开、关闭或编辑记事本之前，先复制整个 **整个** `TabState` 和 `WindowState` 目录：这些操作可能会刷新或删除未保存的编辑片段。<sup>[[79]](#references)</sup>随后在离线环境中解析副本，可使用 [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)；它会为标签页/窗口状态生成 CSV，并且在非精简构建版本中生成编辑片段的可视化结果，。<sup>[[80]](#references)</sup>同时检查恢复出的标签页内容和编辑片段：已删除的文本可能仍保留在后者中，即使当前标签页看起来无害。<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

在判断内容缺失之前，请检查记事本的**应用版本和设置**：会话状态存储可能已被禁用。<sup>[[79]](#references)</sup>对于采用 Markdown 格式的标签页，当前内容不会与之前逐次按键保存的未保存片段一同存储， 因此无法重放编辑过程。<sup>[[82]](#references)</sup>对记事本 11.2508.38.0 的研究还发现，已保存文件的标签页不再显示之前的 `file_content`、哈希值和最后写入时间字段；不要假设每个版本都会保留完整的已保存文件。<sup>[[81]](#references)</sup>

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

此外，`References` 和 `In-Reply-To` 标头可以包含用于将回复与某个会话关联起来的邮件 ID。<sup>[[76]](#references)</sup>

![即插即用清理 - 电子邮件：何时发送了这封电子邮件](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windows 邮件应用

此应用会将电子邮件内容保存为辅助文本或 HTML 文件，存放路径例如 `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`；具体的编号文件夹和文件布局可能因取证对象而异。<sup>[[75]](#references)</sup>

电子邮件的**元数据**和**联系人**可以在**ESE 数据库** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`中找到。<sup>[[75]](#references)</sup>

`store.vol` 使用可扩展存储引擎（ESE）格式。请使用副本，并使用 [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html) 等 ESE 解析器；如果工具要求文件扩展名为 `.edb`，只重命名副本， 并在依赖 `Message` 表之前，先核实表结构。<sup>[[19]](#references)[[75]](#references)</sup>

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

PST 文件可以包含邮件、联系人、日历数据以及其他 Outlook 项目。您可以使用 [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html) 检查副本。<sup>[[25]](#references)[[67]](#references)</sup>

![Windows 邮件应用 - Microsoft Outlook：您可以使用 Kernel PST Viewer 工具打开 PST 文件](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST 文件

**OST 文件**是 Exchange 或 Microsoft 365 帐户的本地缓存；缓存 Exchange 模式不适用于 POP 或 IMAP 帐户。离线期限可配置，默认通常为 12 个月；PST/OST 大小限制则是单独的可配置设置。要查看 OST 文件，可以使用 [**Kernel OST 查看器**](https://www.nucleustechnologies.com/ost-viewer.html)。<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>检索附件

丢失的附件可能可以从以下位置恢复：

- 旧版 Outlook/IE 配置：`%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- 较新版 Outlook/IE11 配置：`%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`。<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX 文件

**Thunderbird** 将配置文件数据存储在 `%APPDATA%\Thunderbird\Profiles` 下；邮件文件夹通常使用无扩展名的 mbox 文件，存放于各账户对应的 `Mail` 或 `ImapMail` 目录中。<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>图像缩略图

- **Windows XP**：缩略图预览通常存储在每个文件夹中的 `thumbs.db` 文件里。
- **网络文件夹**：启用相关缩略图行为时，UNC 文件夹仍可能创建 `thumbs.db` 文件；不要假设所有 Windows 版本或策略都会创建该文件。
- **Windows Vista 及更新版本**：系统缩略图缓存集中存储在 `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` 下，文件名类似 **thumbcache_xxx.db**。[**Thumbsviewer**](https://thumbsviewer.github.io) 可以解析旧版 `Thumbs.db`， 而 [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) 可以解析现代缩略图缓存数据库。<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Windows 注册表信息

存储系统和用户配置数据的 Windows 注册表包含在配置单元文件中，位置如下：

- `%WINDIR%\System32\Config`，用于存放支撑各个 `HKEY_LOCAL_MACHINE` 子项的计算机配置单元。
- `%USERPROFILE%\NTUSER.DAT`，用于存放用户的 `HKEY_CURRENT_USER` 配置单元。
- 某些较旧的 Windows 安装会在 `%WINDIR%\System32\Config\RegBack\` 中保存副本；除非启用了定期备份，否则 Windows 10 版本 1803 及更高版本不会自动填充此目录。<sup>[[34]](#references)[[35]](#references)</sup>
- 在现代 Windows 系统中，每个用户的 shell 和类注册数据通常也存储在 `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` 中。<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>工具

有些工具可用于分析注册表配置单元；使用输出前，请确认各工具支持的配置单元格式和版本：

- **注册表编辑器**：Windows 自带此工具。它是一个图形界面，可用于浏览当前会话的 Windows 注册表。
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md)：可加载注册表文件，并通过图形界面进行浏览。它还包含书签，可标示包含有用信息的键。
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0)：同样提供图形界面，可浏览已加载的注册表；还包含一些插件，可突出显示已加载注册表中的有用信息。
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html)：另一款图形界面应用程序，可从已加载的注册表配置单元中提取信息。<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>恢复已删除的元素

已删除的 hive 单元可能会保留，直到其空间被重新利用；但能否恢复取决于 hive 状态和解析器。应将恢复的已删除项视为需要验证的证据，而非有保证的记录。

### <span class="translation-source-anchor" id="last-write-time"></span>最后写入时间

注册表项带有最后写入时间戳；Windows 会为该项或其任意值项提供此时间戳，因此某个值不一定有自己的独立修改时间戳。<sup>[[69]](#references)</sup>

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

在提供此功能的 Windows 10 版本中，`NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`包含按应用划分的子项，其中含有最近使用时间和启动次数等字段；此取证工件已从后续版本中移除，因此请核实目标系统的版本。<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM（后台活动调节器）

在提供后台活动调节器的系统上，请检查 `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` 或较新的 `...\bam\State\UserSettings\{SID}` 路径。值以用户 SID 为键，可能包含被跟踪的可执行文件路径和类似 FILETIME 的执行数据；此取证工件因版本而异，应通过其他证据加以佐证。<sup>[[63]](#references)</sup>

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

现代任务的相关证据可能位于 `C:\Windows\System32\Tasks`，旧版任务的相关证据则可能位于 `C:\Windows\Tasks`（其中包含 `.job` 文件）；请根据操作系统检查相应格式的任务定义。<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>服务

服务控制管理器数据库位于 `SYSTEM\CurrentControlSet\Services`（对于离线 SYSTEM 配置单元，请检查相应的 control-set 键）；其中包含服务和驱动程序配置，例如可执行文件路径和启动类型。<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Windows 应用商店**

已安装的 Windows 应用商店应用可能记录在 `\ProgramData\Microsoft\Windows\AppRepository\` 下，其中包括数据库 **`StateRepository-Machine.srd`**。架构和路径因 Windows 版本而异。<sup>[[71]](#references)</sup>

数据库可能包含应用标识符、程序包编号和显示名称。标识符存在间隔本身并不能证明应用已卸载；应结合程序包和注册表状态进行佐证。

程序包注册信息也可能出现在 `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` 下。Microsoft 记录了一个特定版本中用于已移除预配应用的 `Deprovisioned` 子项；不要假定每个版本都存在 `Deleted` 子项。<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Windows 事件

根据事件提供程序的不同，Windows 事件可能包含：

- 发生了什么
- `TimeCreated` 时间戳；必须结合事件架构和主机时间背景进行解读
- 涉及的用户
- 涉及的主机（主机名、IP 地址）
- 访问的资产（文件、文件夹、打印机或服务）。<sup>[[49]](#references)</sup>

在 Windows Vista 之前，事件日志通常采用旧版二进制格式，存储在 `C:\Windows\System32\config` 下；Vista 及更高版本使用 Windows 事件日志格式，通常存储在 `C:\Windows\System32\winevt\Logs` 下，其中的 `.evtx` 文件包含以 XML 呈现的事件数据。<sup>[[46]](#references)[[47]](#references)</sup>

SYSTEM 注册表在 **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** 下存储通道配置，包括已配置的文件路径和保留设置。<sup>[[47]](#references)</sup>

可以使用 Windows 事件查看器（**`eventvwr.msc`**）或 [**Event Log Explorer**](https://eventlogxp.com) 等工具查看，也可以使用 [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md)。<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>了解 Windows 安全性事件记录

在 Vista 及更高版本中，Security 通道通常存储于 `C:\Windows\System32\winevt\Logs\Security.evtx`。其最大大小和保留策略均可配置；使用循环记录时，文件达到上限后，较早的记录可能会被覆盖。启用相关审核后，该通道可以记录身份验证、注销、特权、审核策略和对象访问事件。<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>用户身份验证的关键事件 ID：

- **事件 ID 4624**：帐户成功登录。<sup>[[50]](#references)</sup>
- **事件 ID 4625**：帐户登录失败。<sup>[[51]](#references)</sup>
- **事件 ID 4634**：登录会话已终止。<sup>[[52]](#references)</sup>
- **事件 ID 4647**：用户发起了注销。<sup>[[53]](#references)</sup>
- **事件 ID 4672**：新登录被分配了特殊特权；系统和管理员帐户通常会出现此情况，因此仅凭这一点并不能证明存在恶意活动。<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624、4625、4634 和 4647 中常见的登录类型：

- **交互式 (2)**：本地交互式登录。
- **网络 (3)**：访问共享资源。
- **批处理 (4)**：批处理进程登录。
- **服务 (5)**：服务登录。
- **解锁 (7)**：解锁工作站。
- **网络明文 (8)**：网络登录时，向身份验证包提供明文凭据。
- **新凭据 (9)**：使用提供的备用凭据建立登录，以用于出站连接。
- **远程交互式 (10)**：远程桌面或终端服务登录。
- **缓存交互式 (11)**：使用缓存的域凭据进行交互式登录。
- **缓存远程交互式 (12)**：缓存的远程交互式登录。
- **缓存解锁 (13)**：使用缓存凭据解锁。<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>事件 ID 4625 的状态代码和子状态代码：

- **0xC0000064**：不存在此用户。
- **0xC000006A**：用户名正确，但密码错误。
- **0xC0000234**：账户已锁定。
- **0xC0000072**：账户已禁用。
- **0xC000006F**：在允许的时间之外登录。
- **0xC0000070**：违反工作站限制。
- **0xC0000193**：账户已过期。
- **0xC0000071**：密码已过期。
- **0xC0000133**：客户端与服务器的时间差过大。
- **0xC0000224**：账户必须更改密码。
- **0xC0000225**：`STATUS_NOT_FOUND`；仅凭此代码无法判定系统故障或攻击。
- **0xC000015B**：未向此账户授予所请求的登录类型权限。<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>事件 ID 4616：

- **时间更改**：系统时间已更改。许多事件反映的是常规时间服务校正，因此在将其视为篡改之前，应结合行为主体和时间源进行分析。<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>事件 ID 12、13、1074、6005、6006、6008 和 6009：

- **电源与服务上下文**：事件 12 记录操作系统启动，事件 13 记录操作系统关机，事件 1074 记录计划内关机或重启，事件 6008 表示意外关机，事件 6009 则记录启动时的 Windows 版本。事件 6005 和 6006 分别表示事件日志服务已启动和已停止；它们本身并不能证明操作系统已启动或关闭。<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>事件 ID 1102：

- **日志删除**：事件 1102 记录安全审核日志已清除；应调查行为主体及前后相关事件，而不要仅凭此事件就断定其意图。<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USB 设备跟踪事件 ID：

- **20001 / 20003**：`UserPnp` 设备安装事件，可帮助确认首次使用或安装活动。
- **10000 / 10100**：`DriverFrameworks-UserMode` 事件，可能伴随设备活动出现。
- **事件 ID 112**：`DeviceSetupManager/Admin` 活动，可提供与设备插入相关的时间戳。
- 提供程序、通道和事件语义因 Windows 版本而异；在判定含义之前，请检查提供程序名称和事件负载。<sup>[[59]](#references)</sup>

有关登录类型及其关联凭据材料的实际示例，请参阅[Altered Security 的详细指南](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)。<sup>[[60]](#references)</sup>

事件详细信息（包括登录类型、状态、子状态、源地址和进程字段）可为事件 ID 4625 提供上下文；状态代码或重复的失败模式是调查线索，而非结论。<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>恢复 Windows 事件

由于事件日志通常采用循环记录方式，被日志记录器覆盖的记录可能无法恢复。与实时系统交互前，请保留取证映像或工作副本；只有确认工具版本支持目标`.evtx`数据后，才使用经过验证的解析器或数据雕刻工具，例如**Bulk_extractor**， 并且不要仅为尝试恢复事件而拔掉正在运行的系统。<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>通过 Windows 事件识别常见攻击

如需实用的事件 ID 参考，请参阅现有的[红队实战指南](https://redteamrecipe.com/event-codes/)链接，并根据上文的提供程序文档验证其中的示例。

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>暴力破解攻击

将重复出现的事件 ID 4625 登录失败与之后的 4624 登录成功、登录类型、状态、来源及账户上下文进行关联；此序列是需要调查的指标，并非攻击的证明。<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>时间更改

事件 ID 4616 记录系统时间更改，这可能会使时间线分析复杂化；请将其与时间服务及主机证据进行比较。<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB 设备跟踪

USB 事件 ID 因提供程序而异；请将 `UserPnp` 20001/20003、`DriverFrameworks-UserMode` 10000/10100 和 `DeviceSetupManager/Admin` 112 与 SetupAPI 及注册表痕迹关联起来。<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>系统电源事件

使用 12/13/1074/6008/6009 了解操作系统启动、关机、重启及意外断电情况；6005/6006 表示事件日志服务启动/停止。<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>日志删除

安全事件 ID 1102 记录安全审核日志已被清除，应与责任账户及进程进行关联。<sup>[[62]](#references)</sup>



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
- [46] [事件日志文件格式](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Eventlog 注册表项](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [TimeCreated 事件属性](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [事件 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [事件 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [事件 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [事件 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [事件 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF：NTSTATUS 值](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [事件 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [使用系统事件日志排查意外重启](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [排查正在进行的关机](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Windows 10 USB 存储设备取证](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [精彩的 Windows 登录类型](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [事件日志浏览器](https://eventlogxp.com)
- [62] [事件 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [后台活动调节器](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [注册表 - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [Outlook 桌面版中的快速打印无法再打印 PDF 附件](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Windows 注册表文件](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Kernel PST 查看器](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Kernel OST 查看器](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [防止已删除的应用在更新期间重新出现](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT：FTK 和注册表查看器测试结果](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [已安装服务数据库](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [任务](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [计划任务失败，错误提示“任务计划程序服务不可用”](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [浏览 Windows 邮件数据库](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322：Internet 消息格式](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [管理 Windows 客户端的 Recall](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall 重装版](https://github.com/xaitax/TotalRecall)
- [79] [那个 Windows 记事本窗口真的空空如也吗？](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [Notepad 状态库和 WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [探索 Windows 取证痕迹：Notepad 文件](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Windows Notepad Markdown 支持](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
