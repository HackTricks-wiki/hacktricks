# <span class="translation-source-anchor" id="mythic"></span>神话

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>什么是 Mythic？

Mythic 是一个开源、模块化、协作式的命令与控制（C2）框架，专为红队行动设计。它允许操作人员管理并在不同操作系统（包括 Windows、Linux 和 macOS）上部署代理（载荷）。Mythic 提供浏览器界面，支持多操作员任务分配、文件处理、SOCKS/rpfwd 管理以及载荷生成。

与单体式框架不同，Mythic 仓库本身**不**附带载荷类型或 C2 配置文件。代理、封装器和 C2 配置文件通常作为外部组件安装，可以独立于 Mythic 核心进行更新。

### <span class="translation-source-anchor" id="installation"></span>安装

要安装 Mythic，请按照官方 **[Mythic 仓库](https://github.com/its-a-feature/Mythic)** 中的说明操作。常见的引导安装方式是在 Mythic 目录中运行：

```bash
sudo make
sudo ./mythic-cli start
```

如果 Mythic 已在运行，通常可以通过 `./mythic-cli install github ...` 添加新的代理或配置文件，然后重启 Mythic，或者直接启动新组件。

### <span class="translation-source-anchor" id="agents"></span>代理

Mythic 支持多个代理，它们是**在已攻陷系统上执行任务的载荷**。每个代理都可以根据特定需求进行定制，并可在不同操作系统上运行。

默认情况下，Mythic 不会安装任何代理。开源社区代理托管在 [**https://github.com/MythicAgents**](https://github.com/MythicAgents)， 而 [**社区功能矩阵**](https://mythicmeta.github.io/overview/agent_matrix.html) 有助于快速查看支持的操作系统、载荷格式、封装器和 C2 配置文件。<sup>[[1]](#references)</sup>

要从该组织安装代理，可以运行：

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

从非 root 环境安装时，`sudo -E` 这种形式很有用。即使 Mythic 已在运行，也可以使用前面的命令添加新代理。

### <span class="translation-source-anchor" id="c2-profiles"></span>C2 配置文件

Mythic 中的 C2 配置文件定义了**代理与 Mythic 服务器的通信方式**。它们指定通信协议、加密方法和其他设置。你可以通过 Mythic Web 界面创建和管理 C2 配置文件。

默认情况下，Mythic 安装后不包含任何配置文件，不过可以从仓库 [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) 下载一些配置文件，运行：

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

当前值得操作人员留意的配置文件：

- [`http`](https://github.com/MythicC2Profiles/http)：基本的异步 GET/POST 流量。
- [`httpx`](https://github.com/MythicC2Profiles/httpx)：更灵活的 HTTP 流量，支持多个回连域名、故障转移/轮询切换、自定义标头/查询参数，以及可放入 Cookie、标头、查询参数或请求正文的消息转换（`base64`、`base64url`、`xor`、`netbios`、`prepend`、`append`）。这些转换可放入 Cookie、标头、查询参数或请求正文。
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp)：由 JSON/TOML 驱动的 HTTP 消息定制方式，适用于静态的 `http` 配置文件过于容易被识别的情况。

### <span class="translation-source-anchor" id="current-platform-notes"></span>当前平台说明

- 许多公开的代理和配置文件现在都通过预构建的远程容器镜像安装。
  如果你分叉了某个组件或在本地打了补丁，而 Mythic 仍沿用旧的
  行为，请检查生成的 `.env` 条目中是否有 `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` 和 `*_USE_VOLUME`；启用
  `*_USE_BUILD_CONTEXT="true"` 通常就能让 Mythic 根据你的本地 Docker 构建上下文重新构建，而不是悄悄复用远程镜像。
- 浏览器脚本是 Mythic 为操作人员提供的最实用的质量优化功能之一
  ：它们可以将原始命令输出转换为表格、截图
  查看器、下载链接、搜索链接，以及可直接在界面中发起后续
  任务的按钮。当前版本的 Mythic 允许每位操作人员保留
  自己的脚本，并可全局或按任务启用或停用；当代理返回结构化 JSON 而非纯文本时，效果
  最佳。对于重复执行 `ls`、`ps`、分诊和文件浏览器工作流的场景，这尤其
  有用。<sup>[[4]](#references)[[6]](#references)</sup>
- 较新的 Mythic 版本还支持交互式任务和 Push C2 模式
  ，可减少在 PTY/SOCKS/rpfwd 密集型
  操作中对 `sleep 0` 轮询的需求。如果代理/配置文件支持此功能，相比不断向服务器发送检查请求、只为维持交互
  通道可用，这通常开销更低。
  <sup>[[3]](#references)</sup>
- 当前 3.4 时代的 Mythic 构建器比旧文档
  所说的更加了解上下文：现在可以根据所选操作系统
  或其他构建选项对构建参数进行分组或隐藏；载荷类型可以声明是否支持
  在一次构建中使用多个 C2 配置文件，或使用同一 C2 的多个实例；
  C2 参数差异设置则允许代理隐藏其实际并未
  实现的字段。当你在 `http`、`httpx`、`smb`、
  `tcp` 和 `websocket` 之间切换时，这一点很重要，因为安全/有效的构建选项不再是
  一成不变的静态表单。<sup>[[5]](#references)</sup>
- 如果你正在构建自定义代理/配置文件组合，并且不希望在网络传输中使用 Mythic 的
  JSON 消息格式或默认加密，请使用
  `translation_container`：Mythic 会剥离 UUID，并将加密数据块和
  密钥材料通过 gRPC 交给转换器，并期待其返回代理原生字节数据。
   这是支持二进制协议、自定义封装，或代理端加密的简洁方式，无需重写整个服务器。
- 请记住，关联/P2P 回调不只是传递任务。Mythic 的
  `get_tasking` 流程还可以传递响应，以及 `delegates`、`socks`、
  `rpfwd` 和 `interactive` 数据。实际上，一个出口回调可以在同一轮轮询中服务内部回调和枢轴通道；如果子
  代理会自行定期检查，设置 `get_delegate_tasks=false` 可避免
  父代理误取内部回调队列中的任务。

### <span class="translation-source-anchor" id="wrapper-payloads"></span>封装载荷

封装载荷让你在保持代理逻辑不变的同时，更改交付或持久化时所采用的磁盘表示形式。

- `service_wrapper`：将另一个载荷转换为 Windows 服务可执行文件，适用于执行路径要求提供有效服务二进制文件的情况。
- `scarecrow_wrapper`：使用 ScareCrow 加载器封装兼容的 shellcode，生成由加载器支持的输出，例如 EXE/DLL/CPL。

## [Apollo Agent](https://github.com/MythicAgents/Apollo)

Apollo 是一个使用 4.0 .NET Framework 编写的 Windows 代理，采用 C# 开发，旨在用于 SpecterOps 的培训项目。<sup>[[2]](#references)</sup>

安装命令：

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>当前构建/配置文件说明

- Apollo 目前可以生成 `WinExe`、`Shellcode`、`Service` 和 `Source` 载荷。
- 常用的 Apollo 配置文件包括 `http`、`httpx`、`smb`、`tcp` 和 `websocket`。
- 当你需要域名轮换、代理支持、自定义消息位置和消息转换，而非较旧的静态 `http` 配置文件时，`httpx` 通常是更灵活的选择。
- Apollo 是功能较为全面的社区代理之一，目前提供 Mythic 端集成，例如浏览器脚本、文件/进程浏览视图、屏幕截图、键盘记录、SOCKS、rpfwd、Push C2 和 P2P 路由。
- Apollo 支持 `service_wrapper` 和 `scarecrow_wrapper` 等包装器载荷。
- Apollo 支持动态加载命令，因此你可以让初始载荷保持精简，之后再加载额外命令或 Forge 模块，而不必在首次构建时就编译所有后渗透功能。
- 生成 shellcode 输出时，Apollo 当前的构建器还提供 Donut 格式选项（`Binary`、`Base64`、`C`、`Ruby`、`Python`、`Powershell`、`C#`、`Hex`）以及 Donut 绕过行为选项（`None`、`Abort on fail`、`Continue on fail`）。如果最终目标是用 `service_wrapper`、`scarecrow_wrapper` 或自定义加载器重新包装 shellcode，这会很有用。
- `register_file` 和 `register_assembly` 是 `execute_assembly`、`execute_pe`、`inline_assembly`、`execute_coff`、`powershell_import` 和 `powerpick` 的暂存原语。在当前 Apollo 构建版本中，这些暂存制品会以受 DPAPI 保护的 AES256 数据块形式缓存在客户端。
- `ls` 和 `ps` 的结果与 Mythic 的浏览器脚本以及文件/进程浏览器集成得尤为出色，因此在协同操作中能显著加快操作员的研判速度。
- Apollo 的分叉并运行任务会从
  `spawnto_x86` / `spawnto_x64`继承其牺牲进程设置，从 `ppid`继承父进程选择，
  然后使用当前选定的注入原语。在实际操作中，这意味着
  针对某个命令进行的 OPSEC 调整，往往会同时影响 `execute_assembly`、
  `powerpick`、`mimikatz`、`pth`、`dcsync`、`execute_pe` 和 `spawn`。
- 目前 Apollo 文档列出的注入后端包括 `CreateRemoteThread`、
  `QueueUserAPC`（early-bird 风格）以及通过系统调用实现的 `NtCreateThreadEx`。在进行可能引起注意的后渗透操作前，使用
  `get_injection_techniques`；如果需要切换掉与目标或要运行的命令
  不兼容的原语，则使用 `set_injection_technique`。
- `blockdlls` 只会影响为后渗透
  任务创建的牺牲进程。将它与比默认的
  裸 `rundll32.exe` 更不容易引起怀疑的 `spawnto_x64` 目标搭配使用，是在运行以程序集/PowerShell 为主的任务前，最容易进行的 Apollo 端调整之一。

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>具备检测规避意识的 .NET 代理构建流水线

对具备检测规避意识的 Apollo 分支，应将其视为一个**完整的构建系统问题**，而不是最后再运行一次 `obfuscate.exe`。本案例研究补充了通用的 [AV 规避方法](av-bypass.md)和 [.NET 检查工具](../reversing/reversing-tools-basic-methods/README.md)：对通信标识符、IL 元数据、依赖项打包方式的更改， 反射以及动态编译的任务，共同构成一个兼容性边界。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>面向 YARA 的协议变更

更改代码前，先审查公开的文件/内存规则。例如，Elastic 的 `Multi_Trojan_Mythic_4beb7e17` 规则会在任意**7 个（共 11 个）** Mythic JSON/操作字符串出现时匹配，其中包括 `task_id`、`post_response`、`c2_profile`、`get_tasking` 和 `get_delegate_tasks`。重命名足够多的字段可以绕过这一阈值，但这些是协议值，而非装饰性符号：代理端和对应的服务器/配置文件实现必须同步更改。<sup>[[7]](#references)[[8]](#references)</sup>

这只能移除一组静态特征。签到频率、消息结构、任务/响应流程以及运行时字符串重建，仍可能成为行为或内存指标；因此， 应同时验证构建产物和实际执行过的回连，而不要把字符串扫描结果干净当作成功。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>在应用全局转换前先合并

使用 Costura 等工具嵌入资源，会将随附程序集作为压缩资源保留。因此，只处理外层模块的混淆器会漏掉这些程序集中的类型名称和元数据；而分别混淆每个 DLL，则可能为跨程序集契约分配不兼容的名称。先在 IL 层合并构建输出（例如使用 [ILRepack](https://github.com/gluck/il-repack)），然后对生成的模块应用同一份重命名映射。<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

自定义处理流程可使用 [dnlib](https://github.com/0xd4d/dnlib) 执行托管 IL/元数据转换，并使用 [AsmResolver](https://github.com/Washi1337/AsmResolver) 在写入后修补 PE/资源。在案例研究中，符合条件的 `ldstr` 指令被转换为整数令牌/解密器调用，并由新生成的 16 字节滚动异或密钥提供支持；符号和命名空间则被映射为看似合理的企业风格名称，而非简短的连续编号。其他处理步骤移除了选定的编译器/调试器特性，清理了合并/嵌入相关引用，重命名了资源，并修补了版本信息。每次独立构建都应重新生成名称、死代码和加密材料：更改密文虽能消除稳定字节，但稳定的解密器或可识别的转换模式本身就是一种特征。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>让动态任务与载荷保持同步

Apollo 可以在服务器端编译任务源代码，发送 DLL 字节，并通过 `Assembly.Load()` 加载。基础代理的公共类型一旦被重命名，之后针对原始 API 编译的任务便无法解析。应将导出的重命名映射视为特定载荷的 ABI 产物：<sup>[[8]](#references)</sup>

1. 将映射和类型上下文绑定到确切的载荷/构建标识。
2. 每次构建任务时，获取该映射并重写临时源代码树。
3. 仅重写已解析的命名空间、类型、嵌套/泛型类型、字段和属性引用，然后针对混淆后的合并程序集进行编译。
4. 在交付任务前拒绝缺失或不匹配的映射，并在编译后运行初始化测试。

盲目地全局替换并不安全，因为标识符也可能出现在字符串、本地声明、成员访问、框架类型或无关命名空间中。如果继续使用文本/正则表达式重写器，就必须明确保护这些上下文，并在映射架构或重命名步骤发生变化时进行回归测试。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>让反射契约不依赖命名空间

使用 `t.FullName.StartsWith("Tasks.")` 的发现代码将命名空间作为关键条件，在命名空间重新映射后会失效。应改为依据稳定的类型关系进行发现；如果分派仍使用 `t.Name`，则保留命令类名称：<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

明确维护允许列表，其中列出不得重命名的反射可见名称、序列化器字段、入口点和跨程序集 API。最后，使用 ILSpy/dnSpy 反编译结果，扫描文件和内存中的表示，并在 EDR 实验环境中运行每条命令/加载器路径；即使构建成功启动，其中仍可能包含因重命名而失效的任务，或只有在执行后才会被检测到的行为。<sup>[[8]](#references)</sup>

该代理拥有大量命令，功能上与 Cobalt Strike 的 Beacon 非常相似，同时还增加了一些功能。它支持：

### <span class="translation-source-anchor" id="common-actions"></span>常见操作

- `cat`：输出文件内容
- `cd`：更改当前工作目录
- `cp`：将文件从一个位置复制到另一个位置
- `ls`：列出当前目录或指定路径中的文件和目录
- `ifconfig`：获取网络适配器和接口信息
- `netstat`：获取 TCP 和 UDP 连接信息
- `pwd`：显示当前工作目录
- `ps`：列出目标系统上正在运行的进程（包含附加信息）
- `jobs`：列出与长时间运行任务相关的所有运行中作业
- `download`：将文件从目标系统下载到本地计算机
- `upload`：将文件从本地计算机上传到目标系统
- `reg_query`：查询目标系统上的注册表项和值
- `reg_write_value`：向指定的注册表项写入新值
- `sleep`：更改代理的休眠间隔，该间隔决定其向 Mythic 服务器报告的频率
- 还有许多其他命令，使用 `help` 查看可用命令的完整列表。

### <span class="translation-source-anchor" id="privilege-escalation"></span>权限提升

- `getprivs`：在当前线程令牌上启用尽可能多的权限
- `getsystem`：打开 winlogon 的句柄并复制其令牌，从而将权限有效提升至 SYSTEM 级别
- `make_token`：创建新的登录会话并将其应用于代理，以便模拟其他用户
- `steal_token`：从其他进程窃取主令牌，使代理能够模拟该进程的用户
- `pth`：哈希传递攻击，使代理能够使用用户的 NTLM 哈希进行身份验证，而无需明文密码
- `mimikatz`：运行 Mimikatz 命令，从内存或 SAM 数据库中提取凭据、哈希及其他敏感信息
- `rev2self`：将代理的令牌还原为其主令牌，从而有效地将权限降回原始级别
- `ppid`：通过指定新的父进程 ID，更改后渗透作业的父进程，以便更好地控制作业的执行上下文
- `printspoofer`：执行 PrintSpoofer 命令，绕过打印后台处理程序的安全措施，从而提升权限或执行代码
- `dcsync`：将用户的 Kerberos 密钥同步到本地计算机，以便离线破解密码或实施进一步攻击
- `ticket_cache_add`：将 Kerberos 票据添加到当前登录会话或指定会话，以便重复使用票据或进行模拟

### <span class="translation-source-anchor" id="process-execution"></span>进程执行

- `assembly_inject`：允许将 .NET 程序集加载器注入远程进程
- `blockdlls`：阻止未由 Microsoft 签名的 DLL 加载到后渗透任务中
- `execute_assembly`：在代理的上下文中执行 .NET 程序集
- `execute_coff`：在内存中执行 COFF 文件，从而实现在内存中执行已编译代码
- `execute_pe`：执行非托管可执行文件 (PE)
- `keylog_inject`：将键盘记录器注入另一个进程，并将按键记录流式传输到 Mythic 的键盘记录视图
- `screenshot` / `screenshot_inject`：直接截取当前桌面，或
  通过将截图程序集注入目标进程/会话来捕获画面
- `get_injection_techniques`：显示可用的注入技术和当前选用的技术
- `inline_assembly`：在一次性 AppDomain 中执行 .NET 程序集，从而临时执行代码而不影响代理的主进程
- `register_assembly`：注册 .NET 程序集，以供后续执行
- `register_file`：将文件注册到代理缓存中，以供后续 `execute_*` 或 PowerShell 任务使用
- `run`：在目标系统上执行二进制文件，使用系统的 PATH 查找可执行文件
- `set_injection_technique`：更改后渗透任务使用的注入原语
- `shinject`：将 shellcode 注入远程进程，以便在内存中执行任意代码
- `inject`：将代理 shellcode 注入远程进程，以便在内存中执行代理代码
- `spawn`：在指定的可执行文件中启动新的代理会话，以便在新进程中执行 shellcode
- `spawnto_x64` 和 `spawnto_x86`：将后渗透任务使用的默认二进制文件更改为指定路径，而不是使用不带参数、容易引起注意的 `rundll32.exe`。

### <span class="translation-source-anchor" id="mythic-forge"></span>神话锻造坊

这使你可以从 Mythic Forge **加载 COFF/BOF** 文件。Mythic Forge 是一个预编译载荷和工具的存储库，这些载荷和工具可在目标系统上执行。借助可加载的所有命令，可以在当前代理进程中以 BOF 的形式执行常见操作（通常比启动独立进程具有更好的 OPSEC）。

开始安装它们：

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

然后，使用 `forge_collections` 显示 Mythic Forge 中的 COFF/BOF 模块，以便选择并将其加载到代理的内存中执行。默认情况下，Apollo 中会添加以下 2 个集合：

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

加载模块后，它会作为另一条命令出现在列表中，例如 `forge_bof_sa-whoami` 或 `forge_bof_sa-netuser`。

对于 BOF，请记住，Forge**不会**只是将一个扁平的参数字符串
 传递给 Apollo。它会将 BOF 参数映射为 Mythic 的类型化数组格式，然后
 将其转发到 Apollo 的 `execute_coff` 流程中。如果通过 Forge 加载的 BOF 行为
 异常，请检查预期的 BOF 参数类型/入口点，而不要只看
 你输入的命令行。另请注意，相较于 2.3.1 时代的早期版本，Apollo 较新的 BOF 加载器更改了
 参数处理方式，因此，过时的 BOF 或
 旧集合可能仅仅因为封送处理的预期发生变化而无法运行。

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>PowerShell 与脚本执行

- `powershell_import`：将新的 PowerShell 脚本 (.ps1) 导入代理缓存，以供后续执行
- `powershell`：在代理上下文中执行 PowerShell 命令，以便进行高级脚本编写和自动化
- `powerpick`：将 PowerShell 加载器程序集注入一个牺牲进程，并执行 PowerShell 命令（不会记录 PowerShell 日志）。
- `psinject`：在指定进程中执行 PowerShell，以便在另一个进程的上下文中定向执行脚本
- `shell`：在代理上下文中执行 shell 命令，类似于在 cmd.exe 中运行命令

### <span class="translation-source-anchor" id="lateral-movement"></span>横向移动

- `jump_psexec`：使用 PsExec 技术横向移动到新主机：先复制 Apollo 代理可执行文件 (apollo.exe)，再执行该文件。
- `jump_wmi`：使用 WMI 技术横向移动到新主机：先复制 Apollo 代理可执行文件 (apollo.exe)，再执行该文件。
- `link` 和 `unlink`：创建和拆除回连之间的 P2P 链路（例如通过 SMB/TCP）。
- `wmiexecute`：使用 WMI 在本地或指定的远程系统上执行命令，并可选择使用凭据进行模拟。
- `net_dclist`：获取指定域的域控制器列表，可用于识别横向移动的潜在目标。
- `net_localgroup`：列出指定计算机上的本地组；如果未指定计算机，则默认为 localhost。
- `net_localgroup_member`：获取本地或远程计算机上指定组的本地组成员信息，以便枚举特定组中的用户。
- `net_shares`：列出指定计算机上的远程共享及其可访问性，可用于识别横向移动的潜在目标。
- `socks`：在目标网络上启用兼容 SOCKS 5 的代理，以便通过已攻陷的主机隧道传输流量。兼容 proxychains 等工具。
- `rpfwd`：在目标主机的指定端口上开始侦听，并通过 Mythic 将流量转发到远程 IP 和端口，从而远程访问目标网络上的服务。
- `listpipes`：列出本地系统上的所有命名管道；通过与 IPC 机制交互，这些管道可用于横向移动或权限提升。

有关 `jump_wmi` 或 `wmiexecute` 底层使用的 WMI 执行原语，请参阅 [WmiExec](lateral-movement/wmiexec.md)。有关更广泛的横向移动模式，请参阅 [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md)。

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>杂项命令
- `help`：显示特定命令的详细信息，或显示代理中所有可用命令的一般信息。
- `clear`：将任务标记为“已清除”，使代理无法获取这些任务。可以指定 `all` 清除所有任务，或指定 `task Num` 清除特定任务。  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Poseidon 代理](https://github.com/MythicAgents/poseidon)

Poseidon 是一个用 Go 编写的代理，可编译为 **Linux 和 macOS** 可执行文件。

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>当前构建/配置文件说明

- 当前的 Poseidon 构建版本面向 Linux 和 macOS，支持 `x86_64` 与 `arm64` 架构。
- 支持的输出格式包括原生可执行文件，以及 `dylib` 和 `so` 等共享库形式的输出。
- Poseidon 支持 `http`、`websocket`、`tcp` 和 `dynamichttp`；当前构建器还提供多出口设置，例如 `egress_order` 和故障转移阈值。
- Poseidon 当前的功能元数据还列出了浏览器脚本、文件/进程浏览器集成、交互式任务控制、键盘记录、屏幕截图、Push C2、SOCKS、rpfwd 和 P2P，因此它可以作为真正的 Linux/macOS 横向移动节点，而不仅仅是一个简单的远程 shell。
- 需要更顺畅的网络行为或更强的 Go 二进制混淆时，值得留意 `proxy_bypass` 和 `garble` 等构建时选项。
- `pty` 是 Linux/macOS
  操作中较新的实用功能命令之一，它可以打开交互式 PTY，并可在 Mythic 端
  开放一个端口，以便进行更完整的终端交互，而无需采用较旧的 `sleep 0`
  + SOCKS 变通方案。
- 对于侧重 macOS 的
  行动技术，Poseidon 当前的文档尤其值得关注：`jxa` 可在内存中执行 JavaScript for Automation，
  `screencapture` 可截取已登录用户的桌面，`clipboard_monitor` 会持续传输
  剪贴板更改；`execute_library` 会加载本地 dylib 并调用其中的
  函数；`libinject` 则强制远程进程加载磁盘上的
  dylib。
- 对于长时间运行的任务，请记住，Poseidon 会在协作式而非可强制终止的 goroutine/线程中执行后渗透操作。
   文档还明确指出，目前没有内置的代理
  混淆功能，因此，相比高度混淆的商业植入程序，构建/配置文件层面的行动技术更为重要。
  
  

有关 Mythic 支持的行动、滥用 JAMF 或将 MDM 用作 C2 的构想等 macOS 专属行动技术，请参阅 [macOS 红队行动](../macos-hardening/macos-red-teaming/README.md)。

在 Linux 或 macOS 上使用时，它有一些有趣的命令：

### <span class="translation-source-anchor" id="common-actions-1"></span>常见操作

- `cat`：输出文件内容
- `cd`：更改当前工作目录
- `chmod`：更改文件权限
- `config`：查看当前配置和主机信息
- `cp`：将文件从一个位置复制到另一个位置
- `curl`：执行单个 Web 请求，可选设置请求头和方法
- `upload`：将文件上传到目标主机
- `download`：将文件从目标系统下载到本地计算机
- 还有更多

### <span class="translation-source-anchor" id="search-sensitive-information"></span>搜索敏感信息

- `triagedirectory`：在主机的目录中查找有价值的文件，例如敏感文件或凭据。
- `getenv`：获取当前所有环境变量。

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>macOS 专用技术

- `jxa`：通过 `OSAScript` 在内存中执行 JavaScript for Automation，适用于 macOS 原生后渗透操作，且无需另外写入脚本文件。
- `clipboard_monitor`：轮询粘贴板并将更改报告回 Mythic，适用于依赖复制粘贴的凭据/令牌窃取工作流。
- `screencapture`：捕获用户在 macOS 上的桌面画面。
- `execute_library`：从磁盘加载 dylib 并调用指定的导出函数。
- `libinject`：注入 shellcode 存根，强制另一个 macOS 进程从磁盘加载 dylib。
- `persist_launchd`：直接从代理创建 LaunchAgent / LaunchDaemon 持久化机制。

### <span class="translation-source-anchor" id="move-laterally"></span>横向移动

- `ssh`：使用指定凭据通过 SSH 连接主机并打开 PTY，而不启动 ssh。
- `sshauth`：使用指定凭据通过 SSH 连接指定主机。也可通过 SSH 在远程主机上执行特定命令，或用于通过 SCP 传输文件。
- `link_tcp`：通过 TCP 连接到另一个代理，以便代理之间直接通信。
- `link_webshell`：使用 webshell P2P 配置连接到一个代理，从而远程访问其 Web 界面。
- `rpfwd`：启动或停止反向端口转发，以便远程访问目标网络上的服务。
- `socks`：在目标网络上启动或停止 SOCKS5 代理，以便通过已失陷主机隧道转发流量。兼容 proxychains 等工具。
- `portscan`：扫描主机上的开放端口，用于识别可能的横向移动目标或进一步攻击目标。

### <span class="translation-source-anchor" id="process-execution-1"></span>进程执行

- `shell`：通过 /bin/sh 执行单条 shell 命令，从而直接在目标系统上执行命令。
- `run`：从磁盘运行命令并传入参数，从而在目标系统上执行二进制文件或脚本。
- `pty`：打开交互式 PTY，从而直接与目标系统上的 shell 交互。

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage：通过 Mythic 进行监督式任务执行

[Sage](https://github.com/MythicAgents/sage) 是 Mythic 聊天容器，而非植入程序或初始访问工具。它需要 Mythic v4.0.15 或更高版本，以及模型提供商凭据或兼容 OpenAI 的端点。目标操作还需要一个在线的载荷回连。从 Mythic 目录安装 Sage，使用 `Sage` 模型创建聊天频道，并配置其模型和凭据。先使用只读的 `conversation` 模式；准备好批准任务后，再切换到 `supervised` 模式。<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

对于经授权、以目标为导向的 AD 操作，请按以下工作流执行：<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. 确认预期的回连处于在线状态。如果 Sage 需要查询[攻击路径](active-directory-methodology/bloodhound.md)，请连接 BloodHound；监督式聊天无需连接它也能运行。`collect-graph` 功能通过回连收集目录数据并将其导入 BloodHound，但自动收集需要受支持的载荷配置文件。文档列出的配置文件为 Apollo 和 Merlin；只有 Apollo 经过在线验证。
2. 将频道设为 `supervised`，并使用 `/goal <scoped objective>` 在多个请求间保留目标。对于直接任务，请在 Mythic 审批卡片上检查回连、命令和参数。功能卡片可能会批准多个底层 Mythic 任务，因此接受前请检查其范围。拒绝会跳过该操作；回复则会为新的提案提供指引。
3. 每完成一次跳转后检查 `/state`。只有在验证器能够将某项功能与 Mythic 任务输出、文件、凭据或回连记录，或载荷收集的 BloodHound 数据关联起来时，Sage 才会将其记录为已达成。待处理的条目不能满足后续功能的前置条件。如果已批准的任务在等待期限内仍未收到已确认的输出，请先检查其 Mythic 任务 ID，再批准重试；结果仍属未知。

Sage 会从 Mythic 发现已安装的代理及其命令架构，因此直接任务不需要固定的载荷。它会根据回连已加载的命令及参数架构检查拟议命令。自动化功能仍依赖特定载荷的适配器；发现某个命令并不代表每项功能都能与该代理配合使用。<sup>[[9]](#references)[[10]](#references)</sup> 架构或已注册文件绑定发生变化时，直接任务将停止，等待重新审批。通道令牌还需要匹配的 Mythic 作用域（例如，执行任务需要 `task.write`），否则该受保护工具会被禁用。<sup>[[9]](#references)[[11]](#references)</sup>

Sage 的能力层会根据观察到的 Mythic 和 BloodHound 状态选择操作，并且仅在验证后记录效果。其 `gpo-controlled-system-exec`、`adcs-esc-certificate-enroll` 和 `dcsync-account` 能力仍要求具备相关访问权限；它们不能取代底层的 [GPO 滥用](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo)、[AD CS](active-directory-methodology/ad-certificates.md) 或 [DCSync](active-directory-methodology/dcsync.md) 前提条件。<sup>[[9]](#references)[[11]](#references)</sup>

对于由工具支持的操作，请将已批准的二进制文件放入 Sage 的 `Payload_Type/sage/tools/` 暂存目录。`/tools staged` 会列出可用文件。在监督模式下，Sage 可以使用 `file.write` 将缺失文件暂存到 Mythic 的行动文件存储区，无需单独的审批卡；这不会将文件上传到回连端，也不会在目标上执行文件。后续的回连任务仍需审批。<sup>[[9]](#references)[[11]](#references)</sup>

`auto` 模式会取消逐项操作审批，且仅在 GOAD 实验环境中进行过测试。在 `supervised` 模式下，通道目标**不会**取消审批。<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Mythic 社区代理功能矩阵](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Apollo 自述文件](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2 亮点：交互式任务、推送式 C2 和动态文件浏览器](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [浏览器脚本 - Mythic 文档](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mythic 3.3->3.4 更新](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [利用 Mythic 的隐藏功能改进红队行动：浏览器脚本](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts：Multi_Trojan_Mythic YARA 规则](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [从分叉到框架：修改 Apollo 让我们对代理入侵有何认识](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage 自述文件](https://github.com/MythicAgents/sage)
- [10] [Sage：融入 Mythic 的假设失陷行动 AI](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Sage 工具和能力参考](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
