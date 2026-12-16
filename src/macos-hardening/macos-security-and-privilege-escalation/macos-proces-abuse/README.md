# <span class="translation-source-anchor" id="macos-process-abuse"></span>macOS 进程滥用

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>进程基础信息

进程是正在运行的可执行文件的一个实例。不过，进程本身不运行代码，运行代码的是线程。因此，**进程只是运行线程的容器**，为线程提供内存、描述符、端口、权限……

传统上，进程会通过调用 **`fork`** 在其他进程（PID 1 除外）中启动。该调用会创建当前进程的精确副本，然后**子进程**通常会调用 **`execve`** 加载新的可执行文件并运行它。之后引入了 **`vfork`**，以便在不复制内存的情况下加快这一过程。\
之后引入了 **`posix_spawn`**，将 **`vfork`** 和 **`execve`** 合并为一次调用，并支持以下标志：

- `POSIX_SPAWN_RESETIDS`：将有效 ID 重置为真实 ID
- `POSIX_SPAWN_SETPGROUP`：设置进程组归属
- `POSUX_SPAWN_SETSIGDEF`：设置默认信号行为
- `POSIX_SPAWN_SETSIGMASK`：设置信号掩码
- `POSIX_SPAWN_SETEXEC`：在同一进程中执行（类似于带有更多选项的 `execve`）
- `POSIX_SPAWN_START_SUSPENDED`：以挂起状态启动
- `_POSIX_SPAWN_DISABLE_ASLR`：启动时禁用 ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` 使用 libmalloc 的 Nano 分配器
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` 允许数据段具有 `rwx` 权限
- `POSIX_SPAWN_CLOEXEC_DEFAULT`：默认在 exec(2) 时关闭所有文件描述符
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` 随机化 ASLR 偏移量的高位

此外，`posix_spawn` 还接受用于控制生成进程各方面的 **`posix_spawnattr`** 设置，以及用于修改文件描述符的 **`posix_spawn_file_actions`** 条目。

进程终止时，会通过 `SIGCHLD` 信号将**返回码发送给父进程**（如果父进程已终止，则新父进程为 PID 1）。父进程需要调用 `wait4()` 或 `waitid()` 获取这个值。在此之前，子进程会处于僵尸状态：它仍会出现在进程列表中，但不会占用资源。

### <span class="translation-source-anchor" id="pids"></span>PID

PID（进程标识符）用于唯一标识一个进程。在 XNU 中，**PID** 为 **64 位**，单调递增且**永不回绕**（以避免滥用）。

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>进程组、会话与联合体

**进程**可以归入**组**，以便更轻松地管理。例如，shell 脚本中的命令会处于同一个进程组，因此可以使用 kill 等方式**同时向它们发送信号**。\
也可以将进程**分组到会话中**。进程启动一个会话（`setsid(2)`）时，其子进程会置于该会话中，除非它们自行启动会话。

Coalition 是 Darwin 中另一种对进程分组的方式。进程加入一个 coalition 后，即可访问资源池、共享账本或面临 Jetsam 处理。Coalition 有不同角色：Leader、XPC service、Extension。

### <span class="translation-source-anchor" id="credentials--personae"></span>凭据与身份

每个进程都持有**凭据**，用以在系统中**标识其权限**。每个进程都有一个主 `uid` 和一个主 `gid`（不过可能属于多个组）。\
如果二进制文件设置了 `setuid/setgid` 位，也可以更改用户 ID 和组 ID。\
有多个函数可用于**设置新的 uid/gid**。

系统调用 **`persona`** 提供一组**备用** **凭据**。采用某个 persona 时，会**一次性**取得其 uid、gid 和组成员身份。在[**源代码**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h)中可以找到这个结构体：

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>线程基础信息

1. **POSIX 线程（pthreads）：** macOS 支持 POSIX 线程（`pthreads`），这是 C/C++ 标准线程 API 的一部分。macOS 中的 pthreads 实现在 `/usr/lib/system/libsystem_pthread.dylib` 中，源自公开提供的 `libpthread` 项目。这个库提供创建和管理线程所需的函数。
2. **创建线程：** 使用 `pthread_create()` 函数创建新线程。在内部，此函数会调用 `bsdthread_create()`，这是 XNU 内核（macOS 所基于的内核）专用的底层系统调用。此系统调用接收由 `pthread_attr`（属性）派生的各种标志，用于指定线程行为，包括调度策略和栈大小。
   - **默认栈大小：** 新线程的默认栈大小为 512 KB，足以应对常见操作；如果需要更多或更少的空间，可以通过线程属性进行调整。
3. **线程初始化：** 线程设置过程中，`__pthread_init()` 函数至关重要；它使用 `env[]` 参数解析环境变量，其中可能包含栈的位置和大小等信息。

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>macOS 中的线程终止

1. **退出线程：** 通常通过调用 `pthread_exit()` 来终止线程。此函数使线程能够正常退出、执行必要的清理，并向任何等待连接该线程的线程返回值。
2. **线程清理：** 调用 `pthread_exit()` 时，会调用 `pthread_terminate()` 函数，负责移除所有相关线程结构。它会释放 Mach 线程端口（Mach 是 XNU 内核中的通信子系统），并调用 `bsdthread_terminate`；这是一个用于移除与该线程相关的内核级结构的系统调用。

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>同步机制

为管理对共享资源的访问并避免竞态条件，macOS 提供了多种同步原语。这些原语对于多线程环境至关重要，可确保数据完整性和系统稳定性：

1. **互斥锁：**
   - **普通互斥锁（签名：0x4D555458）：** 标准互斥锁，占用 60 字节内存（互斥锁本身占 56 字节，签名占 4 字节）。
   - **快速互斥锁（签名：0x4d55545A）：** 与普通互斥锁类似，但经过优化，可实现更快的操作，大小同样为 60 字节。
2. **条件变量：**
   - 用于等待特定条件出现，大小为 44 字节（40 字节加上 4 字节签名）。
   - **条件变量属性（签名：0x434e4441）：** 用于配置条件变量的属性，大小为 12 字节。
3. **一次性变量（签名：0x4f4e4345）：**
   - 确保一段初始化代码仅执行一次。其大小为 12 字节。
4. **读写锁：**
   - 允许多个读取者同时访问，或同一时间仅有一个写入者，从而高效访问共享数据。
   - **读写锁（签名：0x52574c4b）：** 大小为 196 字节。
   - **读写锁属性（签名：0x52574c41）：** 读写锁的属性，大小为 20 字节。

> [!TIP]
> 这些对象的最后 4 个字节用于检测溢出。

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>线程局部变量（TLV）

在 Mach-O 文件（macOS 可执行文件格式）中，**线程局部变量（TLV）** 用于声明仅适用于多线程应用程序中**各个线程**的变量。这确保每个线程都有自己的变量实例，从而避免冲突并维护数据完整性，而无需使用互斥锁等显式同步机制。

在 C 及相关语言中，可以使用 **`__thread`** 关键字声明线程局部变量。以下是它在示例中的工作方式：

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

此代码片段将 `tlv_var` 定义为线程局部变量。运行这段代码的每个线程都有自己的 `tlv_var`，一个线程对 `tlv_var` 所做的更改不会影响另一个线程中的 `tlv_var`。

在 Mach-O 二进制文件中，与线程局部变量相关的数据被组织到特定区段中：

- **`__DATA.__thread_vars`**：此区段包含线程局部变量的元数据，例如变量类型和初始化状态。
- **`__DATA.__thread_bss`**：此区段用于存放未显式初始化的线程局部变量。它是为零初始化数据预留的内存区域。

Mach-O 还提供了一个名为 **`tlv_atexit`** 的专用 API，用于在线程退出时管理线程局部变量。此 API 允许你**注册析构函数**——在线程终止时清理线程局部数据的特殊函数。

### <span class="translation-source-anchor" id="threading-priorities"></span>线程优先级

了解线程优先级，需要了解操作系统如何决定运行哪些线程以及何时运行。这个决定会受到分配给每个线程的优先级的影响。在 macOS 和类 Unix 系统中，这通过 `nice`、`renice` 和服务质量（QoS）类等概念来实现。

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice 和 Renice

1. **Nice：**
   - 进程的 `nice` 值是一个影响其优先级的数值。每个进程的 nice 值范围为 -20（优先级最高）到 19（优先级最低）。创建进程时，默认 nice 值通常为 0。
   - nice 值越低（越接近 -20），进程就越“自私”，与 nice 值较高的其他进程相比，它会获得更多 CPU 时间。
2. **Renice：**
   - `renice` 是一个用于更改已运行进程 nice 值的命令。它可以根据新的 nice 值动态调整进程的优先级，从而增加或减少分配给进程的 CPU 时间。
   - 例如，如果某个进程暂时需要更多 CPU 资源，可以使用 `renice` 降低它的 nice 值。

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>服务质量（QoS）类

QoS 类是管理线程优先级的一种较新方法，尤其适用于支持 **Grand Central Dispatch (GCD)** 的 macOS 等系统。QoS 类允许开发者根据工作的重要性或紧迫性，将其**分类**到不同级别。macOS 会根据这些 QoS 类自动管理线程优先级：

1. **用户交互：**
   - 此类适用于当前正在与用户交互或需要立即返回结果以提供良好用户体验的任务。系统会赋予这些任务最高优先级，以保持界面响应灵敏（例如动画或事件处理）。
2. **用户发起：**
   - 用户发起并期望立即获得结果的任务，例如打开文档，或点击需要进行计算的按钮。这类任务优先级较高，但低于用户交互类任务。
3. **实用程序：**
   - 这类任务通常运行时间较长，并会显示进度指示器（例如下载文件、导入数据）。其优先级低于用户发起的任务，无需立即完成。
4. **后台：**
   - 此类任务在后台运行，对用户不可见，例如索引、同步或备份。它们的优先级最低，对系统性能的影响也最小。

使用 QoS 类后，开发者无需管理具体的优先级数值，只需关注任务的性质，系统便会相应地优化 CPU 资源。

此外，还有不同的**线程调度策略**，用于指定一组供调度器参考的调度参数。可以通过 `thread_policy_[set/get]` 来设置。这在竞态条件攻击中可能会派上用场。

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>macOS 进程滥用

macOS 提供了多种机制，让**进程能够相互交互、通信和共享数据**。尽管这些机制对于系统正常运行至关重要，攻击者仍可能滥用它们来进行注入、执行代码或访问数据。

### <span class="translation-source-anchor" id="library-injection"></span>库注入

库注入是一种攻击技术，攻击者**强制进程加载恶意库**。注入后，该库会在目标进程的上下文中运行，使攻击者获得与该进程相同的权限和访问能力。


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>反射式 Mach-O 加载

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>函数挂钩

函数挂钩是指在软件代码中**拦截函数调用**或消息。通过挂钩函数，攻击者可以**修改进程的行为**、观察敏感数据，甚至控制执行流程。


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>ARM64/ARM64e 调用栈欺骗

本页介绍 ARM64 展开元数据、arm64e PAC 限制以及合成调用链。

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>进程间通信

进程间通信（IPC）指不同进程之间**共享和交换数据**的各种方法。虽然 IPC 是许多合法应用的基础，但也可能被滥用于破坏进程隔离、泄露敏感信息或执行未经授权的操作。


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Electron 应用注入

使用特定环境变量运行的 Electron 应用可能容易遭受进程注入：


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Chromium 注入

可以使用标志 `--load-extension` 和 `--use-fake-ui-for-media-stream` 发动**浏览器中间人攻击**，从而窃取按键输入、流量和 Cookie，并向网页注入脚本……：


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>恶意 NIB

NIB 文件**定义用户界面（UI）元素**及其在应用中的交互方式。然而，它们可以**执行任意命令**，而且如果**NIB 文件被修改**，**Gatekeeper 不会阻止**已经运行过的应用再次运行。因此，可以利用它们让任意程序执行任意命令：


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Java 应用注入

可以通过 **`_JAVA_OPTIONS`**、**`JAVA_TOOL_OPTIONS`** 或 **`JDK_JAVA_OPTIONS`** 注入 JVM 选项，并在应用启动前加载 Java 或本机代理。


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Node.js 注入

**`NODE_OPTIONS`** 可通过 `--require`（文件）或 `--import data:text/javascript,…`（无文件，Node ≥ 20.6）预加载攻击者的 JavaScript；**`NODE_REPL_EXTERNAL_MODULE`** 可将模块加载到交互式 REPL 中， 而 **`ELECTRON_RUN_AS_NODE`** 可在 Electron 二进制文件中重新启用上述所有功能。

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>.NET 应用注入

可以通过 **`DOTNET_STARTUP_HOOKS`** 在 `Main` 之前向 .NET 应用注入代码，也可以在满足前提条件时滥用 .NET 调试功能。


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Shell 注入

非交互式 Bash 会读取 **`BASH_ENV`**；交互式 POSIX shell 会读取 **`ENV`**；zsh 会读取 **`$ZDOTDIR/.zshenv`**；而 fish 会读取 **`XDG_CONFIG_HOME`** 或 **`XDG_DATA_DIRS`** 下的配置。每一种都能在执行预期命令前运行受控的启动文件。启用 xtrace 时，Bash 还会运行置于 **`PS4`** 中的命令替换（例如继承了 **`SHELLOPTS=xtrace`**）：

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

如果特权服务将文件系统事件路径插入 shell 命令，请参阅[传递给 root shell 的文件系统路径](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell)。这与 shell 启动文件注入不同。

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Shell 标准输入命令注入

启动 `/bin/zsh -s` 会让 shell 从标准输入读取程序。因此，下载器若未经解析就将不可信的结构化文档复制到子进程的标准输入中，就等于把整份文档变成了 shell 源代码。曾观察到一个加载器逐行通过匿名管道传入一个公开的 iCalendar 文件。日历元数据作为命令执行失败，但 zsh 继续处理，直到遇到放在 `DESCRIPTION:` 后面的可执行行。这些行下载并启动了下一个应用程序包。载体的预期内容类型和可信托管并不能保证安全；危险之处在于将其字节交给解释器。<sup>[[5]](#references)</sup>

相关阶段详见 [Mach-O 覆层](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md)、[Gatekeeper 与隔离属性](../macos-security-protections/macos-gatekeeper.md)以及 [macOS 自动启动位置](../../macos-auto-start-locations.md)。

### <span class="translation-source-anchor" id="php-injection"></span>PHP 注入

**`PHPRC`** 或 **`PHP_INI_SCAN_DIR`** 可以加载受控的 PHP 配置，其中的 **`auto_prepend_file`** 会在目标脚本运行前执行。

[PHP 配置与 `auto_prepend_file` 启动注入](macos-interpreter-startup-file-injection.md#php-startup-configuration)。

### <span class="translation-source-anchor" id="lua-injection"></span>Lua 注入

独立版 Lua 解释器会在处理目标脚本前，执行 **`LUA_INIT`**（或其特定版本变体）中的代码或 `@file` 指定的文件。

[Lua `LUA_INIT` 启动注入（文件和内联代码）](macos-interpreter-startup-file-injection.md#lua-startup-code)。

### <span class="translation-source-anchor" id="r-injection"></span>R 注入

**`R_PROFILE_USER`** 和 **`R_PROFILE`** 可将启动配置文件重定向到包含 R 代码的文件。**`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** 配合 R 库路径，则可以自动加载已安装的软件包。

[R 启动配置文件与软件包加载](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Julia 注入

**`JULIA_DEPOT_PATH`** 会重定向 depot，而其中的 `config/startup.jl` 会自动执行。

[Julia `JULIA_DEPOT_PATH` 和 `startup.jl` 注入](macos-interpreter-startup-file-injection.md#julia-startup-depot)。

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Erlang 和 Elixir 注入

**`ERL_AFLAGS`**、**`ERL_FLAGS`** 或 **`ERL_ZFLAGS`** 可以注入 Erlang VM 的 **`-eval`** 表达式，无需载荷 文件；Elixir 工作负载通常也会启动同一个 VM。

[Erlang/Elixir VM 标志注入](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>GNU Octave 注入

**`OCTAVE_SITE_INITFILE`** 和 **`OCTAVE_VERSION_INITFILE`** 会重定向 Octave 启动脚本。

[GNU Octave 启动文件注入](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files)。

### <span class="translation-source-anchor" id="powershell-injection"></span>PowerShell 注入

`pwsh` 是跨平台 .NET 应用，因此有多个环境变量可在执行命令前运行代码：**`XDG_CONFIG_HOME`** 会重定向启动时运行的配置文件脚本， **`PSModulePath`** 会劫持模块自动加载（植入的 `.psm1` 会在导入时运行，并可能遮蔽内置 cmdlet）， 而 .NET 的 **`CORECLR_PROFILER`**/**`COR_PROFILER`** 和 **`DOTNET_STARTUP_HOOKS`** 变量会在 `Main` 之前将攻击者代码加载到进程中。

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Perl 注入

查看让 Perl 脚本执行任意代码的不同方法：


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Ruby 注入

也可以滥用 Ruby 环境变量（**`RUBYOPT`**、**`RUBYLIB`**），让任意脚本执行任意代码：


[Ruby `RUBYOPT`/`RUBYLIB` 加载器选项](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Python 注入

**`PYTHONWARNINGS`** 和 **`BROWSER`** 标准库链可以在解析警告过滤器时执行命令。一种基于文件的替代方案是将 `sitecustomize.py` 放在 **`PYTHONPATH`** 上，这样常规的 `site` 初始化就会在目标脚本之前导入它。**`PYTHONBREAKPOINT`** 会在代码执行到 `breakpoint()` 时运行指定的可调用对象或模块。

在 CPython 3.13 及更高版本中，当 PyREPL 在终端中启动时，**`PYTHONINSPECT`** 也可以在脚本运行后执行 **`PYTHONSTARTUP`** 文件。<sup>[[6]](#references)</sup>

请注意，使用 **`pyinstaller`** 编译的可执行文件不会使用这些环境变量，即使它们运行时使用了嵌入式 Python。

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Vim/Neovim 注入

**`VIMINIT`**（及其 `EXINIT` 后备项）会在正常启动时作为 Ex 命令执行，因此当受害者在受控环境下打开 Vim/Neovim 时，`:!cmd` / `:call system(...)` 会导致代码执行：

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

另外，Homebrew 通常会将 Python 安装在 `/opt/homebrew` 下，本地 `admin` 组成员可能有权替换启动器。这属于可写二进制文件劫持，而不是环境变量注入；在认定其可被利用之前，请检查所有权和 ACL。


## <span class="translation-source-anchor" id="detection"></span>检测

### <span class="translation-source-anchor" id="shield"></span>防护罩

[**Shield**](https://github.com/theevilbit/Shield) 是一款基于开源 **EndpointSecurity** 的应用，可检测并阻止进程注入。它可作为参考，帮助了解通过 Endpoint Security 可以观察到哪些信号，因为它会针对以下情况发出警报：<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- 进程执行时的**注入环境变量**：`DYLD_INSERT_LIBRARIES`、`CFNETWORK_LIBRARY_PATH`、`RAWCAMERA_BUNDLE_PATH` 和 `ELECTRON_RUN_AS_NODE`。
- **`task_for_pid`** 调用——一个进程请求另一个进程的任务端口，这是向其注入代码的前提。
- **Electron 调试参数**——`--inspect`、`--inspect-brk` 和 `--remote-debugging-port`，这些参数会让 Electron 应用以调试模式启动，任何人都可以连接并在其中运行代码。<sup>[[3]](#references)</sup>
- **跨权限级别创建符号链接/硬链接**——经典的“以普通用户身份创建链接，再将其指向特权位置”手法。请注意，**可以针对符号链接发出警报，但无法阻止其创建**：EndpointSecurity 不会在创建链接之前公开其目标。

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>其他进程发起的调用

在[**这篇博客文章**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)中，你可以了解如何使用函数 **`task_name_for_pid`** 来获取其他 **在进程中注入代码的进程**的信息，然后获取关于该其他进程的信息。<sup>[[4]](#references)</sup>

请注意，要调用该函数，你必须与运行该进程的用户具有**相同的 uid**，或者是 **root**（该函数返回的是进程信息，而不是注入代码的方法）。

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Shield — 开源 macOS 进程注入检测工具（GitHub）](https://github.com/theevilbit/Shield)
- [2] [Apple 开发者 — EndpointSecurity 框架](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew - 为什么 Electron 应用无法机密地存储你的秘密：--inspect 选项](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight - 检测任务修改](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist - MacSync macOS 新版窃密程序瞄准加密货币爱好者和开发者](https://securelist.com/macsync-new-version/121383/)
- [6] [Python 命令行与环境 — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
