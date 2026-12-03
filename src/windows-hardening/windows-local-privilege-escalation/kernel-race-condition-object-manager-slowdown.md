# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>通过对象管理器慢速路径利用内核竞态条件

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>为什么延长竞态窗口至关重要

许多 Windows 内核 LPE 都遵循经典模式 `check_state(); NtOpenX("name"); privileged_action();`。在现代硬件上，冷启动的 `NtOpenEvent`/`NtOpenSection` 只需约 2 µs 即可解析短名称，几乎没有时间在安全操作发生前翻转已检查的状态。通过故意让第 2 步中的对象管理器命名空间 (OMNS) 查找耗时数十微秒，攻击者便有足够时间稳定赢得原本时灵时不灵的竞态，而无需尝试数千次。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>对象管理器查找内部机制简介

* **OMNS 结构** – 诸如 `\BaseNamedObjects\Foo` 这样的名称会逐目录解析。每个组成部分都会促使内核查找/打开一个*对象目录*并比较 Unicode 字符串。途中还可能遍历符号链接（例如驱动器号）。
* **UNICODE_STRING 限制** – OM 路径存放在 `UNICODE_STRING` 中，其 `Length` 是一个 16 位值。绝对上限为 65 535 字节（32 767 个 UTF-16 代码点）。加上 `\BaseNamedObjects\` 等前缀后，攻击者仍可控制约 32 000 个字符。
* **攻击者的先决条件** – 任何用户都可以在可写目录（例如 `\BaseNamedObjects`）下创建对象。如果易受攻击的代码使用其中的名称，或跟随最终指向此处的符号链接，攻击者就能控制查找性能，而无需特殊权限。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>减速原语 #1 – 单个最长组件

解析一个组件的开销大致随其长度线性增长，因为内核必须将它与父目录中的每个条目逐一进行 Unicode 比较。创建一个名称长达 32 kB 的事件，可立即将 `NtOpenEvent` 的延迟从约 2 µs 提高到约 35 µs（Windows 11 24H2，测试平台为 Snapdragon X Elite）。

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*实用说明*

- 任何带名称的内核对象（事件、节、信号量等）都可以达到长度上限。
- 符号链接或重解析点可以将一个简短的“受害者”名称指向这个超长组件，从而透明地施加减速效果。
- 由于所有内容都位于用户可写命名空间中，因此该有效载荷可在标准用户完整性级别下运行。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>减速原语 #2 – 深层递归目录

一种更激进的变体会分配由数千个目录构成的链（`\BaseNamedObjects\A\A\...\X`）。每一层都会触发目录解析逻辑（ACL 检查、哈希查找、引用计数），因此每层的延迟都高于单次字符串比较。在约 16 000 层时（受相同的 `UNICODE_STRING` 大小限制），实测耗时超过了使用单个长组件所达到的 35 µs。

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* 如果父目录开始拒绝重复项，可在每一层交替使用字符（`A/B/C/...`）。
* 保留一个句柄数组，以便利用完成后干净地删除目录链，避免污染命名空间。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>减速原语 #3 – 影子目录、哈希冲突与符号链接重解析（分钟而非微秒）

对象目录支持**影子目录**（回退查找）和用于条目的分桶哈希表。滥用这两种机制，再利用符号链接最多 64 个组件的重解析限制，即可在不超过 `UNICODE_STRING` 长度的情况下倍增减速效果：

1. 在 `\BaseNamedObjects` 下创建两个目录，例如 `A`（影子目录）和 `A\A`（目标目录）。使用第一个目录作为影子目录创建第二个目录（`NtCreateDirectoryObjectEx`），这样在 `A` 中查找不到的对象就会转而在 `A\A` 中查找。
2. 在每个目录中填入数千个**哈希冲突名称**，让它们落入同一个哈希桶（例如，改变末尾数字，同时保持 `RtlHashUnicodeString` 的值不变）。此时，目录内的查找会退化为 O(n) 线性扫描。
3. 构造一条由约 63 个**对象管理器符号链接**组成的链，让它们反复重新解析到很长的 `A\A\…` 后缀，从而耗尽重新解析预算。每次重新解析都会从顶端重新开始解析，使冲突查找的开销成倍增加。
4. 当每个目录中存在 16 000 个冲突项时，在 Windows 11 上查找最终组件（`...\\0`）现在需要**数分钟**，从而为一次性内核 LPE 提供几乎稳操胜券的竞态获胜机会。

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*重要意义*：持续数分钟的减速，可以将一次性竞态型 LPE 变成确定性漏洞利用。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>2025 年复测说明与现成工具

- James Forshaw 重新发布了这项技术，并更新了 Windows 11 24H2（ARM64）上的计时结果。基线打开耗时仍约为 2 µs；32 kB 组件会将其提高到约 35 µs，而影子目录、冲突项和 63 次重新解析组成的链仍可达到约 3 分钟，这证实这些原语在当前版本中依然有效。源代码和性能测试工具位于更新后的 Project Zero 帖子中。<sup>[[1]](#references)</sup>
- 你可以使用公开的 `symboliclink-testing-tools` 工具包编写脚本来完成设置：用 `CreateObjectDirectory.exe` 创建影子目录和目标目录，再循环运行 `NativeSymlink.exe` 生成 63 跳链接链。这样就无需手写 `NtCreate*` 封装器，也能确保 ACL 保持一致。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>测量你的竞态窗口

在漏洞利用程序中嵌入一个快速测试工具，以测量受害者硬件上的窗口会变得多大。下面的代码片段会打开目标对象 `iterations` 次，并使用 `QueryPerformanceCounter` 返回每次打开的平均耗时。<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

结果可直接用于制定竞态调度策略（例如，需要多少工作线程、休眠间隔多长，以及需要多早翻转共享状态）。

## <span class="translation-source-anchor" id="exploitation-workflow"></span>漏洞利用流程

1. **定位存在漏洞的打开操作** – 通过符号、ETW、虚拟机监控程序跟踪或逆向分析追踪内核路径，直到找到一个 `NtOpen*`/`ObOpenObjectByName` 调用；该调用会遍历攻击者可控的名称，或用户可写目录中的符号链接。
2. **将该名称替换为慢速路径**
   - 在 `\BaseNamedObjects`（或其他可写的 OM 根目录）下创建长组件或目录链。
   - 创建一个符号链接，让内核当前期望的名称解析到慢速路径。你可以将易受攻击驱动程序的目录查找指向你的结构，而无需触碰原始目标。
3. **触发竞态**
   - 线程 A（受害者）执行存在漏洞的代码，并在慢速查找过程中阻塞。
   - 在线程 A 忙于查找时，线程 B（攻击者）翻转受保护状态（例如，替换文件句柄、重写符号链接或切换对象安全设置）。
   - 线程 A 恢复并执行特权操作时，会观察到过期状态，并执行攻击者控制的操作。
4. **清理** – 删除目录链和符号链接，以免留下可疑痕迹或破坏合法的 IPC 用户。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>应用链：可变 Cloud Files 占位符 + 对象管理器路径切换

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak) 被发布为 RoguePlanet（CVE-2026-50656）的绕过工具，展示了一种更广泛的利用模式：让具有特权的扫描器判定逻辑文件的一种表示， 然后在修复程序使用该文件之前，同时更改其字节内容和命名空间解析方式。该 PoC 将 Cloud Files 水合 TOCTOU、对象管理器影子目录回退、CLFS 生成名称捕获，以及本地管理共享链接结合起来，使 Defender 清理操作最终向受保护的 DLL 写入文件。<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. 通过 Cloud Files 水合替换内容

将攻击者可写目录注册为 Cloud Files 同步根目录，连接 `CF_CALLBACK_TYPE_FETCH_DATA` 回调，并创建一个占位文件，其标示大小与确定性的检测触发器（例如 EICAR ZIP）相匹配。首次获取时返回触发器并切换回调状态；后续获取则返回有效载荷。扫描器判定第一种表示后，获取传输密钥，并使用与有效载荷大小相符的元数据重新启动水合，然后强制水合直至文件末尾。<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

如果扫描、判定和修复仅关联路径名或占位文件标识，那么安全边界就会失效：两者都无法保证后续水合返回的是受检字节。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. 通过影子目录回退切换不变路径的解析结果

使用 `NtCreateDirectoryObjectEx` 创建目标对象管理器目录和第二个目录，并将目标句柄作为其影子/回退目录传入。在两个解析层中都放入同名的 `WD_SCAN` 项：可见项指向正常工作目录，而回退项指向 `\CLFS\??\<working-directory>`。只向 Defender 提供以下不变路径；操作进行期间删除可见链接，就会使同一字符串回退到由 CLFS 支持的项。<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

这与仅利用影子目录拖慢查找不同：攻击者无需修改路径字符串，就能改变此前已接受路径的**含义**。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. 捕获生成的名称并安装特定于文件名的链接

使用 `ReadDirectoryChangesW` 监视工作目录。首次出现 `FILE_ACTION_ADDED` 时，移除可见的 `WD_SCAN` 链接，以启用回退查找。捕获第二个生成的文件名，打开该 CLFS 相关文件，并使用 `LockFileEx` 锁定范围 `0..MAXLONGLONG`。特权操作受阻期间，将可见目录中的 `WD_SCAN` 替换为真实的对象管理器目录，并创建一个以观察到的文件名命名的子符号链接（PoC 会去掉文件名末尾四个字符）。通过本地 SMB 将其指向受保护的目标：<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

非特权进程无法自行写入该目标，但 Defender 的 SYSTEM 上下文可以遍历环回管理共享。结合观察生成名称和特定于文件名的对象管理器链接，就无需提前猜测修复操作生成的文件名。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. 稳定清理竞态并触发特权加载器

扫描前，PoC 会将有效 PE（`ntdll.dll`）存入占位文件的 `:stream` NTFS 替代数据流中。重定向创建受保护的基础文件后，PoC 会以执行权限打开 `phoneinfo.dll:stream`，并保持 `PAGE_EXECUTE_READ | SEC_IMAGE` 映射存活，以便清理继续进行；在最终竞态期间，活动的文件/节对象会限制删除或替换操作。重新启动的水合此时会返回有效载荷 DLL，而不是 EICAR，因此受保护的基础文件中包含攻击者控制的代码。<sup>[[4]](#references)</sup>

随后，通过将精心构造的 `Report.wer` 放置在 `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` 下，并通过任务计划程序 COM API 调用 `\Microsoft\Windows\Windows Error Reporting\QueueReporting`，即可将受保护写入转化为 SYSTEM 权限执行。在这一链路中，具有高权限的 WER 处理会加载植入的 `C:\Windows\System32\phoneinfo.dll`；命名管道连接则用作载荷执行信号。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>检测线索

有用的关联特征比任何单一临时文件名都更具体，并涵盖链路中的所有命名空间转换：<sup>[[4]](#references)</sup>

- 新注册的 Cloud Files 提供程序，随后在同一占位文件上检测到 EICAR，并出现 `CF_OPERATION_TYPE_RESTART_HYDRATION`。
- 对象管理器路径中包含 `WD_TARGET_*`、`WD_SHADOW_*` 或 `WD_SCAN`，尤其是位于 `\\.\globalroot\BaseNamedObjects\Restricted\` 下方的扫描路径。
- 创建 CLFS 文件，随后对整个文件加独占锁，并由具有高权限的安全进程通过环回访问 `\\127.0.0.1\C$\Windows\System32\*.dll`。
- 创建 System32 DLL 的同时创建 NTFS ADS，随后对该数据流进行 `SEC_IMAGE` 映射。
- 攻击者创建的 WER 队列条目，随后出现异常的手动运行 `\Microsoft\Windows\Windows Error Reporting\QueueReporting`，并加载植入的 DLL。

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>已应用的攻击链：利用 oplock 控制的挂载点切换攻击高权限修复流程

当高权限扫描程序检查攻击者控制的文件，之后却通过重新打开**路径名**而非继续使用已验证的句柄来修复它时，就会出现一种可复用的 LPE 模式。FalconFlank 是一个公开案例，目标是 CrowdStrike Falcon 的 Office 宏移除工作流；其仓库声称已在启用相关策略的 Windows 11 25H2 和 Windows Server 2025 上进行测试，但未公布 CVE、受影响的版本范围、厂商公告或补丁状态，因此应将针对特定产品的说法视为未经验证且取决于具体版本。<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>竞态布局

1. 构建一个可写目录树，其最终相对路径名适用于预期目标位置。示例使用 `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`，但最初写入 `bcrypt.dll` 的是 OLE 宏文档，而非 PE DLL。基于内容的检测会触发修复，同时保留攻击者控制的基名，以供后续侧载使用。<sup>[[5]](#references)</sup>
2. 以宽松共享方式并带上 `FILE_OPEN_REPARSE_POINT` 打开目录，然后对触发文件请求异步 RH oplock，使用 `FSCTL_REQUEST_OPLOCK`、`OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` 和 `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`。等待重叠 I/O 事件，并将其完成作为切换路径的信号。RH oplock 中断通知只是提示，并不能证明所有冲突操作都已被阻止，因此能否利用仍取决于受害进程确切的打开和修复顺序。<sup>[[5]](#references)[[7]](#references)</sup>
3. 中断后，使用 `FileDispositionInformationEx`（信息类 64）并设置删除和 POSIX 语义标志来移除叶目录，关闭其句柄，再对现已清空的父目录应用 `IO_REPARSE_TAG_MOUNT_POINT`，并使用 `FSCTL_SET_REPARSE_POINT_EX`。挂载点会将未更改的后缀重定向到受保护目录树，例如 `\\SystemRoot\\System32\\WindowsPowerShell`；如果目录非空，设置重解析点就会失败，这也解释了为何前面要先删除目录。<sup>[[5]](#references)[[8]](#references)</sup>
4. 恢复高权限工作流。如果它再次解析该字符串，却未能证明目录链和最终对象与先前检查的一致，那么同一个逻辑路径名现在就会指向攻击者选定的受保护目录。在此示例中，通过在原始进程中以读写方式重新打开 `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` 来测试是否成功；这可以区分混淆代理写入原语与后续代码执行阶段。<sup>[[5]](#references)</sup>
5. 用真正的 DLL 替换生成的文件，并激活一个特权加载器。该 PoC 使用 `CreateTransaction` + `CreateFileTransacted`，截断文件，映射一个与 DLL 大小相同的替代内容，复制 PE 并提交；TxF 会将文件句柄及后续基于句柄的操作绑定到事务， 但它是竞争发生后的替换机制，而不是导致特权边界失效的根源。<sup>[[5]](#references)[[9]](#references)</sup>
6. 最后，运行一个现有的特权计划任务，其可执行文件会探测植入的相邻文件名。FalconFlank 调用 `\\Microsoft\\Windows\\Application Experience\\MareBackup`，等待 DLL 连接到 `\\??\\pipe\\FALCONFLANK`，然后删除植入的文件。不要仅凭任务名称就推断最终令牌；应在经过测试的版本上验证启动的进程、模块路径、完整性级别和令牌。<sup>[[5]](#references)</sup>

因此，审计的核心问题不是“服务是否验证了原始输入路径？”，而是“每次特权修改是否始终绑定到已验证的同一组打开文件和目录对象？”在检查和使用期间保持句柄打开， 相对于可信目录句柄打开子对象，拒绝意外的重解析标记，并在修改前重新验证文件身份，可以消除此类路径名替换错误。<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>检测与 PoC 分析

高置信度检测应将命名空间转换与特权使用者关联起来：GUID 命名的临时目录树中以 DLL 为基名的 OLE 标头、oplock 断开事件、以 POSIX 方式删除叶目录、创建指向受保护 Windows 目录的挂载点，以及在该目标目录下创建或修改同名文件。对于公开示例，可将 `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`、手动执行 `MareBackup` 以及 `FALCONFLANK` 命名管道作为更具体的检测线索；但单独来看，任何一项都不足以构成充分证据。<sup>[[5]](#references)</sup>

复现 PoC 时，请考虑已发布源代码中三个影响可靠性的问题：它调用 `FlushFileBuffers` 时传入了内嵌字节数组指针，而不是文件句柄；在调用 `GetFolder` 后检查的是过期的 `HRESULT`， 在调用 `GetTask` 和 `Run` 后也一样；此外，目录删除、重解析点创建、oplock 事件和管道连接都使用了无界重试/等待循环。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>操作注意事项

- **组合使用原语** – 在目录链中*每一层*都可以使用长名称，以进一步增加延迟，直到耗尽 `UNICODE_STRING` 大小上限。
- **一次性触发漏洞** – 窗口扩大到数十微秒乃至数分钟后，配合固定 CPU 亲和性或由虚拟机监控程序辅助抢占，“单次触发”漏洞也变得切实可行。
- **副作用** – 延迟只影响恶意路径，因此系统整体性能不会受到影响；除非监控命名空间增长，否则防御人员很少会察觉。
- **清理** – 保留对创建的每个目录/对象的句柄，以便之后调用 `NtMakeTemporaryObject`/`NtClose`。否则，无界目录链可能在重启后仍然存在。
- **文件系统竞争** – 如果易受攻击的路径最终通过 NTFS 解析，那么在 OM 减速期间，可以对底层文件叠加一个 Oplock（例如使用同一工具包中的 `SetOpLock.exe`），使使用者额外冻结数毫秒，而不改变 OM 图。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>防御建议

- 依赖命名对象的内核代码应在打开*之后*重新验证安全敏感状态，或在检查之前先获取引用（以消除 TOCTOU 时间检查—使用漏洞）。
- 在解引用用户控制的名称之前，对 OM 路径深度/长度设置上限。拒绝过长名称会迫使攻击者重新回到微秒级窗口。
- 对对象管理器命名空间增长进行监测（ETW `Microsoft-Windows-Kernel-Object`），以检测 `\BaseNamedObjects` 下可疑的数千组件链。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Project Zero – Windows 利用技术：利用路径查找赢得竞态条件](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp（提交 be016d8）](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp（提交 702b574）](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - 如何使用事务性 NTFS](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
