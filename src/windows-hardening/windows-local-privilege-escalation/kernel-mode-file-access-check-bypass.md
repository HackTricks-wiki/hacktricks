# <span class="translation-source-anchor" id="kernel-mode-file-access-check-bypasses"></span>内核模式文件访问检查绕过

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="vulnerable-driver-pattern"></span>易受攻击的驱动程序模式

驱动程序仅通过模拟调用者，并不能维护调用者的安全边界。内核模式下打开对象通常会绕过访问检查。`OBJ_KERNEL_HANDLE`只会使生成的句柄能够从内核模式访问。驱动程序代表用户模式打开或操作对象时，还必须使用`OBJ_FORCE_ACCESS_CHECK`，以便对象管理器根据有效令牌评估所请求的访问权限。<sup>[[3]](#references)[[4]](#references)</sup>

审查文件处理 IOCTL 和创建回调时，请检查是否存在以下流程：<sup>[[3]](#references)[[4]](#references)</sup>

1. 用户模式提供路径、源句柄、所需访问权限或操作类型。
2. 驱动程序模拟调用者，但调用`IoCreateFileEx`、`ZwCreateFile`或类似例程时未使用`OBJ_FORCE_ACCESS_CHECK`。
3. 内核专用的文件或目录句柄被保存到每句柄状态中。
4. 后续操作根据受攻击者影响的状态（例如首次打开时请求的访问掩码）来决定是否进行模拟。
5. 特权分支使用`BypassAccessCheck`信息类执行重命名或链接操作。

这是一个**混淆代理人式文件操作原语**，不一定涉及内存损坏。一种特别危险的状态反转是：“请求写入时进行模拟；未请求写入时保持特权。”在这种设计中，刻意只请求读取权限反而能解锁权限更高的路径。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="vsmb-example-privileged-root-plus-privileged-rename"></span>vSMB 示例：特权根目录加特权重命名

`storvsp.sys`实现虚拟服务器消息块 (vSMB)。启用**虚拟机平台**功能后，用户模式可以通过`\\.\STORVSP`访问`\Device\STORVSP`。vSMB 文件系统路径的形式为`\\.\STORVSP\VSMB\??\C:\path`。CVE-2025-59517 和 CVE-2025-64673 揭示了两个不一致的访问控制决策如何使此接口导致本地权限提升。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

源文中函数与 CVE 的对应关系来自对已修补二进制文件的逆向工程，而非微软源代码。研究人员提醒，这两个标识符可能对应的是相反的函数。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="1-create-a-read-only-share-rooted-at-a-protected-directory"></span>1. 创建一个以受保护目录为根目录的只读共享

易受攻击的创建路径会将请求的权限记录在`HasReadAccess`、`HasWriteAccess`和`HasAppendAccess`等持久标志中。随后，它使用`OBJ_KERNEL_HANDLE`打开后端路径，却没有使用`OBJ_FORCE_ACCESS_CHECK`。因此，尝试进行的模拟并未使文件打开操作遵循调用者的 NTFS 权限。<sup>[[3]](#references)[[4]](#references)</sup>

只请求`FILE_READ_DATA`。这样一来，`HasWriteAccess`仍为未设置状态，但仍可获得一个内部根目录为受保护目录的共享：<sup>[[3]](#references)</sup>

```c
HANDLE root = CreateFileW(
    L"\\\\.\\STORVSP\\VSMB\\??\\C:\\Windows\\System32\\",
    FILE_READ_DATA,
    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS | FILE_ATTRIBUTE_DIRECTORY,
    NULL
);
```

重要的产物并非用户模式下的 System32 目录句柄，而是一个与驱动程序状态相关联的 vSMB 设备句柄，该状态包含一个特权内核根句柄。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="2-turn-the-state-mismatch-into-protected-file-replacement"></span>2. 将状态不匹配转化为受保护文件替换

IOCTL `0x240330`接受一个源文件句柄、一个信息类和一个可变长度的信息缓冲区：<sup>[[3]](#references)</sup>

```c
#define IOCTL_VSMB_SET_INFORMATION_FILE_REQUEST 0x240330

typedef struct _VSMB_SET_INFO {
    DWORD Version;
    DWORD Reserved;
    UINT64 SourceHandle;
    DWORD InformationClass;
    DWORD BufferLength;
    BYTE Buffer[1];
} VSMB_SET_INFO;
```

易受攻击的处理程序接受了`FileRenameInformation`、`FileLinkInformation`和`FileRenameInformationEx`。对于常规重命名路径，它会将父路径与末尾组件拆分开，然后使用存储的根句柄打开该父目录。该次打开同样使用了`OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE`，但未使用`OBJ_FORCE_ACCESS_CHECK`。重命名结构中由攻击者提供的非零`RootDirectory`会被拒绝，因此驱动程序会提供自己的特权目录句柄。<sup>[[3]](#references)</sup>

如果在阶段 1 **未**请求写入权限，就会进入可利用的分支：<sup>[[3]](#references)</sup>

- `HasWriteAccess == 1`：模拟已保存的根安全上下文。
- `HasWriteAccess == 0`：跳过模拟，并将`FileRenameInformation`或`FileRenameInformationEx`转换为对应的`BypassAccessCheck`变体。

处理程序将攻击者提供的源句柄复制到`PsInitialSystemProcess`中，将其引用为文件对象，在重命名结构中设置特权目标目录句柄，然后调用`ZwSetInformationFile`。因此，设置`ReplaceIfExists = TRUE`后，调用者控制的文件便可替换受保护根目录下的现有文件。<sup>[[3]](#references)</sup>

审查类似处理程序时，应在每个分支中跟踪**句柄来源和安全上下文**。输入验证、整数溢出检查、`IO_STOP_ON_SYMLINK`以及限制可接受的信息类，都无法弥补特权根句柄与绕过访问检查的操作相结合所带来的问题。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="from-protected-write-to-system-execution"></span>从受保护写入到 SYSTEM 执行

当特权进程随后加载被替换的模块时，受保护文件替换原语就能转化为代码执行。在演示的攻击链中，目标路径是`C:\Windows\System32\wuapi.dll`。激活本地服务器 COM 类`{72566E27-1ABB-4EB3-B4F0-EB431CB1CB32}`以获取接口`{b4c1d279-966e-44e9-a9c5-ccaf4a77023d}`，并调用`IWaaSRemediation::LaunchDetectionOnly()`，会导致 SYSTEM 进程加载该 DLL。<sup>[[3]](#references)</sup>

此 COM 调用是一个**激活触发器**，而非[COM 注册表劫持](com-hijacking.md)。文件原语负责植入模块，特权加载程序则负责执行。对于其他受保护写入攻击链，在选择目标之前，应先确认具体映像、DLL 路径、签名策略、位数、导出函数以及可靠的触发方式。有关通用的加载程序分析流程，请参阅[将任意文件写入串联为 DLL 劫持](dll-hijacking/#chaining-an-arbitrary-file-write-into-a-missing-dll-hijack)。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="moving-a-session-0-token-to-the-interactive-desktop"></span>将 Session 0 令牌转移到交互式桌面

由服务加载的载荷通常在 Session 0 中执行。要创建交互式进程，可以通过 `WTSGetActiveConsoleSessionId` 获取活动控制台会话，启用所需的令牌特权，并将当前 SYSTEM 令牌复制为主令牌， 并将其 `TokenSessionId` 设置为活动会话。随后，`CreateProcessAsUserW` 会使用该令牌，并设置 `STARTUPINFO.lpDesktop = L"winsta0\\default"`。<sup>[[3]](#references)[[5]](#references)</sup>

```c
DWORD sid = WTSGetActiveConsoleSessionId();
DuplicateTokenEx(currentToken, MAXIMUM_ALLOWED, NULL,
                 SecurityImpersonation, TokenPrimary, &primary);
SetTokenInformation(primary, TokenSessionId, &sid, sizeof(sid));
si.lpDesktop = L"winsta0\\default";
CreateProcessAsUserW(primary, L"C:\\Windows\\System32\\cmd.exe",
                     NULL, NULL, NULL, FALSE, CREATE_NEW_CONSOLE,
                     NULL, NULL, &si, &pi);
```

在此场景中，设置令牌的会话 ID 需要 `SeTcbPrivilege`。交互式窗口站和桌面也必须授予该令牌访问权限。有关更完整的令牌复制流程，请参阅[从会话 0 复制令牌](sedebug-+-seimpersonate-copy-token.md)。<sup>[[3]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="patch-and-review-guidance"></span>补丁与审查指南

Microsoft 于 2025 年 12 月发布的更新修复了所演示的攻击链。逆向工程发现，修补后的 vSMB 创建路径会拒绝不受信任的调用方在未请求 `FILE_WRITE_DATA` 的情况下请求共享根目录。相关操作也增加了强制访问检查。这会在低权限调用方获得特权根目录之前阻止状态反转。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

驱动程序代码应遵循以下规则：<sup>[[3]](#references)[[4]](#references)</sup>

- 只要代表用户模式请求打开对象，就添加 `OBJ_FORCE_ACCESS_CHECK`。不要将 `OBJ_KERNEL_HANDLE` 视为授权控制。<sup>[[4]](#references)</sup>
- 捕获并验证请求方模式和有效的主体上下文。不要让请求的权限决定是否进入权限更高的执行分支。
- 使用正确的对象类型、访问掩码和 `UserMode` 验证用户句柄。将句柄复制到系统进程中，并不能验证所请求操作的权限。
- 应使目标解析相对于受信任的句柄进行，但要确保该受信任句柄本身是在执行请求方访问检查的情况下打开的。
- 避免在由用户驱动的操作中使用 `File*BypassAccessCheck` 类。如果内部代码确实需要使用这些类，应通过独立于用户可控访问标志的授权决策来限制该路径。
- 修补受影响的系统。当虚拟机平台加载 `storvsp.sys` 时，相关漏洞面才会存在。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Microsoft 安全响应中心 - CVE-2025-59517](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-59517)
- [2] [Microsoft 安全响应中心 - CVE-2025-64673](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-64673)
- [3] [Exodus Intelligence - 从虚拟共享到物理 Shell：利用 Windows 不一致的访问控制实现本地权限提升](https://blog.exodusintel.com/2026/07/27/from-virtual-share-to-physical-shell-leveraging-windows-inconsistent-access-control-for-lpe/)
- [4] [Microsoft Learn - 对象句柄](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-handles)
- [5] [Microsoft Learn - CreateProcessAsUserW 函数](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)

{{#include ../../banners/hacktricks-training.md}}
