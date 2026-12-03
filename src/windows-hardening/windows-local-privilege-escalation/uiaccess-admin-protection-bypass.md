# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>通过 UIAccess 绕过管理员保护

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述
- Windows AppInfo 公开了内部的 `RAiLaunchAdminProcess` 路径，用于启动辅助功能应用程序的 UIAccess。UIAccess 允许特定交互跨越用户界面特权隔离 (UIPI) 边界；它并不能普遍绕过所有进程安全边界。<sup>[[1]](#references)[[3]](#references)</sup>
- 直接启用 UIAccess 需要使用 `NtSetInformationToken(TokenUIAccess)`，并具备 **SeTcbPrivilege**，因此低特权调用方会依赖该服务。服务会在设置 UIAccess 之前对目标二进制文件执行三项检查：
  - 嵌入的清单包含 `uiAccess="true"`。
  - 由本地计算机根证书存储中信任的任意证书签名（不要求 EKU 或微软证书）。
  - 位于系统驱动器上仅限管理员访问的路径中（例如 `C:\Windows`、`C:\Windows\System32`、`C:\Program Files`，但不包括特定的可写子路径）。
- `RAiLaunchAdminProcess` 启动 UIAccess 应用程序时不会显示同意提示（否则辅助功能工具就无法操作该提示）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>令牌调整与完整性级别
- 如果检查通过，AppInfo 会**复制调用方令牌**、启用 UIAccess，并提高完整性级别 (IL)：
  - 受限管理员用户（用户属于 Administrators 组，但正在以筛选后的权限运行）➜ **高 IL**。
  - 非管理员用户 ➜ IL 提高 **+16 级**，最高为**高**（绝不会分配系统 IL）。
  - 如果调用方令牌已启用 UIAccess，则 IL 保持不变。
- “逐级累加”技巧：UIAccess 进程可以自行禁用 UIAccess，再通过 `RAiLaunchAdminProcess` 重新启动，从而再次提高 16 级 IL。从中 IL 升至高 IL 需要重新启动 255 次（动静很大，但确实可行）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>UIAccess 为何能绕过管理员保护
- UIAccess 允许较低 IL 的进程向较高 IL 的窗口发送窗口消息（绕过 UIPI 筛选）。在**相同 IL** 下，诸如 `SetWindowsHookEx` 这样的经典 UI 原语**确实可以注入代码/加载 DLL**到任何拥有窗口的进程中（包括 COM 使用的**仅消息窗口**）。 
- 管理员保护会在不提示用户的情况下，以**受限用户的身份**启动 UIAccess 进程，但其完整性级别为**高 IL**。一旦攻击者在该高 IL 的 UIAccess 进程中运行任意代码，就可以注入桌面上的其他高 IL 进程（甚至属于其他用户的进程），从而破坏预期的隔离。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>从 HWND 获取进程句柄的原语（`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`）
- 在 Windows 10 1803 及更高版本中，该 API 已移至 Win32k（`NtUserGetWindowProcessHandle`），并可使用调用方提供的 `DesiredAccess` 打开进程句柄。内核路径使用 `ObOpenObjectByPointer(..., KernelMode, ...)`，从而绕过常规的用户模式访问检查。<sup>[[2]](#references)</sup>
- 实际前提：目标窗口必须位于同一桌面上，且 UIPI 检查必须通过。历史上，拥有 UIAccess 的调用方可以绕过未通过的 UIPI 检查，仍然获取内核模式句柄（该问题已通过 CVE-2023-41772 修复）。
- 历史影响：窗口句柄成为获取进程访问权限的**能力凭证**，例如 `PROCESS_DUP_HANDLE`、`PROCESS_VM_READ`、`PROCESS_VM_WRITE` 或 `PROCESS_VM_OPERATION`；调用方通常无法获得这些权限。在官方记录的修复措施推出之前，只要目标公开了窗口（包括仅消息窗口），就可能借此跨越沙盒和受保护进程边界。<sup>[[2]](#references)</sup>
- 实际利用流程：枚举或定位 HWND（例如 `EnumWindows`/`FindWindowEx`），解析所属 PID（`GetWindowThreadProcessId`），调用 `GetProcessHandleFromHwnd`，然后使用返回的句柄执行内存读写或代码劫持操作。
- 修复后的行为：UIPI 检查失败时，UIAccess 不再授予内核模式打开权限，允许的访问权限也限制为旧版挂钩权限集；Windows 11 24H2 增加了进程保护检查以及由功能标志控制的更安全路径。全局禁用 UIPI（`EnforceUIPI=0`）会削弱这些保护。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>安全目录验证弱点（AppInfo `AiCheckSecureApplicationDirectory`）
AppInfo 使用 `GetFinalPathNameByHandle` 解析提供的路径，然后针对硬编码的根目录和排除项执行**字符串允许/拒绝检查**。这种简单的验证会导致多种绕过方式：
- **目录命名流**：可通过在目录本身上使用命名流，绕过被排除的可写目录（例如 `C:\Windows\tracing`），例如 `C:\Windows\tracing:file.exe`。字符串检查只会看到 `C:\Windows\`，因而漏掉被排除的子路径。
- **允许根目录中的可写文件/目录**：`CreateProcessAsUser` **不要求文件具有 `.exe` 扩展名**。将允许根目录下的任意可写文件覆盖为可执行载荷即可奏效；也可以将带签名且 `uiAccess="true"` 的 EXE 复制到任意可写子目录（例如仍然存在时的更新残留目录 `Tasks_Migrated`），从而通过安全路径检查。
- **将 MSIX 安装到 `C:\Program Files\WindowsApps`（已修复）**：非管理员可以安装已签名的 MSIX 包，且这些包会落入未被排除的 `WindowsApps` 目录。在 MSIX 中打包 UIAccess 二进制文件，然后通过 `RAiLaunchAdminProcess` 启动它，即可获得**无需提示的高完整性级别 UIAccess 进程**。Microsoft 通过排除此路径缓解了问题；而受限的 MSIX `uiAccess` 功能本身已要求以管理员身份安装。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>攻击流程（无提示获得高完整性级别）
1. 获取或构建一个**已签名的 UIAccess 二进制文件**（清单中包含 `uiAccess="true"`）。如需进行切实可行的评估，请使用明确授权给实验室的信任材料和路径进行测试；不要将攻击者证书添加到生产机器的本地计算机根证书存储区。
2. 将其放置在 AppInfo 允许列表认可的位置（或利用上述路径验证边缘情况/可写文件）。
3. 调用 `RAiLaunchAdminProcess`，以 UIAccess 和提升的完整性级别**静默**启动它。
4. 从这个高完整性级别的立足点出发，使用**窗口挂钩/DLL 注入**或其他相同完整性级别的操作手段，针对桌面上的另一个高完整性级别进程，从而完全控制管理员上下文。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>枚举候选可写路径
运行 PowerShell 辅助脚本，从所选令牌的视角，查找名义上安全的根目录中可写或可覆盖的对象：<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- 以管理员身份运行以获得更全面的视图；将 `-ProcessId` 设置为低权限进程，以模拟该令牌的访问权限。
- 使用候选项调用 `RAiLaunchAdminProcess` 前，手动筛除已知的不允许子目录。

## <span class="translation-source-anchor" id="related"></span>相关内容

安全桌面辅助功能注册表传播本地权限提升（RegPwn）：

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [通过滥用 UI Access 绕过管理员保护](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [深入解析 GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — UIAccess 应用程序](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
