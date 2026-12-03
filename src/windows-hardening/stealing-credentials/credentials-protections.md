# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows 凭据保护

{{#include ../../banners/hacktricks-training.md}}

## WDigest

[WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>) 协议随 Windows XP 引入， 旨在通过 HTTP 协议进行身份验证，并且**在 Windows XP 至 Windows 8.0 以及 Windows Server 2003 至 Windows Server 2012 中默认启用**。此默认设置会导致**密码以明文形式存储在 LSASS**（本地安全机构子系统服务）中。攻击者可以通过执行以下命令，使用 Mimikatz **提取这些凭据**：<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

若要**关闭或开启此功能**，必须将位于以下位置的注册表项 _**UseLogonCredential**_ 和 _**Negotiate**_ _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ 设置为“1”。如果这些注册表项**不存在或设为“0”**，则 WDigest 会**禁用**：

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA 保护（PP 和 PPL 保护进程）

**受保护进程（PP）** 和**轻型受保护进程（PPL）** 是**Windows 内核级保护机制**，旨在防止未经授权地访问 **LSASS** 等敏感进程。**PP 模型**于 **Windows Vista** 中引入，最初是为实施 **DRM** 而创建，并且只允许由**特殊媒体证书**签名的二进制文件受到保护。标记为 **PP** 的进程只能由其他**同样为 PP** 且具有**相同或更高保护级别**的进程访问；即便如此，除非有明确授权，**也只能使用有限的访问权限**。

**PPL** 于 **Windows 8.1** 中引入，是 PP 的更灵活版本。它通过根据**数字签名的 EKU（增强型密钥用法）** 字段引入 **“保护级别”**，从而支持**更广泛的应用场景**（例如 LSASS、Defender）。保护级别存储在 `EPROCESS.Protection` 字段中，该字段是一个 `PS_PROTECTION` 结构，其中包含：
- **类型**（`Protected` 或 `ProtectedLight`）
- **签名者**（例如 `WinTcb`、`Lsa`、`Antimalware` 等）

此结构被打包为一个字节，用于确定**谁可以访问谁**：
- **较高的签名者值可以访问较低的值**
- **PPL 无法访问 PP**
- **未受保护的进程无法访问任何 PPL/PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>从攻击角度来看需要了解的内容

- 当 **LSASS 以 PPL 运行时**，在普通管理员上下文中使用 `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` 尝试打开它会**失败并返回 `0x5 (Access Denied)`**，即使已启用 `SeDebugPrivilege` 也是如此。
- 你可以使用 Process Hacker 等工具**检查 LSASS 的保护级别**，也可以通过编程读取 `EPROCESS.Protection` 值来检查。
- LSASS 通常会采用 `PsProtectedSignerLsa-Light`（`0x41`），**只有由更高级别签名者签名的进程才能访问**，例如 `WinTcb`（`0x61` 或 `0x62`）。
- PPL 是**仅限用户态的限制**；**内核级代码可以完全绕过它**。
- 如果能够执行内核 shellcode，或者**利用具有适当访问权限的高权限进程**，LSASS 采用 PPL **并不能阻止凭据转储**。
- **启用或移除 PPL** 需要重启或调整 **Secure Boot/UEFI 设置**；即使还原注册表更改，这些设置也可能使 PPL 配置继续生效。
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>在启动时创建 PPL 进程（有文档说明的 API）

Windows 提供了一种有文档说明的方法：在创建子进程时，使用扩展启动属性列表为其请求一个受保护进程轻型（PPL）级别。这不会绕过签名要求——目标映像必须使用所请求的签名者类别进行签名。

C/C++ 中的最简流程：

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

说明和限制：
- 使用 `STARTUPINFOEX` 和 `InitializeProcThreadAttributeList` 及 `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`，然后将 `EXTENDED_STARTUPINFO_PRESENT` 传递给 `CreateProcess*`。<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- 保护级别 `DWORD` 可设置为 `PROTECTION_LEVEL_WINTCB_LIGHT`、`PROTECTION_LEVEL_WINDOWS`、`PROTECTION_LEVEL_WINDOWS_LIGHT`、`PROTECTION_LEVEL_ANTIMALWARE_LIGHT` 或 `PROTECTION_LEVEL_LSA_LIGHT` 等常量。
- 只有映像使用对应签名者类别进行签名时，子进程才会以 PPL 身份启动；否则进程创建会失败，通常会返回 `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`。
- 这不是一种绕过手段——这是一个受支持的 API，旨在供经过适当签名的映像使用。它适用于加固工具或验证受 PPL 保护的配置。

使用最简加载器的 CLI 示例：<sup>[[1]](#references)</sup>
- 反恶意软件签名者：`CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA 轻型签名者：`CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**绕过 PPL 保护的选项：**

如果想在 PPL 保护下转储 LSASS，主要有 3 种方法：
1. 使用**已签名的内核驱动程序（例如 Mimikatz + mimidrv.sys）** **移除 LSASS 的保护标志**：

![Mimikatz mimidrv 驱动程序输出，显示与凭据保护的交互](../../images/mimidrv.png)

2. **自带易受攻击的驱动程序（BYOVD）**，以运行自定义内核代码并禁用保护。借助 **PPLKiller**、**gdrv-loader** 或 **kdmapper** 等工具即可实现。
3. 从另一个已打开 LSASS 句柄的进程（例如 AV 进程）**窃取现有的 LSASS 句柄**，然后将其**复制**到自己的进程中。这正是 `pypykatz live lsa --method handledup` 技术的基础。
4. **滥用某些特权进程**，让其允许你将任意代码加载到自身地址空间或另一个特权进程中，从而有效绕过 PPL 限制。你可以在 [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) 或 [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump) 中查看相关示例。

**检查 LSASS 的 LSA 保护当前状态（PPL/PP）**：

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

运行 **`mimikatz privilege::debug sekurlsa::logonpasswords`** 时，由于此保护，可能会失败并返回错误代码 `0x00000005`。

- 有关此检查的更多信息，请参阅 [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## <span class="translation-source-anchor" id="credential-guard"></span>凭据保护器

**凭据保护器**是 **Windows 10（企业版和教育版）** 独有的功能，它使用 **虚拟安全模式 (VSM)** 和 **基于虚拟化的安全性 (VBS)** 来增强计算机凭据的安全性。它利用 CPU 虚拟化扩展，将关键进程隔离在受保护的内存空间中，使其不受主操作系统访问。这种隔离确保即使内核也无法访问 VSM 中的内存，从而有效保护凭据免受 **哈希传递** 等攻击。**本地安全机构 (LSA)** 以信任程序的形式在此安全环境中运行，而主操作系统中的 **LSASS** 进程仅充当与 VSM 的 LSA 通信的媒介。

默认情况下，**凭据保护器**不会启用，需要在组织内手动激活。它对于增强针对 **Mimikatz** 等工具的安全性至关重要，因为这些工具提取凭据的能力会受到限制。不过，攻击者仍可利用漏洞，通过添加自定义的 **安全支持提供程序 (SSP)**，在登录尝试期间捕获明文凭据。

要验证 **Credential Guard** 的激活状态，可以检查位于 _**LsaCfgFlags**_ 下的 _**HKLM\System\CurrentControlSet\Control\LSA**_。值为“**1**”表示已启用并带有 **UEFI 锁定**，“**2**”表示已启用但未锁定，而“**0**”表示未启用。此注册表检查虽然是有力的指示，但并非启用凭据保护器的唯一操作。网上提供了启用此功能的详细指南和 PowerShell 脚本。

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

如需全面了解如何在 Windows 10 中启用 **凭据保护器**，以及如何在兼容的 **Windows 11 企业版和教育版（版本 22H2）** 系统中自动启用该功能， 请参阅 [Microsoft 文档](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)。<sup>[[9]](#references)</sup>

有关如何实现自定义 SSP 以捕获凭据的更多详情，请参阅[本指南](../active-directory-methodology/custom-ssp.md)。

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP 受限管理员模式

**Windows 8.1 和 Windows Server 2012 R2** 引入了多项新的安全功能，其中包括 _**RDP 受限管理员模式**_。此模式旨在通过降低与[**哈希传递**](https://blog.ahasayen.com/pass-the-hash/)攻击相关的风险来增强安全性。

传统上，通过 RDP 连接到远程计算机时，凭据会存储在目标计算机上。这会带来重大安全风险，尤其是在使用具有较高权限的帐户时。不过，随着 _**受限管理员模式**_ 的引入，这种风险大幅降低。

使用命令 **mstsc.exe /RestrictedAdmin** 发起 RDP 连接时，系统会在不将凭据存储到远程计算机上的情况下完成身份验证。这种方法可确保在发生恶意软件感染，或恶意用户获得远程服务器访问权限时，您的凭据不会遭到泄露，因为这些凭据并未存储在服务器上。

请注意，在**受限管理员模式**下，尝试从 RDP 会话访问网络资源时不会使用您的个人凭据，而是使用**计算机的身份**。

此功能是保护远程桌面连接、避免敏感信息在安全漏洞事件中暴露的重要进展。

![用于说明凭据提取背景的 Windows RAM 内存示意图](../../images/RAM.png)

如需了解更多详细信息，请访问[此资源](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>缓存的凭据

Windows 通过**本地安全机构 (LSA)** 保护**域凭据**，并使用**Kerberos**和**NTLM**等安全协议支持登录过程。Windows 的一项重要功能是能够缓存**最近十次域登录信息**，确保即使在**域控制器脱机**时，用户仍能访问自己的计算机——这对经常离开公司网络的笔记本电脑用户来说尤其有用。

缓存的登录次数可通过特定的**注册表项或组策略**进行调整。可使用以下命令查看或更改此设置：

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

对这些缓存凭据的访问受到严格控制，只有 **SYSTEM** 帐户拥有查看它们所需的权限。需要访问这些信息的管理员必须使用 SYSTEM 用户权限操作。凭据存储于：`HKEY_LOCAL_MACHINE\SECURITY\Cache`

可以使用**Mimikatz**，通过命令 `lsadump::cache` 提取这些缓存凭据。

如需了解更多详情，请参阅原始[来源](http://juggernaut.wikidot.com/cached-credentials)。<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>受保护的用户

加入**受保护的用户组**可为用户带来多项安全增强措施，进一步防范凭据被盗和滥用：

- **凭据委派 (CredSSP)**：即使已启用**允许委派默认凭据**组策略设置，也不会缓存受保护用户的明文凭据。
- **Windows Digest**：从**Windows 8.1 和 Windows Server 2012 R2**开始，无论 Windows Digest 的状态如何，系统都不会缓存受保护用户的明文凭据。
- **NTLM**：系统不会缓存受保护用户的明文凭据或 NT 单向函数 (NTOWF)。
- **Kerberos**：对于受保护用户，Kerberos 身份验证不会生成 **DES** 或 **RC4 密钥**，也不会缓存明文凭据或初始票证授予票证 (TGT) 获取之后的长期密钥。
- **脱机登录**：受保护用户在登录或解锁时不会创建缓存的验证器，因此这些帐户不支持脱机登录。

作为**受保护的用户组**成员的用户一旦登录设备，这些保护措施便会立即启用。这可确保落实关键安全措施，防范各种凭据泄露方式。

如需了解更多详细信息，请参阅官方[文档](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)。<sup>[[10]](#references)</sup>

**表格来源：** [**文档**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)。<sup>[[11]](#references)</sup>

| Windows Server 2003 初始发布版 | Windows Server 2003 SP1 及更高版本 | <p>Windows Server 2012，<br>Windows Server 2008 R2，<br>Windows Server 2008</p> | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| 账户操作员       | 账户操作员        | 账户操作员                                                             | 账户操作员            |
| 管理员           | 管理员            | 管理员                                                                 | 管理员                |
| 管理员组          | 管理员组           | 管理员组                                                                | 管理员组               |
| 备份操作员        | 备份操作员         | 备份操作员                                                              | 备份操作员             |
| 证书发布者         |                          |                                                                               |                              |
| 域管理员           | 域管理员            | 域管理员                                                                 | 域管理员                |
| 域控制器      | 域控制器       | 域控制器                                                            | 域控制器           |
| 企业管理员       | 企业管理员        | 企业管理员                                                             | 企业管理员            |
|                         |                          |                                                                               | 企业密钥管理员        |
|                         |                          |                                                                               | 密钥管理员                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| 打印操作员         | 打印操作员          | 打印操作员                                                               | 打印操作员              |
|                         |                          | 只读域控制器                                                  | 只读域控制器 |
| 复制程序              | 复制程序               | 复制程序                                                                    | 复制程序                   |
| 架构管理员           | 架构管理员            | 架构管理员                                                                 | 架构管理员                |
| 服务器操作员        | 服务器操作员         | 服务器操作员                                                              | 服务器操作员             |

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [CreateProcessAsPPL – 最小化 PPL 进程启动器](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX 结构（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – 背景与内部机制](https://itm4n.github.io/lsass-runasppl/)
- [6] [RDP 的受限管理员模式](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [缓存凭据 - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest 身份验证（Microsoft TechNet）](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [管理 Windows Defender Credential Guard（Microsoft Learn）](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [受保护用户安全组（Microsoft Learn）](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [附录 C：Active Directory 中的受保护帐户和组（Microsoft Learn）](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
