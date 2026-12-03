# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony tapsrv 任意 DWORD 写入实现 RCE（TAPI 服务器模式）

{{#include ../../banners/hacktricks-training.md}}

当 Windows Telephony 服务（TapiSrv，`tapisrv.dll`）配置为 **TAPI 服务器**时，它会通过 **命名管道 `\pipe\tapsrv` 向经过身份验证的 SMB 客户端公开 `tapsrv` MSRPC 接口**。异步事件传递中的 CVE-2026-20931 漏洞允许攻击者将一个名义上的邮件槽句柄变成**对由 `NETWORK SERVICE` 可写的现有文件进行受控的 4 字节写入**。公开的攻击链会覆盖 Telephony 管理员列表，随后触发仅限管理员的 DLL 加载，并以 `NETWORK SERVICE` 身份执行。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>攻击面

- **仅在启用时可远程访问**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` 必须允许共享（或通过 `TapiMgmt.msc` / `tcmsetup /c <server>` 配置）。默认情况下，`tapsrv` 仅限本地访问。
- 接口：通过 **SMB 命名管道**提供的 MS-TRP（`tapsrv`），因此攻击者需要有效的 SMB 身份验证。
- 服务帐户：`NETWORK SERVICE`（手动启动，按需运行）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>利用原语：邮件槽路径混淆 → 任意 DWORD 写入
- `ClientAttach(pszDomainUser, pszMachine, ...)` 会初始化异步事件传递。在拉取模式下，服务会执行：
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  且不会验证 `pszDomainUser` 是否为邮件槽路径（`\\*\MAILSLOT\...`）。任何由 `NETWORK SERVICE` 可写的**现有文件系统路径**都会被接受。
- 每次异步事件写入都会将单个 **`DWORD` = `InitContext`**（由攻击者在后续的 `Initialize` 请求中控制）写入已打开的句柄，从而实现**任意位置写入任意值（4 字节）**。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>强制执行确定性写入
1. **打开目标文件**：使用 `pszDomainUser = <existing writable path>` 调用 `ClientAttach`（例如 `C:\Windows\TAPI\tsec.ini`）。
2. 对于每个要写入的 `DWORD`，对 `ClientRequest` 执行以下 RPC 序列：
   - `Initialize`（`Req_Func 47`）：设置 `InitContext = <4-byte value>`，并将 `pszModuleName = DIALER.EXE`（或设为每用户优先级列表中的其他靠前条目）。
   - `LRegisterRequestRecipient`（`Req_Func 61`）：设置 `dwRequestMode = LINEREQUESTMODE_MAKECALL`、`bEnable = 1`（注册线路应用，并重新计算优先级最高的接收方）。
   - `TRequestMakeCall`（`Req_Func 121`）：强制调用 `NotifyHighestPriorityRequestRecipient`，生成异步事件。
   - `GetAsyncEvents`（`Req_Func 0`）：出队并完成写入。
   - 再次调用 `LRegisterRequestRecipient`，并设置 `bEnable = 0`（取消注册）。
   - 调用 `Shutdown`（`Req_Func 86`）以拆除线路应用。
- 优先级控制：通过将 `pszModuleName` 与 `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` 进行比较来选择“优先级最高”的接收方（读取时会模拟客户端身份）。如有需要，可通过 `LSetAppPriority`（`Req_Func 69`）插入你的模块名称。
- 该文件**必须已存在**，因为使用了 `OPEN_EXISTING`。常见的、可由 `NETWORK SERVICE` 写入的候选文件：`C:\Windows\System32\catroot2\dberr.txt`、`C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`、`...\MpSigStub.log`。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>从 DWORD 写入到 TapiSrv 内部的 RCE
1. **授予自己电话服务“管理员”权限**：将 `C:\Windows\TAPI\tsec.ini` 设为目标，并使用上述 4 字节写入追加 `[TapiAdministrators]\r\n<DOMAIN\\user>=1`。启动一个**新**会话（`ClientAttach`），使服务重新读取 INI 文件并为你的帐户设置 `ptClient->dwFlags |= 9`。
2. **仅限管理员的 DLL 加载**：发送 `GetUIDllName`，其中 `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID`，并通过 `dwProviderFilenameOffset` 提供路径。对于管理员，服务会执行 `LoadLibrary(path)`，然后调用导出函数 `TSPI_providerUIIdentify`：
   - 适用于指向真实 Windows SMB 共享的 UNC 路径；某些攻击者的 SMB 服务器会失败并返回 `ERROR_SMB_GUEST_LOGON_BLOCKED`。
   - 替代方法：使用相同的 4 字节写入原语，缓慢地写入本地 DLL，然后加载它。
3. **有效载荷**：该导出函数在 `NETWORK SERVICE` 下执行。最小化的 DLL 可以运行 `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` 并返回非零值（例如 `0x1337`），使服务卸载 DLL，从而确认代码已执行。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>加固 / 检测说明
- 安装 Microsoft 针对 CVE-2026-20931 的安全更新。无论是否安装更新，除非有需要，否则请独立禁用 TAPI 服务器模式，并阻止对 `\pipe\tapsrv` 的远程访问。
- 在打开客户端提供的路径之前，强制执行邮件槽命名空间验证（`\\*\MAILSLOT\`）。
- 收紧 `C:\Windows\TAPI\tsec.ini` 的 ACL 权限并监控更改；对加载非默认路径的 `GetUIDllName` 调用发出警报。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [谁在线？利用 Windows 电话服务中的 RCE 漏洞（CVE-2026-20931）](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft 安全响应中心 — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
