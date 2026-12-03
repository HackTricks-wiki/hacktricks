# WinRM

{{#include ../../banners/hacktricks-training.md}}

WinRM 是 Windows 环境中最方便的**横向移动**传输方式之一，因为它可以通过 **WS-Man/HTTP(S)** 提供远程 shell，无需使用创建 SMB 服务的技巧。如果目标开放了 **5985/5986**，且你的主体获准使用远程管理，通常可以很快从“凭据有效”转到“交互式 shell”。

关于**协议/服务枚举**、侦听器、启用 WinRM、`Invoke-Command` 和通用客户端用法，请参阅：

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>操作人员喜欢 WinRM 的原因

- 使用 **HTTP/HTTPS** 而非 SMB/RPC，因此在 PsExec 式执行遭到阻止时，它往往仍然可用。
- 使用 **Kerberos** 时，无需向目标发送可重复使用的凭据。
- 可通过 **Windows**、**Linux** 和 **Python** 工具（`winrs`、`evil-winrm`、`pypsrp`、`netexec`）顺畅使用。
- 交互式 PowerShell 远程管理会在目标上以经过身份验证的用户上下文启动 **`wsmprovhost.exe`**，这在操作层面上不同于基于服务的执行。

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>访问模型和前提条件

实际上，成功通过 WinRM 横向移动取决于**三个**条件：

1. 目标上有一个 **WinRM 侦听器**（`5985`/`5986`），并且防火墙规则允许访问。
2. 该账户能够向端点**进行身份验证**。
3. 该账户获准**建立远程管理会话**。

获取此类访问权限的常见方式：

- 在目标上拥有**本地管理员**权限。
- 在较新的系统上属于 **Remote Management Users** 组，或在仍认可该组的系统/组件上属于 **WinRMRemoteWMIUsers__** 组。
- 通过本地安全描述符明确委派远程管理权限，或更改 PowerShell 远程管理 ACL。

如果你已经控制了一台具有管理员权限的机器，请记住，你也可以使用此处介绍的技术，**在不加入完整管理员组的情况下委派 WinRM 访问权限**：

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>横向移动期间值得注意的身份验证问题

- **Kerberos 要求使用主机名/FQDN**。如果通过 IP 地址连接，客户端通常会回退到 **NTLM/Negotiate**。
- 在**工作组**或跨信任边界的特殊情况下，NTLM 通常要求使用 **HTTPS**，或在客户端将目标添加到 **TrustedHosts**。
- 在工作组中通过 Negotiate 使用**本地账户**时，UAC 远程限制可能会阻止访问，除非使用内置 Administrator 账户，或设置 `LocalAccountTokenFilterPolicy=1`。
- PowerShell 远程管理默认使用 **`HTTP/<host>` SPN**。在 `HTTP/<host>` 已注册到其他某个服务账户的环境中，WinRM Kerberos 可能会因 `0x80090322` 而失败；请使用带端口限定的 SPN，或在存在该 SPN 时切换为 **`WSMAN/<host>`**。<sup>[[3]](#references)</sup>

如果你在密码喷洒攻击中获取了有效凭据，通过 WinRM 验证它们通常是检查能否借此获得 shell 的最快方式：

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>从 Linux 到 Windows 的横向移动

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>使用 NetExec / CrackMapExec 进行验证和一次性执行

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>使用 Evil-WinRM 获取交互式 shell

`evil-winrm` 仍然是从 Linux 获取交互式 shell 最方便的选择，因为它支持**密码**、**NT 哈希**、**Kerberos 票据**、**客户端证书**、文件传输，以及在内存中加载 PowerShell/.NET。

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Kerberos SPN 特殊情况：`HTTP` 与 `WSMAN`

如果默认的 **`HTTP/<host>`** SPN 导致 Kerberos 认证失败，可以尝试改为请求/使用 **`WSMAN/<host>`** 票据。这种情况会出现在经过加固或配置特殊的企业环境中，例如 `HTTP/<host>` 已关联到另一个服务账户。<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

在滥用 **RBCD / S4U** 后，如果你特意伪造或请求的是 **WSMAN** 服务票据，而不是通用的 `HTTP` 票据，这种方法也很有用。

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>基于证书的身份验证

WinRM 也支持**客户端证书身份验证**，但必须在目标上将证书映射到一个**本地账户**。从攻击者的角度来看，以下情况会涉及这一点：

- 你已经窃取/导出了一个有效的客户端证书及其私钥，且该证书已映射为 WinRM 身份；
- 你滥用了 **AD CS / Pass-the-Certificate**，为某个主体获取证书，然后转向另一种身份验证路径；
- 你所在的环境刻意避免基于密码的远程管理。

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

基于客户端证书的 WinRM 远不如密码/哈希/Kerberos 身份验证常见，但如果环境中存在这种方式，它就能提供一条**无密码横向移动**路径，并且在密码轮换后仍然有效。

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>使用 `pypsrp` 进行 Python 自动化

如果你需要的是自动化，而不是供操作人员使用的 shell，`pypsrp` 可让你通过 Python 使用 WinRM/PSRP，并支持 **NTLM**、**证书身份验证**、**Kerberos** 和 **CredSSP**。<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


如果你需要比高阶 `Client` 封装器更精细的控制，较底层的 `WSMan` + `RunspacePool` API 有助于解决操作中常见的两个问题：

- 将 **`WSMAN`** 指定为 Kerberos 服务/SPN，而不是许多 PowerShell 客户端默认采用的 `HTTP`；
- 连接到**非默认 PSRP 终结点**，例如 **JEA** / 自定义会话配置，而非 `Microsoft.PowerShell`。

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>自定义 PSRP 终结点和 JEA 对横向移动很重要

WinRM 身份验证成功，**并不**总意味着你会进入默认的、不受限制的 `Microsoft.PowerShell` 终结点。成熟的环境可能会开放**自定义会话配置**或 **JEA** 终结点，它们有各自的 ACL 和运行身份行为。<sup>[[1]](#references)</sup>

如果你已经在 Windows 主机上获得代码执行权限，并想了解有哪些远程管理接口可用，可以枚举已注册的终结点：

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

如果存在有用的终结点，请明确指定它，而不是使用默认 shell：

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

实际攻击影响：

- 一个**受限**端点仍可能足以用于横向移动，只要它开放了恰当的 cmdlet/函数来控制服务、访问文件、创建进程，或执行任意 .NET / 外部命令。
- 配置错误的**JEA**角色尤其有价值，例如开放了`Start-Process`等危险命令、范围过大的通配符、可写提供程序，或能让你突破预期限制的自定义代理函数。
- 由**RunAs 虚拟帐户**或**gMSA**支持的端点会改变你所运行命令的有效安全上下文。尤其是，由 gMSA 支持的端点可在**第二跳提供网络身份**，即使普通 WinRM 会话会遇到经典的委派问题。

对于自定义受限端点，应分别检查其有效命令权限和脚本权限：仅凭简短的`Get-Command`列表，并不能证明现有的`.ps1`无法运行。[JEA 角色功能](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities)会明确控制可调用哪些脚本路径；其他自定义端点可能采用不同的会话规则。如果获准运行的脚本使用存储的`SecureString`为另一台主机创建凭据， 那么，未使用显式密钥创建的 blob 会使用[Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring)，通常需要保护该 blob 的用户和计算机上下文才能解密。在将可写源代码或复制的 blob 视为跨主机提权路径之前，请检查脚本的 ACL、允许的调用方式、运行身份以及下游凭据权限。被动枚举期间不要输出受保护的值。

对于接受文件路径的 JEA 自定义函数，应一并检查已注册端点的 ACL、映射的角色功能以及有效运行身份。调用方可能处于`NoLanguage`模式，而函数主体却以系统默认语言模式运行；虚拟帐户也可能拥有本地管理员权限。如果函数用原始字符串前缀检查允许的目录，随后又读取所提供的路径，那么`..`组件可能会解析到该目录之外。边界取决于以函数身份解析后的路径，而不是调用方的语言模式或表面上的前缀。在将可读取的`.psrc`或`.pssc`文件判定为特权文件读取问题之前，请确认可访问的函数及其最终路径验证。请参阅 Microsoft 关于[JEA 角色功能](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities)和[安全注意事项](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations)的指南。

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>基于 Windows 原生功能的 WinRM 横向移动

### `winrs.exe`

`winrs.exe`是内置工具；如果你想要**原生 WinRM 命令执行**，而不打开交互式 PowerShell 远程处理会话，它会很有用：

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

有两个容易忘记、但实际操作中很重要的标志：

- 当远程主体**不是**本地管理员时，通常需要`/noprofile`。
- `/allowdelegate`允许远程 shell 使用你的凭据访问**第三台主机**（例如，命令需要访问`\\fileserver\share`时）。

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

在实际操作中，`winrs.exe`通常会形成类似以下的远程进程链：

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

这一点值得记住，因为它不同于基于服务的执行方式，也不同于交互式 PSRP 会话。

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>使用`winrm.cmd` / WS-Man COM，而非 PowerShell 远程处理

你也可以通过**WinRM 传输**执行命令，而无需使用`Enter-PSSession`：通过 WS-Man 调用 WMI 类。这样传输仍是 WinRM，而远程执行机制则变为**WMI `Win32_Process.Create`**：

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

这种方法在以下情况下很有用：

- PowerShell 日志受到严密监控。
- 你想使用 **WinRM 传输**，但不想采用经典的 PS 远程处理工作流。
- 你正在围绕 **`WSMan.Automation`** COM 对象构建或使用自定义工具。

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>通过 NTLM 中继到 WinRM (WS-Man)

当签名机制阻止 SMB 中继，且 LDAP 中继受到限制时，**WS-Man/WinRM** 仍可能是有吸引力的中继目标。现代版 `ntlmrelayx.py` 包含 **WinRM 中继服务器**，可中继到 **`wsman://`** 或 **`winrms://`** 目标。

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

两点实用说明：

- 当目标接受 **NTLM**，且被中继的主体获准使用 WinRM 时，中继最有用。
- 近期的 Impacket 代码专门处理 **`WSMANIDENTIFY: unauthenticated`** 请求，因此类似 `Test-WSMan` 的探测不会破坏中继流程。

在建立第一个 WinRM 会话后，如需了解多跳限制，请参阅：

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>OPSEC 与检测注意事项

- **交互式 PowerShell 远程处理**通常会在目标上创建 **`wsmprovhost.exe`**。
- **`winrs.exe`** 通常会创建 **`winrshost.exe`**，然后再创建所请求的子进程。
- 自定义 **JEA** 终结点可能会以 **`WinRM_VA_*`** 虚拟帐户或配置的 **gMSA** 身份执行操作；与普通用户上下文的 Shell 相比，这会改变遥测信息和第二跳行为。<sup>[[1]](#references)</sup>
- 预期会产生 **网络登录**遥测信息、WinRM 服务事件，以及在使用 PSRP 而非原始 `cmd.exe` 时产生的 PowerShell 操作日志/脚本块日志。
- 如果只需要执行单条命令，使用 `winrs.exe` 或一次性 WinRM 执行可能比长期运行的交互式远程会话更不易引起注意。
- 如果可使用 Kerberos，优先选择 **FQDN + Kerberos**，而不是 IP + NTLM，以减少信任问题，也避免在客户端进行繁琐的 `TrustedHosts` 更改。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Microsoft：JEA 安全注意事项](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [pypsrp 自述文件](https://github.com/jborean93/pypsrp)
- [3] [Microsoft：通过 WinRM 将 PowerShell 连接到远程服务器时出现错误 `0x80090322`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
