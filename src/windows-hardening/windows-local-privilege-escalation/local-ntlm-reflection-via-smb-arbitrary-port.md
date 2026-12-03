# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>通过 SMB 任意端口进行本地 NTLM 反射

{{#include ../../banners/hacktricks-training.md}}

近期的 Windows 版本新增了**对备用 TCP 端口的 SMB 客户端支持**。当攻击者能够执行以下操作时，此功能可被滥用，将**本地 NTLM 身份验证**转变为**SYSTEM 本地权限提升**：<sup>[[1]](#references)</sup>

1. 在攻击者控制的侦听器上，通过**非 445 端口**建立 SMB 连接
2. 保持该 TCP 连接处于活动状态
3. 诱使**本地高权限客户端**访问**同一个 SMB 共享路径**
4. 将由此产生的**本地 NTLM 身份验证**中继回该计算机真正的 SMB 服务

这正是**CVE-2026-24294**背后的攻击原语，该漏洞已于**2026 年 3 月**修复。<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>原理

较早的 CMTI / 序列化 SPN 反射技巧请参阅此处：

{{#ref}}
../ntlm/README.md
{{#endref}}

这个较新的变体**不**需要封送的主机名，而是利用了 SMB 客户端的两种行为：<sup>[[1]](#references)</sup>

- 在**Windows 11 24H2**和**Windows Server 2025**中支持**备用端口**，用户可通过`net use \\host\share /tcpport:<port>`使用此功能
- **SMB 连接重用 / 多路复用**，即多个经过身份验证的会话可以共用同一个 TCP 连接

这意味着低权限用户可以先通过 SMB 客户端，连接到攻击者在高位端口上运行的 SMB 服务器并建立 TCP 连接，然后诱使高权限服务访问**完全相同的 UNC 路径**。如果 Windows 决定重用现有 TCP 连接，高权限 NTLM 交互就会通过攻击者控制的传输通道发送，并可被中继到本地 SMB 服务器。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>前提条件

- 目标支持 SMB 备用端口：<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** 或更高版本
  - **Windows Server 2025** 或更高版本
- 攻击者可以在选定的高位端口上运行本地或远程 SMB 服务器
- 攻击者可以诱使高权限服务访问 UNC 路径
- 高权限身份验证必须是**本地 NTLM 身份验证**
- 目标必须可被中继：<sup>[[1]](#references)</sup>
  - Synacktiv 报告称，该方法在**Windows Server 2025**上默认有效
  - 他们的攻击链在**Windows 11 24H2**上**无法**奏效，因为该版本默认强制启用出站 SMB 签名

## <span class="translation-source-anchor" id="userland-and-internals"></span>用户态与内部机制

从命令行看，这项功能很简单：

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

在程序中，客户端会使用 `WNetAddConnection4W`，并传入未公开的 `lpUseOptions` 数据。相关选项是 `TraP`（传输参数），它最终会通过 FSCTL 传递到内核 SMB 客户端，并由 `mrxsmb` 解析。<sup>[[1]](#references)[[3]](#references)</sup>

重要的实用注意事项：<sup>[[1]](#references)</sup>

- **UNC 语法仍然没有端口字段**
- **`net use` 是按登录会话区分的**
- 绕过方法仍然有效，因为 **TCP 连接和 SMB 会话是两个独立对象**
- 如果利用依赖于 SMB 客户端重用先前创建的 TCP 连接，则必须重用**同一个共享路径**

## <span class="translation-source-anchor" id="exploitation-flow"></span>利用流程

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. 创建由攻击者控制的 SMB 传输

在高位端口上运行 SMB 服务器，并让 Windows 连接到该服务器：

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

服务器可以接受你控制的任意凭据对，例如 `user:user`。这一步的目的还不是提权，而只是让 Windows SMB 客户端与监听器建立并保持一个可重复使用的 TCP 连接。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. 诱使特权服务连接到同一个 UNC 路径

使用 **PetitPotam** 等诱导手段，针对**同一个** `\\192.168.56.3\share` 路径发起攻击。如果被诱导的客户端具有特权，且目标名称是本地名称（`localhost` 或本地 IP/主机名），Windows 就会执行 **NTLM 本地身份验证**。

由于 TCP 连接被重用，这次特权 NTLM 身份验证交换会传送到攻击者的 SMB 服务，而不是直接传送到真正的本地 SMB 服务器。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. 将特权身份验证中继回本地 SMB

由攻击者控制的 SMB 服务会将特权 NTLM 身份验证交换转发给 `ntlmrelayx.py`，后者再将其中继到本机真正的 SMB 监听器，并以 `NT AUTHORITY\SYSTEM` 身份获取会话。<sup>[[1]](#references)</sup>

公开文章中使用的典型工具：<sup>[[1]](#references)</sup>

- 在自定义端口上运行 `smbserver.py`，通过重用的 TCP 连接接收特权身份验证
- 使用 `ntlmrelayx.py` 将捕获的 NTLM 中继到本地 SMB
- 使用 `PetitPotam.exe` 或其他诱导手段，迫使特权身份验证发生

## <span class="translation-source-anchor" id="operator-notes"></span>操作人员须知

- 这是一种**本地权限提升**技术，而不是通用的远程中继技巧<sup>[[1]](#references)</sup>
- 由攻击者控制的 SMB 服务必须在最初用于挂载共享的**同一个 TCP 连接**上处理特权身份验证<sup>[[1]](#references)</sup>
- 如果被强制访问的目标命中**不同的共享路径**，Windows 可能会建立不同的连接，导致攻击链中断<sup>[[1]](#references)</sup>
- 即使任意端口步骤成功，SMB 签名要求也可能使中继攻击失败<sup>[[1]](#references)</sup>
- 如果你只有 Kerberos 凭据，或无法强制使用本地 NTLM，那么这个特定变体并不足以奏效<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>检测与加固

- 安装**CVE-2026-24294**的补丁，该补丁于**2026 年 3 月补丁星期二**发布<sup>[[4]](#references)</sup>
- 留意通过**非默认 SMB 端口**使用`net use`或`New-SmbMapping`的情况<sup>[[1]](#references)</sup>
- 对工作站或服务器向**高 TCP 端口**发起的异常出站 SMB 流量发出警报<sup>[[1]](#references)</sup>
- 检查诸如 **EFSRPC / PetitPotam 式**触发器等强制身份验证诱导机会<sup>[[1]](#references)</sup>
- 尽可能强制实施 SMB 签名；Synacktiv 特别指出，这阻止了他们在 Windows 11 24H2 上进行中继攻击<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Synacktiv - 绕过 Windows 身份验证反射缓解措施以获取 SYSTEM Shell - 第 1 部分](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - 为 Windows Server 2025 配置备用 SMB 端口](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
