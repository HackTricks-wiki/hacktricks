# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound 与其他 Active Directory 枚举工具

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> 注意：本页汇集了一些最实用的工具，用于**枚举**和**可视化** Active Directory 关系。若要通过更隐蔽的 **Active Directory Web Services (ADWS)** 通道进行收集，请参阅上方的参考资料。

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer)（Sysinternals）是一款高级**AD 查看器和编辑器**，可用于：

* 以 GUI 浏览目录树
* 编辑对象属性和安全描述符
* 创建/比较快照，以供离线分析

### <span class="translation-source-anchor" id="quick-usage"></span>快速使用指南

1. 启动工具，并使用任意域凭据连接到 `dc01.corp.local`。
2. 通过 `File ➜ Create Snapshot` 创建离线快照。
3. 通过 `File ➜ Compare` 比较两个快照，以发现权限变更。

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) 可从域中提取大量工件（ACL、GPO、信任关系、CA 模板等），并生成**Excel 报告**。

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound（图形可视化）

[BloodHound](https://github.com/SpecterOps/BloodHound) 运用图论，揭示本地部署 AD、Entra ID 中隐藏的权限关系，以及通过 OpenGraph 导入的其他攻击面数据。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>部署（Docker CE）

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>收集器

* `SharpHound.exe` / `Invoke-BloodHound` – 原生或 PowerShell 版本
* `RustHound-CE` – 适用于 Linux、macOS 和 Windows 的跨平台 CE 收集器
* `NetExec --bloodhound` – 从 Linux 快速进行 LDAP 驱动的收集
* `AzureHound` – Entra ID 枚举
* **SoaPy + BOFHound** – ADWS 收集（参见顶部链接）

> BloodHound CE `v8+` 在引入 OpenGraph 后更改了收集器输出格式。从旧版 BloodHound 或较早的 CE 安装升级后，请先使用当前收集器重新运行发现，再导入数据。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>常见的 SharpHound 模式

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

收集器会生成 JSON，并通过 BloodHound 图形界面导入。

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>在未加入域的 Windows 主机上运行 SharpHound

如果你的操作员虚拟机未加入目标域，请将 DNS 指向域控制器，启动一个**仅限网络**的 Shell，确认你可以在域控制器上查看 `SYSVOL`/`NETLOGON`，然后针对远程域进行收集：

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

这适用于临时跳板机或不应加入域的操作员工作站。

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>从 Linux/macOS 进行跨平台收集

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

如果你希望从非 Windows 主机生成兼容 CE 的输出，`RustHound-CE` 是不错的默认选择。<sup>[[2]](#references)</sup> 如果你已经在用 `NetExec` 进行 LDAP 验证或密码喷洒，并希望快速导入图谱，它会很方便。对于非 AD 数据集，可以通过 [ShareHound](../../network-services-pentesting/pentesting-smb/README.md) 等收集器扩展 BloodHound OpenGraph。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder（OpenGraph 路径优先级排序）

当图谱过大、无法手动逐步探索时，可以在 BloodHound CE/OpenGraph 之上使用 [ADPathFinder](https://github.com/NetSPI/AD-PathFinder)。它不只是判断一个主体能否访问某个目标，还会计算多个低权限用户和计算机到高价值对象的最短路径，将重复使用相同边的路径归组， 并指出应优先修复的共有瓶颈。<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

导入 `MSSQLHound` 和 `ConfigManBearPig` 数据后，一项发现就能串联起 [AD CS](ad-certificates.md)、[MSSQL AD 滥用](abusing-ad-mssql.md)、以及 [SCCM 攻击路径](sccm-management-point-relay-sql-policy-secrets.md)，而不是将它们作为彼此独立的线索。<sup>[[4]](#references)</sup> 示例共享路径：

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- 在每条边上追踪**有效安全上下文**。只要某次转换以特权域身份执行，路径就会危及域安全，即便它始于普通用户。
- 归组后的发现非常适合用于**瓶颈修复**：移除一项 SQL 模拟权限、链接服务器信任、证书模板滥用途径或 SCCM 分配，就可能一次性切断许多最短路径。
- 结合**图谱上下文**重新确定“中等”发现的优先级。如果被攻陷的节点存在通往域管理员、域控制器、CA 或 SCCM 站点服务器的后续路径，那么 SMB 签名未启用、WebClient 暴露、委派配置错误或可遭 NTLM 中继的 SQL 服务器都应提高优先级。
- 如果你还有 `NTDS.dit` 输出和 hashcat potfile，`--pwd` 会将破解出的密码与 BloodHound 属性关联起来，方便你快速区分普通密码复用和特权账户、可进行 Kerberoast 攻击的账户、可进行 AS-REP Roast 攻击的账户或路径相关账户上的已破解凭据。

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>特权与登录权限收集

Windows **令牌特权**（例如 `SeBackupPrivilege`、`SeDebugPrivilege`、`SeImpersonatePrivilege`、`SeAssignPrimaryTokenPrivilege`）可以绕过 DACL 检查，因此在整个域范围内映射这些特权，可以发现仅凭 ACL 图谱会遗漏的本地 LPE 路径。**登录权限**（`SeInteractiveLogonRight`、`SeRemoteInteractiveLogonRight`、`SeNetworkLogonRight`、`SeServiceLogonRight`、`SeBatchLogonRight` 及其对应的 `SeDeny*` 项）由 LSA 在令牌生成前强制执行， 且拒绝项优先，因此会实质性限制横向移动（RDP/SMB/计划任务/服务登录）。<sup>[[3]](#references)</sup>

尽可能**以提升后的权限运行收集器**：UAC 会通过 `NtFilterToken` 为交互式管理员创建经过筛选的令牌，剥除敏感特权，并将管理员 SID 标记为仅用于拒绝。如果你在未提升权限的 Shell 中枚举特权，高价值特权将不可见，BloodHound 也不会导入这些关系边。<sup>[[3]](#references)</sup>

现在有两种互补的 SharpHound 收集策略：<sup>[[3]](#references)</sup>

- **GPO/SYSVOL 解析（隐蔽、低权限）：**
  1. 通过 LDAP 枚举 GPO（`(objectCategory=groupPolicyContainer)`），并读取每个 `gPCFileSysPath`。
  2. 从 SYSVOL 获取 `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf`，并解析其中将权限/登录权限名称映射到 SID 的 `[Privilege Rights]` 部分。
  3. 通过 OU/站点/域上的 `gPLink` 解析 GPO 链接，列出已链接容器中的计算机，并将这些权限归属到相应机器。
  4. 优点：普通用户即可执行，而且动静很小；缺点：只能查看通过 GPO 下发的权限（会漏掉本地调整）。

- **LSA RPC 枚举（动静大、准确）：**
  - 在目标上拥有本地管理员权限的上下文中，打开本地安全策略，并针对每项权限/登录权限调用 `LsaEnumerateAccountsWithUserRight`，通过 RPC 枚举已分配的主体。
  - 优点：可捕获本地设置或通过 GPO 之外途径设置的权限；缺点：会产生大量网络流量，而且每台主机都需要管理员权限。

**这些关系揭示的一条示例滥用路径：** `CanRDP` ➜ 用户同时拥有 `SeBackupPrivilege` 的主机 ➜ 启动提升权限的 shell，避免受限令牌 ➜ 利用备份语义读取 `SAM` 和 `SYSTEM` hive 即使 DACL 具有限制 ➜ 导出并离线运行 `secretsdump.py`，恢复本地 Administrator 的 NT 哈希，以便横向移动/权限提升。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>使用 BloodHound 优先处理 Kerberoasting

利用图谱上下文进行有针对性的 Kerberoasting：

1. 使用兼容 ADWS 的收集器一次性收集，然后离线分析：
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. 导入 ZIP，将已失陷主体标记为已控制，并运行内置查询（*可进行 Kerberoasting 的用户*、*通往域管理员的最短路径*），以找出拥有管理员/基础设施权限的 SPN 账户。
3. 根据影响范围确定 SPN 的优先级；破解前检查 `pwdLastSet`、`lastLogon` 和允许的加密类型。
4. 仅请求选定的票据，离线破解，然后使用新获得的访问权限重新查询 BloodHound：
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) 可枚举**组策略对象**并突出显示配置错误。

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) 会对 Active Directory 执行**健康检查**，并生成带有风险评分的 HTML 报告。

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [BloodHound Community Edition v8 发布，推出 OpenGraph：超越 Active Directory 和 Entra ID 的身份攻击路径](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [超越 ACL：使用 BloodHound 绘制 Windows 权限提升路径](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder：在 BloodHound CE 中绘制 OpenGraph 攻击路径](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
