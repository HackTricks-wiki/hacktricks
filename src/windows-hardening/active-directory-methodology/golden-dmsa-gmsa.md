# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Golden gMSA/dMSA 攻击（离线推导托管服务帐户密码）

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

Windows 托管服务帐户是域主体，旨在运行服务，而无需管理员处理长期有效的密码：

1. **gMSA**（组托管服务帐户）可供通过 `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword` 授权的计算机使用。
2. **dMSA**（委派托管服务帐户）于 **Windows Server 2025** 中引入。它将常规身份验证绑定到经过授权的机器身份，并可通过迁移工作流替代旧式服务帐户。

不要将 **Golden dMSA** 与 **BadSuccessor** 混淆。Golden dMSA 需要攻陷 KDS 根密钥材料并推导托管帐户密钥；而 [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) 则滥用对 dMSA 对象及其迁移属性的控制权。

DC 不会为每个 gMSA 存储独立生成的明文密码。它会根据 **KDS 根密钥**、按时间索引的组密钥分发协议 (GKDI) 密钥以及帐户 SID 推导帐户密码。根密钥对象是位于 `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...` 下的 `msKds-ProvRootKey` 对象；敏感值为 `msKds-RootKeyData`。`msDS-ManagedPasswordId` **不是 GUID**：它是一个二进制密钥标识符，包含 KDS 根密钥 GUID、GKDI `L0`/`L1`/`L2` 索引以及域/林元数据。DC 使用标签 `GMSA PASSWORD` 和二进制 SID 作为上下文应用 KDF，然后仅向获准检索 gMSA 密码的主体公开 `MSDS-MANAGEDPASSWORD_BLOB`。<sup>[[2]](#references)</sup>

在操作方式上，dMSA 通常有所不同：其机密应保留在 DC 上，KDC 则向经过授权的机器颁发凭据。不过，dMSA 复用了底层的 KDS/GKDI 密码推导机制。Golden dMSA 会直接重建该机密，因此绕过预期的机器绑定流程以及服务主机上的 Credential Guard。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Golden gMSA / Golden dMSA 攻击

提取 KDS 根密钥后，攻击者无需读取 `msDS-ManagedPassword`，即可推导与该密钥关联的帐户密码。只要被攻陷的根密钥仍在使用，这种方法就能绕过针对每个帐户的密码检索 ACL，并在常规托管密码轮换后继续有效。对于 gMSA，可读取的 `msDS-ManagedPasswordId` 通常会提供准确的密钥标识符。对于受 ACL 限制的 dMSA，Golden dMSA 可将缺失的标识符范围缩小到仅 **1,024 个候选值**。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>前提条件

* 相关 KDS 根密钥对象，通常通过企业管理员 / 林根域管理员权限、可写 DC 上的 `SYSTEM` 权限，或从暴露的可写 DC 数据库或备份中获取。<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* 目标帐户的 SID、DNS 域、林名称和 `sAMAccountName`。<sup>[[1]](#references)[[2]](#references)</sup>
* 直接计算 gMSA 密码时，需要其 base64 编码的 `msDS-ManagedPasswordId`；对于 Golden dMSA，也可以对其进行猜测。<sup>[[1]](#references)[[2]](#references)</sup>
* 一台安装了 .NET Framework 4.7.2 的 x64 Windows 主机，用于运行 [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA)。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>阶段 1 - 提取 KDS 根密钥

`GoldenDMSA` 和 [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) 会将根密钥对象字段导出为 base64 blob。如果未指定域参数，这些工具会查询林根，并要求具备适当的目录特权访问权限。<sup>[[1]](#references)[[2]](#references)</sup> 指定域/林参数后，可写 DC 上的 `SYSTEM` 可查询该 DC 本地的配置命名上下文副本。<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

记录根密钥 GUID 和 base64 根密钥 blob。单独导出注册表 `SECURITY`/`SYSTEM` hive 并不能代表 KDS 根密钥：权威材料位于 AD Configuration 分区中。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>阶段 2 - 枚举 gMSA / dMSA 对象

对于 gMSA，获取 `sAMAccountName`、`objectSid` 和二进制格式的 `msDS-ManagedPasswordId`。即使调用者无权检索 `msDS-ManagedPassword`，通常仍可读取后者。<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

dMSA 的默认 ACL 可能会阻止低权限 LDAP 枚举。`GoldenDMSA info` 可以查询 LDAP，也可以枚举候选 RID，并通过 `\PIPE\lsarpc` 上的 `LsaLookupSids` 解析 SID，随后区分 dMSA、计算机账户和 gMSA。<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>阶段 3 - 重构或猜测 `msDS-ManagedPasswordId`

密钥标识符包含 `L0Index`、`L1Index` 和 `L2Index`，而不是账户创建时间戳后跟随机位。Semperis 发现，密码生成路径不会使用候选 `L0Index`，而 `L1Index` 和 `L2Index` 的取值范围都限制在 `0..31`。因此，知道根密钥 GUID、域、林和 SID 的攻击者可以构造全部 `32 * 32 = 1,024` 个候选标识符。<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

派生过程是离线的，但识别当前有效的候选项通常需要进行身份验证尝试。这可能会在找到有效密钥之前，产生一阵 Kerberos 预身份验证或 NTLM 验证失败。对于 AES Kerberos 密钥，该工具使用的托管帐户盐值为 `UPPERCASE.DNS.DOMAIN` + `host` + 不带末尾 `$` 的小写帐户 UPN（例如，`EXAMPLE.LOCALhostsvc_dmsa.example.local`）。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>阶段 4 - 计算并使用密码

如果已知确切标识符，则计算 256 字节密码缓冲区，并将其转换为 NTLM/AES 素材。这些工具打印的 base64 值是编码后的密码缓冲区，**而不是** LDAP `MSDS-MANAGEDPASSWORD_BLOB` 本身。<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

NTLM 结果可用于接受 NTLM 的场景；AES 密钥可用于仅支持 AES 的托管账户进行 overpass-the-hash / TGT 请求。这会让攻击者获得被攻陷的托管服务账户所拥有的权限、SPN、委派配置和资源访问权，而无需将攻击者的计算机添加到 `PrincipalsAllowedToRetrieveManagedPassword`。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>从域控制器数据库备份进行离线派生

有关数据库获取方法，请参阅[窃取 Windows 凭据](../stealing-credentials/)。

如果你已经从**可写**域控制器获取了 `ntds.dit` 副本，DSInternals 的 `Get-ADDBServiceAccount` 会从该副本中读取 gMSA/dMSA 对象和 KDS 根密钥，并派生托管账户的 NT 哈希和 Kerberos 密钥，无需进行 LDAP 查询或在线 dMSA 候选项验证循环。<sup>[[6]](#references)[[7]](#references)</sup>它不需要 `SYSTEM` hive 或 BootKey，因为这些输入在数据库中未加密。<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` 用于选择要派生的密钥周期，因此，即使是较旧的备份，只要其中包含该账户以及仍在使用的 KDS 根密钥，**就**可能得到当前或未来的密钥。<sup>[[6]](#references)[[7]](#references)</sup> 这并非通过 RODC 备份的途径：`msKds-RootKeyData` 位于 RODC 筛选属性集中，而且该 cmdlet 不支持 RODC 数据库。<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>跨域配置分区滥用

KDS 根密钥对象位于林配置命名上下文中。<sup>[[5]](#references)</sup> 其密钥材料会复制到子域中的可写 DC，但 `msKds-RootKeyData` 会从 RODC 中筛除。<sup>[[5]](#references)[[6]](#references)</sup> 因此，子域可写 DC 上的 `SYSTEM` 可以从本地副本读取林根 KDS 材料，尽管子域 Domain Admins 无法直接从林根 DC 读取该对象。<sup>[[5]](#references)</sup> 如果攻击者还可以读取父域 gMSA 的 `msDS-ManagedPasswordId`，GoldenGMSA 就能计算该父域账户的密码；SID 过滤无法阻止这种加密攻击。<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>检测、遏制与恢复

* 在 **Master Root Keys** 容器上配置 SACL，并将其继承到 `msKds-ProvRootKey` 对象，以审计对 `msKds-RootKeyData` 的成功读取。启用目录服务访问审核后，在线提取会生成安全事件 **4662**；调查非预期 DC 或 Tier-0 操作员发起的访问。还应审核对这些 SACL 和根密钥对象 ACL 的更改。<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* 子域到父域攻击会从受侵子 DC 的本地副本读取 KDS 对象，因此林根域可能无法观察到该读取。在父域中，审核对 `msDS-GroupManagedServiceAccount` 对象上的 `msDS-ManagedPasswordId`（架构 GUID `0e78295a-c6d3-0a40-b491-d62251ffa0a6`）的成功读取，并调查来自其他域的主体发起的读取。<sup>[[5]](#references)</sup>
* 将 KDS 对象访问与托管帐户的异常登录，以及针对以 `$` 结尾的服务帐户的大量 Kerberos/NTLM 失败相关联。先前窃取数据库/备份后进行的离线计算，不会被在线 DC 发现。<sup>[[1]](#references)[[3]](#references)</sup>
* 根密钥泄露后，普通的密码轮换并不足够。Microsoft 当前的恢复流程会创建新的 KDS 根密钥、重启所有相关 DC 上的 KDS，并将受影响的帐户迁移到该密钥。如果泄露范围/时间未知，且无法接受等待安全轮换，则替换所有使用了被攻陷密钥的 gMSA；如果已知泄露范围，Microsoft 提供了通过权威还原强制安全轮换的工作流程。在删除旧密钥之前，验证 `msDS-ManagedPasswordId` 中的新密钥 GUID。<sup>[[4]](#references)</sup>
* 将 DC 数据库和备份访问权限、Configuration 分区复制权限，以及 KDS 根密钥管理视为 Tier-0。降低 `ManagedPasswordIntervalInDays` 可以缩短部分恢复窗口，但无法撤销已被攻陷的根密钥。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>工具

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - 从可写 DC 的数据库备份中离线派生托管帐户密钥。<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - dMSA/gMSA 枚举、标识符生成、1,024 个候选值验证、密码计算，以及 NTLM/AES 转换。<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - gMSA/KDS 枚举，以及在线、离线和跨域密码计算。<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) 和 [`Impacket`](https://github.com/fortra/impacket) - 在授权测试中使用或验证派生出的 NTLM/AES 密钥。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Golden dMSA - 委派托管服务帐户的身份验证绕过](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [gMSA Active Directory 攻击](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Semperis/GoldenDMSA GitHub 仓库](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - 如何从 Golden gMSA 攻击中恢复](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [SID 筛选器是域之间的安全边界吗？第 5 部分 - Golden gMSA 信任攻击](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - 将 ntds.dit 文件榨取到最后一滴](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - Get-ADDBServiceAccount 文档](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
