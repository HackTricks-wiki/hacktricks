# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD 动态对象（dynamicObject）反取证

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>机制与检测基础

- 使用辅助类 **`dynamicObject`** 创建的任何对象都会获得 **`entryTTL`**（倒计时秒数）和 **`msDS-Entry-Time-To-Die`**（绝对过期时间）。当 `entryTTL` 达到 0 **且对象没有后代**时，垃圾回收器会将其删除，不留墓碑或回收站记录，从而抹除创建者和时间戳信息，并阻止恢复。<sup>[[4]](#references)</sup>
- **`entryTTL` 是一种操作性/构造属性**：在 LDAP 查询中必须显式请求。可在过期前更新 `entryTTL`，或通过 LDAP TTL 刷新 OID **`1.3.6.1.4.1.1466.101.119.1`** 来刷新 TTL。
- TTL 最小值/默认值是林范围的 AVA，位于 **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**：`DynamicObjectMinTTLSeconds=<seconds>` 和 `DynamicObjectDefaultTTLSeconds=<seconds>`。Microsoft 将 **86400s** 记为默认 TTL，将 **900s** 记为默认最小有效 TTL；`entryTTL` 架构范围为 **1–31557600s**（一秒至一年）。<sup>[[3]](#references)</sup> 动态对象在 **Configuration/Schema 分区中不受支持**。
- **无法将静态对象转换为动态对象**，过期后也没有墓碑阶段。事件响应团队不能依赖已删除对象控制或回收站；必须在 GC 将对象移除前捕获活动对象及其元数据。
- 刷新操作对 **副本敏感**：如果 TTL 在临近过期时才续期，另一个可写副本或 GC 仍可能在刷新复制完成前于本地删除该对象。因此，极短 TTL 最适用于攻击者知道哪个 DC 会处理滥用操作的情况；防御者在分诊期间则应查询**所有命名上下文/副本**。
- 在运行时间较短（<24h）的 DC 上，删除可能延迟几分钟，从而留下一个很短的响应窗口来查询/备份属性。可通过**针对携带 `entryTTL`/`msDS-Entry-Time-To-Die` 的新对象发出警报**，并与孤立 SID/失效链接进行关联来检测。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>过期关系图与引用清理边缘情况

- 动态对象下的每个后代都必须是动态对象。过期的动态父对象只有在成为叶节点后才会被垃圾回收；如果某个后代的 `msDS-Entry-Time-To-Die` 更晚，DC 会将父对象的过期时间延后至所有后代中过期时间最晚者之后。因此，可写动态子树可以**固定/延长一个看似即将消失的父对象**：请枚举整个子树，不要将父对象当前观察到的 `entryTTL` 当作清理期限。<sup>[[4]](#references)</sup>
- 过期清理会**感知架构链接**。副本会移除引用已删除动态对象的链接属性值，但保留非链接属性值。通常，正向/反向链接成员关系会被清理；但 `primaryGroupID` 等整数/SID/字符串引用、嵌入在 `nTSecurityDescriptor` 中的 SID，或 `gPLink` 文本可能会作为取证残留留存。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>快速枚举/实时分诊

- 从 RootDSE 查询**所有 `namingContexts`**，而不只是域 NC。动态对象滥用可能发生在 **`DomainDnsZones`/`ForestDnsZones`**（`dnsNode`）或应用程序分区中。
- 对象仍然存在时，立即导出**复制元数据**以及任何链接属性/ACL。过期后，你可能只剩下**失效的 `gPLink` 值、孤立 SID 或缓存的 DNS 答案**。<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>通过自删除计算机规避 MAQ

- 默认的 **`ms-DS-MachineAccountQuota` = 10** 允许任何已验证用户创建计算机。在创建时添加 `dynamicObject`，即可让计算机自行删除，在抹除证据的同时**释放配额名额**。
- 在 `New-MachineAccount` 中调整 Powermad（objectClass 列表）：
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- 如果请求的 TTL **低于 `DynamicObjectMinTTL`**，服务器可能会根据创建路径进行调整或拒绝；在许多域中，有效下限为 **900s**，而回退/默认值仍为 **86400s**。ADUC 可能会隐藏 `entryTTL`，但 LDP/LDAP 查询可以显示它。
- 只要对象仍然存在，防御者就仍可从计算机对象上的 **`msDS-CreatorSID`** 找回非特权创建者。动态计算机过期后，这项归属信息会随对象一起消失。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>隐蔽的主组成员身份

- 创建一个**动态安全组**，然后将用户的 **`primaryGroupID`** 设置为该组的 RID，即可获得有效成员身份；这种身份**不会显示在 `memberOf`** 中，但 Kerberos／访问令牌会认可它。<sup>[[1]](#references)</sup>
- TTL 过期后，**即使有主组删除保护，该组仍会被删除**，导致用户的 `primaryGroupID` 损坏，指向一个不存在的 RID，而且没有墓碑可供调查权限是如何授予的。
- 报告结果取决于所用工具：**`Get-ADGroupMember` / `net group`** 通常会解析由主组派生的成员身份，而 **`memberOf`** 和 **`Get-ADGroup -Properties member`** 则不会。如需了解更广泛的 `primaryGroupID` 技术手法，请参阅[这个关于 DCShadow 和 PGID 滥用的其他页面](dcshadow.md)。
- 对于**未受 AdminSDHolder 保护的**目标，攻击者可以将动态组手法与**对读取 `primaryGroupID` 的 DACL 拒绝规则**（或对组的 `member` 属性的拒绝规则）结合使用，从而在组过期前，就对许多 LDAP／PowerShell 工作流隐藏这层关联。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>AdminSDHolder 孤立 SID 污染

- 为一个**短期动态用户／组**向 **`CN=AdminSDHolder,CN=System,...`** 添加 ACE。TTL 过期后，该 SID 在模板 ACL 中会变得**无法解析（“未知 SID”）**，而 **SDProp（约 60 分钟）** 会将这个孤立 SID 传播到所有受保护的 Tier-0 对象。
- 由于主体已不存在（没有已删除对象 DN），取证人员无法追溯其归属。监控**新的动态主体，以及 AdminSDHolder／特权 ACL 中突然出现的孤立 SID**。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>通过动态 GPO 执行并留下自毁证据

- 创建一个**动态 `groupPolicyContainer`** 对象，将恶意 **`gPCFileSysPath`**（例如类似 GPODDITY 的 SMB 共享）设为其路径，并**通过 `gPLink` 将其链接**到目标 OU。
- 客户端处理该策略，并从攻击者的 SMB 共享获取内容。TTL 过期后，GPO 对象（以及 `gPCFileSysPath`）会消失；只剩下一个**失效的 `gPLink`** GUID，移除了已执行载荷的 LDAP 证据。
- 这种做法在操作上比经典的 **GPODDITY 式**清理更简便：你无需自行恢复原来的 `gPCFileSysPath`， 计时器到期后，AD 会自动移除恶意 GPC。<sup>[[1]](#references)</sup>有关协议和工具的详细信息，请参阅[ACL 持久化滥用](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity)，此处不再重复。

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>短暂的 AD 集成 DNS 重定向

- AD DNS 记录是 **`dnsNode`** 对象，位于 **DomainDnsZones/ForestDnsZones** 中。将它们创建为**动态对象**，即可临时重定向主机（用于凭据捕获／中间人攻击）。客户端会缓存恶意 A／AAAA 响应；之后记录会自行删除，使区域看起来恢复干净（可能需要在 DNS 管理器中重新加载区域以刷新视图）。
- 检测：通过复制／事件日志，对**任何带有 `dynamicObject`/`entryTTL` 的 DNS 记录**发出警报；短暂存在的记录很少会出现在标准 DNS 日志中。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>混合 Entra ID 增量同步缺口（提示）

- Entra Connect 增量同步依赖**墓碑**来检测删除操作。一个**动态本地用户**可以同步到 Entra ID，随后过期并在没有墓碑的情况下被删除——增量同步不会移除云端账户，导致留下一个**孤立且仍处于活动状态的 Entra 用户**，直到强制执行一次**初始／完全同步**或手动清理云端账户。<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Active Directory 中的动态对象：隐蔽威胁](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [主组行为、报告与利用之旅](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [TTL 限制的配置](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]：DynamicObject 要求](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
