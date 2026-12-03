# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos 身份验证

{{#include ../../banners/hacktricks-training.md}}

如需了解下文所概述交互过程的协议级讲解，请参阅 Tarlogic 的 Kerberos 文章。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>攻击者速览
- Kerberos 是 AD 的默认身份验证协议；大多数横向移动攻击链都会涉及它。
- 可将其分为**三个操作阶段**：<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → 使用密码/哈希/证书获取 **TGT**。**AS-REP Roasting**、**over-pass-the-hash / pass-the-key** 和 **PKINIT** 都发生在此阶段。
  - **TGS-REQ / TGS-REP** → 使用 TGT 获取**服务票据**。**Kerberoasting**、**S4U 滥用**、**委派滥用**以及大多数**伪造票据的手法**都与此阶段相关。
  - **AP-REQ / AP-REP** → 向服务出示票据。**Pass-the-ticket** 和针对特定服务的横向移动发生在此阶段。
- 如需实操速查表（AS-REP/Kerberoasting、票据伪造、委派滥用等），请参阅：
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- 将此页面用作**概览 /“近期有哪些变化”** 索引，然后跳转到专门介绍[Kerberoast](kerberoast.md)、[基于资源的约束委派](resource-based-constrained-delegation.md)、[AD 证书 / PKINIT 滥用](ad-certificates.md)或[BadSuccessor / dMSA 滥用](acl-persistence-abuse/BadSuccessor.md)的页面。

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>最新攻击动态（2024–2026）
- **RC4 加固改变的是默认设置，而非 Kerberos 本身**——现代 DC 加固主要针对未**显式**设置 `msDS-SupportedEncryptionTypes` 的账户所采用的**默认加密类型**。2026 年推广更新后，在已打补丁的 DC 上，这些账户越来越多地默认仅使用 **AES**，因此，盲目假设可以使用 `/rc4` 进行 Kerberoast 的情况更常失效。不过，**显式启用了 RC4 的服务账户仍是绝佳的离线破解目标**。<sup>[[1]](#references)</sup>
- **PAC 验证强制执行对伪造票据至关重要**——2024 年的 PAC 签名加固意味着，**golden/diamond/sapphire/extraSID 类滥用**需要更真实的 PAC 数据和正确的签名上下文。未打补丁的域，或仍处于兼容性/审计模式部署的域，仍是较容易攻击的目标。<sup>[[2]](#references)</sup>
- **基于证书的 Kerberos 经历了两次变化**：
  - **强证书绑定**（KB5014754 时间线）使得在完全强制执行的环境中，草率的证书到账户映射不再那么可靠。
  - **CVE-2025-26647** 又为使用证书主题密钥标识符的 `altSecurityIdentities` 映射增加了一层加固。因此，在评估 pass-the-certificate 及相关的基于证书的攻击路径时，补丁级别、强制执行或审计状态，以及显式映射配置都很重要。<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> 对于 PKINIT， KDC 还会验证证书链，并检查颁发者是否通过 NTAuth 存储受到信任。<sup>[[8]](#references)</sup>
- **跨域/跨林委派滥用仍然非常普遍**——Windows 支持现代跨领域 **S4U2Self/S4U2Proxy** 流程，因此其他域中可写的委派属性仍然很有价值。阻碍通常在于工具的准确性以及信任/策略细节，而非协议支持。
- **递归式多域 RBCD 在实际操作中很重要**——在包含 3 个或更多域的林中，**S4U2Self/S4U2Proxy** 可以通过信任转介递归执行，而 **无 SPN** 滥用可能需要最后再进行一次 **`S4U2Self+U2U`** 跳转，并处理依赖 RC4 的票据。请参阅 [基于资源的约束委派](resource-based-constrained-delegation.md)。<sup>[[4]](#references)</sup>
- **Windows Server 2025 引入了委派托管服务帐户 (dMSA)** 及其迁移逻辑。如果你在 2025 域中发现 OU 或服务帐户对象上的委派权限，请查看专门的 [BadSuccessor 页面](acl-persistence-abuse/BadSuccessor.md)，不要把它当作“又一个 gMSA”。<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>现代域中的快速操作检查

选择 Kerberos 攻击路径之前，先快速回答四个问题：

1. **哪些帐户仍支持 RC4？**
2. **哪些用户不需要预身份验证？**
3. **哪些对象存在可被滥用的委派配置？**
4. **域中的哪些部分较新，足以强制实施近期的安全加固措施？**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

实际解读：
- 如果**有价值的 SPN 帐户明确支持 RC4**，Kerberoasting 仍然成本低、速度快。
- 如果大多数服务帐户**没有明确配置 etype**，那么在已更新的 2026 DC 上，预期会采用 **仅 AES** 行为，并为较慢的离线破解做好准备，或改用其他路径。
- 如果存在 **RBCD / KCD / 非约束委派**，S4U 通常比暴力破解更有效。
- 如果涉及**证书身份验证**，请记住，PKINIT 路径失败**并不**总意味着证书毫无用处；在许多环境中，同一证书仍可用于滥用 **Schannel/LDAPS**（请参阅 [AD 证书 / PKINIT 滥用](ad-certificates.md)）。

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>会改变攻击计划的常见 Kerberos 错误
- **`KDC_ERR_ETYPE_NOTSUPP`** → 目标帐户/DC 不会使用你所请求的加密类型。不要再只用 RC4 重试；请提供 **AES 密钥**，或改为请求 **AES** roast 素材。
- **`KRB_AP_ERR_MODIFIED`** → 你很可能使用了**错误的服务密钥**或**错误的 SPN**，或者伪造的票据与实际解密它的服务帐户不匹配。
- **`KRB_AP_ERR_SKEW`** → 时间不一致。先与 DC 同步时间，再排查其他问题。
- **`KDC_ERR_BADOPTION`** 出现在 S4U/委派流程中 → 通常表示涉及**敏感/不可委派用户**、委派模型错误，或者你在尝试使用**经典 KCD**，而只有 **RBCD** 才会接受不可转发的 S4U2Self 票据。

## <span class="translation-source-anchor" id="references"></span>参考资料
- [1] [Microsoft Learn - 检测并补救 Kerberos 中的 RC4 使用情况](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft 支持 - 最新 Windows 安全加固指南和关键日期](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I)：Kerberos 如何工作？– 理论](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - 跨域和跨林环境中的 RBCD 利用：第 2 部分](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft 支持 - KB5014754 基于证书的身份验证变更](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 Kerberos 证书映射漏洞](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - 委派托管服务帐户概述](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - 智能卡证书要求和 KDC 验证](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
