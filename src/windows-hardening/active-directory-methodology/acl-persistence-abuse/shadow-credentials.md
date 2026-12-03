# <span class="translation-source-anchor" id="shadow-credentials"></span>影子凭据

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>简介 <a href="#3f17" id="3f17"></a>

**请查看原帖，了解[有关此技术的全部信息](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)。**<sup>[[1]](#references)</sup>

总而言之，控制用户或计算机的 **`msDS-KeyCredentialLink`** 属性后，攻击者便可添加密钥凭据，使用 PKINIT 以该对象的身份进行身份验证， 并且，如果 KDC 和账户支持必要的流程，还可使用由此获得的票证，通过 `S4U2Self`/用户到用户流程恢复该对象的 NT 哈希值。<sup>[[1]](#references)</sup>

帖子中介绍了一种设置**公钥-私钥身份验证凭据**的方法，以获取包含目标 NTLM 哈希值的独特**服务票证**。此过程涉及特权属性证书 (PAC) 中经过加密的 NTLM_SUPPLEMENTAL_CREDENTIAL，该凭据可以解密。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>要求

要应用此技术，必须满足以下条件：<sup>[[1]](#references)</sup>

- 至少需要一台 Windows Server 2016 域控制器。
- 域控制器必须安装服务器身份验证数字证书。
- 目录架构必须包含 `msDS-KeyCredentialLink`；研究中所述的实际平台要求是使用 Windows Server 2016 或更高版本的域控制器，以及 KDC 上支持 PKINIT 的证书。应核实域的架构和域控制器组合，而不要仅凭域功能级别标签判断是否可利用。
- 需要拥有委派权限的账户，以修改目标对象的 msDS-KeyCredentialLink 属性。

## <span class="translation-source-anchor" id="abuse"></span>滥用

滥用计算机对象的密钥信任，涉及的步骤不止是获取票证授予票证 (TGT) 和 NTLM 哈希值。可选做法包括：<sup>[[1]](#references)</sup>

1. 创建**RC4 银票**，以目标主机上的特权用户身份行事。
2. 使用 TGT 执行 **S4U2Self**，冒充**特权用户**；这需要修改服务票证，在服务名称中添加服务类。

滥用密钥信任的一大优势是，攻击仅限于攻击者生成的私钥，不必将委派给可能存在漏洞的账户，也无需创建计算机账户（这类账户可能很难移除）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>工具

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker 使用 DSInternals 从 C# 操作 `msDS-KeyCredentialLink`。Whisker 及其 Python 版本 **pyWhisker** 均支持添加、列出、删除和清除密钥凭据。<sup>[[2]](#references)[[4]](#references)</sup>

**Whisker** 的功能包括：

- **添加**：生成密钥对并添加密钥凭据。
- **列出**：显示所有密钥凭据条目。
- **移除**：删除指定的密钥凭据。
- **清除**：擦除所有密钥凭据，可能会干扰合法的 WHfB 使用。

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker 借助 Impacket 和 PyDSInternals 将工作流带到**类 UNIX 系统**，支持列出、添加、移除以及 JSON 导入/导出操作。<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray 会枚举操作员拥有 `GenericWrite`/`GenericAll` 等权限的域对象，尝试广泛添加密钥凭据，并提供清理/递归模式。大范围喷洒会造成干扰且容易引人注意；请指定明确的目标，并记录每个添加的 DeviceID，以便精准移除。<sup>[[3]](#references)</sup>

如果直接 LDAP 受到过滤，可通过 ADWS 写入密钥凭据。请参阅 [SOAPy ADWS 工作流](../adws-enumeration.md#shadow-credentials-over-adws)。<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Shadow Credentials：滥用密钥信任账户映射接管账户](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - 通过操纵 msDS-KeyCredentialLink 接管 AD 账户的工具](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - 在整个域中喷洒 Shadow Credentials 的工具](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Shadow Credentials 工具的 Python 版本](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – 后渗透](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
