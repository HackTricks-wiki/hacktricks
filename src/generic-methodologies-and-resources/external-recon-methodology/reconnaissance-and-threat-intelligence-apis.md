# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>侦察与威胁情报 API

{{#include ../../banners/hacktricks-training.md}}

这些服务支持侦察、信誉评估、数据泄露查询或信息丰富工作流。它们的 API、配额、定价和允许用途经常变化；在发送客户标识符或敏感数据之前，请确认供应商当前的文档以及任务授权。资产发现步骤请参阅[外部侦察方法](README.md)。

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[蜜罐项目](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

查询某个 IP 地址是否曾与可疑或恶意活动相关联。访问可能需要账户或 API 密钥。

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

检查某个 IP 地址、用户名或电子邮件地址是否曾与自动注册账户或其他已报告的机器人活动相关联。

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

查找并验证专业电子邮件地址及与域名相关的联系人模式。请查看当前套餐的请求限制和允许用途。

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

搜索与 IP 地址和域名相关的威胁情报指标及活动。

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

使用可用的商业或个人资料数据丰富电子邮件地址、域名或公司信息。数据覆盖范围、访问权限和隐私限制取决于当前产品及套餐。

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

识别网站上检测到的技术，并在所选套餐允许的情况下获取历史数据或关联数据。

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

检查某个 IP 地址是否与可疑或恶意活动相关联。请确认当前 API 套餐和限制。

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

查询 FortiGuard 对域名、URL 或 IP 地址的分类和威胁情报。不同服务的可用性各异。

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

检查某个 IP 地址是否因被举报的垃圾邮件活动而列入名单。

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

根据该服务的社区信息及其他信号获取域名信誉。

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

获取 IP 地址的地理位置、ASN、组织及相关元数据。请查看当前套餐的配额。

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

该平台提供 DNS 和基础设施情报，例如历史解析记录、与 IP 或名称服务器相关联的域名及相关记录。历史 DNS 可能会揭示较早的源站地址，但无法可靠地绕过 CDN，且必须经过验证。

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

利用可用的身份和业务属性丰富电子邮件地址、域名或公司名称信息。处理个人数据时，请遵守授权和隐私要求。

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender 威胁情报（旧版迁移） <sup>[[14]](#references)</sup>

RiskIQ 的 PassiveTotal 功能已迁移至 Microsoft Defender 威胁情报。产品访问方式、API 和保留的功能均已变更，因此请参考 Microsoft 的最新文档，而不要依赖对旧版 PassiveTotal 的假设。

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

搜索域名、IP 地址、电子邮件地址以及已编入索引的历史数据或泄露数据，具体取决于该服务的访问控制。

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-Force 交换平台](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

搜索 IP 地址及其他指标，获取威胁情报和信誉数据。

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

搜索 IP 地址或地址段，查看互联网扫描和常见服务活动的观测记录。请查看当前的试用和社区访问条款。

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

根据 IP 地址、主机或搜索查询，获取互联网扫描和服务信息。API 访问权限取决于账户套餐。

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

搜索主机、证书、域名和互联网服务数据集；其数据模型和覆盖范围与 Shodan 不同。

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfare 存储桶搜索](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

按关键词搜索该提供商索引的公开可见云存储对象和存储桶。

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

搜索已编入索引的泄露数据，查找电子邮件地址、用户名、域名及相关记录。仅在获得授权的情况下使用，并避免不必要地暴露泄露数据。

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

搜索已编入索引的粘贴内容，查找电子邮件地址或其他词语。集成前请确认该服务仍可使用。

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

查询电子邮件地址的信誉和风险信号。

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject（历史服务）<sup>[[24]](#references)</sup>

该服务过去曾宣传可搜索泄露的电子邮件/密码数据。应将其视为高风险的第三方数据处理服务，并在使用前核实其可用性、合法性及授权情况。

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge（已停止服务）<sup>[[25]](#references)</sup>

该服务曾提供 IP 地址及相关资产的互联网扫描、暴露情况和威胁情报数据。其网站现已重定向至 Coalition 的过渡公告，API 也拒绝请求，因此应视为不可用。

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[我是否已遭泄露](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

检查电子邮件地址或已验证域名是否出现在已知的数据泄露事件中。独立的 Pwned Passwords 服务通过密码哈希前缀检查密码；它**不会**泄露明文密码。

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[我是否遭遇了勒索攻击？](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

检查电子邮件地址、电话号码、用户名或域名是否出现在勒索软件泄露数据、窃密程序日志或数据泄露事件中。API 需要付费套餐附带的个人令牌，并通过 `Authorization: Bearer <token>` 发送。

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

搜索从泄露网站收集的勒索软件和数据泄露帖子，并查看每篇帖子的来源和发现日期。Professional 套餐包含 API 访问权限；令牌需放在 `Authorization: Bearer <token>` 中，或放在 `X-API-Key` 请求头中。

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

查询 IP 地理位置、数据中心、ASN、代理/VPN 及相关补充信息字段。配额取决于当前套餐。

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
提供 IP 地理位置和面向 OSINT 的补充信息，包含精选数据点。商业用途请查看当前条款。

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
查询域名（注册商、注册和到期日期、名称服务器、托管 IP 和国家/地区）或 IP 地址（托管在该 IP 上的其他域名），并检查域名或 IP 是否列入其免费受攻击名单：钓鱼和 sinkhole 处理的恶意软件域名，以及过去 48 小时内攻击其蜜罐传感器的地址。网页查询和受攻击检查 API 无需账户；通过 API 查询则需要付费套餐。


[DNSDumpster](https://dnsdumpster.com/) 提供 DNS 侦察结果。<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) 提供网站、托管和互联网基础设施情报。<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) 提供在线子域名发现界面。<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [蜜罐项目](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX 应用程序接口](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [信任网络](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender 威胁情报](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force 交流平台](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [康奈尔大学研究——检查凭据是否遭泄露的协议（包括 GhostProject）](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [我是否已被入侵 API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [NMMapper 子域名查找器](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API 文档](https://netapi.com/help/api/)
- [33] [我是否遭到勒索？API](https://haveibeenransom.com/howapi)
- [34] [Breach House API 文档](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
