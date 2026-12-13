# <span class="translation-source-anchor" id="database-leaks"></span>数据库泄露

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>数据泄露搜索引擎

如需了解搜索泄露或信誉数据时的 API 访问方式及特定服务的注意事项，请参阅[侦察与威胁情报 API 目录](reconnaissance-and-threat-intelligence-apis.md)。

- [GreyNoise Visualizer](https://viz.greynoise.io/) - 查询 IP 和 CIDR，并按标签、CVE 和元数据搜索扫描活动。<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - 按用户名、电子邮件地址、IP 地址及其他条件搜索暴露的数据；还提供监控服务和 API。<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - 检查电子邮件地址是否出现在已知数据泄露或粘贴记录中；还提供通知服务和 API。<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - 按个人资料图片、电子邮件、用户名、电话号码、加密货币地址或网站搜索已举报的诈骗者记录。<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - 在已编入索引的来源中，按电子邮件地址、域名、URL、IP 和 CIDR 等条件搜索。<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - 检查企业电子邮件或域名是否存在暴露的凭据、感染信息窃取程序的身份信息，以及被盗的会话 Cookie。<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - 使用域名、姓名、电子邮件、ID、电话号码、IP、URL 或哈希值搜索泄露的数据库。<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - 检查您的电子邮件或用户名是否已遭泄露。
- [LeakCheck](https://leakcheck.io/) - 搜索暴露的电子邮件、用户名、电话号码、哈希值或域名数据，并监控新记录。<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - 查找指定公司的电子邮件地址。
- [Library of Leaks](https://search.libraryofleaks.org/) - 搜索公开文档、公司和个人信息，包括泄露数据集。<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - 按电子邮件、域名或原始字符串搜索泄露的凭据，并监控新的暴露数据。<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - 搜索受感染设备上的信息窃取程序日志，并监控新数据。<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - 搜索数据泄露事件，并监控凭据暴露情况。<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - 由社区驱动的数据库泄露搜索引擎。
- [Leaked.domains](https://leaked.domains/) - 按域名、电子邮件、用户名、密码、IP 及其他条件搜索泄露的凭据和相关记录。<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - 监控暗网活动、凭据泄露、信息窃取程序数据和品牌提及。<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Pastebin 转储搜索与监控平台。
- [Have I Been Ransomed?](https://haveibeenransom.com/) - 检查电子邮件地址、电话号码、用户名或域名是否出现在勒索软件泄露数据、窃取程序日志或数据泄露事件中；还提供 API。<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - 搜索从泄露网站收集的勒索软件和数据泄露帖文，并提供每篇帖文的来源和发现日期；还提供 API。<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>用于枚举数据泄露的工具

- [Leaker](https://github.com/vflame6/leaker) - 被动式泄露信息发现命令行工具，可按电子邮件、用户名、域名、关键词或电话号码搜索多个在线来源。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [使用 GreyNoise 可视化工具](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [我是否已被泄露](https://haveibeenpwned.com/)
- [4] [全球诈骗者数据库 - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [检查您的信息暴露情况 - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [数据泄露搜索引擎 - LeakCheck](https://leakcheck.io/)
- [9] [泄露信息库](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - 数据泄露搜索引擎](https://leak-lookup.com/)
- [13] [Leaked.Domains - 通用搜索](https://leaked.domains/)
- [14] [WhiteIntel - 暗网情报与监控平台](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [我是否遭到勒索？API](https://haveibeenransom.com/howapi)
- [17] [Breach House API 文档](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
