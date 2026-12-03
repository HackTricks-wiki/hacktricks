# <span class="translation-source-anchor" id="external-recon-methodology"></span>外部侦察方法论

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>资产发现

有关其他 OSINT 和 Web 发现项目的分类列表，请参阅[第三方工具和资源](../third-party-tools-and-resources.md#osint)。

> 有人告诉你，属于某家公司的所有内容都在范围之内，而你想弄清楚这家公司实际拥有些什么。

本阶段的目标是找出主公司旗下的所有**公司**，然后找出这些公司的所有**资产**。为此，我们将：<sup>[[1]](#references)</sup>

1. 查找主公司的收购记录，从而确定范围内的公司。
2. 查找每家公司的 ASN（如果有），由此确定各公司拥有的 IP 地址范围。
3. 使用反向 Whois 查询寻找与第一个条目相关的其他条目（组织名称、域名等）（可以递归进行）。
4. 使用其他技术（例如 Shodan 的`org`和`ssl`过滤器）搜索其他资产（`ssl`技巧可以递归使用）。

有关从已解析子域名到 HTTP 爬取和端口发现的分阶段交接，请参阅[渗透测试方法论](../pentesting-methodology.md#11-modern-recon-pipeline)。

### <span class="translation-source-anchor" id="acquisitions"></span>**收购**

首先，我们需要了解主公司旗下还拥有**哪些其他公司**。\
一种方法是访问[https://www.crunchbase.com/](https://www.crunchbase.com)， **搜索** **主公司**，然后**点击**“**收购**”。在那里，你会看到主公司收购的其他公司。\
另一种方法是访问主公司的**维基百科**页面，并搜索**收购**相关信息。\
对于上市公司，请查看**SEC/EDGAR 文件**、**投资者关系**页面，或当地的公司注册机构（例如英国的**Companies House**）。\
要查看全球企业架构和子公司，可以试试**OpenCorporates**（[https://opencorporates.com/](https://opencorporates.com/)）和**GLEIF LEI**数据库（[https://www.gleif.org/](https://www.gleif.org/)）。

> 好了，到这里你应该已经了解范围内的所有公司。接下来，我们来看看如何找到它们的资产。

### <span class="translation-source-anchor" id="asns"></span>**ASN**

自治系统编号（**ASN**）是由**互联网号码分配局（IANA）** 分配给**自治系统**（AS）的一个**唯一编号**。\
一个**AS**由若干**IP 地址** **块**组成，这些地址块具有明确定义的外部网络访问策略，由单个组织管理，但可能由多个运营商构成。

有意思的是，查明**公司是否分配了任何 ASN**，以找到其**IP 范围。** 对范围内所有**主机**进行**漏洞测试**也很有意义。**范围**内的所有主机，并在这些 IP 地址中**查找域名**。\
你可以在 [https://bgp.he.net/](https://bgp.he.net) 或 [https://ipinfo.io/](https://ipinfo.io/) 中按公司名称、IP 或域名搜索。\
**根据公司的所在地区，以下链接可能有助于收集更多数据：** [**AFRINIC**](https://www.afrinic.net) **（非洲），** [**Arin**](https://www.arin.net/about/welcome/region/)**（北美），** [**APNIC**](https://www.apnic.net) **（亚洲），** [**LACNIC**](https://www.lacnic.net) **（拉丁美洲），** [**RIPE NCC**](https://www.ripe.net) **（欧洲）。不过，可能所有**有用信息 **（IP 地址段和 Whois）** 都已显示在第一个链接中。

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

此外，[**BBOT**](https://github.com/blacklanternsecurity/bbot) **的** 
 枚举功能会在扫描结束时自动汇总并概述 ASN。

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

你也可以使用 [ASNLookup](https://asnlookup.com/) 查找组织的 IP 地址段；它提供有限的免费 API 配额。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**寻找漏洞**

此时，我们已经知道**范围内的所有资产**，因此，如果获得授权，你可以对所有主机运行一些**漏洞扫描器**（Nessus、OpenVAS、[**Nuclei**](https://github.com/projectdiscovery/nuclei)）。\
此外，你可以运行一些[**端口扫描**](../pentesting-network/index.html#discovering-hosts-from-the-outside)，**或者使用** Shodan、Censys 等服务， 或 ZoomEye **来查找**开放端口；**根据发现的情况，你应该**查阅本书，了解如何对可能运行的各种服务进行渗透测试。\
**另外，值得一提的是，你还可以准备一些**默认用户名**和**密码**列表，并尝试使用** [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray)对服务进行暴力破解。

## <span class="translation-source-anchor" id="domains"></span>域名

> 我们已经了解了范围内的所有公司及其资产，现在该找出范围内的域名了。

_请注意，以下建议的技术也可能找到子域名，这些信息不应被低估。_

首先，你应该查找各公司的**主域名**。例如，_Tesla Inc._ 的主域名将是 _tesla.com_。

### <span class="translation-source-anchor" id="reverse-dns"></span>**反向 DNS**

找到域名的 IP 地址段后，你可以对这些 IP 执行**反向 DNS 查询**，以发现范围内的更多域名。使用受害者的 DNS 服务器或知名 DNS 服务器（1.1.1.1、8.8.8.8）。

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

要使其生效，管理员必须手动启用 PTR 记录。\
你也可以使用 [SecurityTrails](https://securitytrails.com/) 查询这些信息，不过历史 DNS 数据需要付费套餐。\
对于较大的地址段，可以使用 [**massdns**](https://github.com/blechschmidt/massdns) 和 [**dnsx**](https://github.com/projectdiscovery/dnsx) 等工具，自动执行反向查询并补充信息。

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**反向 Whois（循环）**

在 **whois** 记录中，你可以找到许多有趣的**信息**，例如**组织名称**、**地址**、**电子邮件**、电话号码等。但更有意思的是，你可以通过对这些字段中的任意一项执行**反向 Whois 查询**，找到**与该公司相关的更多资产**（例如，其他 Whois 注册记录中出现了相同的电子邮件地址）。\
你可以使用以下在线工具：

- [https://ip.thc.org/](https://ip.thc.org/) - **免费**（网页和 API）
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **免费**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **免费**
- [https://www.whoxy.com/](https://www.whoxy.com) - **免费**网页界面；API 付费。
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - 付费
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - 非免费（仅有 **100 次免费**搜索）
- [https://www.domainiq.com/](https://www.domainiq.com) - 非免费
- [https://securitytrails.com/](https://securitytrails.com/) - 当前 DNS/子域名查询可有限免费使用 API；历史查询和反向查询需要付费套餐。
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 注册可获 500 个免费 API 点数；之后需付费。

你可以使用 [**DomLink** ](https://github.com/vysecurity/DomLink)自动执行此任务（需要 whoxy API 密钥）。\
你也可以使用 [amass](https://github.com/owasp-amass/amass) 自动进行部分反向 Whois 发现：`amass intel -d tesla.com -whois`

**请注意，每当发现一个新域名时，都可以使用此技术发现更多域名。**

### <span class="translation-source-anchor" id="trackers"></span>**追踪器**

如果在两个不同的页面中发现**同一追踪器的相同 ID**，就可以推测**这两个页面**由**同一个团队管理**。\
例如，如果你在多个页面上看到相同的**Google Analytics ID**或相同的**AdSense ID**。

有一些网页和工具可以让你根据这些追踪器等信息进行搜索：

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **付费**网页和 API 服务（[定价](https://www.stackscan.com/pricing)）；目前未提供免费套餐。可利用任何已提供的资源进行关联查询，而不仅限于追踪器 ID：例如脚本路径、自托管资源包名称，或资源加载自的主机，并找出所有包含该资源的网站

API 会返回单个域名的技术栈，可用于确认候选资源是否属于同一组织：

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

返回检测到的每项技术及其类别。目前，基于资源的关联查询仅支持网页端，API 则支持按域名查询。

### <span class="translation-source-anchor" id="favicon"></span>**网站图标**

你知道吗？通过查找具有相同网站图标哈希值的图标，我们可以发现与目标相关的域名和子域名。[@m4ll0k2](https://twitter.com/m4ll0k2)制作的 [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) 工具正是用于此目的。使用方法如下：

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![利用 Favihash 结果发现共享网站图标哈希值的域名](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

简单来说，favihash 可以帮助我们发现与目标具有相同 favicon 图标哈希值的域名。

![用于发现具有相同 favicon 哈希值域名的 favihash 输出](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

使用已知的 favicon 哈希值作为 Shodan 或 FOFA 的 pivot，查找其他暴露的相同技术实例。<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

以下是计算网页 **favicon 哈希值** 的方法（对 **Base64 编码的** favicon 字节进行 MMH3 哈希）：

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

也可以使用 [**httpx**](https://github.com/projectdiscovery/httpx) 批量获取 favicon 哈希值（`httpx -l targets.txt -favicon`），然后在 Shodan/Censys 中进行 pivot 搜索。

将 favicon 指纹视为线索，并结合周边信号进行验证。<sup>[[3]](#references)[[4]](#references)</sup>

- **将哈希值视为指标，而非证据**：MMH3 哈希简短，可能发生碰撞、图标复用或蓄意伪造。
- **不要只探测** `/favicon.ico`：检查框架/构建路径、manifest 文件、`browserconfig.xml`、`site.webmanifest`、`apple-touch-icon*`、内联数据 URL，以及 HTML `<link rel="icon">` 标签。
- **静态资源可能仍可在 WAF/SSO/IdP 控制措施后访问**：直接请求图标，并检查 `ETag`、`Last-Modified`、重定向和缓存标头。
- **结合周边信号验证匹配结果**：比较标题、HTML/正文哈希、标头、TLS 证书主题/SAN、产品组件和开放端口。
- **按 HTML/正文哈希进行聚类**：模板一致会增强指纹可信度；模板混杂则可能意味着图标通用或被多个站点共用。
- **如果某个哈希值出现在互不相关的签名、端口和产品中，应将其视为潜在蜜罐或占位符。**
- **对于不明确的目标，将实际页面与不存在的路径进行比较**，例如 `/_favicon_probe_<8-hex>`；相同的托管或停放页面响应可能解释图标为何相同。
- **利用 Nuclei 检测规则或公开数据集进行初步排查**，这些规则或数据集将 favicon 哈希值映射到产品和 CPE。
- **请注意以 IP 为中心的覆盖盲区**：由 CDN 提供前置服务、通过 SNI 路由、使用任播以及仅基于域名的攻击面，可能不会出现在 Shodan 类数据集中。

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**版权信息 / 独特字符串**

在网页中搜索**可能由同一组织旗下不同网站共享的字符串**。**版权字符串**就是一个很好的例子。然后在 **Google**、其他**浏览器**，甚至 **Shodan** 中搜索该字符串：`shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**证书时间**

常见做法是设置一个 cron 作业，例如

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

以便同时续订服务器上的所有证书。关联证书时间戳或证书透明度日志中的位置，可以发现相关域名。<sup>[[6]](#references)</sup>

也可以直接使用**证书透明度**日志：

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>邮件 DMARC 信息

你可以使用 [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) 之类的网站或 [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) 之类的工具，查找**共享相同 DMARC 信息的域名和子域名**。\
另一个实用的服务是 [**dmarcian**](https://dmarcian.com/)。

### <span class="translation-source-anchor" id="passive-takeover"></span>**被动接管**

云服务提供商重新分配 IP 地址时，已弃用的 A 记录可能会重新变得可访问。相关研究展示了一种机会主义工作流：创建实例，并将其地址与被动 DNS 数据进行关联；仅在获准的范围内测试接管场景。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**其他方法**

每当发现一个新域名，就重复适用的发现步骤：每项结果都可能揭示最初种子中未显示的其他证书名称、被动 DNS 关系、favicon 匹配项和组织标识符。<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

既然你已经知道拥有该 IP 地址空间的组织名称，就可以在 Shodan 中使用以下数据进行搜索：`org:"Tesla, Inc."` 检查找到的主机，看看其 TLS 证书中是否有意料之外的新域名。

你可以查看主网页的 **TLS 证书**，获取**组织名称**，然后使用以下筛选条件，在 **Shodan** 已知的所有网页的 **TLS 证书**中搜索该名称：`ssl:"Tesla Motors"`，或者使用 [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) 之类的工具。

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)是一款用于查找与主域名**相关的域名**及其**子域名**的工具，相当出色。

**被动 DNS / 历史 DNS**

被动 DNS 数据非常适合查找仍可解析或可能被接管的**旧记录和遗忘的记录**。请查看：

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**寻找漏洞**

检查是否存在[域名接管](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover)的可能。也许某家公司**正在使用某个域名**，但**已经失去其所有权**。如果注册费用足够低，就把它注册下来，并通知该公司。

如果你发现任何**IP 地址不同的域名**， 你应该进行一次**基本漏洞扫描**（使用 Nessus 或 OpenVAS），并使用 [**端口扫描**](../pentesting-network/index.html#discovering-hosts-from-the-outside)工具（如 **nmap/masscan/shodan**）进行扫描。根据正在运行的服务，你可以在**本书中找到一些“攻击”它们的技巧**。\
_请注意，有时域名托管在一个不受客户控制的 IP 地址上，因此不在测试范围内，务必谨慎。_

## <span class="translation-source-anchor" id="subdomains"></span>子域名

> 我们已了解范围内的所有公司、每家公司的所有资产，以及与这些公司相关的所有域名。

现在该找出每个已发现域名的所有可能子域名了。

> [!TIP]
> 请注意，一些用于查找域名的工具和技术也可以帮助查找子域名

### **DNS**

尝试从 **DNS** 记录中获取 **子域名**。我们还应该尝试进行 **区域传送**（如果存在漏洞，应予以报告）。

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

如需了解涵盖基础设施、信誉、泄露记录以及子域名发现之外的信息丰富服务的 API 和平台，请参阅[侦察与威胁情报 API 目录](reconnaissance-and-threat-intelligence-apis.md)。

获取大量子域名最快的方法是从外部来源搜索。最常用的 **工具**如下（配置 API 密钥可获得更好的结果）：


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

还有一些 **其他有意思的工具/API**，虽然并非专门用于查找子域名，但也可能有助于发现子域名，例如：

- [**IP.THC.ORG**](https://ip.thc.org) 免费 API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB 免费 API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) 免费 API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau)**：** 从 AlienVault 的 Open Threat Exchange、Wayback Machine 和 Common Crawl 中获取指定域名的已知 URL。

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **和** [**subscraper**](https://github.com/Cillian-Collins/subscraper)：它们会抓取网页以查找 JS 文件，并从中提取子域名。

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Censys 子域名查找器**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) 提供有限的免费 API 访问，可查询当前 DNS 和子域名数据；历史 DNS/IP 数据则需要付费套餐。
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

此项目免费提供**所有与漏洞赏金计划相关的子域名**。你也可以使用[chaospy](https://github.com/Moaaz-0x/chaospy)访问这些数据，甚至可以访问此项目使用的范围[https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

你可以在这里找到许多此类工具的**比较**：[https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS 暴力破解**

让我们尝试使用可能的子域名名称对 DNS 服务器进行暴力破解，寻找新的**子域名**。

执行此操作需要一些**常见子域名词表，例如**：

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

还需要可靠 DNS 解析器的 IP 地址。为了生成可信 DNS 解析器列表， 你可以从[https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt)下载解析器，并使用[**dnsvalidator**](https://github.com/vortexau/dnsvalidator)筛选它们。或者你也可以使用：[https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

最推荐用于 DNS 暴力破解的工具有：

- [**massdns**](https://github.com/blechschmidt/massdns)：这是第一个能够有效进行 DNS 暴力破解的工具。它速度很快，但容易产生误报。

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster)：我认为它只使用了一个解析器。

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) 是一个用 Go 编写的 `massdns` 封装工具，可通过主动暴力破解枚举有效子域名，也能解析子域名，并支持通配符处理以及简便的输入输出。

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns)：它也使用 `massdns`。

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) 使用 asyncio 异步暴力破解域名。

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>第二轮 DNS 暴力破解

通过开放源收集和暴力破解找到子域名后，你可以对已找到的子域名进行变形，尝试发现更多子域名。以下工具可用于此目的：

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**：** 根据域名和子域名生成排列组合。

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns)：根据域名和子域名生成排列组合。
  - 你可以在[**这里**](https://github.com/subfinder/goaltdns/blob/master/words.txt)获取 goaltdns 的排列**词表**。

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**：** 根据域名和子域名生成排列组合。如果未指定排列文件，gotator 将使用自带的文件。

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns)：除了生成子域名排列组合之外，它还可以尝试解析这些子域名（但最好使用前面提到的工具）。
  - 你可以在[**此处**](https://github.com/infosec-au/altdns/blob/master/words.txt)获取 altdns 排列组合**字典**。

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut)：另一个用于对子域执行排列、变异和修改的工具。该工具会对结果进行暴力破解（不支持 DNS 泛解析）。
  - 你可以在[**此处**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt)获取 dmut 排列组合字典。

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**：** 给定一个域名后，它会根据指定模式**生成潜在的新子域名**，以尝试发现更多子域。

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>智能排列组合生成

- [**regulator**](https://github.com/cramppet/regulator)：从已发现的子域中学习类似正则表达式的模式，并生成待解析的候选名称。<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**：** _subzuf_ 是一款子域暴力破解模糊测试工具，配备了一个极其简单但有效的、由 DNS 响应引导的算法。它会利用提供的输入数据集（例如定制字典或历史 DNS/TLS 记录），准确合成更多对应的域名，并根据 DNS 扫描期间收集的信息循环扩展这些名称。

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**子域发现工作流**

Trickest 工作流示例将 OSINT、DNS 暴力破解和排列组合阶段结合起来，以便可重复地枚举子域。<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / 虚拟主机**

如果你发现一个 IP 地址上有**一个或多个属于子域的网页**，可以通过在**OSINT 来源**中查找该 IP 上的域名，或对该 IP 上的**VHost 域名进行暴力破解**，来尝试**找出该 IP 上其他带有网站的子域**。

#### <span class="translation-source-anchor" id="osint-1"></span>开源情报

你可以使用[**HostHunter**](https://github.com/SpiderLabs/HostHunter) **或其他 API** **查找 IP 上的一些 VHost**。

**暴力破解**

如果你怀疑某个子域可能隐藏在 Web 服务器上，可以尝试对其进行暴力破解：

对于基于名称的虚拟主机，可以对`Host`标头进行模糊测试，并使用 ffuf 的自动校准来过滤默认响应。<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> 使用此技术，你甚至可能访问内部/隐藏端点。

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORS 暴力破解**

有时，你会发现某些页面只有在 _**Origin**_ 标头中设置了有效域名/子域名时，才会返回 _**Access-Control-Allow-Origin**_ 标头。在这种情况下，你可以利用这一行为来**发现**新的**子域**。

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**存储桶暴力破解**

查找**子域**时，留意它是否**指向**某种类型的**存储桶**， 如果是这种情况，请[**检查权限**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)。\
此外，此时你已经知道范围内的所有域名， 试着[**暴力猜测可能的存储桶名称并检查权限**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)。

### <span class="translation-source-anchor" id="monitorization"></span>**监控**

你可以通过监控 [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)记录的**证书透明度**日志，来**监控**某个域名是否创建了**新的子域名**。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**寻找漏洞**

检查是否存在[**子域名接管**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover)。\
如果**子域名**指向某个**S3 存储桶**，请[**检查权限**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)。

如果发现**子域名的 IP 地址与**在资产发现阶段已找到的地址不同， 你应该执行一次**基本漏洞扫描**（使用 Nessus 或 OpenVAS），并使用 **nmap/masscan/shodan**进行一些[**端口扫描**](../pentesting-network/index.html#discovering-hosts-from-the-outside)。根据正在运行的服务，你可以在**本书中找到一些“攻击”它们的技巧**。\
_请注意，有时子域名托管在客户端并不控制的 IP 上，因此不在测试范围内，请务必小心。_

## <span class="translation-source-anchor" id="ips"></span>IP

在初始步骤中，你可能已经**找到了一些 IP 地址段、域名和子域名**。\
现在是时候**收集这些地址段中的所有 IP**，以及**域名/子域名对应的 IP（通过 DNS 查询）** 了。

借助以下服务，你还可以查找**域名和子域名曾使用过的 IP 地址**。这些 IP 可能仍归客户所有（并且可能让你找到[**绕过 CloudFlare 的方法**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md)）。

- [**SecurityTrails**](https://securitytrails.com/)（历史 DNS/IP 数据需要付费套餐）

你还可以使用工具 [**hakip2host**](https://github.com/hakluke/hakip2host)，或通过 [**NetAPI**](https://netapi.com/lookup-ip/) 等在线反向 IP 查询服务，检查哪些域名指向某个特定 IP 地址。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**寻找漏洞**

**对所有不属于 CDN 的 IP 执行端口扫描**（因为很可能在那里找不到任何有趣的东西）。在发现的运行服务中，你或许**能找到漏洞**。

**查阅** [**指南**](../pentesting-network/index.html) **了解如何扫描主机。**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Web 服务器搜寻

> 我们已经找到了所有公司及其资产，也知道了范围内的 IP 地址段、域名和子域名。现在是时候搜索 Web 服务器了。

在前面的步骤中，你可能已经对发现的 IP 和域名进行了**侦察**，因此或许**已经找到了所有可能的 Web 服务器**。不过，如果还没有找到，我们现在就来看看一些在范围内**快速搜索 Web 服务器的技巧**。

请注意，这里将**侧重于发现 Web 应用**，因此你也应该执行**漏洞扫描**和**端口扫描**（**如果测试范围允许**）。

使用 masscan **快速发现**与**Web**服务器相关的**开放端口**的方法， 请见[**这里介绍的 masscan 方法** ](../pentesting-network/index.html#http-port-discovery)。\
另一个便捷的 Web 服务器查找工具是 [**httprobe**](https://github.com/tomnomnom/httprobe)**、** [**fprobe**](https://github.com/theblackturtle/fprobe) 和 [**httpx**](https://github.com/projectdiscovery/httpx)。只需传入一个域名列表，它就会尝试连接 80 端口（http）和 443 端口（https）。此外，你还可以指定尝试其他端口：

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**屏幕截图**

现在，你已经发现了范围内的**所有 Web 服务器**（包括公司的 **IP** 以及所有**域名**和**子域名**），可能会**不知道从何入手**。那么，我们就从给它们全部截图开始，简单处理吧。只要**看一看** **主页**，就能找到一些奇怪的端点，它们**更有可能** **存在** **漏洞**。

要实现这个想法，可以使用 [**EyeWitness**](https://github.com/RedSiege/EyeWitness)、[**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot)、[**Aquatone**](https://github.com/michenriksen/aquatone)、[**Shutter**](https://shutter-project.org/downloads/third-party-packages/)、[**Gowitness**](https://github.com/sensepost/gowitness) 或 [**webscreenshot**](https://github.com/maaaaz/webscreenshot)。

此外，你还可以用 [**eyeballer**](https://github.com/BishopFox/eyeballer) 扫描所有**截图**，判断**哪些可能包含漏洞**，哪些没有。

## <span class="translation-source-anchor" id="public-cloud-assets"></span>公有云资产

要查找属于某家公司的潜在云资产，应**先列出能够识别该公司的关键词**。例如，如果是加密货币公司，可以使用以下词语：`"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`。

你还需要一些**存储桶中常见词汇**的词表：

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

然后，用这些词生成**排列组合**（更多信息请参阅[**第二轮 DNS 暴力破解**](#second-dns-bruteforce-round)）。

利用生成的词表，可以使用诸如 [**cloud_enum**](https://github.com/initstring/cloud_enum)**、** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**、** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **或** [**S3Scanner**](https://github.com/sa7mon/S3Scanner)。

请记住，查找云资产时，不要只**查找 AWS 中的存储桶**。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**寻找漏洞**

如果发现了**开放的存储桶或暴露在外的云函数**，就应该**访问它们**，看看它们能提供什么，以及是否能被滥用。

## <span class="translation-source-anchor" id="emails"></span>电子邮件

有了范围内的**域名**和**子域名**，基本上就具备了**开始查找电子邮件地址所需的一切**。这些是对我来说最适合用来查找公司邮箱的**API**和**工具**：

- [**theHarvester**](https://github.com/laramies/theHarvester)——搭配 API 使用
- [**https://hunter.io/**](https://hunter.io/) 的 API（免费版）
- [**https://app.snov.io/**](https://app.snov.io/) 的 API（免费版）
- [**https://minelead.io/**](https://minelead.io/) 的 API（免费版）

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**寻找漏洞**

邮箱之后可以派上用场，用于**暴力破解网站登录和身份验证服务**（例如 SSH）。此外，它们也可用于**网络钓鱼**。而且，这些 API 还能提供更多关于邮箱背后**个人的信息**，有助于开展钓鱼活动。

## <span class="translation-source-anchor" id="credential-leaks"></span>凭据泄露

有了**域名**、**子域名**和**邮箱**，就可以开始查找过去泄露的、属于这些邮箱的凭据：

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**寻找漏洞**

如果找到了**有效的泄露凭据**，这就很容易得手。

## <span class="translation-source-anchor" id="secrets-leaks"></span>机密信息泄露

凭据泄露通常与公司遭到黑客攻击有关，期间**敏感信息遭到泄露并被出售**。不过，公司也可能受到**其他泄露事件**的影响，而相关信息并未收录在这些数据库中：

### <span class="translation-source-anchor" id="github-leaks"></span>GitHub 泄露

凭据和 API 可能会从**公司**或为该公司工作的**用户**的**公开代码仓库**中泄露。\
你可以使用[**Leakos**](https://github.com/carlospolop/Leakos)这款**工具**，**下载**某个**组织**及其**开发者**的所有**公开代码仓库**，并自动对它们运行 并自动使用[**gitleaks**](https://github.com/gitleaks/gitleaks)扫描它们。

**Leakos** 还可以用来对传入的**URL**所提供的所有**文本**运行 **gitleaks**，因为有时**网页中也会包含机密信息**。

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub Dork

查看[GitHub dorks 和泄露页面](github-leaked-secrets.md)，了解可用于搜索该组织的**GitHub dork**。

### <span class="translation-source-anchor" id="pastes-leaks"></span>Paste 站泄露

有时攻击者甚至只是员工，会**在 Paste 网站上发布公司内容**。其中可能包含也可能不包含**敏感信息**，但非常值得搜索一番。\
你可以使用[**Pastos**](https://github.com/carlospolop/Pastos)工具，同时搜索 80 多个 Paste 网站。

### <span class="translation-source-anchor" id="google-dorks"></span>Google 搜索语法

经典的 Google Dorks 虽然老旧，却依然好用，能帮你找到**不该暴露的信息**。唯一的问题是，[**google-hacking-database**](https://www.exploit-db.com/google-hacking-database)包含数**千**条可能的查询，你不可能手动逐条运行。因此，你可以挑选自己最喜欢的 10 条，也可以使用诸如[**Gorks**](https://github.com/carlospolop/Gorks)之类的**工具** **一次性运行所有查询**。

_请注意，如果某个工具试图通过普通 Google 浏览器运行数据库中的所有查询，它将永远无法完成，因为 Google 很快就会封锁你。_

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**寻找漏洞**

如果你发现了**有效泄露的**凭据或 API 令牌，这就很容易得手了。

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>公开代码中的漏洞

如果你发现该公司有**开源代码**，就可以对其进行**分析**，并查找其中的**漏洞**。

**根据编程语言的不同**，你可以使用不同的**工具**；请参阅[源代码审查工具](../../network-services-pentesting/pentesting-web/code-review-tools.md)列表。

此外，还有一些免费服务可以让你**扫描公开代码仓库**，例如：

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Web 渗透测试方法论**](../../network-services-pentesting/pentesting-web/index.html)

漏洞猎人发现的**大多数漏洞**都存在于**Web 应用程序**中，因此此时我想介绍一种**Web 应用程序测试方法论**， 你可以[**在这里找到相关信息**](../../network-services-pentesting/pentesting-web/index.html)。

我还想特别提一下[**Web 自动化扫描器开源工具**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners)这一节。虽然你不应指望它们能帮你发现非常严重的漏洞， 但将它们纳入工作流很有帮助，**可用于获取一些初步的 Web 信息。**

## <span class="translation-source-anchor" id="recapitulation"></span>回顾

> 恭喜!到这里，你已经完成了**所有基础信息收集**。没错，这些只是基础，因为还可以进行更多信息收集（之后会介绍更多技巧）。

所以，你已经：

1. 找到了范围内的所有**公司**
2. 找到了这些公司所属的所有**资产**（如果在范围内，还进行了漏洞扫描）
3. 找到了这些公司所属的所有**域名**
4. 找到了这些域名的所有**子域名**（是否存在子域名接管？）
5. 在范围内找到了所有 **IP**（包括来自和**不来自 CDN**的 IP）。
6. 找到了所有**Web 服务器**，并为它们截了**屏**（有没有什么值得深入调查的异常情况？）
7. 找到了属于该公司的所有**潜在公有云资产**。
8. 可能让你**轻松大获成功**的**电子邮件**、**凭据泄露**和**秘密信息泄露**。
9. **对你找到的所有网站进行渗透测试**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**全自动化侦察工具**

有不少工具可以针对给定范围执行部分拟议操作。

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - 有点过时，而且没有更新



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Jason Haddix – Bug Hunter 方法论 v4.0：侦察篇](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB：Guardian](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo（Bishop Fox）– 关于网站图标：从浏览器图标到攻击面情报](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham（@Asm0d3us）– 将 favicon.ico 武器化，用于漏洞赏金、OSINT 等](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – 通过对证书透明度进行时间相关性攻击来发现域名](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto（kmsec.uk）– 被动接管：揭示（并模拟）一场高成本的子域名接管行动](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator：一种独特的子域名枚举方法](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – 完整子域名发现工作流，第 1 部分](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – 使用自动化 Trickest 工作流进行完整的子域名暴力发现，第 2 部分](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihash 输出截图](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
