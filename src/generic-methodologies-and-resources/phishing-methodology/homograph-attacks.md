# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>网络钓鱼中的同形异义字／同形异体字攻击

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

同形异义字（又称同形异体字）攻击利用了这样一个事实：**许多非拉丁文字系统中的 Unicode 码位，在视觉上与 ASCII 字符完全相同或极其相似**。攻击者将一个或多个拉丁字符替换为外形相似的字符，即可伪造：

* 显示名称、主题或邮件正文，使其在人眼看来合法，却能绕过基于关键词的检测。
* 域名、子域名或 URL 路径，诱使受害者相信自己正在访问可信网站。<sup>[[1]](#references)</sup>

由于每个字形在内部都由其 **Unicode 码位**标识，只需替换一个字符，就足以绕过简单的字符串比较（例如 `"Παypal.com"` 与 `"Paypal.com"`）。<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>典型网络钓鱼流程

1. **伪造邮件内容** – 将冒充品牌名称／关键词中的特定拉丁字母替换为其他文字系统（希腊文、西里尔文、亚美尼亚文、切罗基文等）中视觉上难以区分的字符。
2. **注册配套基础设施** – 可选择注册同形异体字域名并获取 TLS 证书（大多数证书颁发机构不会检查视觉相似性）。
3. **发送电子邮件／短信** – 邮件会在以下一个或多个位置使用同形异体字：
   * 发件人显示名称（例如 `Ηеlрdеѕk`）
   * 主题行（`Urgеnt Аctіon Rеquіrеd`）
   * 超链接文本或完全限定域名
4. **重定向链** – 受害者会被引导经过看似无害的网站或 URL 缩短服务，最终抵达用于窃取凭据／投放恶意软件的恶意主机。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>类似分隔符的主机名

视觉上类似分隔符的字符可能会让攻击者控制的**子域**看起来像是受信任的主机后面跟着一段路径。在某些字体中，平假名`ん`（U+3093）看起来像`/n`或`/~`。与`/`不同，它仍属于 DNS 标签的一部分。这可能会让主机名左侧看起来像是受信任域名下的路径，而实际可注册域名却位于右侧。<sup>[[7]](#references)</sup>

在经授权的钓鱼测试中，请将受信任的主机名和看似路径的部分放在你控制的域名**之前**。示例`https://login.example.comんverify.attacker.invalid/`看起来可能像是`login.example.com`下的一段路径，但`attacker.invalid`才是可注册域名的占位符。为完整主机名配置 DNS 和 TLS，然后在预期使用的邮件客户端和浏览器中测试链接：IDN 显示规则可能会显示编码后的`xn--`标签，而不是 Unicode。<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

看似是`verify`的部分**不**属于`parts.path`；它位于主机名中。有关更广泛的活动设置，请参阅[钓鱼方法](./)；有关仿冒域名监控，请参阅[检测钓鱼攻击](detecting-phising.md)。

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>常被滥用的 Unicode 范围

以下示例列出了包含常用于创建跨文字系统相似字符的 Unicode 区块。<sup>[[2]](#references)[[3]](#references)</sup>

| 文字系统 | 范围 | 示例字形 | 看起来像 |
|--------|-------|---------------|------------|
| 希腊文  | U+0370-03FF | `Η`（U+0397） | 拉丁字母 `H` |
| 希腊文  | U+0370-03FF | `ρ` (U+03C1) | 拉丁文 `p` |
| 西里尔文 | U+0400-04FF | `а` (U+0430) | 拉丁文 `a` |
| 西里尔文 | U+0400-04FF | `е` (U+0435) | 拉丁文 `e` |
| 亚美尼亚文 | U+0530-058F | `օ` (U+0585) | 拉丁文 `o` |
| 切罗基文 | U+13A0-13FF | `Ꭲ` (U+13A2) | 拉丁文 `T` |

> 提示：使用 Unicode 代码表查询区块和码位。

## <span class="translation-source-anchor" id="detection-techniques"></span>检测技术

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. 混合文字系统检查

针对英语使用者的钓鱼邮件很少会混用多种文字系统的字符。一种简单而有效的启发式方法是：

1. 遍历被检查字符串中的每个字符。
2. 将码点映射到其文字系统名称或 Unicode 区块。
3. 如果存在多个文字系统**或**在不应出现非拉丁文字系统的地方（显示名称、域名、主题、URL 等）检测到此类文字系统，则发出警报。<sup>[[3]](#references)</sup>

Python 概念验证：

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Punycode 规范化（域名）

国际化域名（IDN）有 Unicode 形式，以及带有 `xn--` 前缀、与 ASCII 兼容的 **Punycode** 形式。在将主机名加入允许列表或进行比较之前，应将其转换为 IDNA/Punycode 形式，同时保留 Unicode 形式用于显示。<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. 易混淆字符字典／算法

**dnstwist**（`--fuzzers homoglyph`）或 **urlcrazy** 等工具可以枚举视觉上相似的域名变体，有助于主动下架和监控。<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>预防与缓解

* 执行严格的 DMARC/DKIM/SPF 策略，防止来自未经授权域名的欺骗行为。
* 在 **安全邮件网关** 和 **SIEM/XSOAR** 剧本中实施上述检测逻辑。
* 将显示名称中的域名与发件人域名不一致的邮件标记或隔离。
* 教育用户：将可疑文本复制粘贴到 Unicode 检查器中，悬停查看链接，切勿信任 URL 缩短服务。

## <span class="translation-source-anchor" id="real-world-examples"></span>真实案例

* 显示名称：`Сonfidеntiаl Ꭲiꮯkеt`（西里尔字母 `С`、`е`、`а`；切罗基字母 `Ꭲ`；拉丁小型大写字母 `ꮯ`）。
* 域名链：`bestseoservices.com` ➜ 市政网站 `/templates` 目录 ➜ `kig.skyvaulyt.ru` ➜ 位于 `mlcorsftpsswddprotcct.approaches.it.com` 的假冒 Microsoft 登录页面，并由自定义 OTP CAPTCHA 保护。
* Spotify 冒充：发件人为 `Sρօtifս`，链接藏在 `redirects.ca` 后面。

这些样本源自 Unit 42 于 2025 年 7 月开展的研究，展示了攻击者如何将同形异义字滥用与 URL 重定向和 CAPTCHA 绕过结合起来，以规避自动化分析。<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [同形异义字的错觉：并非一切都如表面所见](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Unicode 字符代码图表](https://www.unicode.org/charts/)
- [3] [Unicode 技术标准 #39：Unicode 安全机制](https://unicode.org/reports/tr39/)
- [4] [dnstwist – 域名变体生成引擎](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – 域名拼写错误及变体生成器](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890：应用程序国际化域名（IDNA）：定义与文档框架](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [深入平假名陷阱：揭開新一波仿冒網域的面紗](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Google Chrome 中的國際化網域名稱（IDN）](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
