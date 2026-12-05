# <span class="translation-source-anchor" id="external-recon-methodology"></span>외부 정찰 방법론

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>자산 탐색

추가 OSINT 및 웹 탐색 프로젝트의 분류된 목록은 [타사 도구 및 리소스](../third-party-tools-and-resources.md#osint)를 참조하세요.

> 어떤 회사에 속한 것이든 모두 범위에 포함된다고 들었고, 이 회사가 실제로 무엇을 소유하고 있는지 알아내고 싶다고 가정해 보겠습니다.

이 단계의 목표는 **모회사가 소유한 모든 회사**를 파악한 다음, 이 회사들의 **자산**을 모두 찾는 것입니다. 이를 위해 다음을 수행합니다.<sup>[[1]](#references)</sup>

1. 모회사의 인수 내역을 확인합니다. 이를 통해 범위에 포함된 회사를 파악할 수 있습니다.
2. 각 회사의 ASN(있는 경우)을 찾습니다. 이를 통해 각 회사가 소유한 IP 대역을 알 수 있습니다.
3. 역방향 WHOIS 조회를 사용해 첫 번째 항목과 관련된 다른 항목(조직 이름, 도메인 등)을 검색합니다. 이 작업은 재귀적으로 수행할 수 있습니다.
4. Shodan의 `org` 및 `ssl` 필터 같은 다른 기법을 사용해 추가 자산을 검색합니다(`ssl` 방법은 재귀적으로 수행할 수 있습니다).

확인된 하위 도메인에서 HTTP 크롤링 및 포트 검색으로 이어지는 단계별 인계 방법은 [모의 침투 테스트 방법론](../pentesting-methodology.md#11-modern-recon-pipeline)을 참조하세요.

### <span class="translation-source-anchor" id="acquisitions"></span>**인수**

먼저 **모회사가 소유한 다른 회사**가 무엇인지 알아야 합니다.\
한 가지 방법은 [https://www.crunchbase.com/](https://www.crunchbase.com)을 방문해 **주요 기업**을 **검색**하고, "**인수**"를 **클릭**합니다. 그러면 해당 회사가 인수한 다른 회사들을 확인할 수 있습니다.\
또 다른 방법은 모회사의 **위키백과** 페이지를 방문해 **인수** 내역을 검색하는 것입니다.\
상장 기업의 경우 **SEC/EDGAR 공시 자료**, **투자자 관계** 페이지 또는 현지 기업 등록부(예: 영국의 **Companies House** )를 확인하세요.\
전 세계 기업 구조와 자회사를 파악하려면 **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/))와 **GLEIF LEI** 데이터베이스([https://www.gleif.org/](https://www.gleif.org/))를 이용해 보세요.

> 좋습니다. 이제 범위에 포함되는 모든 회사를 파악했으니, 이 회사들의 자산을 찾는 방법을 알아보겠습니다.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

자율 시스템 번호(**ASN**)는 **인터넷 할당 번호 관리 기관(IANA)** 이 **자율 시스템** (AS)에 할당하는 **고유 번호**입니다.\
**AS**는 **IP 주소**의 **블록**으로 구성되며, 이 주소 블록에는 외부 네트워크에 접근하기 위한 명확한 정책이 적용됩니다. AS는 단일 조직이 관리하지만 여러 운영자로 이루어질 수 있습니다.

회사가 **ASN을 할당받았는지** 확인하면 해당 회사의 **IP 대역**을 찾는 데 도움이 됩니다. **취약점 테스트**를 범위 내 모든 **호스트**를 대상으로 수행하는 것도 흥미롭습니다. **범위** 내에서, 그리고 이 IP들에서 **도메인을 찾는** \
[https://bgp.he.net/](https://bgp.he.net) 또는 [https://ipinfo.io/](https://ipinfo.io/)에서 회사 이름, IP 또는 도메인으로 검색할 수 있습니다.\
**회사의 지역에 따라 더 많은 데이터를 수집하는 데 다음 링크가 유용할 수 있습니다:** [**AFRINIC**](https://www.afrinic.net) **(아프리카),** [**Arin**](https://www.arin.net/about/welcome/region/)**(북미),** [**APNIC**](https://www.apnic.net) **(아시아),** [**LACNIC**](https://www.lacnic.net) **(라틴 아메리카),** [**RIPE NCC**](https://www.ripe.net) **(유럽). 어쨌든 유용한 정보는 대부분** **(IP 대역 및 Whois)** 첫 번째 링크에 이미 나와 있습니다.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

또한, [**BBOT**](https://github.com/blacklanternsecurity/bbot)**의** 
 열거 기능은 스캔이 끝날 때 ASN을 자동으로 집계하고 요약합니다.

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

제한된 무료 API 요금제를 제공하는 [ASNLookup](https://asnlookup.com/)을 사용해 조직의 IP 범위도 찾을 수 있습니다.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**취약점 찾기**

이제 **범위에 포함된 모든 자산**을 알고 있으므로, 허용된 경우 모든 호스트에서 **취약점 스캐너** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei))를 실행할 수 있습니다.\
또한 몇 가지 [**포트 스캔**](../pentesting-network/index.html#discovering-hosts-from-the-outside)을 수행하거나 **다음과 같은 서비스를 이용해** Shodan, Censys, 또는 ZoomEye를 사용해 **열린 포트를 찾고** , **발견한 내용에 따라 이 책에서 실행 중일 수 있는 여러 서비스를 대상으로 침투 테스트하는 방법을 살펴보세요** .\
**또한 몇 가지를 준비할 수도 있다는 점을 언급할 만합니다** 기본 사용자 이름 **및** 비밀번호 **목록을 만들어 시도해** 보는 것도 좋습니다. 서비스에 [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray)를 이용해 무차별 대입 공격을 시도할 수 있습니다.

## <span class="translation-source-anchor" id="domains"></span>도메인

> 범위에 포함된 모든 회사와 해당 자산을 파악했으니, 이제 범위에 속하는 도메인을 찾아볼 차례입니다.

_다음에 제시된 기법을 통해 하위 도메인도 찾을 수 있으며, 이 정보 역시 과소평가해서는 안 된다는 점에 유의하세요._

먼저 각 회사의 **기본 도메인**을 찾아야 합니다. 예를 들어 _Tesla Inc._ 의 경우 _tesla.com_ 입니다.

### <span class="translation-source-anchor" id="reverse-dns"></span>**역방향 DNS**

도메인의 IP 대역을 찾은 후, 해당 IP에서 **역방향 DNS 조회**를 실행하여 범위 내의 도메인을 더 찾을 수 있습니다. 피해자의 DNS 서버나 잘 알려진 DNS 서버(1.1.1.1, 8.8.8.8)를 사용하세요.

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

이 기능이 작동하려면 관리자가 PTR을 수동으로 활성화해야 합니다.\
이 정보는 [SecurityTrails](https://securitytrails.com/)에서도 확인할 수 있지만, 과거 DNS 데이터에는 유료 요금제가 필요합니다.\
대규모 범위에서는 [**massdns**](https://github.com/blechschmidt/massdns) 및 [**dnsx**](https://github.com/projectdiscovery/dnsx) 같은 도구를 사용해 역방향 조회와 정보 보강을 자동화할 수 있습니다.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**역방향 Whois(반복)**

**whois**에서 **조직 이름**, **주소**, **이메일**, 전화번호 등 흥미로운 **정보**를 많이 찾을 수 있습니다. 하지만 더욱 흥미로운 점은 **회사와 관련된 자산을 더 많이** 찾을 수 있다는 것입니다. 해당 필드 중 하나를 사용해 **역방향 WHOIS 조회**를 수행하면 됩니다(예: 동일한 이메일이 등록된 다른 WHOIS 레지스트리).\
다음과 같은 온라인 도구를 사용할 수 있습니다:

- [https://ip.thc.org/](https://ip.thc.org/) - **무료** (웹 및 API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **무료**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **무료**
- [https://www.whoxy.com/](https://www.whoxy.com) - **웹 인터페이스는 무료** , API는 유료입니다.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - 유료
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - 무료 아님(**100회까지 무료** 검색)
- [https://www.domainiq.com/](https://www.domainiq.com) - 무료 아님
- [https://securitytrails.com/](https://securitytrails.com/) - 현재 DNS/하위 도메인 조회는 API를 제한적으로 무료 이용할 수 있습니다. 과거 기록 및 역방향 조회는 유료 요금제가 필요합니다.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 가입 시 API 크레딧 500회를 무료로 제공하며, 이후에는 유료입니다.

[**DomLink** ](https://github.com/vysecurity/DomLink)를 사용해 이 작업을 자동화할 수 있습니다(Whoxy API 키 필요).\
[amass](https://github.com/owasp-amass/amass)를 사용해 역방향 WHOIS 정보 수집을 일부 자동화할 수도 있습니다: `amass intel -d tesla.com -whois`

**새 도메인을 찾을 때마다 이 기법을 사용해 더 많은 도메인 이름을 찾아낼 수 있다는 점을 기억하세요.**

### <span class="translation-source-anchor" id="trackers"></span>**추적기**

서로 다른 두 페이지에서 **동일한 추적기의 동일한 ID**를 찾으면 **두 페이지**가 **같은 팀에서 관리한다고** 추정할 수 있습니다.\
예를 들어 여러 페이지에서 동일한 **Google Analytics ID** 또는 동일한 **Adsense ID**를 볼 수 있습니다.

이러한 추적기 등을 검색할 수 있는 페이지와 도구가 있습니다:

- [**우동**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **유료** 웹 및 API 서비스([가격](https://www.stackscan.com/pricing)); 현재 무료 요금제는 제공한다고 안내되어 있지 않습니다. 추적기 ID뿐 아니라 제공되는 모든 자산을 기준으로 검색 범위를 넓혀 보세요. 스크립트 경로, 자체 호스팅 번들 이름, 자산을 불러오는 호스트 등을 기준으로 해당 자산을 사용하는 모든 사이트를 찾아줍니다.

API는 단일 도메인의 기술 스택을 반환하므로, 후보 자산이 동일한 조직의 자산인지 확인하는 데 유용합니다:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

감지된 각 기술을 범주와 함께 반환합니다. 자산을 기준으로 한 검색은 현재 웹에서만 가능하며, API는 도메인별 조회를 지원합니다.

### <span class="translation-source-anchor" id="favicon"></span>**파비콘**

같은 파비콘 아이콘 해시를 찾아 대상과 관련된 도메인 및 서브도메인을 찾을 수 있다는 사실을 알고 계셨나요? [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) 도구는 바로 이 작업을 합니다. [@m4ll0k2](https://twitter.com/m4ll0k2)가 만든 도구이며, 사용법은 다음과 같습니다:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![파비콘 해시가 같은 도메인을 찾는 데 사용된 Favihash 결과](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

간단히 말해, favihash를 사용하면 대상과 동일한 파비콘 아이콘 해시를 가진 도메인을 찾을 수 있습니다.

![파비콘 해시가 같은 도메인을 찾는 데 사용된 favihash 출력](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

알려진 파비콘 해시를 Shodan 또는 FOFA에서 피벗 지표로 사용해 동일한 기술을 사용하는 다른 노출 인스턴스를 찾으세요.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

웹 파비콘의 해시를 **계산하는 방법**은 다음과 같습니다(파비콘 바이트를 **base64로 인코딩**한 뒤 MMH3 적용):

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

[**httpx**](https://github.com/projectdiscovery/httpx)(`httpx -l targets.txt -favicon`)를 사용하면 대량으로 파비콘 해시를 가져온 다음 Shodan/Censys에서 피벗 검색을 할 수도 있습니다.

파비콘 지문은 단서로만 취급하고 주변 신호로 검증하세요.<sup>[[3]](#references)[[4]](#references)</sup>

- **해시는 증거가 아니라 지표로 취급하세요**: MMH3는 짧은 해시이므로 충돌, 아이콘 재사용 및 의도적인 스푸핑이 발생할 수 있습니다.
- **`/favicon.ico` 외에도 확인하세요** : 프레임워크/빌드 경로, 매니페스트 파일, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, 인라인 데이터 URL 및 HTML `<link rel="icon">` 태그를 살펴보세요.
- **정적 에셋은 WAF/SSO/IdP 제어 뒤에서도 계속 접근 가능할 수 있습니다**: 아이콘을 직접 요청하고 `ETag`, `Last-Modified`, 리디렉션 및 캐시 헤더를 확인하세요.
- **주변 신호로 일치 여부를 검증하세요**: 제목, HTML/본문 해시, 헤더, TLS 인증서 주체/SAN, 제품 구성 요소 및 노출된 포트를 비교하세요.
- **HTML/본문 해시를 기준으로 클러스터링하세요**: 일관된 템플릿은 지문에 신뢰도를 더하고, 템플릿이 뒤섞여 있다면 일반적이거나 공유된 아이콘일 가능성이 있습니다.
- **서로 무관한 시그니처, 포트 및 제품에서 해시가 나타난다면 허니팟이나 플레이스홀더일 가능성을 고려하세요.**
- **대상이 모호하다면 실제 페이지와 존재하지 않는 경로** (예: `/_favicon_probe_<8-hex>`)를 비교하세요. 호스팅 또는 파킹 응답이 일치한다면 같은 아이콘을 사용하는 이유를 설명할 수 있습니다.
- 제품 및 CPE에 파비콘 해시를 매핑하는 Nuclei 탐지 규칙이나 공개 데이터셋을 활용해 **초기 분류를 시작하세요** .
- **IP 중심 데이터의 커버리지 한계를 기억하세요**: CDN을 통한 서비스, SNI 라우팅, 애니캐스트 및 도메인 전용 표면은 Shodan과 유사한 데이터셋에서 누락될 수 있습니다.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**저작권 / 고유 문자열**

웹페이지에서 **같은 조직 내 서로 다른 웹사이트에 공통으로 나타날 수 있는 문자열**을 검색하세요. **저작권 문자열**이 좋은 예입니다. 그런 다음 **Google**, 다른 **브라우저** 또는 **Shodan**에서 해당 문자열을 검색하세요: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**CRT 시간**

다음과 같은 cron 작업을 설정하는 경우가 흔합니다.

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

서버의 모든 인증서를 동시에 갱신하기 위한 작업입니다. 인증서 타임스탬프나 인증서 투명성 로그 위치를 연관 지으면 관련 도메인을 찾을 수 있습니다.<sup>[[6]](#references)</sup>

**인증서 투명성** 로그를 직접 활용하는 방법도 있습니다:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>메일 DMARC 정보

[https://dmarc.live/info/google.com](https://dmarc.live/info/google.com)와 같은 웹사이트나 [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains)와 같은 도구를 사용하여 **동일한 DMARC 정보를 공유하는 도메인 및 하위 도메인**을 찾을 수 있습니다.\
또 다른 유용한 서비스로 [**dmarcian**](https://dmarcian.com/)이 있습니다.

### <span class="translation-source-anchor" id="passive-takeover"></span>**패시브 탈취**

방치된 A 레코드는 클라우드 제공업체가 IP를 재할당하면 접근 가능한 상태가 될 수 있습니다. 참조된 연구에서는 인스턴스를 프로비저닝하고 해당 주소를 패시브 DNS 데이터와 대조하는 기회주의적 워크플로를 보여 줍니다. 탈취 시나리오는 승인된 범위 내에서만 테스트하세요.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**그 밖의 방법**

새 도메인을 찾을 때마다 해당되는 탐색 피벗을 반복하세요. 각각의 결과를 통해 원래 시드에서는 보이지 않았던 인증서 이름, 패시브 DNS 관계, 파비콘 일치 항목, 조직 식별자를 추가로 찾을 수 있습니다.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

IP 공간을 소유한 조직의 이름은 이미 알고 있으므로, 다음과 같이 Shodan에서 해당 정보로 검색할 수 있습니다. `org:"Tesla, Inc."` 검색 결과로 나온 호스트의 TLS 인증서에서 예상치 못한 새 도메인이 있는지 확인하세요.

메인 웹페이지의 **TLS 인증서**에 접근해 **조직 이름**을 확인한 다음, **shodan**에서 확인되는 모든 웹페이지의 **TLS 인증서** 안에서 해당 이름을 다음 필터로 검색할 수 있습니다: `ssl:"Tesla Motors"` 또는 [**sslsearch**](https://github.com/HarshVaragiya/sslsearch)와 같은 도구를 사용하세요.

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)는 기본 도메인과 관련된 **도메인** 및 그 **하위 도메인**을 찾는 도구로, 매우 유용합니다.

**패시브 DNS / 과거 DNS**

패시브 DNS 데이터는 여전히 확인 가능하거나 탈취할 수 있는 **오래되고 잊힌 레코드**를 찾는 데 유용합니다. 다음을 확인하세요:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**취약점 찾기**

[도메인 탈취](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover) 가능성을 확인하세요. 어떤 회사가 **도메인을 사용하고 있지만** **소유권을 잃었을** 수도 있습니다. (충분히 저렴하다면) 해당 도메인을 등록하고 회사에 알려 주세요.

자산 탐색에서 이미 찾은 것들과 **IP가 다른 도메인**을 발견했다면, Nessus 또는 OpenVAS를 사용해 **기본 취약점 검사**를 수행하고, **nmap/masscan/shodan**으로 [**포트 검사**](../pentesting-network/index.html#discovering-hosts-from-the-outside)도 해야 합니다. 실행 중인 서비스에 따라 **이 책에서 해당 서비스를 "공격"하는 몇 가지 요령**을 찾을 수 있습니다.\
_때로는 도메인이 클라이언트가 관리하지 않는 IP에서 호스팅되므로 범위에 포함되지 않을 수 있습니다. 주의하세요._

## <span class="translation-source-anchor" id="subdomains"></span>하위 도메인

> 범위 내의 모든 회사와 각 회사의 모든 자산, 그리고 회사와 관련된 모든 도메인을 파악했습니다.

각각의 발견된 도메인에 대해 가능한 모든 하위 도메인을 찾아볼 차례입니다.

> [!TIP]
> 도메인을 찾는 일부 도구와 기법은 하위 도메인을 찾는 데도 도움이 될 수 있습니다.

### **DNS**

**DNS** 레코드에서 **하위 도메인**을 찾아보겠습니다. **Zone Transfer**도 시도해 보세요(취약한 경우 보고해야 합니다).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

하위 도메인 검색을 넘어 인프라, 평판, 유출 기록, 데이터 보강을 다루는 API와 플랫폼은 [정찰 및 위협 인텔리전스 API 카탈로그](reconnaissance-and-threat-intelligence-apis.md)를 참조하세요.

많은 하위 도메인을 가장 빠르게 확보하는 방법은 외부 소스를 검색하는 것입니다. 가장 많이 사용하는 **도구**는 다음과 같습니다(API 키를 설정하면 더 나은 결과를 얻을 수 있습니다).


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

하위 도메인 검색을 직접 전문으로 하지는 않지만 하위 도메인을 찾는 데 유용할 수 있는 **다른 흥미로운 도구/API**도 있습니다. 예를 들면 다음과 같습니다.

- 무료 API [**IP.THC.ORG**](https://ip.thc.org)

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB 무료 API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- 무료 API [**RapidDNS**](https://rapiddns.io)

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

- [**gau**](https://github.com/lc/gau): 지정된 도메인에 대해 AlienVault의 Open Threat Exchange, Wayback Machine, Common Crawl에서 알려진 URL을 가져옵니다.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): 웹을 훑어 JS 파일을 찾고 그 안에서 하위 도메인을 추출합니다.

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

- [**Censys 하위 도메인 검색기**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/)는 현재 DNS 및 하위 도메인 데이터에 대한 제한적인 무료 API 액세스를 제공합니다. 과거 DNS/IP 데이터는 유료 플랜이 필요합니다.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

이 프로젝트는 버그 바운티 프로그램과 관련된 모든 하위 도메인을 **무료로 제공합니다**. 이 데이터는 [chaospy](https://github.com/Moaaz-0x/chaospy)를 사용해 이용할 수도 있고, 이 프로젝트에서 사용하는 범위에 [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs) 액세스할 수도 있습니다.

여기에서 여러 도구를 **비교한 자료**를 확인할 수 있습니다: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS 무차별 대입**

가능한 하위 도메인 이름을 사용해 DNS 서버를 무차별 대입하여 새로운 **하위 도메인**을 찾아보겠습니다.

이 작업에는 다음과 같은 **일반적인 하위 도메인 단어 목록이** 필요합니다:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

또한 신뢰할 수 있는 DNS 리졸버의 IP도 필요합니다. 신뢰할 수 있는 DNS 리졸버 목록을 생성하려면, [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt)에서 리졸버를 다운로드한 다음 [**dnsvalidator**](https://github.com/vortexau/dnsvalidator)를 사용해 필터링할 수 있습니다. 또는 다음을 사용할 수도 있습니다: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

DNS 무차별 대입에 가장 추천되는 도구는 다음과 같습니다:

- [**massdns**](https://github.com/blechschmidt/massdns): 효과적인 DNS 무차별 대입을 수행한 최초의 도구입니다. 매우 빠르지만 오탐이 발생하기 쉽습니다.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): 제가 알기로는 이 도구는 리졸버 하나만 사용합니다.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns)는 Go로 작성된 `massdns` 래퍼로, 활성 무차별 대입을 통해 유효한 하위 도메인을 열거하고 와일드카드 처리를 통해 하위 도메인을 확인할 수 있으며, 간편한 입력 및 출력 기능도 제공합니다.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): 이 도구 역시 `massdns`를 사용합니다.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute)는 asyncio를 사용해 도메인 이름을 비동기적으로 무차별 대입합니다.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>2차 DNS 무차별 대입

오픈 소스와 무차별 대입을 통해 하위 도메인을 찾은 뒤, 발견한 하위 도메인을 변형해 더 많은 하위 도메인을 찾아볼 수 있습니다. 이 작업에는 다음과 같은 도구가 유용합니다:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen): 주어진 도메인과 하위 도메인을 바탕으로 여러 조합을 생성합니다.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): 도메인과 하위 도메인을 입력하면 순열을 생성합니다.
  - goaltdns 순열 **단어 목록은** [**여기**](https://github.com/subfinder/goaltdns/blob/master/words.txt)에서 다운로드할 수 있습니다.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator): 주어진 도메인과 하위 도메인을 바탕으로 여러 조합을 생성합니다. 조합 파일을 지정하지 않으면 gotator가 자체 파일을 사용합니다.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): 하위 도메인 순열을 생성하는 것 외에도 순열을 확인할 수 있습니다(하지만 앞서 설명한 도구를 사용하는 편이 더 좋습니다).
  - altdns 순열 **단어 목록**은 [**여기**](https://github.com/infosec-au/altdns/blob/master/words.txt)에서 받을 수 있습니다.

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): 하위 도메인의 순열, 변형 및 변경을 수행하는 또 다른 도구입니다. 이 도구는 결과를 무차별 대입합니다(DNS 와일드카드는 지원하지 않습니다).
  - dmut 순열 단어 목록은 [**여기**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt)에서 받을 수 있습니다.

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx): 도메인을 기반으로 지정된 패턴에 따라 **새로운 잠재적 하위 도메인 이름을 생성**하여 더 많은 하위 도메인을 찾습니다.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>스마트 순열 생성

- [**regulator**](https://github.com/cramppet/regulator): 발견된 하위 도메인에서 정규식과 유사한 패턴을 학습하고 확인할 후보 이름을 생성합니다.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf): _subzuf_ 는 매우 단순하지만 효과적인 DNS 응답 기반 알고리즘을 결합한 하위 도메인 브루트포스 퍼저입니다. 맞춤형 단어 목록이나 과거의 DNS/TLS 레코드와 같은 입력 데이터 집합을 활용해 해당하는 도메인 이름을 정확하게 합성하고, DNS 스캔 중 수집한 정보를 바탕으로 반복적으로 이를 더 확장합니다.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**하위 도메인 탐색 워크플로**

Trickest 워크플로 예시에서는 OSINT, DNS 무차별 대입, 순열 단계를 결합해 반복 가능한 하위 도메인 열거를 수행합니다.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / 가상 호스트**

하위 도메인에 속하는 **하나 이상의 웹 페이지**가 있는 IP 주소를 찾았다면, **OSINT 소스**에서 해당 IP의 도메인을 찾아보거나 해당 IP에서 **VHost 도메인 이름을 무차별 대입**하여 그 IP에서 웹사이트를 운영하는 **다른 하위 도메인을 찾을** 수 있습니다.

#### OSINT

[**HostHunter**](https://github.com/SpiderLabs/HostHunter) **또는 다른 API**를 **사용해 IP에서 VHost를 찾을 수 있습니다** .

**무차별 대입**

웹 서버에 숨겨진 하위 도메인이 있을 것으로 의심된다면 무차별 대입을 시도해 볼 수 있습니다.

이름 기반 vhost의 경우 `Host` 헤더를 퍼징하고 ffuf의 자동 보정을 사용해 기본 응답을 필터링하세요.<sup>[[2]](#references)</sup>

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
> 이 기법을 사용하면 내부/숨겨진 엔드포인트에 접근할 수도 있습니다.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORS 무차별 대입**

때로는 _**Origin**_ 헤더에 유효한 도메인/하위 도메인이 설정된 경우에만 _**Access-Control-Allow-Origin**_ 헤더를 반환하는 페이지를 발견할 수 있습니다. 이러한 상황에서는 이 동작을 악용해 새로운 **하위 도메인을** **찾을 수 있습니다**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**버킷 무차별 대입**

**하위 도메인**을 찾을 때는 **가리키는** 대상이 어떤 유형의 **버킷**인지 확인하고, 그런 경우 [**권한을 확인하세요**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
또한 이 시점에는 범위 내의 모든 도메인을 알고 있을 테니, 가능한 버킷 이름을 [**무차별 대입해 권한을 확인**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)하세요.

### <span class="translation-source-anchor" id="monitorization"></span>**모니터링**

[**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)가 수행하는 **인증서 투명성** 로그를 모니터링하면 도메인의 **새 하위 도메인**이 생성되는지 **모니터링**할 수 있습니다.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**취약점 찾기**

가능한 [**하위 도메인 탈취**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover)를 확인하세요.\
**하위 도메인**이 어떤 **S3 버킷**을 가리키는 경우, [**권한을 확인**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)하세요.

자산 탐색에서 이미 찾은 IP와 다른 IP를 사용하는 **하위 도메인**을 발견했다면, (Nessus 또는 OpenVAS를 사용해) **기본 취약점 검사**를 수행하고 [**포트 검사**](../pentesting-network/index.html#discovering-hosts-from-the-outside)도 **nmap/masscan/shodan**으로 진행해야 합니다. 실행 중인 서비스에 따라 **이 책에서 해당 서비스를 "공격"하는 몇 가지 요령**을 찾을 수 있습니다.\
_하위 도메인이 클라이언트가 관리하지 않는 IP에서 호스팅되는 경우가 있어 범위에 포함되지 않을 수 있으니 주의하세요._

## <span class="translation-source-anchor" id="ips"></span>IP

초기 단계에서 **일부 IP 범위와 도메인, 하위 도메인**을 찾았을 수 있습니다.\
이제 **해당 범위의 모든 IP를 모으고** , **도메인/하위 도메인에 대해서는 DNS 쿼리를 수행할** 차례입니다.

다음과 같은 서비스를 이용하면 **도메인과 하위 도메인이 과거에 사용한 IP**도 찾을 수 있습니다. 이 IP는 아직 클라이언트 소유일 수 있으며, [**CloudFlare 우회 방법**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md)을 찾는 데 도움이 될 수 있습니다.

- [**SecurityTrails**](https://securitytrails.com/)(과거 DNS/IP 데이터는 유료 플랜에서 제공)

도구 [**hakip2host**](https://github.com/hakluke/hakip2host) 또는 [**NetAPI**](https://netapi.com/lookup-ip/) 같은 온라인 역방향 IP 조회 서비스를 사용해 특정 IP 주소를 가리키는 도메인을 확인할 수도 있습니다.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**취약점 찾기**

**CDN에 속하지 않는 모든 IP를 포트 스캔하세요** (그곳에서는 흥미로운 것을 찾을 가능성이 매우 낮습니다). 발견된 실행 중인 서비스에서 **취약점을 찾을 수** 있습니다.

**호스트를 검사하는 방법에 관한** [**가이드**](../pentesting-network/index.html)**를 찾아보세요**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>웹 서버 탐색

> 모든 회사와 해당 자산을 찾았고, 범위 내 IP 범위와 도메인, 하위 도메인을 파악했습니다. 이제 웹 서버를 찾을 차례입니다.

이전 단계에서 이미 **발견한 IP와 도메인을 정찰**했을 가능성이 높으므로, **가능한 웹 서버를 이미 모두 찾았을** 수도 있습니다. 하지만 아직 찾지 못했다면, 이제 범위 내 웹 서버를 **빠르게 찾는 몇 가지 방법**을 살펴보겠습니다.

이는 **웹 앱 탐색에 초점을 맞추므로**, (범위에서 **허용되는 경우** ) **취약점 검사**와 **포트 스캔**도 수행해야 합니다.

**웹** 서버와 관련된 **열린 포트**를 찾는 **빠른 방법**은 [**masscan**을 사용하면 여기에서 확인할 수 있습니다](../pentesting-network/index.html#http-port-discovery).\
웹 서버를 찾는 데 사용할 수 있는 또 다른 편리한 도구는 [**httprobe**](https://github.com/tomnomnom/httprobe), [**fprobe**](https://github.com/theblackturtle/fprobe) 및 [**httpx**](https://github.com/projectdiscovery/httpx)입니다. 도메인 목록을 전달하면 80(http) 및 443(https) 포트에 연결을 시도합니다. 또한 다른 포트도 시도하도록 지정할 수 있습니다:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**스크린샷**

범위 내에 있는 **모든 웹 서버** (회사의 **IP** , 모든 **도메인** 및 **하위 도메인** 포함)를 찾았으니, 이제 **어디서부터 시작해야 할지 모를** 것입니다. 그러니 간단하게, 우선 모든 서버의 스크린샷을 찍어 봅시다. **메인 페이지**를 **살펴보는 것만으로도** **취약할** 가능성이 더 **높은** **수상한** 엔드포인트를 찾을 수 있습니다.

제안한 아이디어를 실행하려면 [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) 또는 [**webscreenshot**](https://github.com/maaaaz/webscreenshot)를 사용할 수 있습니다.

또한 [**eyeballer**](https://github.com/BishopFox/eyeballer)를 사용해 모든 **스크린샷**을 분석하면 **취약점이 있을 가능성이 높은 항목**과 그렇지 않은 항목을 알려줍니다.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>퍼블릭 클라우드 자산

회사 소유일 가능성이 있는 클라우드 자산을 찾으려면 먼저 **회사를 식별하는 키워드 목록을 만들어야 합니다**. 예를 들어 암호화폐 회사라면 다음과 같은 단어를 사용할 수 있습니다: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

또한 **버킷 이름에 흔히 사용되는 단어**의 워드리스트도 필요합니다:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

그런 다음 이 단어들을 사용해 **순열**을 생성해야 합니다(자세한 내용은 [**2차 DNS 무차별 대입**](#second-dns-bruteforce-round)을 참조하세요).

생성된 단어 목록을 사용해 [**cloud_enum**](https://github.com/initstring/cloud_enum), [**CloudScraper**](https://github.com/jordanpotti/CloudScraper), [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **또는** [**S3Scanner**](https://github.com/sa7mon/S3Scanner)와 같은 도구를 사용할 수 있습니다.

클라우드 자산을 찾을 때는 AWS 버킷만 **찾아서는 안 된다는 점**을 기억하세요.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**취약점 찾기**

**공개된 버킷이나 클라우드 함수** 같은 것을 발견하면 **접속해** 어떤 정보를 제공하는지, 악용할 수 있는지 확인해야 합니다.

## <span class="translation-source-anchor" id="emails"></span>이메일

범위에 포함된 **도메인**과 **하위 도메인**만 있으면 이메일을 찾기 시작하는 데 **필요한 모든 것**을 갖춘 셈입니다. 회사 이메일을 찾는 데 가장 효과적이었던 **API**와 **도구**는 다음과 같습니다.

- [**theHarvester**](https://github.com/laramies/theHarvester) - API 사용
- [**https://hunter.io/**](https://hunter.io/) API (무료 버전)
- [**https://app.snov.io/**](https://app.snov.io/) API (무료 버전)
- [**https://minelead.io/**](https://minelead.io/) API (무료 버전)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**취약점 찾기**

이메일은 나중에 **웹 로그인과 인증 서비스(예: SSH)에 무차별 대입 공격을 수행**할 때 유용합니다. 또한 **피싱**에도 필요합니다. 더 나아가, 이러한 API를 사용하면 이메일의 주인인 **개인에 관한 정보**도 더 많이 얻을 수 있어 피싱 캠페인에 유용합니다.

## <span class="translation-source-anchor" id="credential-leaks"></span>유출된 자격 증명

**도메인** , **하위 도메인**, **이메일**을 바탕으로 해당 이메일과 관련된 자격 증명이 과거에 유출되었는지 찾아볼 수 있습니다.

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**취약점 찾기**

**유효한 유출 자격 증명**을 발견한다면 아주 쉽게 성과를 얻을 수 있습니다.

## <span class="translation-source-anchor" id="secrets-leaks"></span>비밀 정보 유출

자격 증명 유출은 **민감한 정보가 유출되어 판매된** 기업 해킹과 관련이 있습니다. 하지만 기업은 해당 데이터베이스에 정보가 없는 **다른 유출 사고**의 영향을 받을 수도 있습니다.

### <span class="translation-source-anchor" id="github-leaks"></span>GitHub 유출

자격 증명과 API가 **회사**의 **공개 저장소**나 해당 회사에서 일하는 **사용자**의 저장소에서 유출될 수 있습니다.\
**도구**인 [**Leakos**](https://github.com/carlospolop/Leakos)를 사용해 **조직**과 해당 조직의 **개발자**가 보유한 **공개 저장소**를 모두 **다운로드**한 다음 실행할 수 있습니다. 해당 저장소에서 [**gitleaks**](https://github.com/gitleaks/gitleaks)를 자동으로 실행할 수 있습니다.

**Leakos**를 사용하면 제공된 **텍스트**와 전달된 **URL** 모두에 대해 **gitleaks**를 실행할 수도 있습니다. **웹페이지에도 비밀 정보가 포함되는 경우가 있기 때문**입니다.

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub 도크

조직 내에서 검색할 만한 **GitHub 도크**를 찾으려면 [GitHub 도크 및 유출 페이지](github-leaked-secrets.md)를 확인하세요.

### <span class="translation-source-anchor" id="pastes-leaks"></span>페이스트 유출

때로는 공격자나 단순히 직원이 회사 콘텐츠를 **붙여넣기 사이트에 게시**하기도 합니다. 여기에 **민감한 정보**가 포함되어 있을 수도, 없을 수도 있지만, 찾아보면 매우 흥미롭습니다.\
도구 [**Pastos**](https://github.com/carlospolop/Pastos)를 사용하면 80개가 넘는 붙여넣기 사이트를 동시에 검색할 수 있습니다.

### <span class="translation-source-anchor" id="google-dorks"></span>구글 도크

오래됐지만 여전히 유용한 구글 도크는 **노출되면 안 되는 정보를 찾는 데** 항상 도움이 됩니다. 유일한 문제는 [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database)에 **수천** 개의 가능한 쿼리가 있어 수동으로 실행할 수 없다는 점입니다. 따라서 마음에 드는 검색어 10개를 고르거나, **다음과 같은 도구** [**Gorks**](https://github.com/carlospolop/Gorks)를 사용해 **모두 실행**할 수 있습니다.

_일반 Google 브라우저를 사용해 데이터베이스의 모든 검색어를 실행하려는 도구는 Google이 곧 차단하기 때문에 절대 끝나지 않는다는 점에 유의하세요._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**취약점 찾기**

**유효한 유출** 자격 증명이나 API 토큰을 찾았다면 아주 쉽게 성과를 낼 수 있습니다.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>공개 코드의 취약점

회사에 **오픈 소스 코드**가 있는 것을 확인했다면 이를 **분석**하고 그 안에서 **취약점**을 찾아볼 수 있습니다.

**언어에 따라** 사용할 수 있는 **도구**가 다릅니다. [소스 코드 검토 도구](../../network-services-pentesting/pentesting-web/code-review-tools.md) 목록을 참조하세요.

다음과 같이 **공개 저장소를 스캔**할 수 있는 무료 서비스도 있습니다:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**웹 침투 테스트 방법론**](../../network-services-pentesting/pentesting-web/index.html)

버그 헌터가 발견하는 **취약점 대부분**은 **웹 애플리케이션**에 있으므로, 이 시점에서 **웹 애플리케이션 테스트 방법론**을 소개하고자 합니다. 그리고 [**여기에서 이 정보를 확인할 수 있습니다**](../../network-services-pentesting/pentesting-web/index.html).

또한 [**웹 자동 스캐너용 오픈 소스 도구**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners) 섹션도 특별히 언급하고 싶습니다. 매우 민감한 취약점을 찾아낼 것이라고 기대해서는 안 되지만, 초기 웹 정보를 얻기 위한 **워크플로에 적용하면** 유용합니다.

## <span class="translation-source-anchor" id="recapitulation"></span>요약

> 축하합니다! 이제 **기본적인 열거 작업을 모두** 마쳤습니다. 물론 더 많은 열거 작업을 할 수 있으므로 기본적인 단계에 불과합니다(나중에 더 많은 요령을 살펴보겠습니다).

이제 다음 작업을 모두 마쳤습니다:

1. 범위 내의 모든 **회사**를 찾았습니다
2. 회사에 속한 모든 **자산**을 찾았습니다(범위에 포함된다면 취약점 스캔도 수행).
3. 회사에 속한 모든 **도메인**을 찾았습니다.
4. 도메인의 모든 **서브도메인**을 찾았습니다(서브도메인 탈취 가능성은?).
5. 범위 내의 모든 **IP**를 찾았습니다(**CDN을 거치지 않는 IP와 CDN의 IP** 모두).
6. 모든 **웹 서버**를 찾고 각 서버의 **스크린샷**을 찍었습니다(자세히 살펴볼 만한 특이한 점이 있나요?).
7. 회사에 속한 **잠재적인 퍼블릭 클라우드 자산**을 모두 찾았습니다.
8. 쉽게 **큰 성과를 거둘** 수 있는 **이메일**, **자격 증명 유출**, **비밀 정보 유출** .
9. **찾아낸 모든 웹사이트를 모의 침투 테스트**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**전체 정찰 자동화 도구**

주어진 범위를 대상으로 제안된 작업 중 일부를 수행하는 도구는 여럿 있습니다.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - 다소 오래되었고 업데이트되지 않았습니다



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Jason Haddix – 버그 헌터 방법론 v4.0: 정찰 편](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: 가디언](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – 파비콘: 브라우저 아이콘에서 공격 표면 인텔리전스까지](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – 버그바운티, OSINT 등을 위한 favicon.ico 무기화](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – 인증서 투명성에 대한 시간 상관관계 공격으로 도메인 발견하기](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – 패시브 탈취: 비용이 많이 드는 서브도메인 탈취 캠페인 발견(및 재현)](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: 서브도메인을 열거하는 독특한 방법](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – 전체 서브도메인 발견 워크플로, 1부](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – 자동화된 Trickest 워크플로를 이용한 전체 서브도메인 무차별 대입 발견, 2부](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihash 출력 스크린샷](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
