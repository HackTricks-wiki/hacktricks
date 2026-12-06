# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>피싱에서의 동형이의 문자/동형 문자 공격

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요

동형이의 문자(동형 문자라고도 함) 공격은 **라틴 문자가 아닌 문자 체계의 많은 유니코드 코드 포인트가 ASCII 문자와 시각적으로 동일하거나 매우 유사하다**는 점을 악용합니다. 공격자는 라틴 문자 하나 이상을 비슷하게 생긴 문자로 바꿔 다음과 같은 내용을 만들 수 있습니다.

* 사람의 눈에는 정상적으로 보이지만 키워드 기반 탐지를 우회하는 표시 이름, 제목 또는 메시지 본문.
* 피해자가 신뢰할 수 있는 사이트를 방문하고 있다고 믿도록 속이는 도메인, 하위 도메인 또는 URL 경로.<sup>[[1]](#references)</sup>

각 글리프는 내부적으로 **유니코드 코드 포인트**로 식별되므로, 문자 하나만 바꿔도 단순한 문자열 비교를 무력화할 수 있습니다(예: `"Παypal.com"`과 `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>일반적인 피싱 진행 과정

1. **메시지 내용 작성** – 사칭할 브랜드명이나 키워드의 특정 라틴 문자를 다른 문자 체계(그리스어, 키릴 문자, 아르메니아어, 체로키어 등)의 시각적으로 구별하기 어려운 문자로 바꿉니다.
2. **지원 인프라 등록** – 선택적으로 동형 문자 도메인을 등록하고 TLS 인증서를 발급받습니다(대부분의 인증 기관은 시각적 유사성을 검사하지 않습니다).
3. **이메일/SMS 발송** – 메시지의 다음 위치 중 하나 이상에 동형 문자를 포함합니다.
   * 발신자 표시 이름(예: `Ηеlрdеѕk`)
   * 제목 줄(`Urgеnt Аctіon Rеquіrеd`)
   * 하이퍼링크 텍스트 또는 정규화된 도메인 이름
4. **리디렉션 체인** – 피해자는 자격 증명을 탈취하거나 악성코드를 전달하는 악성 호스트에 도달하기 전에 겉보기에 무해한 웹사이트나 URL 단축 서비스를 거쳐 이동합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>구분자처럼 보이는 호스트 이름

시각적 구분자를 사용하면 공격자가 소유한 **하위 도메인**이 신뢰할 수 있는 호스트 뒤에 경로가 이어지는 것처럼 보일 수 있습니다. 일부 글꼴에서는 히라가나 `ん`(U+3093)이 `/n` 또는 `/~`처럼 보입니다. `/`와 달리, 이 문자는 DNS 레이블의 일부로 남습니다. 따라서 호스트 이름의 왼쪽 부분이 신뢰할 수 있는 도메인 아래의 경로처럼 보일 수 있지만, 실제 등록 가능 도메인은 오른쪽에 있습니다.<sup>[[7]](#references)</sup>

승인된 피싱 테스트에서는 신뢰할 수 있는 호스트 이름과 경로처럼 보이는 문자열을 사용자가 제어하는 도메인 **앞에** 배치하세요. 예시 `https://login.example.comんverify.attacker.invalid/`는 `login.example.com` 아래의 경로처럼 보일 수 있지만, `attacker.invalid`가 등록 가능 도메인을 나타내는 자리표시자입니다. 전체 호스트 이름에 대해 DNS와 TLS를 구성한 다음, 링크를 사용할 메일 클라이언트와 브라우저에서 테스트하세요. IDN 표시 규칙에 따라 유니코드 대신 인코딩된 `xn--` 레이블이 표시될 수 있습니다.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

경로처럼 보이는 `verify` 세그먼트는 `parts.path`에 포함된 것이 **아닙니다** . 호스트 이름 안에 있습니다. 전반적인 캠페인 설정은 [피싱 방법론](./)을, 유사 도메인 모니터링은 [피싱 탐지](detecting-phising.md)를 참조하세요.

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>흔히 악용되는 유니코드 범위

다음 예시는 문자 체계를 넘나드는 비슷한 문자를 만드는 데 흔히 사용되는 문자를 포함하는 유니코드 블록입니다.<sup>[[2]](#references)[[3]](#references)</sup>

| 문자 체계 | 범위 | 예시 글리프 | 비슷하게 보이는 문자 |
|--------|-------|---------------|------------|
| 그리스 문자  | U+0370-03FF | `Η` (U+0397) | 라틴 문자 `H` |
| 그리스 문자  | U+0370-03FF | `ρ` (U+03C1) | 라틴 문자 `p` |
| 키릴 문자 | U+0400-04FF | `а` (U+0430) | 라틴 문자 `a` |
| 키릴 문자 | U+0400-04FF | `е` (U+0435) | 라틴 문자 `e` |
| 아르메니아 문자 | U+0530-058F | `օ` (U+0585) | 라틴 문자 `o` |
| 체로키 문자 | U+13A0-13FF | `Ꭲ` (U+13A2) | 라틴 문자 `T` |

> 팁: 유니코드 코드 차트를 사용해 문자 블록과 코드 포인트를 찾아보세요.

## <span class="translation-source-anchor" id="detection-techniques"></span>탐지 기법

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. 혼합 문자 체계 검사

영어권 조직을 겨냥한 피싱 이메일에서 여러 문자 체계의 문자를 섞어 쓰는 경우는 드뭅니다. 간단하지만 효과적인 휴리스틱은 다음과 같습니다:

1. 검사할 문자열의 각 문자를 순회합니다.
2. 코드 포인트를 해당 스크립트 이름이나 유니코드 블록에 매핑합니다.
3. 스크립트가 둘 이상 포함되어 **있거나** 예상되지 않는 위치(표시 이름, 도메인, 제목, URL 등)에 라틴 문자가 아닌 스크립트가 나타나면 경고를 발생시킵니다.<sup>[[3]](#references)</sup>

Python 개념 증명:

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

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. 퓌니코드 정규화(도메인)

국제화 도메인 이름(IDN)에는 유니코드 형식과 `xn--` 접두사가 붙는 ASCII 호환 **퓌니코드** 형식이 있습니다. 허용 목록에 추가하거나 비교하기 전에 호스트 이름을 IDNA/퓌니코드 형식으로 변환하고, 표시할 때는 유니코드 형식을 유지합니다.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. 동형이의 문자 사전 / 알고리즘

**dnstwist** (`--fuzzers homoglyph`)나 **urlcrazy** 같은 도구는 시각적으로 비슷한 도메인 변형을 열거할 수 있어 사전 예방적 삭제 요청 및 모니터링에 유용합니다.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>예방 및 완화

* 엄격한 DMARC/DKIM/SPF 정책을 적용하여 승인되지 않은 도메인에서의 스푸핑을 방지합니다.
* 위의 탐지 로직을 **보안 이메일 게이트웨이**와 **SIEM/XSOAR** 플레이북에 구현합니다.
* 표시 이름의 도메인과 발신자 도메인이 일치하지 않는 메시지를 표시하거나 격리합니다.
* 사용자를 교육합니다. 의심스러운 텍스트는 유니코드 검사기에 복사해 붙여넣고, 링크에 마우스를 올려 확인하며, URL 단축 서비스를 절대 신뢰하지 않도록 합니다.

## <span class="translation-source-anchor" id="real-world-examples"></span>실제 사례

* 표시 이름: `Сonfidеntiаl Ꭲiꮯkеt`(키릴 문자 `С`, `е`, `а`; 체로키 문자 `Ꭲ`; 라틴 소형 대문자 `ꮯ`).
* 도메인 연결 경로: `bestseoservices.com` ➜ 지방 자치 단체의 `/templates` 디렉터리 ➜ `kig.skyvaulyt.ru` ➜ 사용자 지정 OTP CAPTCHA로 보호되는 `mlcorsftpsswddprotcct.approaches.it.com`의 가짜 Microsoft 로그인 페이지.
* Spotify 사칭: 발신자는 `Sρօtifս`이며, 링크는 `redirects.ca` 뒤에 숨겨져 있습니다.

이 사례는 Unit 42의 2025년 7월 연구에서 가져온 것으로, 동형이의 문자 악용이 URL 리디렉션 및 CAPTCHA 우회와 결합되어 자동 분석을 회피하는 방식을 보여 줍니다.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [동형이의 문자 착시: 보이는 것이 전부는 아니다](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [유니코드 문자 코드 차트](https://www.unicode.org/charts/)
- [3] [유니코드 기술 표준 #39: 유니코드 보안 메커니즘](https://unicode.org/reports/tr39/)
- [4] [dnstwist – 도메인 변형 엔진](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – 도메인 오타 및 변형 생성기](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: 애플리케이션용 국제화 도메인 이름(IDNA): 정의 및 문서 프레임워크](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [히라가나 구멍 속으로: 새로운 유사 도메인 물결 파헤치기](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Google Chrome의 국제화 도메인 이름(IDN)](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
