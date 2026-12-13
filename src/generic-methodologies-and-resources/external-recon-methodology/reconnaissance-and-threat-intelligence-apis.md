# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>정찰 및 위협 인텔리전스 API

{{#include ../../banners/hacktricks-training.md}}

이 서비스들은 정찰, 평판 확인, 침해 여부 확인 또는 정보 보강 작업을 지원합니다. API, 할당량, 요금, 허용되는 사용 방식은 자주 변경되므로 고객 식별자나 민감한 데이터를 전송하기 전에 현재 공급업체 문서와 참여 승인 여부를 확인하세요. 자산 탐색 절차는 [외부 정찰 방법론](README.md)을 참조하세요.

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[프로젝트 허니팟](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

IP 주소가 의심스럽거나 악의적인 활동과 연관된 적이 있는지 조회합니다. 계정 또는 API 키가 필요할 수 있습니다.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

IP 주소, 사용자 이름 또는 이메일 주소가 자동 계정 등록이나 기타 보고된 봇 활동과 연관된 적이 있는지 확인합니다.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

업무용 이메일 주소와 도메인 관련 연락처 패턴을 찾고 확인합니다. 요청 한도와 허용되는 사용 방식은 현재 요금제를 확인하세요.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

IP 주소 및 도메인과 관련된 위협 인텔리전스 지표와 활동을 검색합니다.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

이메일 주소, 도메인 또는 기업에 이용 가능한 비즈니스/프로필 데이터를 보강합니다. 데이터 범위, 접근 권한 및 개인정보 보호 제약은 현재 제품과 요금제에 따라 다릅니다.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

웹사이트에서 확인된 기술을 파악하고, 선택한 요금제에서 허용하는 경우 과거 데이터나 관계 데이터를 얻습니다.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

IP 주소가 의심스럽거나 악의적인 활동과 연관되어 있는지 확인합니다. 현재 API 요금제와 한도를 확인하세요.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

도메인, URL 또는 IP 주소에 대한 FortiGuard 분류 및 위협 인텔리전스를 조회합니다. 이용 가능 여부는 서비스마다 다릅니다.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

IP 주소가 스팸 활동 신고로 목록에 올라 있는지 확인합니다.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

서비스 커뮤니티 및 기타 신호를 바탕으로 도메인의 평판 정보를 가져옵니다.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

IP 주소의 지리적 위치, ASN, 조직 및 관련 메타데이터를 조회합니다. 할당량은 현재 요금제를 확인하세요.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

이 플랫폼은 과거 DNS 확인 기록, IP 또는 네임 서버와 연결된 도메인, 관련 레코드 등 DNS 및 인프라 인텔리전스를 제공합니다. 과거 DNS 데이터에서 이전 원본 주소를 알아낼 수는 있지만, CDN을 안정적으로 우회하지는 못하므로 반드시 검증해야 합니다.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

이메일 주소, 도메인 또는 회사 이름에 사용 가능한 신원 및 비즈니스 속성을 추가합니다. 개인정보는 권한 및 개인정보 보호 요건에 따라 처리하세요.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence(기존 서비스 전환) <sup>[[14]](#references)</sup>

RiskIQ의 PassiveTotal 기능은 Microsoft Defender Threat Intelligence로 이전되었습니다. 제품 액세스, API 및 유지되는 기능이 변경되었으므로 기존 PassiveTotal에 대한 가정 대신 Microsoft의 최신 문서를 참고하세요.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

서비스의 액세스 제어를 준수하여 도메인, IP 주소, 이메일 주소 및 색인화된 과거 데이터나 유출 데이터를 검색합니다.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-포스 익스체인지](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

위협 인텔리전스 및 평판 데이터를 확인하기 위해 IP 주소와 기타 지표를 검색합니다.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

인터넷 스캔 및 일반적인 서비스 활동에 대한 관측 정보를 IP 주소 또는 범위별로 검색합니다. 체험판 및 커뮤니티 액세스 약관은 최신 정보를 확인하세요.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

IP 주소, 호스트 또는 검색어에 대한 인터넷 스캔 및 서비스 정보를 가져옵니다. API 액세스는 계정 요금제에 따라 달라집니다.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

호스트, 인증서, 도메인 및 인터넷 서비스 데이터 세트를 검색합니다. 데이터 모델과 범위는 Shodan과 다릅니다.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfare 버킷 검색](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

키워드로 공개적으로 관측된 클라우드 스토리지 객체 및 버킷에 관한 제공업체의 색인을 검색합니다.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

이메일 주소, 사용자 이름, 도메인 및 관련 레코드에 대해 색인화된 유출 데이터를 검색합니다. 승인된 경우에만 사용하고 유출 데이터가 불필요하게 노출되지 않도록 하세요.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

이메일 주소나 기타 검색어가 포함된 색인화된 붙여넣기 콘텐츠를 검색합니다. 서비스와 연동하기 전에 현재도 이용 가능한지 확인하세요.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

이메일 주소의 평판 및 위험 신호를 조회합니다.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (과거 서비스) <sup>[[24]](#references)</sup>

과거에 유출된 이메일/비밀번호 데이터 검색 서비스를 광고했습니다. 위험성이 높은 제3자 데이터 처리 서비스로 간주하고, 사용 전에 이용 가능 여부, 적법성 및 권한을 확인하세요.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (서비스 중단) <sup>[[25]](#references)</sup>

IP 주소 및 관련 자산에 대한 인터넷 스캔, 노출 정보 및 위협 인텔리전스 데이터를 제공했습니다. 현재 사이트는 Coalition의 전환 안내 페이지로 리디렉션되고 API는 요청을 거부하므로, 이용 불가한 것으로 간주하세요.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[해브 아이 빈 폰드](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

이메일 주소나 인증된 도메인이 알려진 침해 사고에 포함되었는지 확인합니다. 별도의 Pwned Passwords 서비스는 접두사를 사용해 비밀번호 해시를 확인하며, 평문 비밀번호는 **공개하지 않습니다** .

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[랜섬웨어 피해를 입었나요?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

이메일 주소, 전화번호, 사용자 이름 또는 도메인이 랜섬웨어 유출 데이터, 스틸러 로그 또는 데이터 유출 사고에 포함되어 있는지 확인하세요. API를 사용하려면 유료 플랜에 포함된 개인 토큰이 필요하며, `Authorization: Bearer <token>`로 전송합니다.

## <span class="translation-source-anchor" id="breach-house-34"></span>[브리치 하우스](https://breach.house/) <sup>[[34]](#references)</sup>

유출 사이트에서 수집한 랜섬웨어 및 데이터 유출 게시물을 검색하고, 각 게시물의 출처와 발견 날짜를 확인하세요. API 액세스는 Professional 플랜에 포함되며, 토큰은 `Authorization: Bearer <token>` 또는 `X-API-Key` 헤더에 전달합니다.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

IP 지리 위치, 데이터 센터, ASN, 프록시/VPN 및 관련 보강 정보를 조회합니다. 할당량은 현재 요금제에 따라 달라집니다.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
선택된 데이터 포인트를 포함한 IP 지리 위치 및 OSINT 기반 보강 정보를 제공합니다. 상업적 이용에 관한 최신 약관을 확인하세요.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
도메인(등록 대행자, 등록 및 만료일, 네임 서버, 호스팅 IP 및 국가) 또는 IP 주소(해당 IP에서 호스팅되는 다른 도메인)를 조회하고, 도메인이나 IP가 무료 침해 목록에 포함되어 있는지 확인합니다: 피싱 및 싱크홀 처리된 멀웨어 도메인, 그리고 지난 48시간 동안 해당 업체의 허니팟 센서를 공격한 주소입니다. 웹 조회와 침해 여부 확인 API는 계정 없이 이용할 수 있지만, 조회 API를 사용하려면 유료 요금제가 필요합니다.


[DNSDumpster](https://dnsdumpster.com/)는 DNS 정찰 결과를 제공합니다.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/)는 사이트, 호스팅 및 인터넷 인프라 정보를 제공합니다.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)는 온라인 서브도메인 검색 인터페이스를 제공합니다.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [프로젝트 허니팟](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX 애플리케이션 프로그래밍 인터페이스](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [신뢰 웹](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender 위협 인텔리전스](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force 익스체인지](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [코넬 연구 — 유출된 자격 증명 확인 프로토콜(GhostProject 포함)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [내 계정이 유출되었나요 API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [넷크래프트](https://www.netcraft.com/)
- [31] [NMMapper 하위 도메인 찾기](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API 문서](https://netapi.com/help/api/)
- [33] [랜섬웨어 피해를 입었나요? API](https://haveibeenransom.com/howapi)
- [34] [Breach House API 문서](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
