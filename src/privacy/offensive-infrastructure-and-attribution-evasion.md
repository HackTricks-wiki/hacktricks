# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>공격 인프라와 귀속 회피

{{#include ../banners/hacktricks-training.md}}

운영자는 단일 프록시만으로 의미 있는 익명성을 얻는 경우가 드뭅니다. 실제 캠페인은 **분리 그래프**를 구축합니다. 운영자는 액세스 노드에 접속하고, 중계 노드는 출구 노드로부터 해당 노드를 숨기며, 리디렉터는 실제 C2를 보호하고, 일회용 도메인 이름은 공개 경계에 연결됩니다.

각 경로를 표준화된 장단점·배포·탐지 관점에서 살펴보려면 [익명 인터넷 액세스 기법 카탈로그](anonymous-internet-access-techniques.md)를 참조하세요. 이 페이지에서는 적대적 인프라를 구성하는 방법을 더 자세히 다룹니다.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

따라서 대상에게 마지막으로 관측된 주소는 경로의 증거일 뿐, 키보드를 누가 조작했는지에 대한 증명은 아닙니다. MITRE는 주요 구성 요소를 인프라 획득(T1583), 인프라 침해(T1584), 프록시(T1090), 동적 해석(T1568), 웹 서비스(T1102)에 대응시킵니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>인프라 유형

| 유형 | 행위자가 이를 사용하는 이유 | 지속적으로 노출되는 정보 | 방어자가 활용할 최선의 단서 |
|---|---|---|---|
| 임대 VPS/클라우드 | 빠르고 예측 가능하며 라우팅이 쉽고 재구축하기 간편함 | 테넌트, 결제, 콘솔, 소스 로그인 및 이미지 기록 | 계정/제어 플레인 이벤트와 반복되는 서버 지문 |
| 상용 VPN/Tor | 규모가 큰 공유 이그레스 주소 풀, 서버 관리 불필요 | 제공업체/가드의 가시성과 종단 간 타이밍 | 목적지에서의 동작, 엔드포인트 증거 및 흐름 상관관계 |
| 주거용/모바일 프록시 | 소비자용 ASN 및 지리적 위치의 개연성 | 브로커/고객 기록, 프록시웨어 또는 감염된 호스트의 동작 | 불가능한 이동, 프록시 프로토콜 및 세션별 주소 변경 |
| 침해된 서버/라우터/IoT 기기 | 피해자의 평판과 관할권을 빌림 | 임플란트, 관리 흐름 및 반복적으로 나타나는 상위 컨트롤러 | 기기 텔레메트리와 ORB 토폴로지—단일 출구 IP가 아님 |
| CDN/redirector | 공개 엣지와 백엔드 C2를 분리 | TLS/HTTP 문법, 인증서, 라우팅 및 클라우드 계정 아티팩트 | 엣지와 원본 서버 간 상관관계 및 요청 형태 클러스터링 |
| 합법적인 웹 서비스 | 허용된 GitHub/클라우드/소셜 트래픽에 섞임 | API 토큰, 테넌트/객체 식별자 및 비정상적인 프로세스 계보 | 엔드포인트 프로세스와 서비스/API 의미 정보 |
| 물리/셀룰러/위성 경로 | 겉으로 보이는 물리적 출처를 변경 | 무선 주파수, 통신사, 가입자, 기기 및 위치 기록 | 무선/물리적 증거와 네트워크 증거의 결합 |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>운영용 릴레이 박스 네트워크

**ORB 네트워크**는 중간 서비스로 사용되는 관리형 프록시 풀입니다. Mandiant는 이를 임대 서버로 구성된 프로비저닝 네트워크, 침해된 라우터/IoT 기기로 구성된 비프로비저닝 네트워크, 그리고 하이브리드 네트워크로 구분합니다. 성숙한 토폴로지에는 네 가지 논리적 역할이 있습니다.<sup>[[2]](#references)</sup>

1. **관리 서버(ACOS):** 인벤토리, 자격 증명, 상태 및 라우팅 정책을 관리합니다.
2. **접속/릴레이 노드:** 고객이나 운영자를 인증하며, 변경되는 메시로 들어가는 안정적인 진입점입니다.
3. **경유 노드:** 하나 이상의 임대 시스템 또는 침해된 시스템이 불투명한 연결을 중계합니다.
4. **출구/스테이징 노드:** 정찰, 익스플로잇 또는 C2 대상에 최종 출발지 주소를 제시합니다.

메시는 국가, ASN, 지연 시간 또는 가용성을 기준으로 출구를 선택하고 상태가 좋지 않은 노드를 교체할 수 있습니다. 여러 위협 그룹이 같은 네트워크를 임대할 수 있습니다. Mandiant는 일부 ORB에서 IPv4 주소가 연관된 기간이 겨우 31일에 불과한 사례를 관찰했습니다. 이에 따라 오래된 IP 목록을 차단하기보다 **네트워크를 진화하는 행위자 유사 개체로** 취급할 것을 권고합니다. 오래된 IP 목록을 차단하기보다 말입니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>이점과 노출되는 정보

- 대상에게는 지리적으로 가까우며 겉보기에는 주거용인 출구가 보입니다.
- 출구는 대상과 그 앞 홉을 볼 수 있지만, 반드시 운영자를 볼 수 있는 것은 아닙니다.
- 액세스 서비스는 고객과 경로 요청을 확인합니다. 독립적으로 관리되는 메시가 고객과 출구 노드를 분리할 수는 있지만, 강력한 대조 당사자 기록을 남깁니다.
- 반복되는 포트, 핸드셰이크 순서, 서버 배너, 인증서, 가동 시간대, 컨트롤러 관계를 통해 IP가 바뀌더라도 프록시 군집이 드러날 수 있습니다.
- 침해된 라우터에는 엔드포인트 텔레메트리가 없는 경우가 많지만, ISP에는 여전히 가입자 및 트래픽 흐름 데이터가 남습니다. 압수하면 임플란트/구성 아티팩트가 노출됩니다.

{% hint style="info" %}
승인된 훈련에서는 조직 소유 VM이나 라우터로 토폴로지를 재현하고 컨트롤러의 귀속 관계 매핑을 보관하세요. 개방형 프록시나 제3자 장치를 동원하지 마세요. [실습 가이드](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain)는 중개자를 피해 입히지 않고도 방어자에게 동일하게 보이는 홉 구조를 구성합니다.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>주거용 및 모바일 프록시 네트워크

주거용 프록시 서비스는 세션에 일반 가정용 광대역 주소를 할당하고, 모바일 프록시는 통신사 NAT 풀을 통해 외부로 연결합니다. 공급원은 명시적으로 등록된 기기, 소비자 앱에 번들로 포함된 SDK/프록시웨어, 재판매업체 또는 악성코드일 수 있습니다. 이러한 출처는 서로 동등하지 않습니다. 충분한 정보를 바탕으로 한 동의가 없다면 개인정보 보호 서비스는 침해된 인프라로 변질됩니다.

IP 순환 방식은 탐지에 영향을 줍니다:

- **요청별 순환**은 상위 계층의 신원 정보는 그대로인 채 IP와 ASN/지역 정보가 급격히 바뀌게 합니다;
- **고정 세션**은 출구 노드를 몇 분에서 몇 시간 동안 유지해 일반 가입자처럼 보이게 합니다;
- **백커넥트 게이트웨이**는 고객에게 중개업체 엔드포인트 하나만 노출하고, 내부적으로 출구 노드를 선택합니다;
- **모바일 풀**은 다수의 실제 가입자를 소수의 통신사 NAT 주소 뒤에 배치하므로 IP 차단의 비용이 커집니다.

방어자는 IP를 인증된 세션, TLS/클라이언트 지문, HTTP 순서, 기기 쿠키 및 동작과 연관 지어야 합니다. 다른 상위 계층 특성은 모두 동일한데 현지 주거용 로그인으로 추정되는 접속 뒤에 다른 국가에서 접속하는 현상은 평판 정보만 활용하는 것보다 더 강력한 신호입니다. 반대로 주소 공유와 모바일 네트워크 핸드오프는 정상적인 변동을 일으키므로, 주거용/프록시 분류를 단정적인 판단으로 취급해서는 안 됩니다.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>프록시웨어 제어 플레인과 재판매업체 중복

주거용 풀을 단순한 출구 노드 목록으로 모델링하지 마세요. IPIDEA 생태계 분석에서는 재사용 가능한 **2계층 제어 플레인**이 드러났습니다: 임베디드 SDK가 먼저 기기/등록 메타데이터를 Tier One 도메인에 보고하고, 스케줄 정보와 Tier Two `connect`/`proxy` IP:port 쌍을 받습니다. 노드는 주기적으로 Tier Two의 connect 포트를 폴링해 인코딩된 작업을 받고, 짝을 이루는 proxy 포트에 두 번째 연결을 연 다음 제공된 바이트를 요청된 목적지로 중계합니다. 명목상 서로 다른 SDK와 프록시 브랜드는 검색용 도메인은 달랐지만, 공통 소유권과 재판매업체 관계를 통해 공유 Tier Two 인프라와 겹치는 출구 풀로 이어졌습니다.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

이로 인해 주거용 IP 차단보다 지속성이 높은 추적 단서를 얻을 수 있습니다:<sup>[[13]](#references)</sup>

- 예상치 못한 유틸리티, VPN, 게임 또는 임베디드 기기 프로세스가 안정적인 기기 ID/고객 키를 전송하고 변경되는 서버 목록을 받습니다;
- 엔드포인트는 비정상적인 포트에서 직접 IP를 폴링한 다음, 새 대상 소켓을 열기 직전에 같은 주소의 다른 포트에 연결한다;
- 여러 개의 서로 다른 브랜드처럼 보이는 서비스가 Tier Two 주소, 프로토콜 문법, SDK 코드 또는 출구 노드 중복을 공유한다;
- 서로 다른 Tier One 도메인에 접속하는 별개의 애플리케이션이 같은 Tier Two 풀에서 주소를 받는다.

이러한 중복은 귀속 판단도 어렵게 한다. 한 공급업체가 광고하는 풀에서 IP를 발견했다고 해서 관련 시점에 어떤 리셀러, 고객 또는 위협 행위자가 이를 사용했는지 입증되는 것은 아니다. 흐름 타임스탬프, 프로세스 계보, Tier One 응답 본문, Tier Two 작업 식별자를 보존한다.<sup>[[13]](#references)</sup> 승인된 실습에서는 조직 소유 엔드포인트만 사용해 이 계층 구조를 모방하고, 소비자 기기나 제3자 프록시웨어는 절대 등록하지 않는다.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>다중 홉 프록시 체인

MITRE는 외부 프록시와 **다중 홉 프록시(T1090.003)** 를 구분한다. 중요한 것은 홉 수가 아니라 지식과 관리 권한의 분리다.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

한 당사자가 A와 B를 모두 운영하면, 공유 로그나 흐름 타이밍으로 회로를 재구성할 수 있다. 같은 엔드포인트/계정에서 상용 VPN을 연달아 추가하면 지연 시간은 늘어날 수 있지만, 공통된 신원, 결제 정보, 타이밍 증거는 그대로 남을 수 있다. Tor는 독립적으로 선택된 릴레이와 공통 클라이언트 설계를 통해 이 문제를 완화하지만, 지연 시간이 짧은 대화형 네트워크는 양쪽 끝을 모두 측정하는 관찰자에 대한 저항을 보장할 수 없다.

흔한 실패 사례로는 DNS 또는 IPv6 우회, 자체 소켓을 여는 애플리케이션, 릴레이에 직접 연결되는 관리 트래픽, 동기화된 활동, 재사용된 SSH 키, 신원을 드러내는 계정에 로그인하는 행위가 있다. 올바른 검증 방법은 장애 테스트다. 모든 릴레이를 차례로 중단하고 워크로드가 암호화되지 않은 경로로 대체 연결할 수 없음을 확인한다.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>터널 붕괴와 상위 경로 누출

릴레이 아키텍처는 장애가 발생했을 때 귀속 가능성이 가장 높아지는 경우가 많다. Unit 42는 피해자 대면 VPS, 릴레이 VPS, 주거용 프록시, Tor 및 기타 프록시 서비스를 사용하는 다중 계층 첩보 경로를 문서화했다. 터널이 누락되거나 붕괴되면 숨겨진 상위 인프라가 릴레이 및 피해자 대면 시스템에 직접 연결됐다. 같은 조사에서는 상위 인프라에 잠시 노출된 X.509 인증서를 계층 간 피벗에도 사용했다.<sup>[[14]](#references)</sup>

**데이터 플레인** (`victim <-> exit`)과 **컨트롤 플레인** (`operator/upstream -> relay administration`)을 분리한다. 성공한 C2 세션뿐 아니라 소유한 모든 계층의 인그레스 및 인증 로그, 인증서 이력, 짧은 실패 연결도 보존한다. 릴레이 장애 중에만 나타나거나 여러 피해자 대면 노드를 직접 관리하는 소스는 일반 출구 노드보다 상위 인프라일 가능성이 높다. 하지만 해당 소스의 ASN/지리적 위치는 여전히 가설일 뿐, 운영자의 신원을 증명하지는 않는다.

승인된 실습 환경에서는 워크로드가 연결 실패 시 차단되도록 해야 한다. Linux 네트워크 네임스페이스에서 격리된 워크로드의 경우 첫 번째 경로는 터널을 사용해야 한다. 터널을 제거한 뒤에는 물리적 업링크를 선택하는 대신 요청과 경로 조회가 모두 실패해야 한다:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

DNS와 IPv6, 각 릴레이 경계에서도 테스트를 반복한다. 프로브가 하나라도 성공하면 정책 라우팅이나 방화벽을 수정하기 전에 실제 인터페이스/소스 주소를 기록한다. 그 관찰 결과야말로 조사관이 확인하게 될 귀속 정보의 누출이다.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>리디렉터 계층과 트래픽 셰이핑

공개 **리디렉터**는 작전별 문법에 일치하는 트래픽을 수신해 보호된 팀 서버로 전달한다. 그 밖의 트래픽은 거부하거나 무해한 콘텐츠를 제공할 수 있다.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

여러 계층을 두면 노출을 제한할 수 있다. 공개 도메인이 노출되더라도 팀 서버까지 노출될 필요는 없다. CDN은 애니캐스트 용량과 신뢰도 높은 외부 도메인을 제공하지만, CDN 계정과 엣지 로그가 귀속을 위한 단서가 됩니다. TLS 핑거프린트, 인증서 이력, 고유한 경로/헤더 순서, 응답 크기, 리디렉션 동작, 원본 허용 목록을 통해 서로 관련 없어 보이는 프런트를 하나의 그룹으로 묶을 수 있습니다.

탐지하려면 정규화 전에 역방향 프록시 필드를 기록하고, SNI/Host/authority를 비교하며, 드문 헤더 조합을 살펴보고, 응답 본문과 TLS 핑거프린트를 그룹화하고, 클라우드/CDN 감사 로그에서 설정 중복을 검색합니다. 승인된 레드팀 활동에서는 실제 브랜드를 모방하거나 무관한 제3자 서비스 뒤에서 자격 증명을 수집하지 마세요.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>도메인 프런팅과 도메인리스 프런팅

일반적인 **도메인 프런팅(T1090.004)** 에서는 TLS 연결의 SNI에 허용된 프런트 도메인을 표시하고, 암호화된 HTTP `Host` 또는 HTTP/2 `:authority`는 다른 백엔드 도메인을 요청합니다. 협조하는 CDN은 내부 값을 기준으로 라우팅합니다. TLS 복호화를 하지 않는 네트워크 관찰자에게는 프런트만 보이지만, CDN은 두 값과 원본을 모두 볼 수 있습니다. 도메인리스 변형에서는 SNI가 비어 있고 다른 라우팅 필드가 대상을 선택할 수 있습니다.<sup>[[4]](#references)</sup>

이는 마법 같은 사칭이 아닙니다. 중개자가 불일치를 의도적으로 또는 실수로 허용하고 내부 이름을 라우팅하는 방법을 알고 있을 때만 작동합니다. 주요 제공업체들은 계정 간 프런팅을 제한해 왔습니다. 암호화된 클라이언트 헬로(ECH)는 경로상의 관찰자가 볼 수 있는 정보를 바꾸지만, CDN·엔드포인트·애플리케이션 기록까지 없애지는 않습니다.

탐지 지점은 다음과 같습니다:

- 엔드포인트 프로세스의 부모 프로세스 계보와 해당 애플리케이션에서 예상하지 않는 대상;
- TLS 검사가 법적으로 허용되고 가능한 경우의 SNI와 HTTP authority 불일치;
- 한 테넌트/프런트가 다른 authority/원본으로 라우팅되는 것을 보여 주는 CDN 로그;
- 일반적으로 대화형인 서비스에 대한 비정상적으로 오래 지속되거나 주기적인 세션;
- 프런트 도메인이 바뀌어도 일정하게 유지되는 암호화된 흐름의 크기와 주기.

안전한 실습 환경에서는 소유한 역방향 프록시에서 라우팅 불일치를 시뮬레이션하며, 공개 CDN을 악용하지 않습니다.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>동적 해석: DDNS, DGA, 패스트 플럭스

동적 해석은 논리적 서비스를 고정된 인프라로부터 분리합니다:

- **DDNS:** 인증된 클라이언트가 주소가 바뀐 뒤에도 안정적인 이름을 업데이트합니다.
- **DGA:** 엔드포인트가 시드에서 도메인 이름을 생성합니다. 시드는 시간이나 키인 경우가 많지만, 변경 가능한 공개 콘텐츠일 때도 있습니다. 운영자는 활성 이름에 맞춰 DNS를 설정합니다.<sup>[[17]](#references)</sup>
- **패스트 플럭스:** 하나의 이름이 빠르게 바뀌는 침해된 주소/프록시 주소 목록을 반환하며, TTL이 짧은 경우가 많습니다.
- **더블 플럭스:** 서비스 주소와 권한 네임 서버 주소가 모두 바뀌어 제어 계층도 숨깁니다.

패스트 플럭스는 적대적 목적으로 사용되는 부하 분산 패턴이지, 단순히 “DNS 응답이 많다”는 뜻이 아닙니다. 더 강력한 증거를 확보하려면 짧은 TTL, 높은 고유 주소 수, 넓은 ASN/지리적 분산, 짧은 노드 수명, 반복되는 애플리케이션 동작, 의심스러운 등록 이력을 함께 살펴봅니다. CDN은 이러한 속성 중 여러 가지를 정당하게 공유합니다. MITRE는 DNS 동작을 프로세스 및 후속 연결과 연관 지어 분석할 것을 권장합니다.<sup>[[5]](#references)</sup>

DGA는 어휘 엔트로피, 자음/숫자 패턴, NXDOMAIN 급증, 동기화된 최초 관측 도메인, 프로세스 컨텍스트를 통해 탐지할 수 있습니다. 단어 목록 기반 DGA와 생성형 모델은 단순한 엔트로피 규칙을 무력화하므로, 전체 기기군에 걸친 시간적 클러스터링과 엔드포인트 계보가 더욱 중요합니다.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>단어 목록 기반 DGA의 변경 가능한 이미지 시드

DGA가 반드시 시간에 의존하는 것은 아닙니다. 한 로더는 공개 Telegram 채널 페이지를 가져와 `src`의 `tgme_page_photo_image` 요소를 읽고, 프로필 이미지를 다운로드한 뒤 디코딩된 픽셀이 아니라 **파일의 마지막 50바이트**를 해시합니다. 해시 시드 4개가 형용사, 명사, 동사, 숫자를 각각 선택합니다. 이미지가 바뀌면 새 클라이언트를 배포하지 않고도 도출되는 DNS 이름이 달라집니다. 양쪽에서 정확히 동일한 다운로드 이미지 바이트와 동일한 단어 목록 순서를 유지해야 합니다. 이미지를 다시 인코딩하거나 목록 순서를 바꾸면 이름이 달라집니다.<sup>[[17]](#references)</sup>

클라이언트에서 복구한 단어 목록을 사용하면 이름 선택 단계를 재현할 수 있습니다. 소스의 바이트 단위 해시는 64비트 누산기, 승수 `0x1000193`, 각 구성 요소별 개별 시드를 사용합니다.<sup>[[17]](#references)</sup>

<details>
<summary>이미지 시드 기반 단어 목록 이름 선택 재현</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

엔드포인트 자체를 게시하는 [데드드롭 리졸버](#web-services-and-dead-drop-resolvers)와 달리, 여기서 공개 객체는 변경 가능한 시드만 제공하고 클라이언트가 로컬에서 엔드포인트를 도출합니다.

그런 다음 생성된 이름을 사용해 `https://dns.google/resolve?name=<domain>&type=TXT`을 통해 DNS TXT 레코드를 조회합니다. 클라이언트는 JSON 응답의 `data` 필드를 Base64 디코딩하고, 내장된 공개 키로 Ed25519 서명을 검증한 다음에야 AES-ECB로 명령을 복호화합니다. 관측된 평문은 메서드 선택자와 암호화된 페이로드의 URL로 시작합니다. 서명 검증이 있으므로 TXT 레코드가 조회된다는 사실만으로는 유효한 태스크를 전달할 수 없습니다.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>도메인 침해 및 도메인 섀도잉

공격자는 등록기관/DNS 계정을 탈취하거나, 방치된 하위 도메인을 장악하거나, 그 외에는 평판이 좋은 도메인 아래에 레코드를 추가할 수 있습니다. **도메인 섀도잉**은 합법적인 최상위 도메인을 그대로 유지하면서 공격자가 제어하는 다수의 하위 도메인을 변경되는 전달 서버 또는 C2 호스트로 연결합니다. 이는 도메인의 연식과 평판을 이용하며 도메인 전체 차단을 피할 수도 있습니다.<sup>[[6]](#references)</sup>

방어자는 등록기관 및 권한 DNS 감사 로그, MFA, 레지스트리/등록기관 잠금, 새 위임/API 토큰/네임 서버에 대한 알림, 인증서 투명성 모니터링, DNS에서 참조하는 클라우드 리소스 목록을 갖춰야 합니다. 하위 도메인의 해석 및 인증서 이력은 최상위 도메인의 평판과 별개로 조사하세요.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>웹 서비스와 데드드롭 리졸버

**데드드롭 리졸버(T1102.001)** 는 합법적인 게시물, 프로필, 문서, 저장소, 클라우드 객체 또는 블록체인 필드 안에 현재 C2를 가리키는 인코딩된 포인터를 저장합니다. 악성코드는 공개 객체를 가져와 도메인/IP를 디코딩한 다음 다음 단계에 접속합니다. 양방향 변종은 서비스 API를 통해 명령이나 파일을 주고받습니다.<sup>[[7]](#references)</sup>

GitHub 전용 리졸버 변형 중 하나는 인증된 저장소 채널이 실패한 경우에만 Issues Search API를 사용합니다. 클라이언트는 현재 날짜, 저장소 및 이슈 유형과 일치하는 이슈를 검색하고, 각 이슈의 댓글 URL을 따라가 `<!--`와 `-->` 표시자 사이의 암호문을 추출합니다. 호스트별로 날짜를 기반으로 복호화한 뒤 `Owner`, `LicRepo`, `LicToken` 같은 필드가 기본 저장소의 소유자, 경로 및 토큰을 대체합니다. 이를 통해 운영자는 클라이언트를 교체하지 않고도 자격 증명과 엔드포인트를 교체할 수 있습니다. 이슈 댓글은 확인 수단이고, 저장소 파일은 작업 지시 채널로 남습니다.<sup>[[15]](#references)</sup>

Android 변형은 시작 시 공개 텔레그램 페이지 두 개 중 하나를 선택하고, APK에 삽입된 표시자가 두 번 나타나는 사이에서 암호문을 추출합니다. 값을 Base64URL 디코딩한 다음 AES-128-CBC로 복호화합니다. `SHA-256(marker)`의 처음 16바이트는 키이고 나머지 16바이트는 IV입니다. 평문은 텔레그램 페이지 URL이 아니라 실제 C2 기본 URL입니다. 확인 과정을 재현할 때 페이지 콘텐츠와 정확한 표시자를 그대로 유지해야 합니다. 공개 페이지를 변경하면 APK를 다시 빌드하지 않고도 엔드포인트를 교체할 수 있습니다.<sup>[[16]](#references)</sup>

이를 통해 복원력을 높이고 정적 바이너리 분석으로부터 백엔드 C2를 숨깁니다. 또한 안정적인 객체, 테넌트, 저장소, API 및 접근 패턴 식별자를 생성합니다. 방어자는 다음 항목을 연관 지어야 합니다:

1. 서비스에 접속한 프로세스;
2. 정확한 API 경로/객체 및 응답 해시;
3. 디코딩 또는 문자열 처리 활동;
4. 그 직후 발생한 새로운 아웃바운드 연결; 그리고
5. 플릿의 다른 곳에서도 나타나는 동일한 동작.

GitHub, 클라우드 스토리지 또는 소셜 미디어를 모두 차단하는 것은 실현 가능성이 낮습니다. 도메인만 차단하는 것보다 서비스 인식형 이그레스 정책과 프로세스 수준의 상관 분석이 더 효과적입니다.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>페르소나, 계정 및 조달 구획

페르소나, 복구 이메일, 전화번호, 결제 수단, 브라우저 또는 관리자 IP가 구획 간 연결 고리가 되면 인프라 익명성은 무너집니다. 국가 연계 작전 조직은 계정을 사용하기 훨씬 전부터 소셜 프로필, 이메일 ID 및 클라우드 계정을 구축해 왔습니다. ATT&CK는 이를 계정 설정(Establish Accounts, T1585)으로 기록하며, 소셜, 이메일 및 클라우드 하위 기법을 포함합니다.<sup>[[8]](#references)</sup>

방어자나 조사자는 다음을 바탕으로 그래프를 구성합니다:

- 생성 및 최초 로그인 시간, 로캘, 시간대 및 근무 일정;
- 복구 정보, MFA 장치, 신분증 및 결제 수단;
- 브라우저/TLS 지문 및 출발지 네트워크 이력;
- 아바타 재사용, 이미지 출처, 문체 및 소셜 그래프의 성장;
- 공유 도메인 등록자, 네임 서버, 인증서, 분석 ID 또는 저장소 커밋;
- 공개 릴레이 아키텍처를 우회하는 관리 플레인 작업.

승인된 레드팀의 경우, 합성 페르소나를 연습 통제 담당자에게 문서화하고, 조직 소유의 계정 복구·결제 채널을 사용하며, 무관한 실제 인물을 사칭하지 않고, 폐기 계획을 마련해야 합니다. SOC는 계속 눈치채지 못할 수 있지만, 작전이 책임 소재를 알 수 없는 상태가 되어서는 안 됩니다.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>위협 모델링을 위한 새롭게 부상하는 복합 패턴

다음은 **방어자 주도형 조합**이며, 특정 행위자가 각각의 설계를 그대로 배포했다는 주장이 아닙니다. 이미 관찰된 기법들을 결합한 것으로, 퍼플팀 가설로 활용할 수 있습니다.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>비대칭 단방향 작업 지시

명령은 공개·브로드캐스트·추가 전용 소스를 통해 들어오고, 결과는 지연 후 무관한 다른 채널을 통해 나갑니다. 이 기법의 예로는 웹 서비스의 단방향 통신과 데드 드롭이 있습니다. 분리하면 단일 흐름이 양방향처럼 보이지 않아 단순한 요청/응답 상관 분석을 어렵게 합니다.<sup>[[9]](#references)</sup>

**탐지:** 객체 수준의 읽기 기록을 보존한 다음, 더 넓은 시간 범위에서 프로세스 상태 변경과 이후의 아웃바운드 전송을 상호 연관시키세요. 즉각적인 응답이 없어도 희귀한 프로세스가 동일한 공개 객체를 읽는지 찾아보세요.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>다단계 채널 승격

은밀한 첫 단계에서 인벤토리를 수집한 뒤, 선별된 시스템만 무관한 두 번째 단계 채널로 승격합니다. 두 번째 엔드포인트와 프로토콜, 프로세스는 첫 번째 단계와 인프라를 전혀 공유하지 않을 수 있습니다. 이렇게 하면 고성능 인프라가 노출될 가능성이 줄어들며, ATT&CK T1104에 명시적으로 모델링되어 있습니다.<sup>[[10]](#references)</sup>

**탐지:** `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`를 연계하고, 첫 번째 도메인을 차단한 뒤 사고 대응을 종료하지 마세요.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>프로토콜 간 릴레이 변환

각 홉은 패킷을 투명하게 전달하는 대신 HTTPS, QUIC, WebSocket, DNS, SSH 또는 메시지 큐 API 간에 변환합니다. 변환은 종단 간 단일 프로토콜 지문을 없애지만, 고유한 타이밍·버퍼링·의미 변환을 보이는 게이트웨이를 만들어냅니다. 프로토콜 터널링(T1572)은 프록시 및 서비스 사칭과 결합될 수 있습니다.<sup>[[11]](#references)</sup>

**탐지:** 한 프로토콜을 수신한 뒤 다른 프로토콜로 연결을 시작하고, 바이트와 시간의 동작이 밀접하게 연동되는 게이트웨이 호스트를 찾으세요. 엔드포인트의 용도와 실제로 전달되는 프로토콜을 비교하세요.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>엣지 장치의 수동 활성화

비컨을 보내는 대신, 임플란트는 라우터/VPN에 이미 도달하는 트래픽을 감시하고 특정 매직 값, 소스 포트 패턴 또는 인증 토큰이 있을 때만 활성화됩니다. 일반 트래픽은 실제 서비스로 계속 전달됩니다. ATT&CK에서는 이를 트래픽 시그널링(T1205)이라고 하며, 네트워크 장치와 APT 사례가 문서화되어 있습니다.<sup>[[12]](#references)</sup>

**탐지:** 펌웨어/파일 무결성, 승인된 위협 헌팅 중의 원시 패킷 캡처, 예상치 못한 소켓 필터, 서비스 동작의 차이를 확인하세요. 주기적인 비컨이 없다고 해서 엣지 장치가 깨끗하다는 뜻은 아닙니다.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>서버리스 및 임시 오리진 순환

프런트는 안정적인 논리적 식별자를 유지하는 한편, 수명이 짧은 함수/컨테이너가 여러 리전/계정에서 개별 단계를 처리합니다. 이렇게 하면 디스크에 남는 시간과 고정 오리진 IP를 줄일 수 있지만, 제어 영역의 생성 기록, 이미지/레이어, 역할, 비밀 정보, 요청 ID, 청구 텔레메트리가 지속적으로 추적 가능한 그래프를 형성합니다.

**탐지:** 워크로드 외부에 클라우드 감사 및 호출 로그를 보존하고, 배포 템플릿·역할·환경 키·프런트와 오리진 간 관계를 기준으로 군집화하세요.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>개인정보 보호 계층의 다양성

작전에서 의도적으로 단일한 동종 체인을 피할 수 있습니다. 예를 들어 한 채널은 임대한 릴레이를 사용하고, 태스크 전달에는 공개 객체를 사용하며, 출구 연결은 소유한 실험실의 셀룰러 링크를 이용하고, 관리는 별도의 조직 네트워크를 사용합니다. 이렇게 하면 단일 제공업체를 침해했을 때 얻는 정보의 가치는 낮아지지만, 계층 간 타이밍 상관관계와 운영상 실수의 위험은 커집니다.

**탐지:** ID, DNS, SaaS, 네트워크 및 클라우드 센서의 정보를 바탕으로 캠페인 타임라인을 구성합니다. 동일한 지표가 아니라 동기화된 상태 전환을 검색합니다.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>분산형 또는 투명성 로그 기반 데드 드롭

공격자는 내구성이 있는 공개 추가 전용 시스템, 콘텐츠 주소 지정 저장소 또는 투명성 피드와 유사한 곳에 작은 암호화 포인터를 둘 수 있습니다. 공개 객체는 복원력이 있지만, 정확한 인덱스/콘텐츠 해시와 클라이언트의 폴링 동작은 안정적인 식별자가 됩니다.

**탐지:** 전체 API/객체 식별자와 응답 해시를 기록합니다. 비표준 프로세스가 불변 객체를 폴링한 뒤 디코딩하거나 새 연결을 만드는 경우 경고를 발생시킵니다.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>지연 저장 후 전달 방식의 작전

대화형 C2는 강한 타이밍 상관관계를 만듭니다. 저장 후 전달 방식은 암호화된 작업을 묶음 처리하고, 몇 분 또는 몇 시간 뒤 다른 큐나 물리적 전송을 통해 결과를 반환합니다. 종단 간 타이밍 상관관계를 약화하는 대신 응답성을 희생합니다.

**탐지:** 상관관계 분석 시간 범위를 늘리고, 큐 접근 주기를 모델링하며, 엔드포인트 스테이징을 살펴봅니다. 묶음 처리는 신호를 패킷 타이밍에서 예약된 프로세스/파일 동작으로 옮길 뿐, 없애지는 않습니다.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>설계 검토: 관찰자 관점에서 생각하기

각 경로에 대해 배포 전과 수집 후에 이 표를 작성합니다:

| 계층 | 소스를 볼 수 있는가? | 대상을 볼 수 있는가? | 콘텐츠를 볼 수 있는가? | 안정적인 식별자 | 보존/법적 책임 주체 |
|---|---:|---:|---:|---|---|
| 로컬 네트워크/통신사 | | | | | |
| 진입/접속 서비스 | | | | | |
| 경유 운영자 | | | | | |
| exit/redirector/CDN | | | | | |
| 권한 있는 DNS/등록기관 | | | | | |
| 대상 | | | | | |
| 계정/결제 제공업체 | | | | | |

일반 제공업체 한 곳이 모든 열을 채울 수 있다면, 이 아키텍처는 대상에게서 은폐할 수는 있어도 강력한 분리를 제공하지는 못합니다. 내부 통제 담당자 중 누구도 활동을 특정 계약으로 연결할 수 없다면, 전문 레드팀 활동에 적합하지 않습니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [MITRE ATT&CK — 인프라 확보(T1583), 인프라 침해(T1584), 프록시(T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — 중국 연계 사이버 스파이 행위자들이 ORB 네트워크를 사용](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — 다중 홉 프록시(T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — 도메인 프론팅(T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — 패스트 플럭스 DNS(T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — 인프라 침해: 도메인(T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — 웹 서비스: 데드 드롭 리졸버(T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — 계정 생성(T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — 웹 서비스: 단방향 통신(T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — 다단계 채널(T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — 프로토콜 터널링(T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — 트래픽 시그널링(T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — 세계 최대 주거용 프록시 네트워크 교란](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — 그림자 캠페인: 전 세계 사이버 스파이 활동의 실체 규명](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - 블라인더 터널 캠페인, 이라크 인프라를 표적으로 삼아](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: AI가 오버레이를 만들고, 피해자의 PIN을 탈취](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — 서명된 ChatGPT 및 Claude 바이너리를 통해 배포된 과거의 수법](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
