# <span class="translation-source-anchor" id="attribution-detection-and-countermeasures"></span>귀속, 탐지 및 대응책

{{#include ../banners/hacktricks-training.md}}

귀속 회피 인프라는 개별 지표를 일회용으로 만들도록 설계됩니다. 방어자는 원시 증거를 보존하고, 관계를 모델링하며, IP, 도메인 또는 페르소나가 바뀌어도 지속되는 행위를 추적해야 합니다.

## <span class="translation-source-anchor" id="evidence-hierarchy"></span>증거 계층

| 증거 | 유용한 용도 | 주요 주의 사항 |
|---|---|---|
| 소스 IP/ASN/지리적 위치 | 외부에 드러난 출구와 제공업체 파악 | 출구는 릴레이, NAT 또는 피해 시스템일 수 있으며, 지리적 위치는 대략적인 정보임 |
| 패시브 DNS/등록 정보 | 인프라 이력 및 공동 호스팅 파악 | 개인정보 보호/정보 삭제 및 공유 호스팅으로 인해 공백 발생 |
| 인증서/TLS/HTTP 핑거프린트 | 반복되는 배포를 군집화 | 흔히 쓰이는 소프트웨어와 모방으로 오탐 발생 |
| 흐름 타이밍 및 바이트 형태 | 릴레이 단계와 반복되는 비콘 연결 | CDN/NAT 및 제한된 가시성으로 확실성 저하 |
| 엔드포인트 프로세스/신원 | 연결이 발생한 이유 설명 | 엣지/IoT에는 없으며 공격자가 기본 도구를 사용할 수 있음 |
| 클라우드/CDN/API 감사 로그 | 테넌트 및 인프라 제어 주체 식별 | 보존 기간과 제공업체/법률을 통한 접근 가능 여부는 제각각임 |
| Payment/account/device | 조달을 개인/법인과 연결한다 | 명의 대여, 침해 및 기기 공유를 고려해야 한다 |
| 압수한 임플란트/구성 | 키, 피어, 컨트롤러 및 빌드 간 연결을 드러낸다 | 수집 무결성과 압수 시점이 중요하다 |
| 인적/물리적 증거 | 디지털 이벤트를 장소/운영자와 연결한다 | 침해성이 있고 관할권에 따라 달라지며 엄격한 취급이 필요하다 |

어떤 단일 행도 높은 신뢰도의 국가 귀속 판단을 뒷받침해서는 안 됩니다. 서로 경쟁하는 가설을 사용하고, 각 가설을 반증할 관측 결과를 명시하세요.

## <span class="translation-source-anchor" id="minimum-telemetry"></span>최소 원격 측정 데이터

1. **DNS:** 클라이언트, 질의, 유형, 응답, TTL, 응답 코드, 리졸버 및 타임스탬프.
2. **네트워크 흐름:** 출발지/목적지/포트, 시작/종료 시각, 패킷/바이트 수, TCP 플래그 및 센서 위치.
3. **TLS/HTTP:** 확인 가능한 경우 SNI, 인증서, 협상된 프로토콜, 클라이언트/서버 지문, 메서드, 권한/경로 범주, 상태 및 바이트 수. 민감한 전체 URL은 보호하세요.
4. **ID:** 인증 결과, 요소/인증서/기기, 출처, 애플리케이션, 세션 ID 및 위험 판단.
5. **엔드포인트:** 시작 프로세스, 부모 프로세스, 사용자, 바이너리 서명/해시 및 목적지.
6. **엣지/네트워크 기기:** 구성 변경 내역, 관리자 로그인, 프로세스/파일/펌웨어 무결성, 인터페이스 및 흐름 로그.
7. **클라우드/SaaS/CDN:** 행위자, 테넌트/프로젝트, API 작업, 출처, 객체/리소스, 토큰 및 결과.
8. **무선/NAC:** 스테이션, 무작위 MAC 플래그, AP, 신호, EAP ID/인증서, 할당된 VLAN/IP 및 보안 상태.

시계를 동기화하고, 원래 시간대를 유지하며, NAT/프록시 경계를 문서화하고, 31일간 작동하는 ORB 노드보다 오래 보존할 수 있도록 충분한 이력을 보관하세요.

## <span class="translation-source-anchor" id="build-an-attribution-graph"></span>귀속 그래프 구축

관측 정보를 유형이 지정된 노드와 에지로 표현하세요:

```text
[persona]--created-->[cloud account]--deployed-->[VPS]
    |                       |                     |
 recovery               login-from             TLS fingerprint
    |                       |                     |
[email]                [access relay]-------->[redirector]--seen-by-->[target]
```

유용한 노드로는 IP, 프리픽스, ASN, 도메인, DNS 계정, 인증서/키, JA3/JA4 유사 지문, HTTP 문법, 파일/구성 해시, 클라우드 테넌트, API 토큰, 이메일, 페르소나, 결제 수단 및 물리적 기기가 있습니다. 각 에지에는 `first_seen`, `last_seen`, 센서/출처, 신뢰도, 그리고 관측된 것인지 추론된 것인지가 포함되어야 합니다.

그래프의 밀도만으로 판단하면 오해를 부를 수 있습니다. CDN이나 인증 기관은 서로 무관한 여러 행위자를 연결합니다. 흔한 호스팅보다 동일한 API 계정, SSH 키, 오리진 허용 목록, 고유 응답 본문 또는 제어 프로토콜처럼 드물고 운영자가 통제하는 관계에 더 높은 가중치를 부여하세요.

## <span class="translation-source-anchor" id="orb-and-compromised-router-hunting"></span>ORB 및 침해된 라우터 추적

### <span class="translation-source-anchor" id="from-an-observed-exit"></span>관찰된 출구 지점에서

1. 해당 주소가 호스팅, 주거용, 모바일, 교육용 또는 업무용인지 확인하고, 주거용 출처라고 해서 제외하지 마세요.
2. 범위를 제한한 기간 동안의 과거 DNS, 서비스/인증서, 열린 포트, 관찰된 스캔 및 익스플로잇 행위를 수집합니다.
3. 드문 서비스 지문, 컨트롤러 목적지, 인증서 자료 또는 교체 시점을 공유하는 피어를 검색합니다.
4. 접근, 경유, 출구/스테이징 또는 관리 등 예상 역할을 분류합니다.
5. 서로 관련 없는 여러 침입 클러스터가 동일한 풀을 사용했는지 확인합니다. 멀티테넌시는 특정 행위자에 대한 직접적인 귀속의 근거를 약화하지만 ORB 가설은 뒷받침합니다.
6. 기존 IP가 사라진 뒤 역할 프로필과 일치하는 새 노드를 추적합니다.

### <span class="translation-source-anchor" id="at-the-network-owner"></span>네트워크 소유자 측에서

- 인터넷에 새로 노출된 관리 인터페이스와 기본/레거시 인증을 경고합니다.
- 라우터/방화벽/VPN 구성 변경과 관리자 인증 정보를 장치 외부로 전송합니다.
- 평소 연결을 거의 시작하지 않는 인프라의 아웃바운드 연결 기준선을 설정합니다.
- 새 프록시/리스너 프로세스, 터널, 예약 작업, 펌웨어 변경 및 예상치 못한 DNS를 탐지합니다.
- 수명 종료 장치를 교체합니다. 재부팅으로 휘발성 멀웨어가 제거되더라도 노출 문제는 해결되지 않습니다.
- 관리 기능을 인증된 관리 영역과 알려진 출처로 제한합니다.

Mandiant는 ORB 인프라를 진화하는 개체로 추적할 것을 권고합니다. 수명이 짧은 IP를 차단하는 것만으로는 토폴로지와 수명 주기를 파악할 수 없기 때문입니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fast-flux-and-dynamic-dns-analytics"></span>패스트 플럭스 및 동적 DNS 분석

등록 도메인과 슬라이딩 윈도우를 기준으로 집계합니다. 실용적인 점수에는 다음 항목을 조합할 수 있습니다.

```text
score =
  2 * low_median_ttl
  + 2 * unique_answer_count
  + 2 * unique_asn_count
  + geographic_dispersion
  + nxdomain_or_answer_churn
  + first_seen_recently
  + suspicious_process_or_follow_on
```

단일 임계값이 아니라 서로 독립적인 여러 특징이 있는 도메인을 조사합니다. CDN/안티 DDoS 허용 모델과 비교하고, 권한 있는 네임 서버의 교체 여부를 확인해 단일 플럭스와 이중 플럭스를 구분합니다. DGA의 경우 클라이언트별 NXDOMAIN 급증, 길이/문자 분포, 여러 호스트에서 동기화된 쿼리, 그리고 이를 생성하는 프로세스를 추가로 살펴봅니다. MITRE의 최신 지침도 마찬가지로 높은 변경 빈도, 낮은 TTL, 프로세스/네트워크 상관관계를 강조합니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="domain-fronting-detection"></span>도메인 프론팅 탐지

기업 엔드포인트나 승인된 검사 지점에서 두 식별 정보를 모두 확인할 수 있다면 다음을 비교합니다.

```text
TLS SNI / ECH state
HTTP/1 Host or HTTP/2 :authority
certificate SAN and CDN tenant/origin
initiating process and expected service
```

SNI와 authority가 서로 관련 없는 테넌트에 속하고, 프로세스가 승인된 클라이언트가 아니며, 세션이 주기적이거나 오래 지속되고, 내부 origin이 드물다면 신뢰도를 높입니다. SNI가 비어 있는 것은 기록해야 할 특징이지, 자동으로 악성인 것은 아닙니다. ECH는 네트워크상에서 SNI를 숨길 수 있으므로 엔드포인트, DNS 및 공급자/CDN 로그가 더욱 중요해집니다. MITRE는 불일치 SNI와 빈 SNI 변형 사례를 모두 문서화합니다.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="dead-drop-resolver-sequence-detection"></span>데드 드롭 리졸버 시퀀스 탐지

강력한 신호는 차단된 도메인이 아니라 다음과 같은 일련의 동작입니다:

```text
unusual process
  -> reads one stable public object/profile/post
  -> receives small encoded-looking content
  -> decodes/parses it
  -> contacts a new domain or address within a short interval
```

전체 시스템에서 동일한 객체 경로, 응답 해시, API 식별자 및 후속 대상지를 찾아봅니다. 공격자가 가져온 콘텐츠를 수정하거나 삭제할 수 있으므로 해당 콘텐츠를 보존합니다. 불필요한 서비스 API를 제한하고 승인된 애플리케이션이 엔터프라이즈 프록시를 사용하도록 요구하되, 개발자 도구와 자동화는 고려해야 합니다. MITRE는 실제 절차에서 GitHub, 포럼, 문서 및 소셜/웹 서비스를 열거합니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="redirector-and-reusable-deployment-clustering"></span>리디렉터 및 재사용 배포 클러스터링

도메인과 주소가 바뀌더라도 운영자는 흔히 동일한 자동화를 다시 배포합니다. 다음 항목의 조합을 기준으로 클러스터링합니다:

- 인증서 필드/키 재사용 및 발급 시점;
- TLS 버전/암호군/확장 순서 및 서버 동작;
- 동일한 HTTP 상태 코드, 헤더 순서, 캐시 동작, 아이콘/본문 및 오류 페이지;
- 특이한 포트 쌍 및 리디렉션 체인;
- DNS 공급자/네임 서버 패턴 및 TTL 일정;
- 배포 시점, 가동 시간 및 유지 관리 시간대;
- 백엔드 origin 노출 또는 동일한 허용 목록.

일반적인 Nginx 페이지 하나만으로는 증거가 약합니다. 서로 독립적인 희귀한 특징이 여러 개 일치하고 시간적 연속성이 더해지면 인프라 클러스터라는 가설을 뒷받침할 수 있습니다.

## <span class="translation-source-anchor" id="residential-proxy-and-impossible-session-detection"></span>주거용 프록시 및 불가능한 세션 탐지

IP 계층을 넘어 세션의 정체성을 유지합니다. 다음과 같은 조합에 주의를 기울입니다:

- 하나의 세션/기기 지문이 이동 시간상 불가능할 정도로 빠르게 국가/ASN을 바꾸는 경우;
- 쿠키와 TLS/브라우저 정체성은 그대로인데 소비자용 IP가 요청마다 바뀌는 경우;
- 주장된 로컬 기기의 지연 시간/시간대/언어가 출구와 일치하지 않는다;
- 하나의 주소에서 서로 무관한 계정 사용자 집단이 번갈아 나타나거나 백커넥트 프록시 동작이 관찰된다;
- 조직의 기기 인증서 없이 주거용 인터넷 연결에서 권한 있는 세션이 나타난다.

통신사 NAT, 접근성 도구, 기업 VPN, 출장으로 인해 정상적인 이상 징후가 생길 수 있다. ‘주거용 프록시’라는 레이블만을 근거로 되돌릴 수 없는 차단을 하기보다는 추가 인증을 요구하거나 조사해야 한다.

## <span class="translation-source-anchor" id="wireless-and-covert-device-detection"></span>무선 및 은닉 기기 탐지

RADIUS/NAC를 AP 및 물리적 상황 정보와 결합한다:

1. 처음 관찰된 계정–기기–AP 조합을 찾는다;
2. 관리형 EAP 인증서/보안 태세 없이 사용된 자격 증명을 식별한다;
3. 동시 세션과 출입증 기록/건물 내 존재 여부를 비교한다;
4. 이례적으로 약한 신호나 경계 영역의 신호, AP 간 이동을 조사한다;
5. 주변의 관리형 엔드포인트에서 무선 네트워크 스캔, 새로 활성화된 인터페이스 브리지/NAT, 가상 어댑터 또는 터널을 찾는다;
6. 새 스위치 포트, DHCP, USB 네트워크 및 PoE 활동을 조사한다;
7. 증거가 뒷받침할 경우 승인된 RF/물리적 점검을 수행한다.

이를 통해 APT28식 최근접 이웃 경로와 훈련용 장비 설치를 모두 포착할 수 있다. MAC 무작위화 정보를 신원이나 유죄의 근거로 취급해서는 안 된다.

## <span class="translation-source-anchor" id="financial-attribution-detection"></span>금융 거래 추적 및 귀속 탐지

- 정확한 체인, 토큰, 주소, 거래 및 블록 식별자를 보존한다.
- 변환, 필 체인, 분산/집중 거래, 믹서, 브리지, 서비스 입금 내역을 따라 자금의 흐름을 추적하되, 휴리스틱은 휴리스틱으로 표시한다.
- 시각, 수수료를 뺀 금액, 컨트랙트 이벤트, 유동성, 목적지 체인에서의 출금을 상호 연관시킨다.
- 법에 따라 거래소, 브리지, 가맹점, 계정, 기기 및 배송 기록을 확보하거나 보존한다.
- 적용되는 제재 프로그램에 따라 현재 제재 대상인 기관/주소 및 파생 항목을 조회한다. 오래된 정적 목록에 의존해서는 안 된다.
- 프라이버시 프로토콜 사용은 위험 맥락을 판단하는 입력으로 취급하되, 부정행위의 증거로 보아서는 안 된다.

FATF의 위험 신호는 명시적으로 맥락에 따라 달라진다. 이례적인 패턴, 금액/빈도, 지리적 위치, 자금 출처, 익명성 강화 서비스는 함께 고려할 때 의미가 있다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="deception-and-canaries"></span>기만 기법과 카나리아

방어 담당자는 일반 사용자의 익명성을 해제하려 하지 않고도 신뢰도 높은 신호를 만들 수 있다:

- 한 시스템 밖으로 절대 유출되어서는 안 되는 고유한 자격 증명이나 문서;
- 가짜 관리 엔드포인트와 미끼 공유 폴더;
- 통제된 아티팩트에만 삽입된 추적 기능이 있는 DNS 이름;
- 정당한 용도가 전혀 없는 카나리 클라우드 키;
- 관리 대상 기기 중 어느 것도 보유하지 않은 미끼 Wi-Fi 식별 정보.

기만 기법의 범위를 신중하게 설정하고 관리하세요. 카나리는 방어자 소유 자산의 오용을 식별해야 하며, 관련 없는 제3자 트래픽을 수집해서는 안 됩니다.

## <span class="translation-source-anchor" id="countermeasure-priorities"></span>대응책 우선순위

1. 지원이 중단된 인터넷 연결 라우터, VPN 및 어플라이언스를 제거하세요.
2. 내부 및 무선 액세스를 포함해 피싱에 강한 MFA와 기기에 바인딩된 인증서를 요구하세요.
3. 변조 방지 수준이 충분한 ID, 엔드포인트, DNS, 흐름, 프록시, 클라우드 및 네트워크 기기 로그를 중앙화하세요.
4. 관리 및 외부 송신을 제한하고 외부에서 접근 가능한 모든 서비스를 목록화하세요.
5. DNS, 인증서 투명성 및 클라우드 구성을 모니터링해 승인되지 않은 자산을 찾으세요.
6. 프로세스와 네트워크 간 관계 및 SaaS의 객체 수준 가시성을 유지하세요.
7. 계층 간 조사와 인접 서비스 제공업체와의 공조를 훈련하세요.
8. IP 차단 목록에만 의존하지 말고 인프라 클러스터와 행위를 추적하세요.

## <span class="translation-source-anchor" id="analytical-discipline"></span>분석 원칙

신뢰도 표현을 사용하세요:

- **관측됨:** 센서 또는 제공업체 기록에서 관계가 직접 확인됨.
- **강력한 근거로 뒷받침됨:** 여러 독립적인 관측 결과가 다른 가능성보다 해당 설명을 지지함.
- **평가됨:** 명시된 가정과 증거를 바탕으로 추론함.
- **알 수 없음:** 가시성 부족으로 결론을 내릴 수 없음.

항상 최소 두 가지 가설을 유지하세요. 행위자가 직접 운영하는 인프라인지, 침해되었거나 공유되는 중개자인지; 단일 행위자인지, 멀티테넌트 서비스인지; 의도적인 회피인지, 정당한 개인정보 보호 또는 CDN 동작인지 살펴보세요. 불확실성을 설명할 수 있는 능력은 올바른 탐지의 일부입니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Google Cloud/Mandiant — 중국 연계 첩보 행위자들이 ORB 네트워크를 사용](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [2] [MITRE ATT&CK — 패스트 플럭스 DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [3] [MITRE ATT&CK — 도메인 프론팅(T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [4] [MITRE ATT&CK — 데드 드롭 리졸버(T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [5] [FATF — 가상 자산 위험 징후 지표](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [6] [CISA AA24-038A — 중국(PRC) 행위자들의 침해 및 지속적 액세스 유지](https://www.cisa.gov/sites/default/files/2024-03/aa24-038a_csa_prc_state_sponsored_actors_compromise_us_critical_infrastructure_3.pdf)
- [7] [NSA — 통신 인프라의 가시성 향상 및 보안 강화 지침](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3982793/guidance-urges-visibility-and-device-hardening-against-prc-affiliated-threat-ac/)
{{#include ../banners/hacktricks-training.md}}
